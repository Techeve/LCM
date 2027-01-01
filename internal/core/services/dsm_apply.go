package services

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/synology"
	"LCM/internal/storage/repositories"
)

// JobTypeDSMApply: DSM-Sicherheitseinstellungen auf den Sollwert setzen.
const JobTypeDSMApply = "dsm-apply"

var (
	// ErrNotDSM: Die Aktion gibt es nur für Synology DSM.
	ErrNotDSM = errors.New("nur für Synology DSM verfügbar")
	// ErrDSMNotSettable: Diese Einstellung setzt LCM nicht (unbekannt oder
	// die Firewall, siehe domain.DSMSettable).
	ErrDSMNotSettable = errors.New("diese DSM-Einstellung setzt LCM nicht")
	// ErrDSMNoTargets: keine Einstellung gewählt.
	ErrDSMNoTargets = errors.New("keine DSM-Einstellung gewählt")
)

// ApplyDSMTargets setzt die genannten Sicherheitseinstellungen eines
// DSM-Geräts auf ihren Sollwert, alle in einem Job. Danach erfasst der Job
// das Gerät neu, damit Prüfungen und Befunde den neuen Stand zeigen.
func (s *ServerService) ApplyDSMTargets(scope repositories.AccessScope, id uint, keys []string, actor string) (*domain.Job, error) {
	keys, err := dsmTargetKeys(keys)
	if err != nil {
		return nil, err
	}
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	if !server.IsSynologyDSM() {
		return nil, ErrNotDSM
	}
	job, err := s.jobs.Start(&server.ID, nil, JobTypeDSMApply, "DSM-Sollwerte setzen @ "+server.Name, actor)
	if err != nil {
		return nil, err // u.a. ErrServerBusy → 409
	}
	s.audit.Log(actor, "server.dsm-apply", "server", id, server.Name+": "+strings.Join(keys, ", "))
	return startJob(s.jobs, "job:dsm-apply", job, func() {
		s.runDSMApply(job, server, keys)
	}), nil
}

// dsmTargetKeys prüft die Schlüssel gegen die setzbaren und ordnet sie wie
// die DSM-Systemsteuerung, ohne Doppelte.
func dsmTargetKeys(keys []string) ([]string, error) {
	for _, key := range keys {
		if !domain.IsDSMSettable(key) {
			return nil, fmt.Errorf("%w: %s", ErrDSMNotSettable, key)
		}
	}
	var out []string
	for _, key := range domain.DSMSettable {
		if slices.Contains(keys, key) {
			out = append(out, key)
		}
	}
	if len(out) == 0 {
		return nil, ErrDSMNoTargets
	}
	return out, nil
}

// runDSMApply setzt Schlüssel für Schlüssel. Scheitert einer, geht es mit
// dem nächsten weiter; der Job gilt dann als fehlgeschlagen.
func (s *ServerService) runDSMApply(job *domain.Job, server *domain.Server, keys []string) {
	if server.IsDemo {
		s.jobs.CompleteSkipped(job, "Demo-Gerät - DSM-Sollwerte nicht gesetzt, kein Kontakt zum Gerät.")
		return
	}
	stop := newAbortWait()
	defer stop.cancel()
	// Vor dem Sperren: Nach einem schnellen Abbruch ruft AttachCloser Close
	// sofort und in dieser Goroutine.
	s.jobs.AttachCloser(job.ID, stop)
	var log strings.Builder
	stop.working.Lock()
	defer func() {
		stop.report = log.String()
		stop.working.Unlock()
	}()
	// Bei einem Abbruch hat abort() den Job schon geschlossen. Complete gibt
	// dann nur das Laufzeit-Handle zurück.
	if err := stop.ctx.Err(); err != nil {
		s.jobs.Complete(job, "", nil, err)
		return
	}

	client, err := s.dsmClient(server)
	if err != nil {
		s.jobs.Complete(job, "", nil, err)
		return
	}
	defer client.Logout()

	set, failed := s.applyDSMKeys(stop.ctx, job.ID, client, server.DSMChecks, keys, &log)
	if err := stop.ctx.Err(); err != nil {
		fmt.Fprintf(&log, "\nStand beim Abbruch - gesetzt: %s; nicht mehr versucht: %s\n",
			dsmKeyList(set), dsmKeyList(keys[len(set)+failed:]))
		s.jobs.Complete(job, log.String(), nil, err)
		return
	}
	info, checks, err := s.collectDSM(server, client)
	if err != nil {
		s.jobs.Complete(job, log.String(), nil, fmt.Errorf("gerät neu erfassen: %w", err))
		return
	}
	log.WriteString("\nNeu erfasst:\n")
	for _, key := range keys {
		fmt.Fprintf(&log, "  %-12s %s\n", key, dsmCheckState(checks, key))
	}
	log.WriteString("\n" + dsmSettingsLog(info.Settings, checks))
	if failed > 0 {
		s.jobs.Complete(job, log.String(), nil, fmt.Errorf("%d von %d Einstellungen nicht gesetzt", failed, len(keys)))
		return
	}
	s.jobs.Complete(job, log.String(), ptrInt(0), nil)
}

// applyDSMKeys setzt die Schlüssel, bis ctx abbricht, und schreibt je
// Schlüssel den Stand vorher und das Ergebnis ins Protokoll. Liefert die
// gesetzten Schlüssel und die Zahl der Fehlschläge.
func (s *ServerService) applyDSMKeys(ctx context.Context, jobID string, client *synology.Client,
	before domain.DSMChecks, keys []string, log *strings.Builder,
) (set []string, failed int) {
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		fmt.Fprintf(log, "%s: vorher %s\n", key, dsmCheckState(before, key))
		note, err := client.ApplyTarget(key)
		s.jobs.MarkActivity(jobID)
		if err != nil {
			failed++
			fmt.Fprintf(log, "  fehlgeschlagen: %v\n", err)
			continue
		}
		set = append(set, key)
		fmt.Fprintf(log, "  %s\n", note)
	}
	return set, failed
}

// dsmKeyList nennt Schlüssel in einer Zeile.
func dsmKeyList(keys []string) string {
	if len(keys) == 0 {
		return "nichts"
	}
	return strings.Join(keys, ", ")
}

// dsmCheckState beschreibt den Stand einer Prüfung in einer Zeile.
func dsmCheckState(checks domain.DSMChecks, key string) string {
	for _, c := range checks {
		if c.Key != key {
			continue
		}
		switch c.State {
		case domain.DSMCheckOK:
			return c.Value + " - Soll erfüllt"
		case domain.DSMCheckDeviation:
			return c.Value + " - weicht vom Soll ab"
		}
		return "unbekannt"
	}
	return "nicht gelesen"
}
