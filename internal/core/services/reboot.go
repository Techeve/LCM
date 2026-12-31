package services

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// rebootDelaySeconds ist die Verzögerung zwischen SSH-Rückmeldung und dem
// tatsächlichen Neustart - genug Zeit, damit der auslösende SSH-Exec-Aufruf
// sauber mit Exit 0 zurückkehrt, BEVOR der Neustart selbst die Verbindung
// kappt (sonst würde der Job fälschlich als Verbindungsfehler enden).
const rebootDelaySeconds = 2

// rebootScript baut das Neustart-Kommando - vom SSH-Kanal ABGEKOPPELT
// (nohup + Hintergrund), damit der Aufruf sofort zurückkehrt.
func rebootScript() string {
	return fmt.Sprintf("nohup sh -c 'sleep %d; reboot' >/dev/null 2>&1 &", rebootDelaySeconds)
}

// rebootStep ist der Neustart für diesen Server: das Skript im Voll-Modus, der
// Helper im eingeschränkten (dort steht `reboot` nicht auf der Whitelist).
func rebootStep(server *domain.Server) string {
	return hostScript(server, rebootScript(), "reboot")
}

// Rückkehr-Überwachung nach einem Neustart. Bewusst exportierte Variablen
// statt Konstanten: Tests setzen sie herunter, statt in Echtzeit zu warten
// (dasselbe Muster wie RepoBaseURL in update_check.go).
var (
	// RebootSettleDelay ist die Anlaufsperre, BEVOR der erste
	// Verbindungsversuch als Rückkehr zählt.
	//
	// Sie ist nicht optional: Das Neustart-Kommando kehrt sofort zurück, der
	// Server fährt aber erst Sekunden später herunter (rebootDelaySeconds
	// plus die Zeit, die das System zum Beenden braucht). Ohne diese Sperre
	// träfe der erste Ping den NOCH LAUFENDEN Server an, und die Überwachung
	// meldete einen Neustart als erfolgreich abgeschlossen, der noch gar
	// nicht begonnen hat.
	RebootSettleDelay = 15 * time.Second
	// RebootPingInterval ist der Abstand zwischen zwei Verbindungsversuchen.
	RebootPingInterval = 2 * time.Second
	// RebootMaxWait ist das Zeitfenster für die Rückkehr. Danach gilt der
	// Neustart als fehlgeschlagen - dann steht ein Server, der nicht
	// wiederkommt, als solcher da und nicht als „läuft".
	RebootMaxWait = 10 * time.Minute
	// RebootMaxWaitSlow gilt für schwache Hardware (siehe
	// Server.IsSlowHardware). Ein Raspberry Pi bootet von SD-Karte, und nach
	// einem größeren Upgrade liegt zwischen Neustart und Anmeldebereitschaft
	// noch die Neuerzeugung der initramfs - zehn Minuten sind dafür knapp.
	RebootMaxWaitSlow = 30 * time.Minute
)

// rebootMaxWait liefert das Zeitfenster für die Rückkehr dieses Servers.
func rebootMaxWait(server *domain.Server) time.Duration {
	if server.IsSlowHardware() {
		return RebootMaxWaitSlow
	}
	return RebootMaxWait
}

// completeRebootJob wertet das Ergebnis des Neustart-Kommandos aus. Bei
// Erfolg bleibt der Job OFFEN und die Rückkehr wird überwacht (siehe
// awaitRebootReturn) - vorher endete er sofort mit „ausgelöst", und ob der
// Server je wiederkam, erfuhr man erst beim nächsten Health-Check.
//
// check prüft die Rückkehr, onOnline erfasst danach die Daten neu (optional).
func completeRebootJob(jobs *JobService, servers *repositories.ServerRepository, server *domain.Server, job *domain.Job, output string, code int, runErr error, check *rebootCheck, onOnline func()) {
	if runErr == nil && code != 0 {
		runErr = fmt.Errorf("neustart-kommando endete mit exit-code %d", code)
	}
	if runErr != nil {
		jobs.Complete(job, output, ptrInt(code), runErr)
		return
	}
	// Bewusst OHNE failed_checks: Der Server ist hier erwartungsgemäß kurz
	// weg, das ist kein fehlgeschlagener Erreichbarkeits-Check. Käme er nicht
	// zurück, zählen die nächsten Health-Pings ihn ohnehin als offline.
	_ = servers.UpdateFields(server.ID, map[string]any{
		"reachable": false, "last_error": "Neustart ausgelöst - sollte in Kürze wieder online sein.",
	})
	output += "\nNeustart ausgelöst - der Server ist für kurze Zeit nicht erreichbar."
	awaitRebootReturn(jobs, servers, server, job, output, check, onOnline)
}

// awaitRebootReturn wartet, bis der Server neu gestartet wieder antwortet, und
// schließt den Job erst dann ab. Kommt er innerhalb von rebootMaxWait nicht
// zurück oder hat er nicht neu gestartet, scheitert der Job mit dieser Aussage.
func awaitRebootReturn(jobs *JobService, servers *repositories.ServerRepository, server *domain.Server, job *domain.Job, output string, check *rebootCheck, onOnline func()) {
	// Jeder Verbindungsversuch ist ein Lebenszeichen: Während der Server
	// weg ist, entsteht keine Ausgabe - ohne diese Meldung hielte der
	// Watchdog den wartenden Job für hängend und bräche ihn ab.
	ping := func() error {
		jobs.MarkActivity(job.ID)
		return check.attempt()
	}
	back, err := pollRebootReturn(ping, RebootSettleDelay, RebootPingInterval, rebootMaxWait(server))
	if err != nil {
		if errors.Is(err, errNotRebooted) {
			_ = servers.UpdateFields(server.ID, map[string]any{"reachable": true, "last_error": ""})
		}
		jobs.Complete(job, output, nil, err)
		return
	}
	_ = servers.UpdateFields(server.ID, map[string]any{
		"reachable": true, "last_error": "",
	})
	output += fmt.Sprintf("\nServer nach %s wieder erreichbar.", back.Round(time.Second))
	if !check.proven {
		output += "\nDer Neustart ist nicht belegt: Die Start-Kennung des Servers ließ sich nicht lesen."
	}
	if onOnline != nil {
		output += "\nDatenerfassung angestoßen."
	}
	jobs.Complete(job, output, ptrInt(0), nil)
	// ERST nach dem Abschluss: Die Datenerfassung läuft als eigener Job und
	// liefe sonst in die noch bestehende Server-Sperre.
	//
	// Der Stand von vor dem Neustart ist überholt - laufender Kernel,
	// Betriebszeit und ein eventuell erledigtes „Neustart erforderlich"
	// ändern sich genau hier.
	if onOnline != nil {
		onOnline()
	}
}

// rebootUnchangedPauses ist der Abstand in Takten, solange der Server
// antwortet, aber nicht neu gestartet hat.
const rebootUnchangedPauses = 5

// pollRebootReturn ist die Warteschleife selbst: erst die Anlaufsperre
// abwarten, dann im Takt anklopfen, bis der Versuch gelingt oder das
// Zeitfenster abläuft. Antwortet der Server, ohne neu gestartet zu haben, wird
// der Abstand größer: Jeder Versuch ist eine Anmeldung in seinem Protokoll. Liefert die Wartedauer bis zur Rückkehr - oder den
// Fehler, der die Zeitüberschreitung samt letztem Verbindungsfehler nennt.
//
// Bewusst ohne Job und Datenbank: So ist das Verhalten prüfbar, ohne einen
// Server neu zu starten.
func pollRebootReturn(dial func() error, settle, interval, maxWait time.Duration) (time.Duration, error) {
	time.Sleep(settle)

	started := time.Now()
	deadline := started.Add(maxWait)
	var lastErr error
	for {
		if err := dial(); err == nil {
			return time.Since(started), nil
		} else {
			lastErr = err
		}
		unchanged := errors.Is(lastErr, errNotRebooted)
		// Wer antwortet, bootet nicht: Das längere Fenster schwacher Hardware
		// gilt hier nicht.
		if limit := min(maxWait, RebootMaxWait); unchanged && time.Since(started) >= limit {
			return 0, fmt.Errorf("%w (start-kennung auch nach %s unverändert)", errNotRebooted, limit)
		}
		if !time.Now().Before(deadline) {
			msg := fmt.Sprintf("der Server war nach dem Neustart auch nach %s nicht wieder erreichbar", maxWait)
			if lastErr != nil {
				msg += " (letzter Versuch: " + lastErr.Error() + ")"
			}
			return 0, errors.New(msg)
		}
		if unchanged {
			time.Sleep(rebootUnchangedPauses * interval)
			continue
		}
		time.Sleep(interval)
	}
}

// ensureRebootable weist den Neustart ab, wo er per Shell-Kommando nicht geht:
// RouterOS und DSM haben keine POSIX-Shell (und keine Geräte-API für den
// Neustart in LCM).
func ensureRebootable(server *domain.Server) error {
	return ensureNotRouterOS(server)
}

// Reboot startet den Server neu (Ein-Klick-Aktion aus der Server-
// Detailansicht).
func (s *ServerService) Reboot(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	if err := ensureRebootable(server); err != nil {
		return nil, err
	}
	job, err := s.jobs.Start(&server.ID, nil, domain.RuleTypeReboot, "Neustart @ "+server.Name, actor)
	if err != nil {
		return nil, err // u.a. ErrServerBusy → der Controller mappt auf 409
	}
	s.audit.Log(actor, "server.reboot", "server", id, server.Name)
	return startJob(s.jobs, "job:reboot", job, func() {
		s.runRebootJob(job, server, actor)
	}), nil
}

func (s *ServerService) runRebootJob(job *domain.Job, server *domain.Server, actor string) {
	if server.IsDemo {
		s.jobs.CompleteSkipped(job, demoSimulateReboot(s.servers, server))
		return
	}
	open := func() (sshx.Conn, error) {
		conn, err := s.connect(server)
		if err != nil {
			return nil, err
		}
		return s.recorder.Record(conn, SessionContext{
			ServerID: server.ID, JobID: &job.ID, Actor: actor,
			Purpose: "reboot", Host: server.Host, User: server.ServiceUser,
		}), nil
	}
	conn, err := open()
	if err != nil {
		recordUnreachable(s.servers, server, err)
		s.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}

	check := &rebootCheck{connect: func() (sshx.Conn, error) { return s.connect(server) }}
	output, code, runErr := sendReboot(server, conn, open, check)

	// Die Überwachung braucht eine EIGENE Verbindung je Versuch - die obige
	// ist mit dem Server gefallen.
	completeRebootJob(s.jobs, s.servers, server, job, output, code, runErr, check, func() {
		// Eigener Job, deshalb ERST nach dem Abschluss des Neustart-Jobs
		// (sonst stünde die Server-Sperre im Weg). ScopeAll: der Lauf gehört
		// dem System, nicht dem auslösenden Benutzer.
		if _, err := s.RefreshAll(repositories.ScopeAll(), server.ID, actor); err != nil {
			slog.Warn("datenerfassung nach neustart nicht gestartet", "server", server.ID, "error", err)
		}
	})
}

// runRebootRule ist das Gegenstück für die geplante Gruppen-Regel
// (RuleTypeReboot).
func (e *Executor) runRebootRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	open := func() (sshx.Conn, error) {
		conn, err := e.connect(server)
		if err != nil {
			return nil, err
		}
		return e.recorder.Record(conn, SessionContext{
			ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
			Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
		}), nil
	}
	conn, err := open()
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}

	// „Nur bei Bedarf": Das System wird gefragt, bevor es umgelegt wird. Ein
	// Neustart ohne Anlass kostet eine Auszeit und bringt nichts.
	if rule.Type == domain.RuleTypeRebootIfNeeded && !rebootRequiredNow(server, conn) {
		// Den gespeicherten Stand gleich ehrlich halten: Wer die Regel laufen
		// sieht, soll in der Übersicht nicht weiter „Neustart nötig" lesen.
		_ = e.servers.UpdateFields(server.ID, map[string]any{"reboot_required": false})
		_ = conn.Close()
		e.jobs.Complete(job, "Kein Neustart nötig - das System fordert keinen an. Übersprungen.", ptrInt(0), nil)
		return
	}

	check := &rebootCheck{connect: func() (sshx.Conn, error) { return e.connect(server) }}
	output, code, runErr := sendReboot(server, conn, open, check)

	// Die Regel überwacht die Rückkehr ebenso - ein geplanter Neustart, der
	// den Server nicht zurückbringt, ist derselbe Vorfall wie ein von Hand
	// ausgelöster. Die Neuerfassung übernimmt hier der reguläre Scan-Lauf;
	// der Executor kennt den ServerService nicht (siehe dsmRefresh).
	completeRebootJob(e.jobs, e.servers, server, job, output, code, runErr, check, nil)
}

// rebootRequiredNow fragt den Server LIVE, ob er einen Neustart anfordert -
// dieselbe Prüfung wie im Scan (/var/run/reboot-required, needs-restarting,
// zypper needs-rebooting), nur zum Zeitpunkt der Regel.
//
// Der gespeicherte Wert taugt hier nicht: Zwischen dem letzten Scan und dem
// Wartungsfenster liegt genau das Update, das den Neustart nötig macht.
func rebootRequiredNow(server *domain.Server, conn sshx.Conn) bool {
	return scanRebootRequired(server.PackageManager, func(_, cmd string) string {
		out, code, err := conn.Run(privRun(server, cmd))
		if err != nil || code != 0 {
			return ""
		}
		return out
	})
}
