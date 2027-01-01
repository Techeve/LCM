package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Fremde Freigaben der firewalld-Zone (Weiterleitungen, Quell-Ports,
// Protokolle, Ziel ACCEPT): LCM setzt sie nie selbst. Es meldet sie und entfernt sie nur,
// wenn jemand das bestätigt.

// firewalldOpeningLabels ordnet die Zeilen von firewalldStatusCmd ihrer Art zu.
var firewalldOpeningLabels = map[string]string{
	"LCM-FORWARD-PORT":     domain.FirewallForwardPort,
	"LCM-SOURCE-PORTS":     domain.FirewallSourcePort,
	"LCM-PROTOCOLS":        domain.FirewallProtocol,
	"LCM-TARGET":           domain.FirewallTarget,
	"LCM-TARGET-PERMANENT": domain.FirewallTarget,
}

func firewalldOpeningLine(line string) (kind, entries string, ok bool) {
	label, entries, _ := strings.Cut(line, ":")
	kind, ok = firewalldOpeningLabels[label]
	return kind, entries, ok
}

// firewalldOpenings liest die fremden Freigaben aus der Status-Ausgabe.
func firewalldOpenings(status string) []domain.FirewallOpening {
	var openings []domain.FirewallOpening
	for _, line := range strings.Split(status, "\n") {
		kind, entries, ok := firewalldOpeningLine(strings.TrimSpace(line))
		if !ok {
			continue
		}
		for _, entry := range strings.Fields(entries) {
			o := domain.FirewallOpening{Kind: kind, Entry: entry}
			// Vom Ziel öffnet nur ACCEPT alles. Laufzeit und dauerhafter Stand
			// nennen es je einmal.
			if kind == domain.FirewallTarget && (entry != "ACCEPT" || slices.Contains(openings, o)) {
				continue
			}
			openings = append(openings, o)
		}
	}
	return openings
}

// firewallForeignValue ist der Spaltenwert zur Status-Ausgabe. Werkzeuge ohne
// solche Zeilen ergeben "".
func firewallForeignValue(status string) string {
	return encodeOpenings(firewalldOpenings(status))
}

func encodeOpenings(openings []domain.FirewallOpening) string {
	if len(openings) == 0 {
		return ""
	}
	b, _ := json.Marshal(openings)
	return string(b)
}

// firewalldOpenNote fasst die fremden Freigaben für die Ausgabe einer
// Gruppen-Regel zusammen.
func firewalldOpenNote(status string) string {
	var open []string
	for _, o := range firewalldOpenings(status) {
		open = append(open, o.Kind+" "+o.Entry)
	}
	if len(open) == 0 {
		return ""
	}
	return " - offen, nicht von LCM gesetzt: " + strings.Join(open, ", ")
}

var (
	// ErrInvalidFirewallOpening: keine Freigabe in einer Form, die firewall-cmd ausgibt.
	ErrInvalidFirewallOpening = errors.New("ungültige Firewall-Freigabe")
	// ErrFirewallOpeningSSH: Die Weiterleitung erfasst den SSH-Port.
	ErrFirewallOpeningSSH = errors.New("die Weiterleitung erfasst den SSH-Port, darüber erreicht LCM den Server womöglich")
)

// MaxFirewallOpenings begrenzt, wie viele Freigaben eine Anfrage nennt.
const MaxFirewallOpenings = 100

// firewallOpeningForms sind die Formen je Art. Der Helper prüft dieselben
// (firewall_close bzw. firewall_target in lcm-helper.sh).
var firewallOpeningForms = map[string]*regexp.Regexp{
	domain.FirewallForwardPort: regexp.MustCompile(`^port=[0-9]{1,5}(-[0-9]{1,5})?:proto=(tcp|udp|sctp|dccp):toport=([0-9]{1,5}(-[0-9]{1,5})?)?:toaddr=[0-9A-Fa-f:.]*$`),
	domain.FirewallSourcePort:  regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?/(tcp|udp|sctp|dccp)$`),
	domain.FirewallProtocol:    regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$`),
	domain.FirewallTarget:      regexp.MustCompile(`^ACCEPT$`),
}

func validFirewallOpening(o domain.FirewallOpening) bool {
	form := firewallOpeningForms[o.Kind]
	return form != nil && form.MatchString(o.Entry)
}

// planFirewallClose prüft die bestätigten Einträge, für Lauf und Vorschau
// gleich. Doppelte fallen weg.
func planFirewallClose(server *domain.Server, requested []domain.FirewallOpening) ([]domain.FirewallOpening, error) {
	if err := ensureNotRouterOS(server); err != nil {
		return nil, err
	}
	if server.IsProxmox() {
		return nil, ErrProxmoxRestricted
	}
	if firewallBackendFor(server) != domain.FirewallToolFirewalld || len(requested) == 0 || len(requested) > MaxFirewallOpenings {
		return nil, ErrInvalidFirewallOpening
	}
	var openings []domain.FirewallOpening
	for _, o := range requested {
		o = domain.FirewallOpening{Kind: o.Kind, Entry: o.Entry}
		if !validFirewallOpening(o) {
			return nil, ErrInvalidFirewallOpening
		}
		if o.CoversSSH(serverSSHRule(server).Port) {
			return nil, ErrFirewallOpeningSSH
		}
		if !slices.Contains(openings, o) {
			openings = append(openings, o)
		}
	}
	return openings, nil
}

// CloseFirewallOpenings entfernt genau die bestätigten fremden Freigaben, als
// Job.
func (s *ServerService) CloseFirewallOpenings(scope repositories.AccessScope, id uint, requested []domain.FirewallOpening, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	openings, err := planFirewallClose(server, requested)
	if err != nil {
		return nil, err
	}
	job, err := s.jobs.Start(&server.ID, nil, domain.RuleTypeFirewall, "Firewall-Freigaben entfernen @ "+server.Name, actor)
	if err != nil {
		return nil, err
	}
	s.audit.Log(actor, "server.firewall_close", "server", id, server.Name+": "+describeOpenings(openings))
	return startJob(s.jobs, "job:firewall-close", job, func() {
		s.runFirewallCloseJob(job, server, openings, actor)
	}), nil
}

func describeOpenings(openings []domain.FirewallOpening) string {
	parts := make([]string, len(openings))
	for i, o := range openings {
		parts[i] = o.Kind + " " + o.Entry
	}
	return strings.Join(parts, ", ")
}

// runFirewallCloseJob liest den Stand, entfernt die bestätigten Einträge, die
// es noch gibt, und liest erneut: Gemeldet und gespeichert wird, was wirklich
// offen ist.
func (s *ServerService) runFirewallCloseJob(job *domain.Job, server *domain.Server, openings []domain.FirewallOpening, actor string) {
	if server.IsDemo {
		s.simulateFirewallClose(job, server, openings)
		return
	}
	conn, err := s.connectRec(server, "firewall", actor)
	if err != nil {
		s.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	defer func() { _ = conn.Close() }()

	output, after, err := closeAndReread(conn, server, openings, func() error {
		return s.verifySSHPortFor(conn, server, serverSSHRule(server).Port)
	})
	if after != "" {
		_ = s.servers.UpdateFields(server.ID, map[string]any{"firewall_foreign": firewallForeignValue(after)})
	}
	if err != nil {
		s.jobs.Complete(job, output, nil, err)
		return
	}
	s.jobs.Complete(job, output, ptrInt(0), nil)
}

// closeAndReread liefert die Ausgabe des Laufs und den Status danach ("" =
// nicht gelesen). Ein Fehler heißt: Mindestens ein Eintrag ist noch offen oder
// der Stand unbekannt. reachable prüft, ob LCM neu hineinkommt.
func closeAndReread(conn sshx.Conn, server *domain.Server, openings []domain.FirewallOpening, reachable func() error) (output, after string, err error) {
	be := firewallBackendOf(server, domain.FirewallToolFirewalld)
	// Ein veralteter Helper kennt firewall-close nicht und meldet keine
	// Freigaben - das soll im Job stehen, nicht „nicht vorhanden".
	before, err := readFirewalld(conn, server, helperCurrentStep(server.RestrictedSudo)+"\n"+be.statusCmd)
	if err != nil {
		return before, "", err
	}
	remove, held := holdSSHCarriers(conn, server, openings, before)
	output = closeFirewallOpenings(conn, server, remove, firewalldOpenings(before), reachable) + heldNote(server, held)

	after, err = readFirewalld(conn, server, be.statusCmd)
	if err != nil {
		return output + after, "", err
	}
	left := firewalldOpenings(after)
	switch {
	case len(held) > 0:
		err = errFirewallSSHAccess
	case slices.ContainsFunc(openings, func(o domain.FirewallOpening) bool { return slices.Contains(left, o) }),
		strings.Contains(output, "LCM: nicht entfernt"):
		err = errors.New("nicht alle Freigaben wurden entfernt")
	}
	return output, after, err
}

// readFirewalld liest den Status; ohne laufendes firewalld gibt es nichts zu
// entfernen.
func readFirewalld(conn sshx.Conn, server *domain.Server, cmd string) (string, error) {
	out, code, err := conn.Run(privRun(server, cmd))
	if err == nil && (code != 0 || !firewalldActiveFromOutput(out)) {
		err = errors.New("der Stand von firewalld lässt sich nicht lesen")
	}
	return out, err
}

// closeFirewallOpenings entfernt jeden Eintrag einzeln. Ein Fehlschlag steht in
// der Ausgabe und hält die übrigen nicht auf.
func closeFirewallOpenings(conn sshx.Conn, server *domain.Server, openings, present []domain.FirewallOpening, reachable func() error) string {
	var log strings.Builder
	for _, o := range openings {
		if !slices.Contains(present, o) {
			fmt.Fprintf(&log, "LCM: nicht vorhanden - %s %s\n", o.Kind, o.Entry)
			continue
		}
		out, code, err := conn.Run(privRun(server, firewalldCloseCmd(server, o)))
		log.WriteString(strings.TrimRight(out, "\n") + "\n")
		// Der Rumpf nennt den Fehlschlag meist selbst; sonst steht er hier.
		if (err != nil || code != 0) && !strings.Contains(out, "LCM: nicht entfernt") {
			fmt.Fprintf(&log, "LCM: nicht entfernt - %s %s\n", o.Kind, o.Entry)
			continue
		}
		if o.Kind == domain.FirewallTarget {
			log.WriteString(restoreTargetOnLockout(conn, server, reachable))
		}
	}
	return log.String()
}

// restoreTargetOnLockout: Kommt LCM nach dem Zurückstellen des Ziels nicht mehr
// neu hinein, gilt wieder ACCEPT. Die offene Sitzung übersteht das Neuladen.
func restoreTargetOnLockout(conn sshx.Conn, server *domain.Server, reachable func() error) string {
	lost := reachable()
	if lost == nil {
		return ""
	}
	out, code, err := conn.Run(privRun(server, firewalldTargetCmd(server, "ACCEPT")))
	result := "die Zone steht wieder auf ACCEPT"
	if err != nil || code != 0 {
		result = "die Zone ließ sich nicht zurückstellen, prüfe den Zugang an der Konsole"
	}
	return out + fmt.Sprintf("LCM: nicht entfernt - %s ACCEPT: Danach war keine neue SSH-Verbindung möglich (%v), %s.\n",
		domain.FirewallTarget, lost, result)
}

// simulateFirewallClose nimmt die Einträge auf einem Demo-Server aus dem
// gespeicherten Stand - ohne SSH-Kontakt.
func (s *ServerService) simulateFirewallClose(job *domain.Job, server *domain.Server, openings []domain.FirewallOpening) {
	left := slices.DeleteFunc(server.FirewallOpenings(), func(o domain.FirewallOpening) bool {
		o.SSH = false
		return slices.Contains(openings, o)
	})
	_ = s.servers.UpdateFields(server.ID, map[string]any{"firewall_foreign": encodeOpenings(left)})
	s.jobs.CompleteSkipped(job, "Demo-Server - Entfernen simuliert (kein SSH-Kontakt).")
}
