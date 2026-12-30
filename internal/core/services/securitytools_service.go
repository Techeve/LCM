package services

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
)

// securityServiceLog ist die Dienst-Aktion, die nur die letzten Meldungen liest.
const securityServiceLog = "log"

// fail2ban und CrowdSec schreiben in eine eigene Datei, das Journal kennt oft
// nur, dass der Dienst endete - die Ursache braucht beides. Lange Zeilen werden
// gekürzt: fail2ban schreibt bei Fehlern seine ganze Konfiguration in eine.
// Ohne Journal (OpenRC) nennt die Prüfung der Konfiguration den Grund, denn
// scheitert fail2ban schon daran, schreibt es keine Datei.
const securityServiceLogBody = `{ tail -n 8 "/var/log/$UNIT.log" 2>/dev/null
if [ -d /run/systemd/system ]; then journalctl -u "$UNIT" -n 8 --no-pager 2>&1
elif [ "$UNIT" = fail2ban ]; then fail2ban-client -t 2>&1 | tail -n 4; fi; } | cut -c 1-300`

// Ein Dienst kann kurz nach dem Start wieder enden (CrowdSec ohne erreichbare
// LAPI), deshalb wird mehrfach gemessen.
const serviceChecks = 3

var serviceCheckDelay = 5 * time.Second

// staysActive misst, ob der Dienst des Werkzeugs läuft und weiterläuft.
func staysActive(conn sshx.Conn, server *domain.Server, tool string) bool {
	probe := privRun(server, serviceActiveCommand(serviceUnit(tool)))
	for check := range serviceChecks {
		if check > 0 {
			time.Sleep(serviceCheckDelay)
		}
		if out, _, err := conn.Run(probe); err != nil || strings.TrimSpace(out) != "active" {
			return false
		}
	}
	return true
}

// notRunning liefert zu einem Werkzeug, das laufen sollte, die letzten
// Meldungen seines Dienstes und den Fehler dazu.
func notRunning(conn sshx.Conn, server *domain.Server, tool string) (string, error) {
	out, _, err := conn.Run(privRun(server, securityServiceStep(server.RestrictedSudo, securityServiceLog, tool)))
	if err != nil {
		out = err.Error()
	}
	return "\n\nLetzte Meldungen des Dienstes:\n" + strings.TrimSpace(out),
		fmt.Errorf("%s läuft aber nicht - Ursache siehe die letzten Meldungen des Dienstes", tool)
}

// serviceActionError vergleicht eine Dienst-Aktion mit dem nachgemessenen
// Zustand. Beim Autostart gibt es nichts zu messen, dort zählt der Exit-Code.
func serviceActionError(tool, action string, code int, active bool) error {
	switch action {
	case SecurityToolActionStop:
		if active {
			return errors.New(tool + " läuft trotz Stopp noch")
		}
	case SecurityToolActionEnable, SecurityToolActionDisable:
		if code != 0 {
			return fmt.Errorf("der Autostart von %s wurde nicht geändert (exit %d)", tool, code)
		}
	case SecurityToolActionUnban:
		if code != 0 {
			return fmt.Errorf("%s hat die Adresse nicht entsperrt (exit %d)", tool, code)
		}
	case SecurityToolActionAllowlist:
		if code != 0 {
			return fmt.Errorf("die Allowlist von %s wurde nicht übernommen (exit %d)", tool, code)
		}
	}
	return nil
}
