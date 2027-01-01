package services

import (
	"strings"

	"LCM/internal/core/domain"
)

// Registrierung bei Red Hats Subscription Management.
//
// Warum LCM das überhaupt anschaut: Ein nicht registriertes RHEL hat keine
// Paketquellen. `dnf check-update` findet dort nichts - nicht, weil alles
// aktuell wäre, sondern weil niemand nachschauen konnte. Ohne diesen Befund
// stünde so ein Server mit "0 überfällige Updates" da und sähe damit besser
// aus als ein gepflegter, der ehrlich drei offene Updates meldet.
//
// Rocky, AlmaLinux und CentOS kennen subscription-manager nicht; dort liefert
// das Skript nichts und das Feld bleibt leer.

// rhsmStatusScript meldet den Registrierungsstand in einem Wort.
//
// Zwei Wege, weil der erste Root braucht: `subscription-manager status` ist
// die verlässliche Auskunft, auf Englisch erfragt, weil die Statuszeile sonst
// übersetzt ist. Ohne Root läuft sie nicht, dann bleibt das Consumer-Zertifikat.
// Es belegt nur die Registrierung: Liefert der Befehl als root keine lesbare
// Zeile, schweigt das Skript, und der Stand bleibt unbekannt.
const rhsmStatusScript = `command -v subscription-manager >/dev/null 2>&1 || exit 0
out=$(LC_ALL=C LANGUAGE=C subscription-manager status 2>/dev/null | grep -i '^Overall Status:')
if [ -n "$out" ]; then printf '%s\n' "$out"; exit 0; fi
if [ ! -s /etc/pki/consumer/cert.pem ]; then
  echo 'Overall Status: Not registered'
elif [ "$(id -u)" != 0 ]; then
  echo 'Overall Status: Current'
fi
`

// parseRHSMStatus übersetzt die Ausgabe in einen der RHSM-Zustände.
//
// „Disabled" gilt als registriert: Bei Simple Content Access - seit Jahren
// der Normalfall - prüft Red Hat keine Berechtigungen mehr und meldet genau
// das. Es als Mangel zu werten hieße, den Regelfall anzumahnen.
func parseRHSMStatus(out string) string {
	_, wert, ok := strings.Cut(strings.ToLower(out), "overall status:")
	if !ok {
		return ""
	}
	switch strings.TrimSpace(strings.Split(wert, "\n")[0]) {
	case "current", "disabled":
		return domain.RHSMRegistered
	case "insufficient", "invalid", "unknown":
		return domain.RHSMInvalid
	case "not registered":
		return domain.RHSMUnregistered
	default:
		return ""
	}
}
