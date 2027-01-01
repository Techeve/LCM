package services

import (
	"regexp"
	"strings"

	"LCM/internal/core/domain"
)

// Was „Server entfernen“ mit Bereinigung außer Konten und Zugang aufräumt: die
// APT-Cache-Einstellung von LCM und den Zugang zu einer CrowdSec-Zentrale, die in
// LCM eingetragen ist. Eine andere hat jemand selbst eingerichtet, sie bleibt.
// Beides sind Reste, die sonst auf einem Server bleiben, den LCM nicht mehr
// kennt. Ein Fehler hier hält das Entfernen nicht auf, er steht als
// cleanupFailMark-Zeile im Ergebnis.
//
// LCM stellt den Cache nur bei apt ein. Alle Server melden sich mit demselben
// Maschinenkonto an der Zentrale an, dort gibt es daher nichts abzumelden.

// cleanupFailMark beginnt eine Zeile über etwas, das auf dem Server blieb.
const cleanupFailMark = "LCM-FEHLER: "

// CleanupFailures nennt aus dem Ergebnis der Bereinigung, was nicht gelang.
func CleanupFailures(output string) []string {
	var failures []string
	for line := range strings.Lines(output) {
		if rest, found := strings.CutPrefix(line, cleanupFailMark); found {
			failures = append(failures, strings.TrimSpace(rest))
		}
	}
	return failures
}

// reLapiURL: Nur solche Adressen gehen als Liste in das Skript.
var reLapiURL = regexp.MustCompile(`^https?://[a-z0-9._:/\[\]-]+$`)

// lapiAddresses bereitet die Adressen der Zentralen aus LCM für den Vergleich auf
// dem Server vor. Was keine gültige Adresse ist, kann dort auch nicht stehen.
func lapiAddresses(lapis []domain.CrowdSecLapi) []string {
	var addresses []string
	for _, lapi := range lapis {
		address := strings.ToLower(strings.TrimRight(lapi.URL, "/"))
		if reLapiURL.MatchString(address) {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// crowdsecDetachFunctions: lcm_shared_url ist wahr, wenn eine LAPI-Adresse in
// $LCM_LAPIS steht und auf einen anderen Rechner zeigt - auf dem Rechner der
// Zentrale selbst bleibt sie. lcm_service_off hält einen vorhandenen Dienst an
// und nimmt ihn aus dem Autostart.
func crowdsecDetachFunctions() string {
	return `lcm_value() { [ -f "$2" ] || return 0; sed -n "s/^[[:space:]]*$1:[[:space:]]*//p" "$2" | head -n 1 | tr -d "\"'\r"; }
lcm_remote_url() {
  case "$1" in http://*|https://*) ;; *) return 1 ;; esac
  h=${1#*://}; h=${h%%/*}; h=${h##*@}
  case "$h" in '['*) h=${h#?}; h=${h%%]*} ;; *) h=${h%%:*} ;; esac
  case "$h" in ''|localhost|127.*|::1|0.0.0.0) return 1 ;; esac
  for own in $(hostname 2>/dev/null) $(hostname -f 2>/dev/null) $(ip -o addr 2>/dev/null | awk '{sub("/.*", "", $4); print $4}'); do
    [ "$h" != "$own" ] || return 1
  done
}
lcm_shared_url() {
  lcm_remote_url "$1" || return 1
  given=$(printf '%s' "${1%/}" | tr 'A-Z' 'a-z')
  for known in $LCM_LAPIS; do
    [ "$given" != "$known" ] || return 0
  done
  return 1
}
lcm_service_off() {
  systemctl cat "$1" >/dev/null 2>&1 || [ -x "/etc/init.d/$1" ] || return 0
  { ` + serviceCommand(SecurityToolActionStop, `"$1"`) + `; } >/dev/null 2>&1
  { ` + serviceCommand(SecurityToolActionDisable, `"$1"`) + `; } >/dev/null 2>&1 || echo "` + cleanupFailMark + `Dienst $1 ließ sich nicht aus dem Autostart nehmen"
  if systemctl is-active --quiet "$1" 2>/dev/null || rc-service "$1" status >/dev/null 2>&1 ||
    { [ ! -d /run/systemd/system ] && service "$1" status >/dev/null 2>&1; }; then
    echo "` + cleanupFailMark + `Dienst $1 läuft noch"
  else
    echo "LCM: Dienst $1 angehalten und abgeschaltet"
  fi
}`
}

// crowdsecDetachBody trennt CrowdSec von den Zentralen in $LCM_LAPIS. Ohne die Zugangsdaten
// startet CrowdSec nicht mehr, und die Bouncer an seiner lokalen LAPI haben
// dann nichts zu fragen. Eine eigenständige Installation (LAPI auf diesem
// Rechner) bleibt, wie sie ist. Endet immer mit 0.
func crowdsecDetachBody() string {
	return crowdsecDetachFunctions() + `
LCM_CRED=` + crowdsecLapiCredFile + `
lcm_detached=''
if lcm_shared_url "$(lcm_value url "$LCM_CRED")"; then
  if rm -f "$LCM_CRED"; then echo 'LCM: Zugang zur CrowdSec-Zentrale gelöscht'
  else echo "` + cleanupFailMark + `$LCM_CRED ließ sich nicht löschen"; fi
  lcm_detached=1
  lcm_service_off crowdsec
fi
for f in /etc/crowdsec/bouncers/*.yaml; do
  [ -f "$f" ] || continue
  name=${f##*/}; name=${name%.yaml}
  url=$(lcm_value api_url "$f.local"); [ -n "$url" ] || url=$(lcm_value api_url "$f")
  if lcm_shared_url "$url"; then
    for c in "$f" "$f.local"; do
      [ -f "$c" ] || continue
      { grep -v '^[[:space:]]*api_key:' "$c" > "$c.lcm" || [ $? = 1 ]; } && cat "$c.lcm" > "$c" || echo "` + cleanupFailMark + `Schlüssel in $c ließ sich nicht löschen"
      rm -f "$c.lcm"
    done
    echo "LCM: Schlüssel von $name zur CrowdSec-Zentrale gelöscht"
    lcm_service_off "$name"
  elif [ -n "$lcm_detached" ]; then
    lcm_service_off "$name"
  fi
done
true`
}

// cleanupSteps sind die Schritte nach den Konten und vor dem Zugang. Ein
// älterer Helper kennt crowdsec-detach nicht, dann steht das im Ergebnis. lapis
// sind die Adressen der Zentralen aus LCM (lapiAddresses).
func cleanupSteps(restricted bool, lapis []string) []string {
	cache := "if [ -f " + aptProxyDropin + " ]; then " +
		rootStep(restricted, aptProxyDisableScript(), "apt-proxy", "off") +
		" || echo '" + cleanupFailMark + "Die APT-Cache-Einstellung blieb auf dem Server (" + aptProxyDropin + ")'; fi"
	if len(lapis) == 0 {
		return []string{cache}
	}
	crowdsec := "if [ -d /etc/crowdsec ]; then\nLCM_LAPIS=" + shellQuote(strings.Join(lapis, " ")) + "\n" + crowdsecDetachBody() + "\nfi"
	if restricted {
		crowdsec = "if [ -d /etc/crowdsec ]; then " + helperCmd("crowdsec-detach", lapis...) +
			" || echo '" + cleanupFailMark + "Der CrowdSec-Zugang wurde nicht geprüft: Der LCM-Helper auf diesem Server ist veraltet. " +
			"Meldet der Server an eine Zentrale, lösche dort " + crowdsecLapiCredFile + " und halte CrowdSec an'; fi"
	}
	return []string{cache, crowdsec}
}
