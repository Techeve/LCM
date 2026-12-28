package services

import (
	"fmt"
	"strings"
)

// Die Dateiarbeit in ~/.ssh läuft mit den Rechten des Zielbenutzers, nie als
// root: Das Home gehört dem Benutzer, er kann ~/.ssh durch einen Link ersetzen
// (etwa auf /root/.ssh), und root folgte ihm. Eine Prüfung vorab hilft nicht,
// zwischen Prüfung und Zugriff lässt sich der Link noch tauschen.

// authorizedKeysScript läuft als Zielbenutzer (runuser und su setzen HOME). Es
// ersetzt den LCM-Block der authorized_keys durch LCM_BLOCK; ein leerer Block
// entfernt ihn nur. Die Datei entsteht neu im selben Verzeichnis und kommt mit
// mv an ihren Platz, ein Abbruch hinterlässt nie eine halbe. Meldungen ohne
// Umlaute: Das Skript steht auch im Helper.
func authorizedKeysScript() string {
	return fmt.Sprintf(`umask 077
d=$HOME/.ssh
f=$d/authorized_keys
fail() { echo "LCM: authorized_keys nicht aktualisiert: $1" >&2; exit 1; }
if [ ! -d "$d" ]; then
  [ -n "$LCM_BLOCK" ] || exit 0
  mkdir "$d" || fail "$d kann nicht angelegt werden. Gibt es das Home-Verzeichnis?"
fi
chmod 700 "$d" || fail "$d ist kein eigenes Verzeichnis des Benutzers."
[ -n "$LCM_BLOCK" ] || [ -e "$f" ] || exit 0
[ ! -e "$f" ] || [ -f "$f" ] || fail "$f ist keine normale Datei."
t=$(mktemp "$d/.authorized_keys.XXXXXX") || fail "$d ist nicht beschreibbar."
trap 'rm -f "$t"' EXIT
if [ -e "$f" ]; then
  sed '/%s/,/%s/d' "$f" > "$t" || fail "$f ist nicht lesbar."
  # Ohne Zeilenende klebte der Block an der letzten eigenen Zeile.
  [ -z "$(tail -c 1 "$t")" ] || echo >> "$t"
fi
printf '%%s' "$LCM_BLOCK" >> "$t" && chmod 600 "$t" && mv -f "$t" "$f" || fail "$f kann nicht geschrieben werden."
# SELinux: sshd liest die Schluessel nur mit dem passenden Kontext.
! command -v restorecon >/dev/null 2>&1 || restorecon -R "$d" >/dev/null 2>&1
exit 0`, escapeSed(managedBegin), escapeSed(managedEnd))
}

// authorizedKeysFunctions definiert für Voll-Modus und Helper
// lcm_as_user <benutzer> <skript> und lcm_authorized_keys <benutzer> <block>.
//
// runuser zuerst: Anders als su prüft es das Konto nicht über PAM und arbeitet
// auch bei abgelaufenen Konten; BusyBox hat nur su. Die Shell ist fest /bin/sh,
// weil die Login-Shell nologin sein kann. stdin bleibt zu. Das Zeitlimit greift,
// wenn der Benutzer den Schritt anhält, damit eine Sperre trotzdem durchläuft.
func authorizedKeysFunctions() string {
	return strings.Join([]string{
		"lcm_keys_sh=" + shellQuote(authorizedKeysScript()),
		`lcm_as_user() {
  lcm_limit=
  ! timeout -k 5 60 true >/dev/null 2>&1 || lcm_limit='timeout -k 5 60'
  if command -v runuser >/dev/null 2>&1; then
    $lcm_limit runuser -u "$1" -- /bin/sh -c "$2" </dev/null
  else
    $lcm_limit su -s /bin/sh "$1" -c "$2" </dev/null
  fi
}`,
		`lcm_authorized_keys() {
  LCM_BLOCK=$2
  export LCM_BLOCK
  lcm_as_user "$1" "$lcm_keys_sh"
}`,
	}, "\n")
}

// lockWarnings zieht aus der Ausgabe einer Sperre, was sie nicht erledigen
// konnte. Die Sperre selbst gilt dann trotzdem.
func lockWarnings(out string) string {
	var warnings strings.Builder
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, "LCM-WARNUNG: ") || strings.HasPrefix(line, "LCM: ") {
			warnings.WriteString(strings.TrimSpace(line) + "\n")
		}
	}
	return warnings.String()
}
