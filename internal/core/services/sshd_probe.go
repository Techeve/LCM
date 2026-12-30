package services

import (
	"fmt"
	"slices"
	"strings"
)

// Wirkung von Root-Login- und Passwort-Sperre in Match-Blöcken.
//
// `sshd -T` ohne Verbindungsangaben nennt nur den globalen Wert. Ein
// Match-Block kann ihn für root, für eine Herkunftsadresse oder für einzelne
// Konten wieder öffnen. Deshalb wird zusätzlich der Wert für eine Anmeldung
// von root erfragt (vom Server selbst und von außen, hier eine Adresse aus
// dem Dokumentationsnetz) und - weil sich nicht jede Bedingung nachstellen
// lässt - jede Fundstelle innerhalb eines Match-Blocks gesucht. user, host
// und addr stehen zusammen da: Ältere OpenSSH-Fassungen verlangen alle drei.
//
// lcm_sshd_match_lines folgt den Include-Zeilen wie sshd: Ein Match gilt bis
// zum nächsten Match oder zum Ende seiner Datei. Ein Block, dessen
// User-Liste root sicher nicht trifft, zählt für den Root-Login nicht.
const sshdProbeFunctions = `lcm_sshd_root_values() {
  for lcm_from in host=localhost,addr=127.0.0.1 host=203.0.113.1,addr=203.0.113.1; do
    sshd -T -C "user=root,$lcm_from" 2>/dev/null | awk -v key="$1" 'tolower($1) == key { print "LCMROOT=" $2; exit }'
  done
}
# lcm_sshd_match_lines <schluessel> <nur-root: 0|1>
lcm_sshd_match_lines() {
  lcm_main=/etc/ssh/sshd_config
  [ -f "$lcm_main" ] || lcm_main=/usr/etc/ssh/sshd_config
  awk -v main="$lcm_main" -v dir=/etc/ssh -v key="$1" -v rootonly="$2" '
    function applies(n,   i) {
      if (tolower(w[2]) == "all") return 0
      for (i = 2; i < n; i++)
        if (tolower(w[i]) == "user") return rootonly != 1 || ("," w[i+1] ",") ~ /[*?!]|,root,/
      return 1
    }
    function walk(file, inside, depth,   line, n, i, nr, pats, list, cmd, f) {
      if (depth > 8) return
      while ((getline line < file) > 0) {
        nr++
        gsub(/["\r]/, "", line); sub(/^[ \t]+/, "", line)
        n = split(line, w, /[ \t=]+/)
        if (tolower(w[1]) == "match") { inside = applies(n); continue }
        if (inside && tolower(w[1]) == key && tolower(w[2]) != "no") print "LCMMATCH=" file ":" nr ": " line
        if (tolower(w[1]) != "include") continue
        pats = ""
        for (i = 2; i <= n && w[i] !~ /^#/; i++)
          if (w[i] ~ /^[A-Za-z0-9_.+@,\/*?-]+$/) pats = pats " " (w[i] ~ /^\// ? w[i] : dir "/" w[i])
        if (pats == "") continue
        cmd = "ls -1d " pats " 2>/dev/null"
        list = ""
        while ((cmd | getline f) > 0) list = list f "\n"
        close(cmd)
        while ((i = index(list, "\n")) > 0) {
          walk(substr(list, 1, i - 1), inside, depth + 1)
          list = substr(list, i + 1)
        }
      }
      close(file)
    }
    BEGIN { walk(main, 0, 0) }'
}
# lcm_sshd_password_open: woran eine Passwort-Anmeldung trotz globalem "no"
# noch moeglich ist; leer = nirgends.
lcm_sshd_password_open() {
  lcm_sshd_match_lines passwordauthentication 0
  lcm_sshd_root_values passwordauthentication | grep -v '=no$'
}`

// sshdOpenings liest aus der Ausgabe der Prüfung, wo sshd trotz globaler
// Sperre noch offen ist: abweichende Werte für root und Fundstellen in
// Match-Blöcken.
func sshdOpenings(out string) (values, places []string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "LCMROOT="); ok && !strings.EqualFold(v, "no") {
			values = append(values, v)
		}
		if p, ok := strings.CutPrefix(line, "LCMMATCH="); ok && !slices.Contains(places, p) {
			places = append(places, p)
		}
	}
	return values, places
}

// sshdOpeningError benennt die offene Stelle; nil heißt, es gibt keine.
func sshdOpeningError(directive, out string) error {
	values, places := sshdOpenings(out)
	if len(places) > 0 {
		return fmt.Errorf("ein Match-Block erlaubt es weiterhin (%s). LCM ändert Match-Blöcke nicht - bitte dort anpassen und erneut ausführen: %s",
			directive, strings.Join(places, " | "))
	}
	if len(values) > 0 {
		return fmt.Errorf("sshd meldet für die Anmeldung von root weiterhin %s %s, vermutlich aus einem Match-Block oder einer Startoption des Dienstes",
			directive, values[0])
	}
	return nil
}
