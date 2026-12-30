package services

import (
	"regexp"
	"strings"
)

// Unter welchem Konto ein Versionskommando läuft.
//
// Das Kommando führt aus oder liest, was auf dem Zielsystem unter dem Fundort
// liegt - und das gehört oft dem Konto der Anwendung selbst (odoo, www-data)
// oder ist für weitere Konten freigegeben.
// Als root gestartet, bestimmte dieses Konto, was root ausführt. Deshalb läuft
// das Kommando nur dann als root, wenn ausschließlich root die beteiligten
// Dateien ändern kann, sonst unter dem Konto, das es kann. Ohne Root
// (eingeschränkter Modus) lässt sich das Konto nicht wechseln: Dort läuft über
// fremden Dateien nur, was bloß liest.

// appRunFuncs sind die Shell-Funktionen dazu, einmal am Anfang des Skripts.
//
// lcm_writer nennt als "uid:gid:name" das Konto außer root, das eines der
// Argumente oder ein Verzeichnis darüber ändern kann, und schweigt, wenn das
// nur root kann. Was sich nicht prüfen lässt, gilt als fremd. Ein
// Gruppen-Schreibrecht zählt auch bei Gruppe root: Mit POSIX-ACL steht dort die
// Maske der zusätzlich Berechtigten.
//
// lcm_tree prüft ebenso den ganzen Baum unter einem Verzeichnis samt den Zielen
// seiner Verweise: Ein Programm lädt auch, was tiefer liegt.
const appRunFuncs = `lcm_node() {
  set -- "$1" $(stat -c '%u %g %a %U' "$1" 2>/dev/null)
  [ $# -ge 5 ] || { echo 65534:65534:nobody; return 0; }
  [ "$2" = 0 ] || { echo "$2:$3:$5"; return 0; }
  [ -L "$1" ] && return 1
  md=$((0$4))
  if [ $((md & 18)) -ne 0 ]; then
    echo 65534:65534:nobody; return 0
  fi
  return 1
}
lcm_chain() {
  c=$1
  while :; do
    lcm_node "$c" && return 0
    case $c in /|.) return 1 ;; esac
    c=$(dirname "$c")
  done
}
lcm_tree() {
  [ -d "$1" ] || return 0
  [ "$(find -L / -prune -print -quit 2>/dev/null)" = / ] || { echo 65534:65534:nobody; return 0; }
  t=$($TO find -L "$1" \( -type f -o -type d \) \( ! -user 0 -o -perm -020 -o -perm -002 \) -print -quit 2>/dev/null)
  [ $? -lt 124 ] || { echo 65534:65534:nobody; return 0; }
  [ -z "$t" ] || lcm_node "$t" || echo 65534:65534:nobody
}
lcm_writer() {
  for t in "$@"; do
    case $t in /*) ;; *) t=$(command -v "$t" 2>/dev/null) ;; esac
    case $t in /*) [ -e "$t" ] || continue ;; *) continue ;; esac
    lcm_chain "$t" && return
    r=$(readlink -f "$t" 2>/dev/null)
    [ -n "$r" ] && [ "$r" != "$t" ] && lcm_chain "$r" && return
  done
}
lcm_run() {
  w=$1 ro=$2
  shift 2
  [ -n "$w" ] || { "$@"; return; }
  if [ "$(id -u)" != 0 ]; then
    [ "$ro" = 1 ] && "$@"
    return
  fi
  cd / 2>/dev/null
  n=${w##*:} g=${w#*:} w=${w%%:*}
  g=${g%%:*}
  if setpriv --reuid="$w" --regid="$g" --clear-groups true 2>/dev/null; then
    HOME=/ setpriv --reuid="$w" --regid="$g" --clear-groups "$@"
  else
    su -s /bin/sh -c '"$0" "$@"' -- "$n" "$@"
  fi
}
`

// readingTools lesen nur, was man ihnen nennt.
var readingTools = map[string]bool{
	"cat": true, "cut": true, "grep": true, "head": true, "ls": true,
	"sed": true, "sort": true, "tail": true, "tr": true,
}

// rePlainWord: ein Wort, das eine Datei oder ein Programm sein kann.
var rePlainWord = regexp.MustCompile(`^[A-Za-z0-9_./+-]*$`)

// versionRun baut den Aufruf eines Versionskommandos samt Kontowahl.
func versionRun(command string) string {
	// {path} ist der Fundort. Ohne Treffer eines path-Merkmals steht dort die
	// Unit-Datei bzw. das Binary - beides brauchbare Bezugspunkte.
	//
	// Ausgeführt in einer eigenen Shell mit dem Fundort als Argument: So wirkt
	// $TO auf das GANZE Kommando und nicht nur auf dessen erstes Glied, und
	// der Pfad wird übergeben statt in den Text geklebt.
	inner := strings.ReplaceAll(command, "{path}", `"$1"`)
	readOnly, tree := "0", "  [ -n \"$w\" ] || w=$(lcm_tree "+loadedTree(command)+")\n"
	if readsOnly(command) {
		readOnly, tree = "1", ""
	}
	return "  w=$(lcm_writer " + writerTargets(command) + ")\n" + tree +
		"  v=$(lcm_run \"$w\" " + readOnly + " $TO sh -c " + shellQuote(inner) + ` _ "$p" 2>/dev/null | head -c 4000)` + "\n"
}

// loadedTree ist der Baum, aus dem ein ausführendes Kommando laden kann. git
// führt aus dem Arbeitsbaum nichts aus, dort genügt sein Verzeichnis.
func loadedTree(command string) string {
	_, programs := splitCommand(command)
	for _, program := range programs {
		if program != "git" {
			return `"$p"`
		}
	}
	return `"$p"/.git`
}

// writerTargets sind die Argumente für lcm_writer: der Fundort, was direkt
// darin liegt (ein Programm lädt Nachbarn), die git-Konfiguration und jedes
// Wort des Kommandos, das eine Datei oder ein Programm sein kann.
func writerTargets(command string) string {
	targets := []string{`"$p"`, `"$p"/*`, `"$p"/.[!.]*`, `"$p"/.git/config`}
	words, _ := splitCommand(command)
	for _, word := range words {
		rest, underPath := strings.CutPrefix(word, "{path}")
		switch {
		case underPath && rest != "" && rePlainWord.MatchString(rest):
			targets = append(targets, `"$p"`+shellQuote(rest))
		case !underPath && !strings.HasPrefix(word, "-") && rePlainWord.MatchString(word):
			targets = append(targets, shellQuote(word))
		}
	}
	return strings.Join(targets, " ")
}

// readsOnly: Jedes Glied des Kommandos beginnt mit einem lesenden Werkzeug.
// Im Zweifel nein.
func readsOnly(command string) bool {
	if strings.Contains(command, "$(") || strings.Contains(command, "`") {
		return false
	}
	_, programs := splitCommand(command)
	for _, program := range programs {
		if !readingTools[program] {
			return false
		}
	}
	return true
}

// splitCommand zerlegt ein Kommando grob in Wörter (ohne Anführungszeichen)
// und nennt die, die ein Glied beginnen.
func splitCommand(command string) (words, programs []string) {
	var word strings.Builder
	var quote, previous rune
	starts := true
	flush := func() {
		w := word.String()
		word.Reset()
		if w == "" {
			return
		}
		words = append(words, w)
		// Eine Umleitung vor dem Programm ist nicht das Programm.
		if starts && !strings.ContainsAny(w, "<>") {
			programs, starts = append(programs, w), false
		}
	}
	for _, r := range command {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote = r
		case r == '&' && previous == '>': // 2>&1
			word.WriteRune(r)
		case strings.ContainsRune("|;&()\n", r):
			flush()
			starts = true
		case r == ' ' || r == '\t':
			flush()
		default:
			word.WriteRune(r)
		}
		previous = r
	}
	flush()
	return words, programs
}
