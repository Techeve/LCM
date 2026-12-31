package services

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"LCM/internal/core/domain"
)

// Entfernen mit Probelauf.
//
// planRemove prüft Schutzliste und Pins gegen die ausgewählten Namen. Wer eine
// Bibliothek entfernt, nimmt aber alles mit, was sie braucht - bis zum
// SSH-Server. Auch das Aufräumen kann ein geschütztes Paket treffen, das nur als
// Abhängigkeit installiert wurde. Was wegfiele, weiß nur die Paketverwaltung:
// Das Skript fragt sie im selben Lauf, unmittelbar vor dem Entfernen, und
// entfernt im Zweifel nichts.

// removalProbe ist der Probelauf einer Paketverwaltung.
type removalProbe struct {
	command string // Aufruf ohne die Paketnamen
	exits   string // case-Muster der Exit-Codes eines gelungenen Probelaufs
	// parse ist ein awk-Programm: je Paket eine Zeile "gone <name>" (fiele weg)
	// oder "kept <name>" (ausgewählt, bleibt). Exit 1, wenn die Ausgabe nicht
	// vollständig lesbar ist.
	parse string
}

const (
	// "Remv" und "Purg" übersetzt apt nicht. Fremde Architekturen stehen als
	// name:arch da.
	aptRemovalParse = `$1 == "Remv" || $1 == "Purg" { sub(/:.*/, "", $2); print "gone", $2 }`

	// Tabelle von dnf4, dnf5 und yum: Abschnitte beginnen am Zeilenanfang,
	// Pakete mit genau einem Leerzeichen (Umbrüche langer Zeilen sind tiefer
	// eingerückt). Die Anzahl in der Zusammenfassung beweist, dass nichts fehlt;
	// yum zählt Abhängige getrennt ("+2 Dependent packages"). Ohne Arbeit gibt
	// es keine Tabelle, nur den Satz dazu.
	dnfRemovalParse = `/^(Nothing to do|No Packages marked for removal)/ { nothing = 1 }
/^[^ ]/ { removing = ($0 ~ /^Removing/) }
removing && /^ [^ ]/ { print "gone", $1; found++ }
/^Remove +[0-9]+ / { total = $2; if (match($0, /\+[0-9]+/)) total += substr($0, RSTART + 1, RLENGTH - 1) }
/^ Removing: +[0-9]+ / { total = $2 }
END { exit !(nothing || (found > 0 && found == total)) }`

	// pacman gibt mit --print-format je Paket nur den Namen aus.
	pacmanRemovalParse = `NF == 1 { print "gone", $1 }`

	// XML von zypper: unabhängig von Sprache und Spaltenbreite. Muster und
	// Produkte sind keine Pakete.
	zypperRemovalParse = `/<to-remove>/ { removing = 1 }
/<\/to-remove>/ { removing = 0 }
removing && match($0, /<solvable type="package" name="[^"]*"/) {
  name = substr($0, RSTART, RLENGTH - 1); sub(/.*"/, "", name); print "gone", name }
/<\/install-summary>/ { complete = 1 }
END { exit !complete }`

	// apk nennt jeden Schritt als "( 1/12) Purging name (version)". Alles, was
	// nicht einspielt, zählt als Entfernen. Noch Gebrauchtes lässt apk stehen
	// und nennt es im Block "not removed due to".
	apkRemovalParse = `/^\( *[0-9]+\/[0-9]+\) / {
  sub(/^\( *[0-9]+\/[0-9]+\) /, "")
  if ($1 !~ /^(Installing|Upgrading|Downgrading|Reinstalling|Replacing)$/) print "gone", $2 }
/^World updated, but the following packages are not removed/ { keeping = 1; next }
/^$/ { keeping = 0 }
keeping && /^  [^ ]/ { sub(/:$/, "", $1); print "kept", $1 }
/^OK: / { complete = 1 }
END { exit !complete }`
)

// removalProbeFor liefert den Probelauf der Paketverwaltung mgr. pacman hat
// keinen: `-R` ohne -s und -c entfernt nur die genannten Pakete und bricht ab,
// wenn eines davon noch gebraucht wird.
func removalProbeFor(mgr string) (removalProbe, bool) {
	switch pkgFamily(mgr) {
	case pkgApt:
		return removalProbe{"apt-get -s remove", "0", aptRemovalParse}, true
	case pkgDnf:
		// --assumeno endet mit 1 und geht assumeyes aus der dnf.conf vor.
		return removalProbe{dnfBin(mgr) + " --assumeno remove", "0|1", dnfRemovalParse}, true
	case pkgZypper:
		// 100 bis 107 sind Hinweise, etwa eine übersprungene Quelle.
		return removalProbe{"zypper --non-interactive --xmlout remove --dry-run", "0|10[0-7]", zypperRemovalParse}, true
	case pkgApk:
		return removalProbe{"apk del --simulate", "0", apkRemovalParse}, true
	}
	return removalProbe{}, false
}

// autoremoveProbeFor ist der Probelauf des Aufräumens. zypper und pacman
// bekommen die Verwaisten genannt; ihre Ketten (--clean-deps, -s) können mehr
// mitnehmen. apk räumt nicht gesondert auf.
func autoremoveProbeFor(mgr string) (removalProbe, bool) {
	switch pkgFamily(mgr) {
	case pkgApt:
		return removalProbe{"apt-get -s autoremove", "0", aptRemovalParse}, true
	case pkgDnf:
		return removalProbe{dnfBin(mgr) + " --assumeno autoremove", "0|1", dnfRemovalParse}, true
	case pkgZypper:
		return removalProbe{"zypper --non-interactive --xmlout remove --clean-deps --dry-run", "0|10[0-7]", zypperRemovalParse}, true
	case pkgPacman:
		return removalProbe{"pacman -Rns --print --print-format %n", "0", pacmanRemovalParse}, true
	}
	return removalProbe{}, false
}

// probeStep führt den Probelauf für targets aus und legt in $lcm_list ab, was
// er wegnähme. Lehnt die Paketverwaltung selbst ab (dnf: geschützte Pakete; apt
// und dnf5 ohne Liste, weil ein installiertes Paket das Entfernte braucht),
// scheitert er oder ist seine Ausgabe nicht lesbar, endet das Skript hier. refusedExit
// ist der Exit-Code einer Ablehnung durch den Schutz.
func probeStep(probe removalProbe, targets string, refusedExit int) string {
	refused := strconv.Itoa(refusedExit)
	return pinMatchFunc + `lcm_refuse() {
  printf '%s\n' "$lcm_sim"
  echo "LCM-FEHLER: Es wurde nichts entfernt. $1"
  exit "${2:-1}"
}
lcm_rc=0
lcm_sim=$(LC_ALL=C ` + probe.command + ` ` + targets + ` 2>&1) || lcm_rc=$?
case $lcm_sim in
*'following protected packages'*)
  lcm_refuse 'Die Paketverwaltung schützt selbst eines der betroffenen Pakete.' ` + refused + ` ;;
*'Failed to resolve the transaction'*'installed package '* | *'pkgProblemResolver::Resolve generated breaks'* | *'Unable to satisfy dependencies. Reached two conflicting'*)
  lcm_refuse 'Die Paketverwaltung lehnt das Entfernen selbst ab, weil andere Pakete es brauchen (siehe oben).' ` + refused + ` ;;
esac
case $lcm_rc in ` + probe.exits + `) ;; *) lcm_refuse "Der Probelauf der Paketverwaltung ist fehlgeschlagen (Exit-Code $lcm_rc)." ;; esac
lcm_list=$(printf '%s\n' "$lcm_sim" | awk '` + probe.parse + `') ||
  lcm_refuse 'Die Ausgabe des Probelaufs ist nicht lesbar.'
`
}

// accountedStep verlangt, dass der Probelauf jedes Paket aus targets nennt -
// sonst ist die Liste nicht vollständig.
func accountedStep(targets, advice string) string {
	return `for p in ` + targets + `; do
  printf '%s\n' "$lcm_list" | grep -qxF -e "gone $p" -e "kept $p" ||
    lcm_refuse "Der Probelauf nennt $p nicht.` + advice + `"
done
`
}

// protectionStep lehnt mit message ab, wenn ein wegfallendes Paket eines der
// Muster trifft. message nennt die Treffer mit $lcm_hit.
func protectionStep(patterns []string, message string, exit int) string {
	return `lcm_hit=$(printf '%s\n' "$lcm_list" | sed -n 's/^gone //p' | pin_match ` + shellQuote(strings.Join(patterns, " ")) + ` | sort -u | tr '\n' ' ')
lcm_hit=${lcm_hit% }
[ -z "$lcm_hit" ] || lcm_refuse "` + message + `" ` + strconv.Itoa(exit)
}

// removalGuardScript beendet das Skript, bevor etwas entfernt wird, wenn der
// Probelauf scheitert, unlesbar ist, eine Auswahl nicht nennt oder ein
// geschütztes bzw. angepinntes Paket mitnähme. Lehnt der Schutz ab, endet es
// mit domain.ExitRemovalRefused.
func removalGuardScript(probe removalProbe, names []string, pins []domain.PackagePin) string {
	targets := strings.Join(names, " ")
	forbidden := append(protectedPackagePatterns(), pinNames(pins, false)...)
	return probeStep(probe, targets, domain.ExitRemovalRefused) +
		accountedStep(targets, " Ist der Paketbestand veraltet, zuerst die Paketliste aktualisieren.") +
		protectionStep(forbidden, "Mit entfernt würden Pakete, die geschützt oder per Pin vor dem Entfernen gesichert sind: $lcm_hit", domain.ExitRemovalRefused)
}

// autoremoveGuardScript ist der Schutz vor dem Aufräumen, targets die
// Verwaisten bei zypper und pacman. Es zählen die fest geschützten Namen, keine
// Präfixe: Alte Kernel soll das Aufräumen entfernen. pins sind die Muster
// „nicht entfernen" für zypper und pacman; bei apt und dnf hält sie die
// Schutzdatei. Eine Ablehnung ist hier ein gewöhnlicher Fehlschlag: Der Admin
// muss das Paket markieren, sonst scheiterte eine Regel bei jedem Lauf unbemerkt.
func autoremoveGuardScript(mgr, targets string, pins []string) string {
	probe, _ := autoremoveProbeFor(mgr)
	script := probeStep(probe, targets, 1)
	if targets != "" {
		script += accountedStep(targets, "")
	}
	return script + protectionStep(append(autoremoveProtected(), pins...),
		"Aufgeräumt würden auch geschützte Pakete: $lcm_hit. Behalten lässt sich das mit: "+keepCommand(mgr), 1)
}

// autoremoveProtected sind die fest geschützten Namen ohne busybox: Das ist
// wegen Alpine geschützt, und apk räumt nicht gesondert auf. Anderswo soll ein
// verwaistes busybox nicht den ganzen Lauf aufhalten.
func autoremoveProtected() []string {
	names := maps.Clone(protectedPackageExact)
	delete(names, "busybox")
	return slices.Sorted(maps.Keys(names))
}

// purgeGuardScript ist der Schutz vor dem Entfernen alter Kernel ($TARGETS):
// apt nimmt mit, was davon abhängt, auch Angepinntes, dessen Name zu keiner
// Fassung gehört. Die Kernel-Präfixe zählen nicht, sonst ginge kein Kernel weg.
func purgeGuardScript(pins []string) string {
	probe := removalProbe{"apt-get -s purge", "0", aptRemovalParse}
	patterns := append(slices.Sorted(maps.Keys(protectedPackageExact)), pins...)
	return probeStep(probe, "$TARGETS", 1) + accountedStep("$TARGETS", "") +
		protectionStep(patterns, "Mit dem Kernel entfernt würden geschützte oder angepinnte Pakete: $lcm_hit", 1) + "\n"
}

// keepCommand sagt, wie der Admin ein verwaistes Paket behält: Er markiert es
// als selbst installiert. zypper kennt dafür nur das erneute Installieren.
func keepCommand(mgr string) string {
	switch pkgFamily(mgr) {
	case pkgDnf:
		if dnfBin(mgr) == pkgYum {
			return "yumdb set reason user $lcm_hit"
		}
		return "dnf mark user $lcm_hit (ältere Fassungen: dnf mark install $lcm_hit)"
	case pkgZypper:
		return "zypper install --force $lcm_hit"
	case pkgPacman:
		return "pacman -D --asexplicit $lcm_hit"
	}
	return "apt-mark manual $lcm_hit"
}

// removeOrphansStep entfernt die Verwaisten in der Shell-Variable list (zypper
// und pacman), nachdem der Probelauf nichts Geschütztes gefunden hat.
func removeOrphansStep(mgr, list, none string, pins []string) string {
	remove := "zypper --non-interactive remove --clean-deps"
	if pkgFamily(mgr) == pkgPacman {
		remove = "pacman -Rns --noconfirm"
	}
	return "if [ -n \"$" + list + "\" ]; then\n" +
		autoremoveGuardScript(mgr, "$"+list, pins) + "\n" +
		remove + " $" + list + "\n" +
		"else echo '" + none + "'; fi"
}

// pkgGuardedRemoveScript ist das gezielte Entfernen samt Probelauf davor.
func pkgGuardedRemoveScript(mgr string, names []string, pins []domain.PackagePin) string {
	probe, ok := removalProbeFor(mgr)
	if !ok {
		return pkgRemovePackagesScript(mgr, names)
	}
	guard := removalGuardScript(probe, names, pins)
	frozen := frozenAmong(names, pins)
	if pkgFamily(mgr) == pkgZypper && len(frozen) > 0 {
		guard = zypperUnlockStep(frozen) + guard
	}
	if pkgFamily(mgr) != pkgApt {
		return guard + "\n" + pkgRemovePackagesScript(mgr, names)
	}
	remove := "lcm_apt -y remove "
	if len(frozen) > 0 {
		// Ohne die Freigabe entfernt apt kein gehaltenes Paket.
		remove = "lcm_apt --allow-change-held-packages -y remove "
	}
	// apt braucht den Vorspann vor der Prüfung: Sie soll den Stand sehen, den
	// das Entfernen vorfindet - nach dem Warten auf Sperren und der Reparatur.
	return aptScript("lcm_apt_wait || exit $?", "lcm_dpkg_repair", guard,
		remove+strings.Join(names, " "))
}

// frozenAmong sind die Namen, deren Version ein Pin einfriert.
func frozenAmong(names []string, pins []domain.PackagePin) (frozen []string) {
	for _, name := range names {
		if _, held := holdPin(pins, name); held {
			frozen = append(frozen, name)
		}
	}
	return frozen
}

// zypperUnlockStep löst die Sperren der eingefrorenen Pakete, die entfernt
// werden sollen - zypper verweigert sonst das Entfernen. Scheitert der Lauf,
// kommen sie zurück.
func zypperUnlockStep(frozen []string) string {
	return "unlocked=\n" +
		"trap '[ $? -eq 0 ] || [ -z \"$unlocked\" ] || zypper --non-interactive addlock $unlocked >/dev/null' EXIT\n" +
		"for p in " + strings.Join(frozen, " ") + "; do\n" +
		"  grep -qsxF \"solvable_name: $p\" /etc/zypp/locks && zypper --non-interactive removelock \"$p\" >/dev/null && unlocked=\"$unlocked $p\"\n" +
		"done\n"
}
