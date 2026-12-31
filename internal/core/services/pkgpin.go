package services

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"LCM/internal/core/domain"
)

// Paket-Pins auf dem Zielsystem durchsetzen.
//
// Der Autoremove-Lauf entfernt alles, was keine andere Abhaengigkeit mehr
// braucht - darunter regelmaessig aeltere Kernel. Wer (wie Proxmox es
// vormacht) mehrere Kernel als Rueckfallebene behalten will, braucht dafuer
// eine ausdrueckliche Schutzliste. Genau die schreibt LCM hier.
//
// Zwei Wirkungen, bewusst getrennt (siehe domain.PackagePin):
//
//   - NoRemove: darf nicht entfernt werden, bekommt aber weiter Updates.
//   - Hold: die installierte Version wird eingefroren (keine Updates mehr).
//
// Je Paketverwaltung sind das UNTERSCHIEDLICHE Mechanismen - und nicht jede
// kennt beide. Wo eine Wirkung fehlt, sagt LCM das im Job-Output, statt
// stillschweigend Schutz vorzutaeuschen.

const (
	// aptPinFile ist das LCM-Drop-in fuer APT::NeverAutoRemove. Eigene Datei,
	// damit ein erneutes Anwenden sie vollstaendig ersetzen kann, ohne fremde
	// Konfiguration anzufassen.
	aptPinFile = "/etc/apt/apt.conf.d/99lcm-package-pins"
	// dnfPinFile nutzt die protected_packages-Mechanik von dnf/yum: Pakete in
	// /etc/dnf/protected.d/*.conf lehnt dnf beim Entfernen ab.
	dnfPinFile = "/etc/dnf/protected.d/lcm-package-pins.conf"
	// pacmanPinFile wird von /etc/pacman.conf per Include eingebunden.
	pacmanPinFile = "/etc/pacman.d/99-lcm-package-pins.conf"
	// pinHoldState fuehrt die Pakete, die LCM selbst gehalten hat (eins je
	// Zeile). Nur diese gibt ein Abgleich wieder frei; Holds, die ein Admin
	// gesetzt hat, stehen nicht darin und bleiben. Bewusst nicht unter
	// /var/lib/lcm: dort liegen auf dem LCM-Host Datenbank und Master-Key.
	pinHoldState = "/var/lib/lcm-managed/package-holds"
)

// pinNames liefert die Namen der Pins mit der gewuenschten Wirkung, sortiert
// und ohne Dubletten (globale und serverspezifische Pins koennen sich
// ueberschneiden).
func pinNames(pins []domain.PackagePin, hold bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range pins {
		name := strings.TrimSpace(p.Name)
		if name == "" || seen[name] {
			continue
		}
		if (hold && !p.Hold) || (!hold && !p.NoRemove) {
			continue
		}
		// Ältere Einträge können Namen tragen, die heute abgelehnt werden: Sie
		// sind kein Paket, und der Helper verwürfe ihretwegen alle Pins.
		if _, err := validPinName(name); err != nil {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// pinMatchFunc definiert `pin_match "<Muster>"`: Von den Paketnamen auf der
// Standardeingabe bleiben die, auf die ein Muster passt - ohne Gross- und
// Kleinschreibung (wie PackagePin.Matches), ausgegeben in ihrer echten
// Schreibung.
const pinMatchFunc = `pin_match() {
  awk -v list="$1" 'BEGIN { n = split(tolower(list), pat, " ") }
    { name = tolower($0)
      for (i = 1; i <= n; i++) {
        stem = pat[i]
        if (sub(/[*]$/, "", stem) ? index(name, stem) == 1 : name == stem) { print; next }
      } }'
}
`

// pinBodyHead beginnt jeden Root-Schritt: Unterschale, ohne Dateinamen-Muster.
const pinBodyHead = "( set -f\n" + pinMatchFunc

// pkgPinScript schreibt die Pins auf dem Ziel fest. Braucht root (privRun).
//
// Das Skript ist idempotent: Es ersetzt die LCM-Dateien vollstaendig und
// gleicht die Holds gegen die Zustandsdatei ab (pinHoldSync). Wer einen Pin
// in LCM entfernt, bekommt so beim naechsten Anwenden auch auf dem Server
// wieder einen ungehaltenen Zustand - Holds, die ein Admin selbst gesetzt
// hat, bleiben dabei unberuehrt. Nur dieser Weg („Auf dem Server anwenden"
// und Aufraeumen) uebernimmt ohne Zustandsdatei vorhandene Holds (pinHoldSync).
//
// restricted: Im eingeschraenkten Modus gibt es keine Root-Shell. Die Schritte,
// die unter /etc oder /var/lib schreiben oder Holds setzen (pinRootStep),
// laufen dann ueber das Helper-Unterkommando package-pins; alles uebrige geht
// ueber Paketverwaltungen, die auf der sudo-Whitelist stehen. Ein veralteter
// Helper bricht vorher ab: Seine Fassung gaebe noch alle Holds frei, auch
// die eines Admins.
func pkgPinScript(restricted bool, mgr string, pins []domain.PackagePin) string {
	return packageLockWait(mgr) + pinScript(restricted, mgr, pins, true)
}

// packageLockWait steht vor dem Festhalten: apt-mark wartet nicht auf die
// Sperren und scheiterte, wo der übrige Lauf wartet. Die anderen
// Paketverwaltungen halten ihre Pins ohne diese Sperre fest.
func packageLockWait(mgr string) string {
	if pkgFamily(mgr) != pkgApt {
		return ""
	}
	return aptScript("lcm_apt_wait || exit $?") + "\n"
}

// pinScript ist pkgPinScript; apply ist false im Vorlauf eines Updates.
func pinScript(restricted bool, mgr string, pins []domain.PackagePin, apply bool) string {
	script := pkgPinSteps(restricted, mgr, pinNames(pins, false), pinNames(pins, true), apply)
	if !restricted {
		return script
	}
	return helperCurrentStep(true) + "\n" + script
}

// holdPinsFirst setzt die Pins auf dem Ziel, bevor script läuft: Sie stehen sonst
// nur in LCMs Datenbank, und der Lauf höbe das Paket trotzdem an. Gelingt das
// nicht, läuft script nicht. Ohne Versions-Pin bleibt es unverändert; apk kennt
// kein Festhalten (siehe upgradeWithPins).
func holdPinsFirst(restricted bool, mgr string, pins []domain.PackagePin, script string) string {
	if len(pinNames(pins, true)) == 0 || pkgFamily(mgr) == pkgApk {
		return script
	}
	return packageLockWait(mgr) + "(\n" + pinScript(restricted, mgr, pins, false) + "\n) || " +
		"{ echo 'LCM: die eingefrorenen Versionen liessen sich nicht festhalten - es wurde nichts aktualisiert' >&2; exit 1; }\n" +
		besideHolds(mgr, pinNames(pins, true), script)
}

// pacmanWhyFunc definiert lcm_pacman_why "<Pins>": Es nennt die Pins als Ursache,
// wenn sich das System mit ihnen nicht aktualisieren lässt, ohne sie aber schon.
const pacmanWhyFunc = `lcm_pacman_why() {
  LC_ALL=C pacman -Su --print --noconfirm 2>&1 | grep -q 'could not satisfy dependencies' || return 0
  __conf=$(mktemp) || return 0
  sed '\#^Include = ` + pacmanPinFile + `$#d' /etc/pacman.conf >"$__conf"
  pacman --config "$__conf" -Su --print --noconfirm >/dev/null 2>&1 &&
    echo "LCM: wegen der eingefrorenen Versionen ($1) laesst sich dieses System nicht aktualisieren - Arch unterstuetzt keine Teil-Updates. Gib die Version frei, damit Updates wieder laufen." >&2
  rm -f "$__conf"
}
`

// besideHolds passt script daran an, dass daneben Pakete festgehalten sind.
func besideHolds(mgr string, hold []string, script string) string {
	switch pkgFamily(mgr) {
	case pkgDnf:
		// Sonst verwirft dnf4 (best=True) den ganzen Lauf, sobald ein Update am
		// gesperrten Paket hängt, statt nur dieses auszulassen.
		upgrade := dnfBin(mgr) + " -y --refresh upgrade"
		return strings.ReplaceAll(script, upgrade, upgrade+" --setopt=best=False")
	case pkgPacman:
		return pacmanWhyFunc + "(\n" + script + "\n) || { lcm_rc=$?; lcm_pacman_why " +
			shellQuote(strings.Join(hold, ", ")) + "; (exit $lcm_rc); }"
	}
	return script
}

// upgradeWithPins ist holdPinsFirst für Läufe über alle Pakete. Bei apk lässt
// der Lauf selbst die eingefrorenen Pakete aus.
func upgradeWithPins(restricted bool, mgr string, pins []domain.PackagePin, script string) string {
	hold := pinNames(pins, true)
	if len(hold) > 0 && pkgFamily(mgr) == pkgApk {
		return apkUpgradeIgnoring(hold)
	}
	return holdPinsFirst(restricted, mgr, pins, script)
}

// apkUpgradeIgnoring aktualisiert alles außer den Paketen, auf die hold passt.
// Ohne lesbaren Bestand läuft nichts - die Ausnahmen blieben sonst leer.
func apkUpgradeIgnoring(hold []string) string {
	return "( set -f\n" + pinMatchFunc +
		"installed=$(apk info) || exit 1\n" +
		"frozen=$(printf '%s\\n' $installed | pin_match " + shellQuote(strings.Join(hold, " ")) + ")\n" +
		"[ -z \"$frozen\" ] || echo \"LCM: eingefroren, wird nicht aktualisiert:\" $frozen\n" +
		"apk update && apk upgrade --ignore $frozen )"
}

// pkgPinSteps waehlt die Schritte der Paketverwaltung mgr.
func pkgPinSteps(restricted bool, mgr string, noRemove, hold []string, apply bool) string {
	switch pkgFamily(mgr) {
	case pkgApt:
		return pinRootStep(restricted, pkgApt, noRemove, hold, apply)
	case pkgDnf:
		return dnfPinScript(restricted, mgr, noRemove, hold, apply)
	case pkgZypper:
		return zypperPinScript(restricted, noRemove, hold, apply)
	case pkgPacman:
		return pinRootStep(restricted, pkgPacman, noRemove, hold, apply)
	case pkgApk:
		return apkPinScript(restricted, noRemove, hold, apply)
	}
	return "echo 'LCM: Paket-Pins werden fuer diese Paketverwaltung nicht unterstuetzt'"
}

// pinHoldSync gleicht die Holds ab, ohne fremde anzufassen. Vorher definiert
// der Rumpf vier Funktionen der Paketverwaltung: pin_installed (installierte
// Namen), pin_held (gehaltene Namen), pin_hold und pin_unhold (Namen als
// Argumente). Die Zustandsdatei fuehrt, was LCM selbst gehalten hat:
//
//   - freigeben = (Zustandsdatei) ohne (gewuenscht), nur was noch gehalten ist
//   - setzen    = gewuenscht und noch nicht gehalten
//   - gewuenscht und schon gehalten, aber nicht in der Zustandsdatei: ein
//     Admin-Hold. Er bleibt und wird NICHT als LCMs vermerkt - sonst gaebe ein
//     spaeteres Entfernen des Pins den Hold des Admins frei.
//
// Uebergang: Fehlt die Zustandsdatei, gibt LCM nichts frei. „Anwenden" und
// Aufraeumen ($APPLY) uebernehmen die Holds, die auf einen heutigen Pin passen -
// die hat die alte Fassung bei jedem Abgleich selbst gesetzt. Vor einem Update
// gelten sie als die des Admins: Er haelt Pakete auch ohne LCM, und gefragt hat
// hier niemand. Dort haelt auch ein gescheitertes Loesen nichts auf - nur das
// eine Paket bleibt stehen.
// Die Datei wird danach immer geschrieben, auch leer: Ihr Fehlen bedeutet
// "noch nie abgeglichen".
const pinHoldSync = `state=` + pinHoldState + `
rc=0
held=" $(pin_held 2>/dev/null | tr '\n' ' ') "
owned=; seed=
if [ -f "$state" ]; then owned=$(tr '\n' ' ' < "$state"); else seed=$APPLY; fi
want=
if [ -n "$HOLD" ]; then
  for p in $(pin_installed 2>/dev/null | sort -u | pin_match "$HOLD"); do want="$want $p"; done
  [ -n "$want" ] || echo 'LCM: keine installierten Pakete passen auf die Hold-Pins'
fi
mine=; add=; foreign=; release=
for p in $want; do
  case "$held" in
    *" $p "*) case " $owned " in
        *" $p "*) mine="$mine $p" ;;
        *) if [ -n "$seed" ]; then mine="$mine $p"; else foreign="$foreign $p"; fi ;;
      esac ;;
    *) add="$add $p" ;;
  esac
done
for p in $owned; do
  case "$p" in [A-Za-z0-9]*) ;; *) continue ;; esac
  case " $want " in *" $p "*) continue ;; esac
  case "$held" in *" $p "*) release="$release $p" ;; esac
done
if [ -n "$release" ]; then
  if pin_unhold $release; then echo "LCM: Holds geloest:$release"
  else [ -z "$APPLY" ] || rc=1; mine="$mine $release"; echo "LCM: Holds loesen fehlgeschlagen:$release" >&2; fi
fi
if [ -n "$add" ]; then
  mine="$mine $add"
  if pin_hold $add; then echo "LCM: Holds gesetzt:$add"
  else rc=1; echo "LCM: Holds setzen fehlgeschlagen:$add" >&2; fi
fi
[ -z "$foreign" ] || echo "LCM: schon von Hand gehalten, bleibt Sache des Admins:$foreign"
others=
for p in $held; do
  case " $mine $release $foreign " in *" $p "*) ;; *) others="$others $p" ;; esac
done
[ -z "$others" ] || echo "LCM: fremde Holds bleiben unberuehrt:$others"
install -d -m 755 "${state%/*}" &&
  { for p in $mine; do echo "$p"; done; } > "$state.tmp" &&
  mv -f "$state.tmp" "$state" || { rc=1; echo "LCM: $state nicht geschrieben" >&2; }
exit "$rc"`

// Root-Schritte der Pin-Skripte. Es gibt sie einmal, mit den Pin-Listen als
// Shell-Variablen $NOREMOVE und $HOLD (Leerzeichen-getrennte Muster) und
// $APPLY (leer im Vorlauf eines Updates):
// im Voll-Modus setzt LCM die Variablen vor den Rumpf, im eingeschraenkten Modus
// traegt der Helper (package-pins) denselben Rumpf und setzt sie aus seinen
// geprueften Parametern. Die Muster duerfen `*` enthalten - set -f verhindert,
// dass die Shell sie gegen Dateinamen aufloest; die Unterschale haelt das
// aus dem restlichen Skript heraus.
const (
	// APT::NeverAutoRemove schuetzt vor autoremove (Updates laufen weiter),
	// `apt-mark hold` friert die Version ein. Die Muster werden zu verankerten
	// Regexen: Namen duerfen nur [A-Za-z0-9._+-] enthalten, also sind `.` und
	// `+` die einzigen zu maskierenden Zeichen. dpkg-Namen sind immer klein.
	// dpkg nennt auch Entferntes (config-files): Ohne Quelle laesst apt-mark
	// es nicht halten, und damit liefe kein Update mehr.
	pinAptBody = pinBodyHead + `install -d -m 755 /etc/apt/apt.conf.d
if [ -z "$NOREMOVE" ]; then
  rm -f ` + aptPinFile + `
else
  { printf '// von LCM verwaltet - nicht von Hand aendern\nAPT::NeverAutoRemove\n{\n'
    for p in $NOREMOVE; do
      esc=$(printf '%s' "${p%\*}" | tr 'A-Z' 'a-z' | sed 's/[.+]/\\&/g')
      case "$p" in *\*) printf '  "^%s.*$";\n' "$esc" ;; *) printf '  "^%s$";\n' "$esc" ;; esac
    done
    printf '};\n'
  } > ` + aptPinFile + `
  set -- $NOREMOVE
  echo "LCM: $# Paket-Muster vor autoremove geschuetzt (` + aptPinFile + `)"
fi
pin_installed() { dpkg-query -W -f '${db:Status-Status} ${Package}\n' | awk '$1 != "config-files" && $1 != "not-installed" {print $2}'; }
pin_held() { apt-mark showhold; }
pin_hold() { apt-mark hold "$@"; }
pin_unhold() { apt-mark unhold "$@"; }
` + pinHoldSync + ` )`

	// /etc/dnf/protected.d: dnf lehnt das Entfernen der dort genannten Pakete
	// ab. Muster loesen wir gegen den installierten Bestand auf. `versionlock`
	// friert die Version ein; `versionlock list` nennt je nach Fassung
	// name-[epoch:]version-release.* (dnf4), epoch:name-version-release.*
	// (yum) oder "Package name: name" (dnf5) - pin_held macht daraus Namen.
	pinDnfBody = pinBodyHead + `install -d -m 755 /etc/dnf/protected.d
if [ -z "$NOREMOVE" ]; then
  rm -f ` + dnfPinFile + `
else
  rpm -qa --qf '%{NAME}\n' 2>/dev/null | sort -u | pin_match "$NOREMOVE" > ` + dnfPinFile + `
  echo "LCM: $(wc -l < ` + dnfPinFile + `) Pakete vor dem Entfernen geschuetzt (` + dnfPinFile + `)"
fi
bin=dnf; command -v dnf >/dev/null 2>&1 || bin=yum
pin_installed() { rpm -qa --qf '%{NAME}\n'; }
pin_held() {
  LC_ALL=C "$bin" -q versionlock list | awk '/^Package name:/ {print $3; next}
    /^[#!]/ || / / || NF == 0 {next}
    {sub(/^[0-9]+:/, ""); sub(/\.\*$/, ""); sub(/-[^-]+-[^-]+$/, ""); print}'
}
pin_hold() { "$bin" versionlock add "$@"; }
pin_unhold() { "$bin" versionlock delete "$@"; }
` + pinHoldSync + ` )`

	// zypper: Hold-Pins sind echte Schloesser (addlock). `zypper locks`
	// liefert eine Tabelle; die Spalten Name und Type sucht pin_held ueber die
	// Kopfzeile. Schloesser mit Muster (kernel*) passen auf kein konkretes
	// Paket und bleiben damit fremd.
	pinZypperBody = pinBodyHead + `pin_installed() { rpm -qa --qf '%{NAME}\n'; }
pin_held() {
  LC_ALL=C zypper --non-interactive locks | awk '
    {n = split($0, f, "|"); for (i = 1; i <= n; i++) gsub(/^[ \t]+|[ \t]+$/, "", f[i])}
    f[2] == "Name" {ni = 0; ti = 0; for (i = 1; i <= n; i++) {if (f[i] == "Name") ni = i; if (f[i] == "Type") ti = i}; next}
    ni && f[1] ~ /^[0-9]+$/ && (!ti || f[ti] == "package") {print f[ni]}'
}
pin_hold() { zypper --non-interactive addlock "$@"; }
pin_unhold() { zypper --non-interactive removelock "$@"; }
` + pinHoldSync + ` )`

	// apk: `apk hold` gibt es erst in neueren apk-tools, eine Liste der Holds
	// nicht. pin_held nennt deshalb die Eintraege der Zustandsdatei - fremde
	// Holds kann LCM hier nicht sehen und gibt sie damit auch nie frei.
	pinApkBody = pinBodyHead + `if ! apk hold --help >/dev/null 2>&1; then
  [ -z "$HOLD" ] || echo 'LCM: apk kennt kein hold - Updates aller Pakete ueber LCM lassen eingefrorene aus'
  exit 0
fi
pin_installed() { apk info; }
pin_held() { cat "$state"; }
pin_hold() { apk hold "$@"; }
pin_unhold() { apk unhold "$@"; }
` + pinHoldSync + ` )`

	// pacman trennt beides sauber (HoldPkg = Entfernen wird verweigert,
	// IgnorePkg = keine Upgrades). Beide stehen in einer eigenen LCM-Datei,
	// die per Include aus pacman.conf gezogen wird (einmalig, idempotent).
	// Fremde Holds gibt es hier nicht anzufassen: sie stehen in pacman.conf.
	// pacman vergleicht HoldPkg und IgnorePkg mit Schreibung: pin_real haengt
	// die installierten Namen an, die nur darin vom Muster abweichen.
	pinPacmanBody = pinBodyHead + `pin_real() {
  out="$1"
  for p in $(pacman -Qq 2>/dev/null | pin_match "$1"); do
    hit=
    # $pat ist bewusst ein Glob-Muster (Pins wie linux-*).
    # shellcheck disable=SC2254
    for pat in $1; do case "$p" in $pat) hit=1; break ;; esac; done
    [ -n "$hit" ] || out="$out $p"
  done
  echo "$out"
}
install -d -m 755 /etc/pacman.d
if [ -z "$NOREMOVE" ] && [ -z "$HOLD" ]; then
  # Erst die Include-Zeile, dann die Datei: Fehlt eine eingebundene Datei,
  # verweigert pacman jeden Aufruf.
  if grep -q '^Include = ` + pacmanPinFile + `$' /etc/pacman.conf 2>/dev/null; then
    sed '\#^Include = ` + pacmanPinFile + `$#d' /etc/pacman.conf > /etc/pacman.conf.lcm
    chmod 644 /etc/pacman.conf.lcm
    mv /etc/pacman.conf.lcm /etc/pacman.conf
  fi
  rm -f ` + pacmanPinFile + `
  echo 'LCM: keine Paket-Pins gesetzt'
else
  { echo '# von LCM verwaltet - nicht von Hand aendern'; echo '[options]'
    [ -z "$NOREMOVE" ] || echo "HoldPkg = $(pin_real "$NOREMOVE")"
    [ -z "$HOLD" ] || echo "IgnorePkg = $(pin_real "$HOLD")"
  } > ` + pacmanPinFile + `
  grep -q '` + pacmanPinFile + `' /etc/pacman.conf 2>/dev/null || printf '\nInclude = ` + pacmanPinFile + `\n' >> /etc/pacman.conf
  echo 'LCM: Paket-Pins geschrieben (` + pacmanPinFile + `)'
fi )`
)

// pinRootBodies ordnet dem Wert von package-pins den Rumpf zu.
var pinRootBodies = map[string]string{
	pkgApt: pinAptBody, pkgDnf: pinDnfBody, pkgZypper: pinZypperBody,
	pkgApk: pinApkBody, pkgPacman: pinPacmanBody,
}

// pinRootStep liefert den Root-Schritt der Paketverwaltung kind: im Voll-Modus
// den Rumpf samt Variablen, im eingeschraenkten Modus den Helper-Aufruf.
func pinRootStep(restricted bool, kind string, noRemove, hold []string, apply bool) string {
	mode, flag := "update", ""
	if apply {
		mode, flag = "apply", "1"
	}
	if restricted {
		return helperCmd("package-pins", kind, pinCSV(noRemove), pinCSV(hold), mode)
	}
	return shellVars("NOREMOVE", strings.Join(noRemove, " "), "HOLD", strings.Join(hold, " "), "APPLY", flag) + pinRootBodies[kind]
}

// pinCSV ist die Helper-Schreibweise einer Pin-Liste ("-" = leer).
func pinCSV(names []string) string {
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, ",")
}

// dnfPinScript: Schutz vor dem Entfernen und Holds sind ein Root-Schritt
// (pinDnfBody). Davor kommt bei Bedarf das versionlock-Plugin ueber dnf
// selbst; der Root-Schritt steht zuletzt, sein Ergebnis ist das des Laufs.
//
// Hinweis: Wie viele Kernel dnf behaelt, steuert zusaetzlich installonly_limit
// in dnf.conf (Standard 3) - der Pin wirkt ergaenzend.
func dnfPinScript(restricted bool, mgr string, noRemove, hold []string, apply bool) string {
	bin := dnfBin(mgr)
	var steps []string
	if len(hold) > 0 {
		steps = append(steps,
			bin+" -y install 'dnf-command(versionlock)' >/dev/null 2>&1 || "+bin+" -y install python3-dnf-plugin-versionlock >/dev/null 2>&1 || true")
	}
	steps = append(steps, pinRootStep(restricted, pkgDnf, noRemove, hold, apply))
	return strings.Join(steps, "\n")
}

// zypperPinScript: zypper kennt nur EIN Schloss (`zypper addlock`). Es
// verhindert Entfernen UND Aktualisieren. Fuer NoRemove-Pins waere das zu
// scharf (keine Sicherheitsupdates mehr), deshalb:
//
//   - Hold-Pins  -> echtes Schloss (addlock, Root-Schritt pinZypperBody).
//   - NoRemove   -> kein Schloss; stattdessen wird der Autoremove-Lauf um
//     diese Pakete gekuerzt (siehe pkgAutoremoveScriptWithPins).
//
// Das ist die ehrliche Abbildung: Wir behaupten keinen Schutz, den zypper in
// dieser Form nicht kennt.
func zypperPinScript(restricted bool, noRemove, hold []string, apply bool) string {
	var steps []string
	if len(noRemove) > 0 {
		steps = append(steps, fmt.Sprintf(
			"echo 'LCM: %d Schutz-Pins werden bei zypper beim Aufraeumen ausgespart (zypper kennt keine reine Entfernsperre)'", len(noRemove)))
	}
	steps = append(steps, pinRootStep(restricted, pkgZypper, noRemove, hold, apply))
	return strings.Join(steps, "\n")
}

// apkPinScript: apk kennt kein Autoremove (Abhaengigkeiten verschwinden nur
// beim gezielten Deinstallieren), eine reine Entfernsperre gibt es daher nicht.
// Fuer Hold kennt apk-tools ab 2.14 `apk hold`; aeltere Versionen nicht -
// dann sagt der Root-Schritt das offen, statt Schutz zu behaupten.
func apkPinScript(restricted bool, noRemove, hold []string, apply bool) string {
	var steps []string
	if len(noRemove) > 0 {
		steps = append(steps, fmt.Sprintf(
			"echo 'LCM: apk kennt keinen Autoremove und damit keine Entfernsperre - die %d Schutz-Pins bleiben ohne Wirkung'", len(noRemove)))
	}
	steps = append(steps, pinRootStep(restricted, pkgApk, noRemove, hold, apply))
	return strings.Join(steps, "\n")
}

// pkgAutoremoveScriptWithPins baut den Autoremove-Lauf inklusive Pin-Schutz.
//
// Bei apt und dnf reicht die zuvor geschriebene Schutzdatei - die
// Paketverwaltung respektiert sie selbst. zypper und pacman kennen keine
// solche Datei fuer den Aufraeum-Lauf, dort wird die Kandidatenliste
// stattdessen um die geschuetzten Pakete gekuerzt.
func pkgAutoremoveScriptWithPins(mgr string, pins []domain.PackagePin) string {
	noRemove := pinNames(pins, false)
	if pkgFamily(mgr) == pkgZypper {
		// Ein gesperrtes Paket ließe zypper den ganzen Aufräum-Lauf verwerfen.
		noRemove = slices.Concat(noRemove, pinNames(pins, true))
	}
	base := pkgAutoremoveScript(mgr)
	if len(noRemove) == 0 {
		return base
	}
	switch pkgFamily(mgr) {
	case pkgZypper:
		return "pkgs=$(zypper --non-interactive packages --unneeded 2>/dev/null | " +
			"awk -F'|' 'NR>2 && $1 ~ /i/ {gsub(/^[ \\t]+|[ \\t]+$/,\"\",$3); if ($3!=\"\" && $3!=\"Name\") print $3}' | sort -u); " +
			keepUnpinnedStep(noRemove) +
			removeOrphansStep(mgr, "keep", "LCM: keine nicht mehr benoetigten Pakete zum Entfernen", noRemove)
	case pkgPacman:
		return "pkgs=$(pacman -Qdtq 2>/dev/null); " +
			keepUnpinnedStep(noRemove) +
			removeOrphansStep(mgr, "keep", "LCM: keine verwaisten Pakete zum Entfernen", noRemove)
	}
	return base
}

// keepUnpinnedStep sammelt aus $pkgs in $keep, was kein Pin haelt.
func keepUnpinnedStep(noRemove []string) string {
	return pinMatchFunc +
		"pinned=\" $(printf '%s\\n' $pkgs | pin_match " + shellQuote(strings.Join(noRemove, " ")) + " | tr '\\n' ' ')\"; " +
		"keep=''; for p in $pkgs; do case \"$pinned\" in *\" $p \"*) echo \"LCM: $p ist gepinnt - bleibt erhalten\";; " +
		"*) keep=\"$keep $p\";; esac; done; "
}
