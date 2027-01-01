package services

import (
	"fmt"
	"path"
	"strings"

	"LCM/internal/infrastructure/sshx"
)

// „Neu verbinden“ richtet das Konto von LCM auf einem Server neu ein, der oft
// noch läuft - etwa für den Wechsel vom eingeschränkten in den Voll-Modus.
// Scheitert es unterwegs, muss der bisherige Zugang danach wieder gelten.

// savedAccessDir hält den bisherigen Zugang, solange LCM ihn ersetzt. Nur root
// kommt hinein.
const savedAccessDir = "/var/lib/lcm-zugang-vorher"

// savedPasswordLock steht, wenn das Konto gesperrt war: Die Einrichtung
// entsperrt es. Den Hash lässt sie stehen, er muss nicht gemerkt werden.
const savedPasswordLock = savedAccessDir + "/passwortsperre"

// passwordLockedCheck ist wahr, wenn das Passwort des Kontos gesperrt ist.
func passwordLockedCheck(svcUser string) string {
	return fmt.Sprintf("awk -F: -v u=%s '$1==u && $2 ~ /^!/{f=1} END{exit !f}' /etc/shadow", svcUser)
}

// unfinishedAccessMark steht, sobald die Sicherung vollständig ist. Mit dem
// Ordner verschwindet sie, wenn der neue Zugang steht oder der alte zurück ist.
const unfinishedAccessMark = savedAccessDir + "/offen"

// accessExistedMarker meldet, dass es das Konto schon gab.
const accessExistedMarker = "LCM-KONTO-VORHANDEN"

func authorizedKeysPath(svcUser string) string {
	return "/home/" + svcUser + "/.ssh/authorized_keys"
}

// saveAccessScript merkt sich sudo-Regel, Helper, Schlüssel und Passwortsperre
// des Kontos. Die Schlüssel liest das Konto selbst: Als root folgte das Lesen
// jedem Link, den es dort hinlegt.
//
// Eine liegen gebliebene Sicherung bleibt stehen, denn auf dem Server liegt dann
// womöglich ein halber Stand. Sie gilt aber nur, solange der Schlüssel darin
// steht, den LCM für den Server gespeichert hat (storedKey, leer beim Aufnehmen):
// Nach einem gelungenen Lauf kennt LCM einen neueren, und der alte Stand sperrte
// es aus.
func saveAccessScript(svcUser, storedKey string) string {
	return strings.Join([]string{
		fmt.Sprintf("id -u %s >/dev/null 2>&1 || { rm -rf %s; exit 0; }", svcUser, savedAccessDir),
		fmt.Sprintf("if [ ! -f %s ] || ! grep -qF -e %s %s/authorized_keys; then", unfinishedAccessMark, shellQuote(strings.TrimSpace(storedKey)), savedAccessDir),
		"rm -rf " + savedAccessDir,
		"umask 077",
		"mkdir -p " + path.Dir(savedAccessDir) + " && mkdir " + savedAccessDir + " || exit 1",
		fmt.Sprintf("for f in /etc/sudoers.d/%s %s; do [ ! -f \"$f\" ] || cat \"$f\" > %s/\"${f##*/}\" || exit 1; done", svcUser, lcmHelperPath, savedAccessDir),
		asServiceUser(svcUser, "cat "+authorizedKeysPath(svcUser)+" 2>/dev/null || true") + " > " + savedAccessDir + "/authorized_keys || exit 1",
		"if " + passwordLockedCheck(svcUser) + "; then touch " + savedPasswordLock + " || exit 1; fi",
		"touch " + unfinishedAccessMark + " || exit 1",
		"fi",
		"echo " + accessExistedMarker,
	}, "\n")
}

// restoreAccessScript stellt den gemerkten Zugang wieder her. Was es vorher
// nicht gab, verschwindet. Es ist ein Rettungsweg: Scheitert ein Schritt, laufen
// die übrigen trotzdem. Dann bleibt die Sicherung liegen, und das Skript nennt,
// was nicht ging.
func restoreAccessScript(svcUser string) string {
	try := func(name, step string) string {
		return fmt.Sprintf("{ %s; } || failed=\"$failed %s\"", step, name)
	}
	restore := func(target, mode string) string {
		saved := savedAccessDir + "/" + path.Base(target)
		return try(target, fmt.Sprintf("if [ -f %[1]s ]; then cat %[1]s > %[2]s.tmp && chmod %[3]s %[2]s.tmp && mv %[2]s.tmp %[2]s; else rm -f %[2]s; fi", saved, target, mode))
	}
	keys := authorizedKeysPath(svcUser)
	writeKeys := asServiceUser(svcUser, "umask 077 && mkdir -p "+path.Dir(keys)+" && cat > "+keys) + " < " + savedAccessDir + "/authorized_keys"
	// BusyBox hat kein usermod, und sein passwd scheitert an einem schon gesperrten Konto.
	lockPassword := fmt.Sprintf("[ ! -f %[1]s ] || %[2]s || usermod -L %[3]s >/dev/null 2>&1 || passwd -l %[3]s >/dev/null 2>&1",
		savedPasswordLock, passwordLockedCheck(svcUser), svcUser)
	return strings.Join([]string{
		"[ -d " + savedAccessDir + " ] || { echo 'LCM: die Sicherung fehlt'; exit 1; }",
		"failed=",
		restore("/etc/sudoers.d/"+svcUser, "440"),
		restore(lcmHelperPath, "755"),
		try(keys, writeKeys),
		try("Passwortsperre", lockPassword),
		"[ -z \"$failed\" ] || { echo \"LCM: nicht zurückgestellt:$failed\"; exit 1; }",
		"rm -rf " + savedAccessDir,
	}, "\n")
}

// discardSavedAccess löscht die Sicherung, sobald der neue Zugang steht.
func discardSavedAccess(conn sshx.Conn, esc *rootEscalation, log *strings.Builder) {
	cmd, stdin := esc.wrap("rm -rf " + savedAccessDir)
	if _, code, err := conn.RunStdin(cmd, stdin); err != nil || code != 0 {
		log.WriteString("HINWEIS: Die Sicherung des bisherigen Zugangs unter " + savedAccessDir +
			" ließ sich nicht löschen. Bitte auf dem Server von Hand entfernen.\n")
	}
}

// saveAccess merkt sich den bisherigen Zugang und meldet, ob es ihn gab. Ohne
// Sicherung ändert LCM auf dem Server nichts.
func saveAccess(conn sshx.Conn, esc *rootEscalation, svcUser, storedKey string, log *strings.Builder) (bool, error) {
	cmd, stdin := esc.wrap(saveAccessScript(svcUser, storedKey))
	out, code, err := conn.RunStdin(cmd, stdin)
	log.WriteString("### bisherigen Zugang merken\n" + out + "\n")
	if err != nil {
		return false, fmt.Errorf("bisherigen zugang merken: %w", err)
	}
	if code != 0 {
		return false, fmt.Errorf("bisherigen zugang merken: exit-code %d - auf dem Server wurde nichts geändert", code)
	}
	return strings.Contains(out, accessExistedMarker), nil
}
