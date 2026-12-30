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

// accessExistedMarker meldet, dass es das Konto schon gab.
const accessExistedMarker = "LCM-KONTO-VORHANDEN"

func authorizedKeysPath(svcUser string) string {
	return "/home/" + svcUser + "/.ssh/authorized_keys"
}

// saveAccessScript merkt sich sudo-Regel, Helper und Schlüssel des Kontos. Die
// Schlüssel liest das Konto selbst: Als root folgte das Lesen jedem Link, den
// es dort hinlegt.
func saveAccessScript(svcUser string) string {
	return strings.Join([]string{
		"rm -rf " + savedAccessDir,
		fmt.Sprintf("id -u %s >/dev/null 2>&1 || exit 0", svcUser),
		"umask 077",
		"mkdir -p " + path.Dir(savedAccessDir) + " && mkdir " + savedAccessDir + " || exit 1",
		fmt.Sprintf("for f in /etc/sudoers.d/%s %s; do [ ! -f \"$f\" ] || cat \"$f\" > %s/\"${f##*/}\" || exit 1; done", svcUser, lcmHelperPath, savedAccessDir),
		asServiceUser(svcUser, "cat "+authorizedKeysPath(svcUser)+" 2>/dev/null || true") + " > " + savedAccessDir + "/authorized_keys || exit 1",
		"echo " + accessExistedMarker,
	}, "\n")
}

// restoreAccessScript stellt den gemerkten Zugang wieder her. Was es vorher
// nicht gab, verschwindet.
func restoreAccessScript(svcUser string) string {
	restore := func(target, mode string) string {
		saved := savedAccessDir + "/" + path.Base(target)
		return fmt.Sprintf("if [ -f %[1]s ]; then cat %[1]s > %[2]s.tmp && chmod %[3]s %[2]s.tmp && mv %[2]s.tmp %[2]s; else rm -f %[2]s; fi", saved, target, mode)
	}
	return strings.Join([]string{
		"[ -d " + savedAccessDir + " ] || exit 1",
		restore("/etc/sudoers.d/"+svcUser, "440"),
		restore(lcmHelperPath, "755"),
		asServiceUser(svcUser, "umask 077 && cat > "+authorizedKeysPath(svcUser)) + " < " + savedAccessDir + "/authorized_keys",
		"rm -rf " + savedAccessDir,
	}, "\n")
}

// saveAccess merkt sich den bisherigen Zugang und meldet, ob es ihn gab. Ohne
// Sicherung ändert LCM auf dem Server nichts.
func saveAccess(conn sshx.Conn, esc *rootEscalation, svcUser string, log *strings.Builder) (bool, error) {
	cmd, stdin := esc.wrap(saveAccessScript(svcUser))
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
