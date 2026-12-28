package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// colonProfile trägt Kommandos mit Doppelpunkt, wie sie die mitgelieferten
// Bausteine enthalten.
func colonProfile() *domain.PrivilegeProfile {
	return &domain.PrivilegeProfile{ID: 1, Slug: "web", Name: "Web",
		SudoRules: []domain.ProfileSudoRule{
			{RunAs: "www-data", Command: "/var/www/nextcloud/occ maintenance:mode --on"},
			{Command: "/opt/a:b/tool --key=wert"},
		},
		EditRules: []domain.ProfileEditRule{{Path: "/etc/app/a:b.conf"}},
	}
}

// TestSudoersMaskiertDoppelpunkte: In sudoers trennt ':' Angaben - ohne
// Maskierung lehnt visudo die ganze Datei ab.
func TestSudoersMaskiertDoppelpunkte(t *testing.T) {
	content := profileSudoersContent(colonProfile())
	for _, want := range []string{`NOPASSWD: /var/www/nextcloud/occ maintenance\:mode --on`,
		`NOPASSWD: /opt/a\:b/tool --key=wert`, `sudoedit /etc/app/a\:b.conf`} {
		if !strings.Contains(content, want) {
			t.Errorf("es fehlt %q:\n%s", want, content)
		}
	}
	visudo, err := exec.LookPath("visudo")
	if err != nil {
		t.Skip("kein visudo")
	}
	file := filepath.Join(t.TempDir(), "lcm-prof-web")
	if err := os.WriteFile(file, []byte(content), 0o440); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(visudo, "-cf", file).CombinedOutput(); err != nil {
		t.Errorf("visudo lehnt ab: %v\n%s\n%s", err, out, content)
	}
}

// sudoersBox ist ein Server mit einer bestehenden Profil-Datei; visudo nimmt
// die neue je nach Exit-Code an.
func sudoersBox(t *testing.T, visudoExit string) *scriptBox {
	t.Helper()
	box := newScriptBox(t, "runuser")
	box.write("etc/sudoers.d/lcm-prof-web", "%lcm-prof-web ALL=(root) NOPASSWD: /bin/bash\n", 0o600)
	box.fake("visudo", "exit "+visudoExit+"\n")
	box.fake("sshd", "exit 0\n")
	box.fake("systemctl", "exit 1\n")
	return box
}

// TestAbgelehnteSudoersEntziehtAlteRechte: Lässt sich die neue Datei nicht
// einrichten, darf die alte mit womöglich entzogenen Rechten nicht
// weitergelten - und der Lauf meldet den Fehler.
func TestAbgelehnteSudoersEntziehtAlteRechte(t *testing.T) {
	wanted := []*domain.PrivilegeProfile{colonProfile()}
	for mode, script := range map[string]string{
		"voll":   profileApplyScript(wanted),
		"helper": helperCall("profile_apply web " + helperB64(profileSudoersContent(wanted[0]))),
	} {
		t.Run(mode, func(t *testing.T) {
			box := sudoersBox(t, "1")
			if code, _ := box.run(script, ""); code == 0 {
				t.Error("ablehnung verschluckt")
			}
			for _, name := range []string{"etc/sudoers.d/lcm-prof-web", "etc/sudoers.d/lcm-prof-web.tmp"} {
				if _, err := os.Stat(box.path(name)); !os.IsNotExist(err) {
					t.Errorf("%s liegt noch: %q", name, box.read(name))
				}
			}
		})
	}
}

// TestHelperSchreibtMaskierteRegeln: Der Helper nimmt die maskierten Regeln an
// und schreibt sie unverändert - ein zweites Maskieren machte sie ungültig.
func TestHelperSchreibtMaskierteRegeln(t *testing.T) {
	box := sudoersBox(t, "0")
	body := profileSudoersContent(colonProfile())
	if code, out := box.run(helperCall("profile_apply web "+helperB64(body)), ""); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := box.read("etc/sudoers.d/lcm-prof-web"); got != body {
		t.Errorf("datei = %q, erwartet %q", got, body)
	}
}
