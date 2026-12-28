package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Das Paketskript läuft als root in Verzeichnissen, die dem Dienst gehören.
// Hier läuft es wirklich, mit den Pfaden unter einem Testverzeichnis und
// Attrappen für alles, was root bräuchte.
var postinstallStubs = map[string]string{
	"getent":   `[ "$1" = group ] && exit 0; grep "^$2:" "$T/passwd"`,
	"addgroup": `exit 0`,
	"adduser": `while [ $# -gt 1 ]; do [ "$1" = --home ] && home=$2; shift; done
mkdir -p "$home"
echo "$1:x:999:999::$home:/bin/sh" >>"$T/passwd"`,
	"chown":     `echo "chown $*" >>"$T/calls"`,
	"runuser":   `echo "runuser $2 $4" >>"$T/calls"; shift 3; exec "$@"`,
	"systemctl": `exit 0`,
	"sshd":      `exit 0`,
	"ssh-keygen": `while [ $# -gt 0 ]; do [ "$1" = -f ] && key=$2; shift; done
printf 'PRIVAT\nSCHLUESSEL\n' >"$key"; echo "ssh-ed25519 AAAA lcm-self" >"$key.pub"`,
}

type postinstallBox struct {
	t    *testing.T
	root string
}

func newPostinstallBox(t *testing.T) postinstallBox {
	t.Helper()
	b := postinstallBox{t: t, root: t.TempDir()}
	for _, dir := range []string{"bin", "etc/sudoers.d", "etc/lcm", "var/lib/lcm", "run/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(b.root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range postinstallStubs {
		writeScript(t, b.path("bin/"+name), body)
	}
	b.write("passwd", "lcm:x:998:998::/var/lib/lcm:/usr/sbin/nologin\n")
	raw, err := os.ReadFile("../../../packaging/scripts/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for _, path := range []string{"/var/lib/lcm", "/etc/", "/home/", "/run/systemd/system", "/var/log/"} {
		script = strings.ReplaceAll(script, path, b.root+path)
	}
	b.write("postinstall.sh", script)
	return b
}

func (b postinstallBox) path(rel string) string { return filepath.Join(b.root, rel) }

func (b postinstallBox) write(rel, content string) {
	b.t.Helper()
	if err := os.WriteFile(b.path(rel), []byte(content), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b postinstallBox) read(rel string) string {
	raw, _ := os.ReadFile(b.path(rel))
	return string(raw)
}

func (b postinstallBox) exists(rel string) bool {
	_, err := os.Lstat(b.path(rel))
	return err == nil
}

// configure ruft das Skript wie dpkg auf; old ist leer bei der Erstinstallation.
func (b postinstallBox) configure(old string, env ...string) {
	b.t.Helper()
	cmd := exec.Command("sh", b.path("postinstall.sh"), "configure", old)
	cmd.Env = append([]string{"T=" + b.root, "PATH=" + b.path("bin") + ":/usr/bin:/bin", "LANG=C"}, env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		b.t.Fatalf("postinstall: %v\n%s", err, out)
	}
}

// TestPostinstallSelbstverwaltungNurBeiErstinstallation: Wer das Konto oder
// seine sudo-Regel entfernt oder abgewählt hat, bekommt sie nicht durch ein
// Update zurück.
func TestPostinstallSelbstverwaltungNurBeiErstinstallation(t *testing.T) {
	cases := []struct {
		name, old string
		env       []string
		want      bool
	}{
		{name: "Erstinstallation", want: true},
		{name: "Erstinstallation abgewählt", env: []string{"LCM_NO_SELF_MANAGE=1"}},
		{name: "Update", old: "2.5.2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newPostinstallBox(t)
			b.configure(tc.old, tc.env...)
			for _, rel := range []string{"etc/sudoers.d/lcm-svc", "var/lib/lcm/self-onboard.json"} {
				if b.exists(rel) != tc.want {
					t.Errorf("%s vorhanden = %v, erwartet %v", rel, b.exists(rel), tc.want)
				}
			}
		})
	}
}

// TestPostinstallFolgtKeinenLinks: /etc/lcm darf die Gruppe des Dienstes
// beschreiben, das Datenverzeichnis gehört ihm. Ein dort angelegter Link lenkt
// root weder beim Schreiben noch beim Ändern der Rechte um.
func TestPostinstallFolgtKeinenLinks(t *testing.T) {
	cases := []struct{ name, link string }{
		{"Konfiguration", "etc/lcm/config.json"},
		{"Übergabedatei", "var/lib/lcm/self-onboard.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newPostinstallBox(t)
			b.write("opfer", "unversehrt")
			if err := os.Symlink(b.path("opfer"), b.path(tc.link)); err != nil {
				t.Fatal(err)
			}
			b.configure("")
			info, err := os.Stat(b.path("opfer"))
			if err != nil || b.read("opfer") != "unversehrt" || info.Mode().Perm() != 0o644 {
				t.Errorf("Ziel des Links: %q, %v", b.read("opfer"), info.Mode())
			}
		})
	}
	t.Run("Link ohne Ziel", func(t *testing.T) {
		b := newPostinstallBox(t)
		if err := os.Symlink(b.path("neu"), b.path("etc/lcm/config.json")); err != nil {
			t.Fatal(err)
		}
		b.configure("2.5.2")
		if b.exists("neu") {
			t.Error("root hat die Datei hinter dem Link angelegt")
		}
	})
}

// TestPostinstallArbeitetAlsDienstbenutzer: Was in Verzeichnissen geschieht,
// die einem Konto gehören, läuft unter diesem Konto - und nach der Arbeit in
// /etc/lcm darf die Gruppe dort wieder schreiben.
func TestPostinstallArbeitetAlsDienstbenutzer(t *testing.T) {
	b := newPostinstallBox(t)
	b.write("var/lib/lcm/app.db", "")
	b.configure("")
	calls := b.read("calls")
	for _, want := range []string{"runuser lcm chmod", "runuser lcm sh", "runuser lcm-svc sh"} {
		if !strings.Contains(calls, want) {
			t.Errorf("fehlt: %q\n%s", want, calls)
		}
	}
	if info, err := os.Stat(b.path("etc/lcm")); err != nil || info.Mode().Perm() != 0o770 {
		t.Errorf("/etc/lcm: %v, %v", info.Mode(), err)
	}
	if got := b.read("var/lib/lcm/self-onboard.json"); !strings.Contains(got, `"service_user":"lcm-svc"`) || !strings.Contains(got, `PRIVAT\nSCHLUESSEL\n`) {
		t.Errorf("Übergabedatei: %q", got)
	}
	info, err := os.Stat(b.path("var/lib/lcm/self-onboard.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("Übergabedatei: %v, %v", info, err)
	}
}

// TestPostinstallRepariertCrowdSecQuelle: Für Ubuntu 26.04 und Debian 13 führt der
// Hersteller keine Pakete. Eine früher eingetragene Quelle lässt dort jedes
// `apt-get update` scheitern, das Update stellt sie auf das allgemeine Repo um.
func TestPostinstallRepariertCrowdSecQuelle(t *testing.T) {
	const list = "etc/apt/sources.list.d/crowdsec_crowdsec.list"
	const signed = "[signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/"
	b := newPostinstallBox(t)
	if err := os.MkdirAll(filepath.Dir(b.path(list)), 0o755); err != nil {
		t.Fatal(err)
	}
	b.write(list, "# this file was generated by packagecloud.io\ndeb "+signed+"ubuntu/ resolute main\ndeb-src "+signed+"ubuntu/ resolute main\n")
	want := "# this file was generated by packagecloud.io\ndeb " + signed + "any/ any main\n"
	for range 2 {
		b.configure("2.5.2")
		if got := b.read(list); got != want {
			t.Fatalf("Quelle = %q, erwartet %q", got, want)
		}
	}
}
