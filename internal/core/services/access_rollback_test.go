package services

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/infrastructure/sshx"
)

// runAccess führt ein Skript des Zugangs-Rückwegs mit umgebogenen Pfaden aus.
// existing sagt, ob es das Konto auf dem Server gibt.
func runAccess(t *testing.T, root, script string, existing bool) string {
	t.Helper()
	out, err := tryAccess(t, root, script, existing)
	if err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	return out
}

// tryAccess ist runAccess für Läufe, die scheitern dürfen. usermod -L sperrt in
// der nachgebauten shadow-Datei.
func tryAccess(t *testing.T, root, script string, existing bool) (string, error) {
	t.Helper()
	bin := filepath.Join(root, "bin")
	id := "exit 1"
	if existing {
		id = "echo 1000"
	}
	usermod := `f=` + shellQuote(root+"/etc/shadow") + `
[ "$1" = -L ] && awk -F: -v OFS=: -v u="$2" '$1==u{$2="!" $2} {print}' "$f" > "$f.neu" && mv "$f.neu" "$f"`
	for name, body := range map[string]string{"id": id, "runuser": `shift 3; exec "$@"`, "usermod": usermod} {
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"/var/lib/", "/etc/sudoers.d/", "/etc/shadow", "/usr/local/sbin/", "/home/"} {
		script = strings.ReplaceAll(script, dir, root+dir)
	}
	script = strings.ReplaceAll(script, "mkdir -p /var/lib ", "mkdir -p "+root+"/var/lib ")
	out, err := exec.Command("/bin/sh", "-c", "PATH="+shellQuote(bin)+":$PATH\n"+script).CombinedOutput()
	return string(out), err
}

// writeServerFile legt eine Datei des nachgebauten Servers an oder ersetzt sie.
func writeServerFile(t *testing.T, file, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(file)
	if err := os.WriteFile(file, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func readServerFile(t *testing.T, file string) string {
	t.Helper()
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// newAccessServer ist ein Server mit Konto, sudo-Regel, Schlüssel und dem
// genannten Passwortfeld.
func newAccessServer(t *testing.T, passwordField string) string {
	t.Helper()
	root := t.TempDir()
	writeServerFile(t, root+"/etc/shadow", "root:$6$r$oot:20000:0::::\nlcm-svc:"+passwordField+":20000:0:99999:7:::\n", 0o600)
	writeServerFile(t, root+"/etc/sudoers.d/lcm-svc", "alte regel\n", 0o440)
	writeServerFile(t, root+authorizedKeysPath("lcm-svc"), "ssh-ed25519 ALT\n", 0o600)
	return root
}

func passwordFieldOf(t *testing.T, root string) string {
	t.Helper()
	for _, line := range strings.Split(readServerFile(t, root+"/etc/shadow"), "\n") {
		if fields := strings.Split(line, ":"); fields[0] == "lcm-svc" {
			return fields[1]
		}
	}
	t.Fatal("konto fehlt in shadow")
	return ""
}

// Nach einem gescheiterten „Neu verbinden“ gilt wieder genau der Zugang von
// vorher, samt Rechten - und was LCM dazugelegt hatte, ist weg.
func TestZugangKommtNachFehlschlagZurueck(t *testing.T) {
	root := newAccessServer(t, "*")
	sudoers, helper := root+"/etc/sudoers.d/lcm-svc", root+lcmHelperPath
	keys := root + authorizedKeysPath("lcm-svc")

	if out := runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true); !strings.Contains(out, accessExistedMarker) {
		t.Fatalf("vorhandenes Konto nicht gemeldet:\n%s", out)
	}
	writeServerFile(t, sudoers, "neue regel\n", 0o440)
	writeServerFile(t, helper, "neuer helper\n", 0o755)
	writeServerFile(t, keys, "ssh-ed25519 NEU\n", 0o600)
	runAccess(t, root, restoreAccessScript("lcm-svc"), true)

	for file, want := range map[string]string{sudoers: "alte regel\n", keys: "ssh-ed25519 ALT\n"} {
		if got, err := os.ReadFile(file); err != nil || string(got) != want {
			t.Errorf("%s: %q (%v), erwartet %q", file, got, err, want)
		}
	}
	if info, err := os.Stat(sudoers); err != nil || info.Mode().Perm() != 0o440 {
		t.Errorf("Rechte der sudo-Regel: %v (%v)", info, err)
	}
	for _, gone := range []string{helper, root + savedAccessDir} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s ist noch da", gone)
		}
	}
}

// Ohne Konto gibt es nichts zu merken; die Rücknahme löscht dann wie bisher.
// Eine alte Sicherung gehört zu einem Konto, das es nicht mehr gibt.
func TestOhneKontoWirdNichtsGemerkt(t *testing.T) {
	root := t.TempDir()
	writeServerFile(t, root+unfinishedAccessMark, "", 0o600)
	if out := runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), false); strings.Contains(out, accessExistedMarker) {
		t.Errorf("Konto gemeldet, obwohl es keines gibt:\n%s", out)
	}
	if _, err := os.Stat(root + savedAccessDir); !os.IsNotExist(err) {
		t.Error("Sicherung ohne Konto angelegt")
	}
}

// Die Einrichtung entsperrt das Konto und behält einen gesetzten Hash. Eine
// vorher gesetzte Sperre kommt mit dem Rückweg wieder.
func TestPasswortsperreKommtZurueck(t *testing.T) {
	// Der Testname steht im Pfad, den die Shell liest: ohne Sonderzeichen.
	for name, fields := range map[string]struct{ before, unlocked, after string }{
		"ohne passwort":   {"!", "*", "!*"},
		"rhel":            {"!!", "*", "!*"},
		"mit hash":        {"!$6$salz$hash", "$6$salz$hash", "!$6$salz$hash"},
		"nicht entsperrt": {"!$6$salz$hash", "!$6$salz$hash", "!$6$salz$hash"},
	} {
		t.Run(name, func(t *testing.T) {
			root := newAccessServer(t, fields.before)
			runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true)
			writeServerFile(t, root+"/etc/shadow", "lcm-svc:"+fields.unlocked+":20000:0:99999:7:::\n", 0o600)
			runAccess(t, root, restoreAccessScript("lcm-svc"), true)
			if got := passwordFieldOf(t, root); got != fields.after {
				t.Errorf("passwortfeld %q, erwartet %q", got, fields.after)
			}
		})
	}
}

// Ohne Sperre bleibt das Passwortfeld, wie es ist - auch wenn jemand inzwischen
// ein Passwort gesetzt hat.
func TestOhneSperreBleibtDasPasswortfeld(t *testing.T) {
	for name, field := range map[string]string{"leer": "", "stern": "*", "hash": "$6$salz$hash"} {
		t.Run(name, func(t *testing.T) {
			root := newAccessServer(t, field)
			runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true)
			writeServerFile(t, root+"/etc/shadow", "lcm-svc:$6$neu$hash:20000:0:99999:7:::\n", 0o600)
			runAccess(t, root, restoreAccessScript("lcm-svc"), true)

			if got := passwordFieldOf(t, root); got != "$6$neu$hash" {
				t.Errorf("passwortfeld geändert: %q", got)
			}
		})
	}
}

// Scheitert ein Schritt des Rückwegs, laufen die übrigen trotzdem, die
// Sicherung bleibt und das Skript sagt, was nicht ging.
func TestGescheiterterSchrittBehaeltDieSicherung(t *testing.T) {
	cases := map[string]struct {
		sabotage func(t *testing.T, root, script string) string
		named    string
	}{
		"sudo-regel": {func(t *testing.T, root, script string) string {
			writeServerFile(t, root+"/etc/sudoers.d/lcm-svc.tmp/belegt", "", 0o600)
			return script
		}, "/etc/sudoers.d/lcm-svc"},
		"passwortsperre": {func(_ *testing.T, _, script string) string {
			return strings.NewReplacer("usermod -L", "false", "passwd -l", "false").Replace(script)
		}, "Passwortsperre"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root := newAccessServer(t, "!")
			keys := root + authorizedKeysPath("lcm-svc")
			runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true)
			writeServerFile(t, keys, "ssh-ed25519 NEU\n", 0o600)
			// Die Einrichtung hat das Konto entsperrt.
			writeServerFile(t, root+"/etc/shadow", "lcm-svc:*:20000:0:99999:7:::\n", 0o600)

			out, err := tryAccess(t, root, tc.sabotage(t, root, restoreAccessScript("lcm-svc")), true)
			if err == nil {
				t.Fatalf("fehler verschluckt:\n%s", out)
			}
			if !strings.Contains(out, "nicht zurückgestellt") || !strings.Contains(out, tc.named) {
				t.Errorf("es fehlt, was nicht ging:\n%s", out)
			}
			if got := readServerFile(t, keys); got != "ssh-ed25519 ALT\n" {
				t.Errorf("schlüssel nicht zurückgestellt: %q", got)
			}
			if got := readServerFile(t, root+savedAccessDir+"/authorized_keys"); got != "ssh-ed25519 ALT\n" {
				t.Errorf("sicherung = %q", got)
			}
		})
	}
}

// Solange weder der neue Zugang gespeichert noch der alte zurückgestellt ist,
// überschreibt ein weiterer Lauf die Sicherung nicht mit dem halben Stand.
func TestNaechsterLaufUeberschreibtDieSicherungNicht(t *testing.T) {
	root := newAccessServer(t, "!")
	keys := root + authorizedKeysPath("lcm-svc")
	runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true)
	writeServerFile(t, keys, "ssh-ed25519 HALB\n", 0o600)
	writeServerFile(t, root+"/etc/shadow", "lcm-svc:*:20000:0:99999:7:::\n", 0o600)

	if out := runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true); !strings.Contains(out, accessExistedMarker) {
		t.Fatalf("vorhandenes Konto nicht gemeldet:\n%s", out)
	}
	runAccess(t, root, restoreAccessScript("lcm-svc"), true)
	if got := readServerFile(t, keys); got != "ssh-ed25519 ALT\n" {
		t.Errorf("schlüssel = %q", got)
	}
	if got := passwordFieldOf(t, root); got != "!*" {
		t.Errorf("passwortfeld = %q", got)
	}
}

// Blieb die Sicherung nach einem gelungenen Lauf liegen, kennt LCM einen neueren
// Schlüssel. Ein späterer Fehlschlag darf den alten nicht zurückholen.
func TestUeberholteSicherungWirdErsetzt(t *testing.T) {
	root := newAccessServer(t, "*")
	keys := root + authorizedKeysPath("lcm-svc")
	runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true)
	writeServerFile(t, keys, "ssh-ed25519 GILT\n", 0o600)

	runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 GILT"), true)
	writeServerFile(t, keys, "ssh-ed25519 HALB\n", 0o600)
	runAccess(t, root, restoreAccessScript("lcm-svc"), true)
	if got := readServerFile(t, keys); got != "ssh-ed25519 GILT\n" {
		t.Errorf("schlüssel = %q", got)
	}
}

// Eine abgebrochene Sicherung ist unvollständig und wird neu angelegt.
func TestAngefangeneSicherungWirdErsetzt(t *testing.T) {
	root := newAccessServer(t, "*")
	writeServerFile(t, root+savedAccessDir+"/authorized_keys", "", 0o600)
	runAccess(t, root, saveAccessScript("lcm-svc", "ssh-ed25519 ALT"), true)
	if got := readServerFile(t, root+savedAccessDir+"/authorized_keys"); got != "ssh-ed25519 ALT\n" {
		t.Errorf("sicherung = %q", got)
	}
}

// failingConn ist eine Root-Verbindung, auf der jedes Skript mit failing scheitert.
func failingConn(t *testing.T, failing string, response sshx.FakeResponse) (sshx.Conn, *rootEscalation) {
	t.Helper()
	dialer := sshx.NewFakeDialer()
	dialer.Responses[failing] = response
	conn, err := dialer.DialPassword("web01", 22, "root", "x", "")
	if err != nil {
		t.Fatal(err)
	}
	return conn, detectRootEscalation(conn, "root", "x", &strings.Builder{})
}

// Lässt sich der bisherige Zugang nicht wiederherstellen, erfährt der Anwender
// das - nach dem eigentlichen Grund und mit dem Ordner auf dem Server.
func TestGescheiterterRueckwegStehtImFehler(t *testing.T) {
	conn, esc := failingConn(t, "lcm-zugang-vorher", sshx.FakeResponse{Output: "LCM: nicht zurückgestellt: /usr/local/sbin/lcm-helper\n", ExitCode: 1})
	cause := errors.New("zertifikats-login fehlgeschlagen")

	err := cleanupProvisioning(conn, esc, "lcm-svc", true, cause, &strings.Builder{})
	if !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), cause.Error()) {
		t.Fatalf("der eigentliche Grund steht nicht vorn: %v", err)
	}
	for _, want := range []string{savedAccessDir, "/usr/local/sbin/lcm-helper"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("es fehlt %q: %v", want, err)
		}
	}
	// Ein neu angelegtes Konto hat keinen bisherigen Zugang.
	if err := cleanupProvisioning(conn, esc, "lcm-svc", false, cause, &strings.Builder{}); err != cause {
		t.Errorf("unerwarteter Zusatz: %v", err)
	}
}

// Bleibt die Sicherung nach einem Erfolg liegen, steht das im Protokoll.
func TestNichtGeloeschteSicherungStehtImProtokoll(t *testing.T) {
	conn, esc := failingConn(t, "rm -rf "+savedAccessDir, sshx.FakeResponse{ExitCode: 1})
	var log strings.Builder
	discardSavedAccess(conn, esc, &log)
	if !strings.Contains(log.String(), "HINWEIS") || !strings.Contains(log.String(), savedAccessDir) {
		t.Errorf("protokoll = %q", log.String())
	}
}
