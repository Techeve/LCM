package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runAccess führt ein Skript des Zugangs-Rückwegs mit umgebogenen Pfaden aus.
// existing sagt, ob es das Konto auf dem Server gibt.
func runAccess(t *testing.T, root, script string, existing bool) string {
	t.Helper()
	bin := filepath.Join(root, "bin")
	id := "exit 1"
	if existing {
		id = "echo 1000"
	}
	for name, body := range map[string]string{"id": id, "runuser": `shift 3; exec "$@"`} {
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"/var/lib/", "/etc/sudoers.d/", "/usr/local/sbin/", "/home/"} {
		script = strings.ReplaceAll(script, dir, root+dir)
	}
	script = strings.ReplaceAll(script, "mkdir -p /var/lib ", "mkdir -p "+root+"/var/lib ")
	out, err := exec.Command("/bin/sh", "-c", "PATH="+shellQuote(bin)+":$PATH\n"+script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	return string(out)
}

// Nach einem gescheiterten „Neu verbinden“ gilt wieder genau der Zugang von
// vorher, samt Rechten - und was LCM dazugelegt hatte, ist weg.
func TestZugangKommtNachFehlschlagZurueck(t *testing.T) {
	root := t.TempDir()
	sudoers, helper := root+"/etc/sudoers.d/lcm-svc", root+lcmHelperPath
	keys := root + authorizedKeysPath("lcm-svc")
	write := func(file, content string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(file)
		if err := os.WriteFile(file, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(sudoers, "alte regel\n", 0o440)
	write(keys, "ssh-ed25519 ALT\n", 0o600)

	if out := runAccess(t, root, saveAccessScript("lcm-svc"), true); !strings.Contains(out, accessExistedMarker) {
		t.Fatalf("vorhandenes Konto nicht gemeldet:\n%s", out)
	}
	write(sudoers, "neue regel\n", 0o440)
	write(helper, "neuer helper\n", 0o755)
	write(keys, "ssh-ed25519 NEU\n", 0o600)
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
func TestOhneKontoWirdNichtsGemerkt(t *testing.T) {
	root := t.TempDir()
	if out := runAccess(t, root, saveAccessScript("lcm-svc"), false); strings.Contains(out, accessExistedMarker) {
		t.Errorf("Konto gemeldet, obwohl es keines gibt:\n%s", out)
	}
	if _, err := os.Stat(root + savedAccessDir); !os.IsNotExist(err) {
		t.Error("Sicherung ohne Konto angelegt")
	}
}
