package services

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// newSSHDBox ist ein Wegwerf-Server mit sshd-Konfiguration. Das sshd darin
// meldet global "no"; was es für die Anmeldung von root nennt, legt
// sshd-root fest.
func newSSHDBox(t *testing.T, files map[string]string) *scriptBox {
	t.Helper()
	box := newScriptBox(t, "runuser")
	for _, tool := range []string{"cp", "ls", "tr"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("kein %s", tool)
		}
		if err := os.Symlink(real, box.path("bin/"+tool)); err != nil {
			t.Fatal(err)
		}
	}
	box.write("etc/ssh/sshd_config.d/.keep", "", 0o644)
	for name, content := range files {
		box.write("etc/ssh/"+name, content, 0o644)
	}
	box.write("sshd-root", "permitrootlogin no\npasswordauthentication no\n", 0o644)
	box.fake("sshd", "case \"$*\" in\n-t) exit 0 ;;\n-T) printf 'permitrootlogin no\\npasswordauthentication no\\n' ;;\n"+
		"'-T -C user=root,host='*',addr='*) cat "+box.path("sshd-root")+" ;;\n*) exit 1 ;;\nesac\n")
	box.fake("systemctl", "exit 1\n")
	box.fake("rc-service", "exit 0\n")
	return box
}

const sshdMainHead = "Include sshd_config.d/*.conf\nPort 22\n"

// TestMatchBloeckeWerdenGefunden: Gemeldet wird nur, was eine Anmeldung trotz
// globaler Sperre wieder öffnen kann.
func TestMatchBloeckeWerdenGefunden(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		root  bool
		want  []string
	}{
		{"LCMs eigene Bloecke und Kommentare", map[string]string{
			"sshd_config": sshdMainHead + "PermitRootLogin yes\n#Match User anoncvs\n#  PermitRootLogin yes\n",
			"sshd_config.d/55-lcm-2fa.conf": "AuthenticationMethods publickey,keyboard-interactive:pam\n" +
				"Match User lcm-svc\n    AuthenticationMethods publickey\nMatch all\n",
			"sshd_config.d/70-lcm-profiles.conf": "Match Group lcm-prof-ftp\n    ForceCommand internal-sftp\n\nMatch all\n",
		}, true, nil},
		{"Match fuer root", map[string]string{
			"sshd_config": sshdMainHead + "Match User root\n    PermitRootLogin yes\n",
		}, true, []string{"sshd_config:4: PermitRootLogin yes"}},
		{"Match nach Adresse im Drop-in", map[string]string{
			"sshd_config":           sshdMainHead,
			"sshd_config.d/99.conf": "Match Address 10.0.0.0/8\n  PermitRootLogin=\"prohibit-password\"\n",
		}, true, []string{"99.conf:2: PermitRootLogin=prohibit-password"}},
		{"Match in eingebundener Datei endet mit ihr", map[string]string{
			"sshd_config":           sshdMainHead + "PermitRootLogin yes\n",
			"sshd_config.d/10.conf": "Match Address 10.0.0.1\n  X11Forwarding no\n",
		}, true, nil},
		{"Include innerhalb eines Match", map[string]string{
			"sshd_config": "Port 22\nMatch Address 10.0.0.1\n  Include extra.conf\n",
			"extra.conf":  "PermitRootLogin yes\n",
		}, true, []string{"extra.conf:1: PermitRootLogin yes"}},
		{"Match fuer andere Konten", map[string]string{
			"sshd_config": "Match User backup,deploy\n  PermitRootLogin yes\n",
		}, true, nil},
		{"Liste mit root", map[string]string{
			"sshd_config": "Match User backup,root\n  PermitRootLogin yes\n",
		}, true, []string{"sshd_config:2: PermitRootLogin yes"}},
		{"Sperre im Match", map[string]string{
			"sshd_config": "Match Address 10.0.0.1\n  PermitRootLogin no\n",
		}, true, nil},
		{"Passwort fuer ein anderes Konto", map[string]string{
			"sshd_config": "Match User backup\n  PasswordAuthentication yes\n",
		}, false, []string{"sshd_config:2: PasswordAuthentication yes"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			box := newSSHDBox(t, tc.files)
			call := "lcm_sshd_match_lines passwordauthentication 0"
			if tc.root {
				call = "lcm_sshd_match_lines permitrootlogin 1"
			}
			code, out := box.run(sshdProbeFunctions+"\n"+call, "")
			_, places := sshdOpenings(out)
			if code != 0 || len(places) != len(tc.want) {
				t.Fatalf("exit %d, fundstellen %q, erwartet %q", code, places, tc.want)
			}
			for i, want := range tc.want {
				if !strings.HasSuffix(places[i], want) {
					t.Errorf("fundstelle %q, erwartet %q", places[i], want)
				}
			}
		})
	}
}

// TestHelperMeldetOffeneStellen: Im eingeschränkten Modus misst nur der Helper.
func TestHelperMeldetOffeneStellen(t *testing.T) {
	box := newSSHDBox(t, map[string]string{
		"sshd_config": sshdMainHead + "Match Address 10.0.0.1\n  PermitRootLogin yes\n  PasswordAuthentication yes\n",
	})
	code, out := box.run(helperCall("ssh_options - no"), "")
	if _, places := sshdOpenings(out); code != 0 || len(places) != 1 || !strings.Contains(out, "LCMROOT=no") {
		t.Errorf("ssh-options: exit %d, ausgabe %q", code, out)
	}
	code, out = box.run(helperCall("ssh_harden on"), "")
	if code == 0 || !strings.Contains(out, "sshd_config:7: PasswordAuthentication yes") {
		t.Errorf("ssh-harden: exit %d, ausgabe %q", code, out)
	}
	if box.read("etc/ssh/sshd_config.d/00-lcm-hardening.conf") == "" {
		t.Error("die Härtung wurde abgeräumt, obwohl sie global wirkt")
	}
}

// TestPruefungenSehenMatchBloecke: Zustandsabfrage und Deep Scan dürfen eine
// Sperre nicht als wirksam führen, die ein Match-Block aufhebt.
func TestPruefungenSehenMatchBloecke(t *testing.T) {
	open := "Match Address 10.0.0.1\n  PermitRootLogin yes\n  PasswordAuthentication yes\n"
	for _, tc := range []struct {
		name, config, hardened string
		rootWarning            bool
	}{
		{"dicht", sshdMainHead, "yes", false},
		{"offen", sshdMainHead + open, "no", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box := newSSHDBox(t, map[string]string{"sshd_config": tc.config,
				"sshd_config.d/60-lcm-hardening.conf": "PasswordAuthentication no\n"})
			if _, out := box.run(sshHardenedProbe, ""); strings.TrimSpace(out) != tc.hardened {
				t.Errorf("gehärtet: %q, erwartet %q", out, tc.hardened)
			}
			_, out := box.run(curatedChecksScript(), "")
			if strings.Contains(out, "Root-Login per SSH erlaubt") != tc.rootWarning ||
				strings.Contains(out, "Passwort-Login erlaubt") != tc.rootWarning {
				t.Errorf("deep scan: %q", out)
			}
		})
	}
}
