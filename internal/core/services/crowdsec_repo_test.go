package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runInRoot führt einen Rumpf mit sh aus; seine festen Pfade unter /etc, /usr
// und /var liegen dabei in root, stubs ersetzt die Programme des Zielsystems.
// set -u gilt wie im Helper: Dort bricht jede ungesetzte Variable ab.
func runInRoot(t *testing.T, root, stubs, body string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", stubs+"\nset -u\n"+inRoot(root, body)).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

func inRoot(root, body string) string {
	return strings.NewReplacer("/etc/", root+"/etc/", "/usr/", root+"/usr/", "/var/", root+"/var/").Replace(body)
}

// TestCrowdSecRepoRueckfall: Führt der Hersteller die Distributionsfassung
// nicht, trägt LCM sein allgemeines Repo ein. Ein Netzfehler bei der Prüfung
// ändert nichts, und eine Quelle, die auch dann fehlt, bleibt nicht liegen.
func TestCrowdSecRepoRueckfall(t *testing.T) {
	const script = `echo "deb [signed-by=/k.gpg] https://packagecloud.io/crowdsec/crowdsec/${os:-ubuntu}/ ${dist:-resolute} main" > "$LISTE"`
	cases := []struct {
		name, codes, want, message string
	}{
		{"suite da", `*) echo 200`, "/ubuntu/ resolute", "Herstellerrepo eingerichtet"},
		{"suite fehlt", `*/ubuntu/dists/resolute/*) echo 404 ;; *) echo 200`, "/any/ any", "nimmt sein allgemeines Repo"},
		{"netzfehler", `*) echo 000`, "/ubuntu/ resolute", "Herstellerrepo eingerichtet"},
		{"nichts da", `*) echo 404`, "", "LCM-WARNUNG"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			list := filepath.Join(root, crowdsecAptList)
			if err := os.MkdirAll(filepath.Dir(list), 0o755); err != nil {
				t.Fatal(err)
			}
			// Das Image der CI hat kein bash, die Zielsysteme mit apt und rpm schon.
			bin := filepath.Join(root, "bin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, "bash"), []byte("#!/bin/sh\nexec sh \"$@\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			stubs := "PATH=" + shellQuote(bin) + ":$PATH; LISTE=" + shellQuote(list) + "; export LISTE; CS_REPO_SCRIPT=script.deb.sh\n" +
				`curl() { for u; do :; done; case "$u" in *script.deb.sh) cat <<'S'` + "\n" + script + "\nS\n;; " + tc.codes + " ;; esac; }"
			out := runInRoot(t, root, stubs, crowdsecRepoBody)
			got, _ := os.ReadFile(list)
			if !strings.Contains(string(got), tc.want) || (tc.want == "") != (len(got) == 0) {
				t.Errorf("Quelle = %q, erwartet %q", got, tc.want)
			}
			if !strings.Contains(out, tc.message) {
				t.Errorf("Ausgabe ohne %q:\n%s", tc.message, out)
			}
		})
	}
}

// TestCrowdSecAuffrischen: Nach dem Wechsel der Paketquelle zeigen die Verweise
// auf die Regeln ins Leere. LCM spielt sie neu ein; intakte bleiben unberührt.
func TestCrowdSecAuffrischen(t *testing.T) {
	root := t.TempDir()
	link := func(dir, name, target string) string {
		t.Helper()
		path := filepath.Join(root, "etc/crowdsec", dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rule := filepath.Join(root, "regel.yaml")
	if err := os.WriteFile(rule, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	intact := link("scenarios", "ok.yaml", rule)
	lost := link("collections", "sshd.yaml", root+"/alt/hub/collections/crowdsecurity/sshd.yaml")
	link("parsers/s01-parse", "sshd-logs.yaml", root+"/alt/hub/parsers/s01-parse/crowdsecurity/sshd-logs.yaml")

	calls := filepath.Join(root, "aufrufe")
	stubs := `cscli() { echo "cscli $*" >> ` + shellQuote(calls) + `; }
systemctl() { echo "systemctl $*" >> ` + shellQuote(calls) + `; }`
	runInRoot(t, root, stubs, crowdsecRefreshBody)

	got, _ := os.ReadFile(calls)
	want := "cscli hub update\ncscli collections install crowdsecurity/sshd\ncscli parsers install crowdsecurity/sshd-logs\nsystemctl restart crowdsec\n"
	if string(got) != want {
		t.Errorf("Aufrufe:\n%serwartet:\n%s", got, want)
	}
	if _, err := os.Lstat(lost); err == nil {
		t.Error("toter Verweis liegt noch da")
	}
	if _, err := os.Lstat(intact); err != nil {
		t.Error("intakter Verweis ist weg")
	}

	_ = os.Remove(calls)
	runInRoot(t, root, stubs, crowdsecRefreshBody)
	if got, _ = os.ReadFile(calls); string(got) != "systemctl restart crowdsec\n" {
		t.Errorf("zweiter Lauf fasst die Regeln an:\n%s", got)
	}
}

// TestCrowdSecTeilweiseEingerichtet: Fehlt am Ende ein Teil, endet der Lauf mit
// Fehler und nennt ihn. Ohne Fehlschlag bleibt das Urteil still.
func TestCrowdSecTeilweiseEingerichtet(t *testing.T) {
	if out := runInRoot(t, t.TempDir(), "", crowdsecVerdict); out != "" {
		t.Errorf("Urteil ohne Fehlschlag: %q", out)
	}
	out, err := exec.Command("sh", "-c", "set -eu\nCSB=bouncer\nfalse || "+crowdsecBouncerFailed+"\n"+crowdsecVerdict).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "LCM-FEHLER") {
		t.Errorf("fehlender Bouncer: %v\n%s", err, out)
	}
}
