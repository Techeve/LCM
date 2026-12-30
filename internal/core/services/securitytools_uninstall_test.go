package services

import (
	"fmt"
	"strings"
	"testing"
)

// uninstallBox ist ein Server mit fail2ban oder CrowdSec und einer
// Paketverwaltung, die das Hauptpaket entfernt oder (held) verweigert. Die
// Nebenpakete des Bouncers sind nicht installiert.
func uninstallBox(t *testing.T, mgr, tool, binary string, held bool) (*scriptBox, string) {
	box := newScriptBox(t, "runuser")
	manager := map[string]string{pkgApt: "apt-get", pkgDnf: "dnf", pkgZypper: "zypper", pkgPacman: "pacman", pkgApk: "apk"}[mgr]
	remove := "rm -f " + box.path("bin/"+binary)
	if held {
		remove = "echo 'E: paket wird gehalten' >&2; exit 100"
	}
	box.fake(manager, "for last; do :; done\n[ \"$last\" = "+tool+" ] || { echo 'E: unbekanntes paket' >&2; exit 100; }\n"+remove+"\n")
	box.fake(binary, "")
	box.fake("systemctl", "")
	box.fake("dpkg", "")
	box.write(strings.TrimPrefix(fail2banDropin, "/"), "[sshd]\n", 0o644)
	box.write("etc/crowdsec/config.yaml", "x: y\n", 0o644)
	script := strings.NewReplacer(
		restrictedSecurePath, box.path("bin"),
		"/etc/fail2ban", box.path("etc/fail2ban"),
		"/etc/crowdsec", box.path("etc/crowdsec"),
	).Replace(uninstallScript(false, mgr, tool))
	return box, script
}

// TestUninstallBrichtVorDemAufraeumenAb: Scheitert das Entfernen des
// Hauptpakets, bleibt die Konfiguration und der Lauf endet mit Fehler samt
// Meldung der Paketverwaltung. Fehlende Nebenpakete sind kein Fehler.
func TestUninstallBrichtVorDemAufraeumenAb(t *testing.T) {
	configs := map[string]struct{ binary, config string }{
		SecurityToolFail2ban: {"fail2ban-client", strings.TrimPrefix(fail2banDropin, "/")},
		SecurityToolCrowdSec: {"cscli", "etc/crowdsec/config.yaml"},
	}
	cases := []struct {
		mgr, tool string
		held      bool
	}{
		{pkgApt, SecurityToolFail2ban, true}, {pkgDnf, SecurityToolFail2ban, true}, {pkgZypper, SecurityToolFail2ban, true},
		{pkgPacman, SecurityToolFail2ban, true}, {pkgApk, SecurityToolFail2ban, true}, {pkgApt, SecurityToolCrowdSec, true},
		{pkgApt, SecurityToolFail2ban, false}, {pkgApt, SecurityToolCrowdSec, false}, {pkgApk, SecurityToolCrowdSec, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/%s/gehalten=%v", tc.mgr, tc.tool, tc.held), func(t *testing.T) {
			t.Parallel()
			want := configs[tc.tool]
			box, script := uninstallBox(t, tc.mgr, tc.tool, want.binary, tc.held)
			code, out := box.run(script, "")
			if !tc.held {
				if code != 0 || box.read(want.config) != "" {
					t.Errorf("exit %d, konfiguration %q: %s", code, box.read(want.config), out)
				}
				return
			}
			if code == 0 || box.read(want.config) == "" {
				t.Errorf("exit %d, konfiguration %q", code, box.read(want.config))
			}
			if !strings.Contains(out, "paket wird gehalten") || !strings.Contains(out, "ist noch installiert") {
				t.Errorf("grund fehlt in der ausgabe: %s", out)
			}
		})
	}
}
