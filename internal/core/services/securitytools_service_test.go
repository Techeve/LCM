package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
)

// runService führt einen Rumpf für crowdsec aus. PATH enthält nur die stubs
// (Name -> Skript), feste Pfade liegen in root.
func runService(t *testing.T, root string, stubs map[string]string, body string) (string, int) {
	t.Helper()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, script := range stubs {
		content := "#!/bin/sh\necho \"RUF " + name + " $*\"\n" + script + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"cut", "grep", "sed", "tail", "tr"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skip("kein " + tool)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	body = strings.ReplaceAll(inRoot(root, body), "/run/", root+"/run/")
	cmd := exec.Command("/bin/sh", "-c", "PATH="+shellQuote(bin)+"\nset -u\nUNIT=crowdsec\n"+body)
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

func bootedSystemd(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestDienstKommandoJeDienstverwalter: Fehler bleiben sichtbar, unter systemd
// gibt es keinen Rückfall auf „service“, und der Exit-Status sagt, ob der
// Befehl angenommen wurde.
func TestDienstKommandoJeDienstverwalter(t *testing.T) {
	const ok, fails = "exit 0", "echo 'Job for crowdsec.service failed' >&2; exit 1"
	listed := `[ "$1" = show ] && echo "  crowdsec |  default" && exit 0; exit 1`
	unlisted := `[ "$1" = show ] && echo "  crowdsec-firewall-bouncer |  default" && exit 0; exit 1`
	cases := []struct {
		name    string
		systemd bool
		stubs   map[string]string
		action  string
		ok      bool
		want    string // muss in der Ausgabe stehen
	}{
		{"systemd fehler ohne rückfall", true, map[string]string{"systemctl": fails, "service": ok},
			SecurityToolActionStart, false, "Job for crowdsec.service failed"},
		{"systemd start", true, map[string]string{"systemctl": ok},
			SecurityToolActionStart, true, "RUF systemctl start crowdsec"},
		{"openrc start", false, map[string]string{"rc-service": ok},
			SecurityToolActionStart, true, "RUF rc-service crowdsec start"},
		{"sysv restart", false, map[string]string{"service": ok},
			SecurityToolActionRestart, true, "RUF service crowdsec restart"},
		{"openrc autostart", false, map[string]string{"rc-service": ok, "rc-update": ok},
			SecurityToolActionEnable, true, "RUF rc-update add crowdsec default"},
		{"sysv autostart", false, map[string]string{"update-rc.d": ok},
			SecurityToolActionEnable, true, "RUF update-rc.d crowdsec enable"},
		{"ohne dienstverwalter", false, nil,
			SecurityToolActionEnable, false, "not found"},
		{"openrc war nicht im autostart", false, map[string]string{"rc-service": ok, "rc-update": unlisted},
			SecurityToolActionDisable, true, "LCM: crowdsec disable"},
		{"openrc bleibt im autostart", false, map[string]string{"rc-service": ok, "rc-update": listed},
			SecurityToolActionDisable, false, "RUF rc-update del crowdsec default"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.systemd {
				bootedSystemd(t, root)
			}
			out, code := runService(t, root, tc.stubs, securityServiceBody(tc.action))
			if (code == 0) != tc.ok || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, erwartet ok=%v mit %q:\n%s", code, tc.ok, tc.want, out)
			}
			if tc.systemd && strings.Contains(out, "RUF service") {
				t.Errorf("Rückfall auf service:\n%s", out)
			}
		})
	}
}

// CrowdSec protokolliert in eine eigene Datei, systemd kennt nur das Ende -
// die Ursache braucht beides.
func TestDienstProtokollNenntJournalUndDatei(t *testing.T) {
	root := t.TempDir()
	bootedSystemd(t, root)
	logFile := filepath.Join(root, "var/log/crowdsec.log")
	if err := os.MkdirAll(filepath.Dir(logFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logFile, []byte("level=fatal msg=\"connection refused\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, code := runService(t, root, map[string]string{"journalctl": "exit 0"}, securityServiceBody(securityServiceLog))
	for _, want := range []string{"RUF journalctl -u crowdsec", "connection refused"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("exit %d, %q fehlt:\n%s", code, want, out)
		}
	}
}

// fail2ban schreibt bei Fehlern seine ganze Konfiguration in eine Zeile, die
// Meldungen dahinter gingen sonst unter.
func TestDienstProtokollKuerztLangeZeilen(t *testing.T) {
	root := t.TempDir()
	logFile := filepath.Join(root, "var/log/crowdsec.log")
	if err := os.MkdirAll(filepath.Dir(logFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logFile, []byte("ERROR "+strings.Repeat("x", 5000)+"\nERROR Ursache\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, code := runService(t, root, nil, securityServiceBody(securityServiceLog))
	if code != 0 || len(out) > 400 || !strings.Contains(out, "ERROR Ursache") {
		t.Errorf("exit %d, %d Zeichen:\n%s", code, len(out), out)
	}
}

// Das Journal als Quelle gibt es nur unter systemd: Auf Alpine startete fail2ban
// damit nicht.
func TestFail2banQuelleJeDienstverwalter(t *testing.T) {
	for _, systemd := range []bool{true, false} {
		root := t.TempDir()
		if systemd {
			bootedSystemd(t, root)
		}
		stubs := map[string]string{}
		for _, name := range []string{"systemctl", "service", "rc-service", "fail2ban-client"} {
			stubs[name] = "exit 0"
		}
		install, err := exec.LookPath("install")
		if err != nil {
			t.Skip("kein install")
		}
		stubs["install"] = "exec " + install + ` "$@"`

		out, _ := runService(t, root, stubs, "IGNORE=127.0.0.1/8\n"+fail2banConfigBody)
		config, err := os.ReadFile(filepath.Join(root, fail2banDropin))
		if err != nil {
			t.Fatalf("%v:\n%s", err, out)
		}
		if got := strings.Contains(string(config), "backend = systemd"); got != systemd {
			t.Errorf("systemd %v:\n%s", systemd, config)
		}
		if !strings.Contains(string(config), "ignoreip = 127.0.0.1/8\n") {
			t.Errorf("Allowlist fehlt:\n%s", config)
		}
	}
}

// Ob eine Adresse frei ist, sagt die Sperrliste danach, nicht der Exit-Code des
// Entsperrens.
func TestEntsperrenPrueftDasErgebnis(t *testing.T) {
	// $BANNED ist die Datei mit der Sperrliste des Jails sshd.
	fail2ban := func(unban string) string {
		return `case "$1 $2" in
"status ") echo "- Jail list:	sshd, nginx" ;;
"status sshd") echo "   - Banned IP list:	$(while read -r l; do echo "$l"; done < "$BANNED")" ;;
"status nginx") echo "   - Banned IP list:	" ;;
"set sshd") ` + unban + ` ;;
esac`
	}
	cases := []struct {
		name, tool, banned string
		stub               string
		ok                 bool
		want               string
	}{
		{"fail2ban entsperrt", "fail2ban", "10.0.0.9 192.0.2.7", fail2ban(`echo "10.0.0.9" > "$BANNED"`), true, "sshd -> 192.0.2.7 entsperrt"},
		{"fail2ban lässt sie gesperrt", "fail2ban", "192.0.2.7", fail2ban("exit 0"), false, "weiter gesperrt in: sshd"},
		{"fail2ban kennt sie nicht", "fail2ban", "192.0.2.77", fail2ban("exit 0"), true, "in keinem Jail gesperrt"},
		{"fail2ban antwortet nicht", "fail2ban", "", "echo 'Failed to access socket path' >&2; exit 255", false, "antwortet nicht"},
		{"crowdsec entsperrt", "crowdsec", "", `[ "$2" = list ] && { printf null; exit 0; }; echo "1 decision(s) deleted"`, true, "nicht mehr gesperrt"},
		{"crowdsec lehnt ab", "crowdsec", "", "echo 'unable to delete' >&2; exit 1", false, "nicht aufgehoben"},
		{"crowdsec lässt sie gesperrt", "crowdsec", "", `[ "$2" = list ] && echo '[{"id":7}]'; exit 0`, false, "weiter gesperrt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			banned := filepath.Join(root, "banned")
			if err := os.WriteFile(banned, []byte(c.banned+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			client, body := "fail2ban-client", unbanFail2banBody
			if c.tool == "crowdsec" {
				client, body = "cscli", unbanCrowdSecBody
			}
			bin := filepath.Join(root, "bin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			// Ohne die Aufruf-Zeile von runService: Hier zählt die Ausgabe.
			stub := "#!/bin/sh\nBANNED=" + shellQuote(banned) + "\n" + c.stub + "\n"
			if err := os.WriteFile(filepath.Join(bin, client), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}

			out, code := runService(t, root, nil, "IP=192.0.2.7\n"+body)
			if (code == 0) != c.ok || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, %q erwartet:\n%s", code, c.want, out)
			}
		})
	}
}

// Nimmt fail2ban die neue Konfiguration nicht an, steht das in der Ausgabe.
func TestAllowlistMeldetEineAbgelehnteKonfiguration(t *testing.T) {
	for reload, loaded := range map[string]bool{"exit 0": true, "echo 'ERROR bad ignoreip'; exit 255": false} {
		root := t.TempDir()
		install, err := exec.LookPath("install")
		if err != nil {
			t.Skip("kein install")
		}
		stubs := map[string]string{"service": "exit 0", "install": "exec " + install + ` "$@"`,
			"fail2ban-client": `[ "$1" = reload ] || exit 0; ` + reload}
		out, code := runService(t, root, stubs, "IGNORE=127.0.0.1/8\n"+fail2banConfigBody)
		if code != 0 || strings.Contains(out, securityConfigNotLoaded) == loaded {
			t.Errorf("%s: exit %d:\n%s", reload, code, out)
		}
	}
}

// sequenceConn liefert die Antworten der Reihe nach.
type sequenceConn struct {
	sshx.Conn
	outputs []string
}

func (c *sequenceConn) Run(string) (string, int, error) {
	out := c.outputs[0]
	c.outputs = c.outputs[1:]
	return out, 0, nil
}

// Ein Dienst, der kurz nach dem Start abbricht, gilt nicht als laufend.
func TestLaeuftWeiterMisstNach(t *testing.T) {
	cases := []struct {
		name    string
		outputs []string
		want    bool
	}{
		{"läuft durch", []string{"active\n", "active\n", "active\n"}, true},
		{"bricht später ab", []string{"active\n", "active\n", "inactive\n"}, false},
		{"startet nicht", []string{"inactive\n"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &domain.Server{ServiceUser: "lcm-svc"}
			if got := staysActive(&sequenceConn{outputs: tc.outputs}, server, SecurityToolCrowdSec); got != tc.want {
				t.Errorf("staysActive = %v, erwartet %v", got, tc.want)
			}
		})
	}
}

// Ohne systemd und OpenRC zählt, was "service status" sagt.
func TestDienstZustandUnterSysV(t *testing.T) {
	for stub, want := range map[string]string{"exit 0": "active\n", "exit 3": "inactive\n"} {
		out, _ := runService(t, t.TempDir(), map[string]string{"service": stub + " >/dev/null"}, serviceActiveCommand("crowdsec"))
		if out != want {
			t.Errorf("service %s: %q, erwartet %q", stub, out, want)
		}
	}
}

// Ohne Journal und ohne Protokolldatei (OpenRC, fail2ban scheitert schon an der
// Konfiguration) nennt die Konfigurationsprüfung den Grund.
func TestDienstProtokollNenntGrundOhneJournal(t *testing.T) {
	stubs := map[string]string{"fail2ban-client": "echo 'ERROR Have not found any log file for sshd jail' >&2; exit 255"}
	if out, _ := runService(t, t.TempDir(), stubs, "UNIT=fail2ban\n"+securityServiceLogBody); !strings.Contains(out, "Have not found any log file") {
		t.Errorf("Grund fehlt:\n%s", out)
	}
	root := t.TempDir()
	bootedSystemd(t, root)
	stubs["journalctl"] = "echo journal"
	if out, _ := runService(t, root, stubs, "UNIT=fail2ban\n"+securityServiceLogBody); !strings.Contains(out, "journal") || strings.Contains(out, "log file") {
		t.Errorf("mit systemd zählt das Journal:\n%s", out)
	}
}
