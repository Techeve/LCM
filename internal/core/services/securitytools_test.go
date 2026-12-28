package services

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateSecurityToolInput(t *testing.T) {
	// fail2ban: gültige IPs bereinigt.
	in := SecurityToolInput{Tool: "fail2ban", AllowlistIPs: []string{" 10.0.0.5 ", "", "192.168.1.1"}}
	if err := validateSecurityToolInput(&in); err != nil {
		t.Fatalf("unerwarteter Fehler: %v", err)
	}
	if len(in.AllowlistIPs) != 2 {
		t.Fatalf("IPs falsch bereinigt: %#v", in.AllowlistIPs)
	}
	// unbekanntes Tool.
	if err := validateSecurityToolInput(&SecurityToolInput{Tool: "snort"}); !errors.Is(err, ErrUnknownSecurityTool) {
		t.Fatalf("erwartet ErrUnknownSecurityTool, bekam %v", err)
	}
	// ungültige IP.
	if err := validateSecurityToolInput(&SecurityToolInput{Tool: "fail2ban", AllowlistIPs: []string{"nope"}}); !errors.Is(err, ErrInvalidAllowlistIP) {
		t.Fatalf("erwartet ErrInvalidAllowlistIP, bekam %v", err)
	}
	// CIDR (v4 + v6) wird jetzt akzeptiert und kanonisiert (ignoreip/whitelist
	// vertragen CIDR).
	cidr := SecurityToolInput{Tool: "fail2ban", AllowlistIPs: []string{"10.0.0.0/24", "2001:db8::/32"}}
	if err := validateSecurityToolInput(&cidr); err != nil {
		t.Fatalf("CIDR muss akzeptiert werden: %v", err)
	}
	if len(cidr.AllowlistIPs) != 2 {
		t.Fatalf("CIDR-IPs falsch: %#v", cidr.AllowlistIPs)
	}
	// crowdsec: Default-Collection + Default-LAPI-Modus.
	cs := SecurityToolInput{Tool: "crowdsec"}
	if err := validateSecurityToolInput(&cs); err != nil {
		t.Fatalf("crowdsec: %v", err)
	}
	if len(cs.Collections) != 1 || cs.Collections[0] != "crowdsecurity/sshd" || cs.LapiMode != "local" {
		t.Fatalf("crowdsec-Defaults falsch: %#v", cs)
	}
	// ungültige Collection / LAPI-Modus.
	if err := validateSecurityToolInput(&SecurityToolInput{Tool: "crowdsec", Collections: []string{"bad name!"}}); err == nil {
		t.Fatal("ungültige Collection hätte abgelehnt werden müssen")
	}
	if err := validateSecurityToolInput(&SecurityToolInput{Tool: "crowdsec", LapiMode: "cloud"}); err == nil {
		t.Fatal("ungültiger LAPI-Modus hätte abgelehnt werden müssen")
	}
}

func TestAllowlistIPs(t *testing.T) {
	got := allowlistIPs("10.0.0.5", []string{"10.0.0.5", "192.168.1.1", ""})
	// Loopback + srcIP + extra, dedupliziert.
	want := []string{"127.0.0.1/8", "::1", "10.0.0.5", "192.168.1.1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("allowlistIPs = %#v, erwartet %#v", got, want)
	}
	// leere Quell-IP wird ausgelassen.
	if g := allowlistIPs("", nil); len(g) != 2 {
		t.Fatalf("ohne srcIP nur Loopback erwartet, bekam %#v", g)
	}
}

func TestFail2banInstallScript(t *testing.T) {
	s := fail2banInstallScript(false, pkgApt, "10.0.0.5", []string{"192.168.1.1"})
	for _, want := range []string{"apt-get install -y", "fail2ban", "IGNORE='127.0.0.1/8 ::1 10.0.0.5 192.168.1.1'", "ignoreip = %s", "[sshd]\\nenabled = true", "backend = systemd", "fail2ban-client status sshd"} {
		if !strings.Contains(s, want) {
			t.Fatalf("fail2ban-Skript enthält %q nicht:\n%s", want, s)
		}
	}
}

func TestCrowdsecInstallScript(t *testing.T) {
	// pacman: nicht unterstützt.
	if _, _, err := crowdsecInstallScript(false, pkgPacman, "10.0.0.5", nil, SecurityToolInput{Tool: "crowdsec", Collections: []string{"crowdsecurity/sshd"}, LapiMode: "local"}, CrowdSecConfig{}); !errors.Is(err, ErrCrowdSecUnsupported) {
		t.Fatalf("pacman sollte ErrCrowdSecUnsupported liefern, bekam %v", err)
	}
	// apt, Bouncer + Collection + lokale LAPI + Allowlist.
	in := SecurityToolInput{Tool: "crowdsec", Bouncer: true, Collections: []string{"crowdsecurity/sshd"}, LapiMode: "local"}
	s, _, err := crowdsecInstallScript(false, pkgApt, "10.0.0.5", nil, in, CrowdSecConfig{})
	if err != nil {
		t.Fatalf("crowdsec apt: %v", err)
	}
	for _, want := range []string{"install -y crowdsec", "cscli collections install $COLLS", "COLLS='crowdsecurity/sshd'", "crowdsec-firewall-bouncer", "lcm-whitelist.yaml", "IPS='127.0.0.1/8 ::1 10.0.0.5'"} {
		if !strings.Contains(s, want) {
			t.Fatalf("crowdsec-Skript enthält %q nicht:\n%s", want, s)
		}
	}
	// remote-LAPI ohne Zugang → Fehler.
	if _, _, err := crowdsecInstallScript(false, pkgApt, "10.0.0.5", nil, SecurityToolInput{Tool: "crowdsec", LapiMode: "remote", Collections: []string{"crowdsecurity/sshd"}}, CrowdSecConfig{}); !errors.Is(err, ErrCrowdSecLapiMissing) {
		t.Fatalf("remote ohne Zugang sollte ErrCrowdSecLapiMissing liefern, bekam %v", err)
	}
	// remote-LAPI mit Zugang → schreibt credentials.
	s2, _, err := crowdsecInstallScript(false, pkgApt, "10.0.0.5", nil, SecurityToolInput{Tool: "crowdsec", LapiMode: "remote", Collections: []string{"crowdsecurity/sshd"}}, CrowdSecConfig{LapiURL: "http://lapi.example:8080", LapiLogin: "srv1", LapiPassword: "secret"})
	if err != nil {
		t.Fatalf("remote mit Zugang: %v", err)
	}
	if !strings.Contains(s2, "local_api_credentials.yaml") || !strings.Contains(s2, `"$LCM_LINE"`) || strings.Contains(s2, "secret") {
		t.Fatalf("remote-LAPI-Skript unvollständig:\n%s", s2)
	}
	// console ohne Key → Fehler.
	if _, _, err := crowdsecInstallScript(false, pkgApt, "10.0.0.5", nil, SecurityToolInput{Tool: "crowdsec", LapiMode: "console", Collections: []string{"crowdsecurity/sshd"}}, CrowdSecConfig{}); !errors.Is(err, ErrCrowdSecConsoleMissing) {
		t.Fatalf("console ohne Key sollte ErrCrowdSecConsoleMissing liefern, bekam %v", err)
	}
}

// Fehlt das Paket (auf Rocky liegt es in EPEL), darf der Job nicht „eingerichtet“ melden.
func TestFail2banInstallFailsWithoutPackage(t *testing.T) {
	script := fail2banInstallScript(false, "dnf", "192.0.2.1", nil)
	check := strings.Index(script, "command -v fail2ban-client")
	write := strings.Index(script, "99-lcm.local")
	if check < 0 || write < check || !strings.Contains(script, "exit 1") {
		t.Fatalf("Die Prüfung muss vor dem Einrichten stehen und den Job beenden:\n%s", script)
	}
}

// TestCrowdSecWhitelistSeparatesAddressesAndNets: Ein Netz unter `ip:` lässt
// CrowdSec nicht starten. Das Skript läuft hier wirklich, mit einem Zielpfad
// im Testverzeichnis.
func TestCrowdSecWhitelistSeparatesAddressesAndNets(t *testing.T) {
	dir := t.TempDir()
	body := strings.ReplaceAll(crowdsecWhitelistBody, "/etc/crowdsec/parsers/s02-enrich", dir)
	script := shellVars("IPS", strings.Join(allowlistIPs("10.0.0.5", []string{"192.168.1.0/24", "2001:db8::/32"}), " ")) + body
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("skript: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "lcm-whitelist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want := `name: lcm/whitelist
description: "LCM management allowlist"
whitelist:
  reason: "LCM management"
  ip:
    - "::1"
    - "10.0.0.5"
  cidr:
    - "127.0.0.1/8"
    - "192.168.1.0/24"
    - "2001:db8::/32"
`
	if string(got) != want {
		t.Fatalf("allowlist:\n%s", got)
	}
}

// TestCrowdSecConfigureChecksBeforeRestart: Eine ungültige Konfiguration muss
// den Job scheitern lassen, statt „eingerichtet" zu melden und den laufenden
// Dienst zu stoppen. Die Prüfung läuft auch mit dem CrowdSec der Distribution
// (Debian: 1.4.6), das außer -c und -t kaum einen Schalter kennt.
func TestCrowdSecConfigureChecksBeforeRestart(t *testing.T) {
	const oldCrowdsec = `#!/bin/sh
[ "$1 $3" = "-c -t" ] && [ $# = 3 ] || { echo "flag provided but not defined: $4" >&2; exit 2; }
echo "Meldung der Prüfung" >&2
exit "$CROWDSEC_EXIT"
`
	for exit, wantRestart := range map[string]bool{"0": true, "1": false} {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		if err := os.Mkdir(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"crowdsec":   oldCrowdsec,
			"cscli":      "#!/bin/sh\n",
			"systemctl":  "#!/bin/sh\necho \"$@\" >>\"" + dir + "/dienst\"\n",
			"rc-service": "#!/bin/sh\n",
		} {
			if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "-c", shellVars("LAPI_MODE", "", "IPS", "10.0.0.5")+
			strings.ReplaceAll(crowdsecConfigureBody, "/etc/crowdsec", dir))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CROWDSEC_EXIT="+exit)
		out, err := cmd.CombinedOutput()
		_, statErr := os.Stat(filepath.Join(dir, "dienst"))
		if restarted := statErr == nil; restarted != wantRestart || (err == nil) != wantRestart {
			t.Errorf("prüfung endet mit %s: fehler %v, dienst angefasst %v\n%s", exit, err, restarted, out)
		}
		if showsReason := strings.Contains(string(out), "Meldung der Prüfung"); showsReason == wantRestart {
			t.Errorf("prüfung endet mit %s: meldung gezeigt %v\n%s", exit, showsReason, out)
		}
	}
}

// Ein Modus bekommt nur die Zugangsdaten, die er braucht: Auf den Server
// gelangt nichts, was er für die gewählte Anbindung nicht verwendet.
func TestCrowdsecSkriptEnthaeltNurDieZugangsdatenDesModus(t *testing.T) {
	cfg := CrowdSecConfig{LapiURL: "http://lapi.example:8080", LapiLogin: "srv1", LapiPassword: "lapi-geheim", ConsoleKey: "konsolenschluessel123"}
	fremd := []string{cfg.LapiPassword, helperB64(cfg.LapiPassword), cfg.ConsoleKey, cfg.LapiURL}
	for _, mode := range []string{"", "local"} {
		for _, restricted := range []bool{false, true} {
			script, _, err := crowdsecInstallScript(restricted, pkgApt, "10.0.0.5", nil,
				SecurityToolInput{Tool: "crowdsec", LapiMode: mode, Collections: []string{"crowdsecurity/sshd"}}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, wert := range fremd {
				if strings.Contains(script, wert) {
					t.Errorf("modus %q (eingeschränkt %v): skript enthält %q", mode, restricted, wert)
				}
			}
		}
	}
}
