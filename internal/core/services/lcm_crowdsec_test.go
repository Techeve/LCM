package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCrowdSecLapiInstallScript prüft die Schlüsselschritte der LAPI-
// Einrichtung: CrowdSec-Repo/-Paket, LAPI auf 0.0.0.0, Maschinen-Konto,
// Passwort-Marker; Bouncer nur wenn angefordert.
func TestCrowdSecLapiInstallScript(t *testing.T) {
	script := crowdsecLapiInstallScript(false)
	for _, want := range []string{
		"packagecloud.io/install/repositories/crowdsec/crowdsec",
		crowdsecInstallCmd("apt") + " crowdsec",
		crowdsecRefreshBody,
		"listen_uri: 0.0.0.0:8080",
		"cscli machines add lcm-managed --auto",
		`echo "LCM-LAPI-PW: $PW"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("LAPI-skript enthält %q nicht:\n%s", want, script)
		}
	}
	// Ohne Bouncer-Option kein Bouncer-Paket.
	if strings.Contains(script, "crowdsec-firewall-bouncer") {
		t.Errorf("bouncer darf ohne option nicht installiert werden:\n%s", script)
	}
	// Mit Bouncer-Option.
	if b := crowdsecLapiInstallScript(true); !strings.Contains(b, "crowdsec-firewall-bouncer") {
		t.Errorf("bouncer-option nicht umgesetzt:\n%s", b)
	}
}

// TestLapiPwMarker: der Passwort-Marker wird korrekt geparst.
func TestLapiPwMarker(t *testing.T) {
	out := "cscli lapi status\nLCM-LAPI-PW: deadbeef1234\n"
	m := reLapiPwMarker.FindStringSubmatch(out)
	if m == nil || m[1] != "deadbeef1234" {
		t.Fatalf("marker nicht geparst: %v", m)
	}
	// Redaction ersetzt das Passwort.
	red := reLapiPwMarker.ReplaceAllString(out, "LCM-LAPI-PW: ********")
	if strings.Contains(red, "deadbeef1234") {
		t.Errorf("passwort nicht redigiert: %q", red)
	}
}

// cscli erzeugt das Maschinen-Passwort selbst: Es steht in keiner
// Prozessliste, sondern nur in einer Datei, die danach gelöscht wird.
func TestCrowdSecLapiPasswortNichtAlsArgument(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("kein sh")
	}
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args")
	fake := `#!/bin/sh
echo "$*" >> ` + shellQuote(argsLog) + `
while [ $# -gt 0 ]; do
  [ "$1" = "-f" ] && printf 'url: http://127.0.0.1:8080\nlogin: lcm-managed\npassword: Erzeugt123\n' > "$2"
  shift
done
`
	if err := os.WriteFile(filepath.Join(dir, "cscli"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-c", "set -e\n"+crowdsecLapiMachineStep+"\necho \"LCM-LAPI-PW: $PW\"")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TMPDIR="+tmp)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("schritt: %v\n%s", err, out)
	}
	if m := reLapiPwMarker.FindStringSubmatch(string(out)); m == nil || m[1] != "Erzeugt123" {
		t.Errorf("passwort nicht gelesen: %q", out)
	}
	args, _ := os.ReadFile(argsLog)
	if !strings.Contains(string(args), "machines add lcm-managed --auto") || strings.Contains(string(args), "--password") {
		t.Errorf("cscli-aufruf: %s", args)
	}
	if !strings.Contains(crowdsecLapiInstallScript(false), crowdsecLapiMachineStep) {
		t.Error("die einrichtung nutzt den schritt nicht")
	}
}
