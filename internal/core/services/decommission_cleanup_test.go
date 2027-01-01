package services

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// detachBox ist ein Server mit CrowdSec: die Zugangsdatei zeigt auf lapi, der
// Firewall-Bouncer auf bouncer. systemctl merkt sich angehaltene Dienste.
func detachBox(t *testing.T, lapi, bouncer string) *scriptBox {
	t.Helper()
	box := newScriptBox(t, "runuser")
	box.write("cs/local_api_credentials.yaml", "url: "+lapi+"\nlogin: lcm\npassword: geheim\n", 0o600)
	box.write("cs/bouncers/crowdsec-firewall-bouncer.yaml", "api_url: "+bouncer+"\napi_key: schluessel\nmode: nftables\n", 0o600)
	box.write("systemd/.keep", "", 0o644)
	for _, tool := range []string{"tr", "head", "grep", "awk"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("kein %s", tool)
		}
		if err := os.Symlink(real, box.path("bin/"+tool)); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	box.fake("hostname", "echo web01\n")
	box.fake("ip", "echo '2: eth0 inet 10.0.0.7/24 scope global eth0'\n")
	box.fake("systemctl", "case \"$1\" in\n"+
		"cat) exit 0 ;;\n"+
		"stop) echo \"stop $2\" >> "+box.path("log")+" ;;\n"+
		"disable) echo \"disable $2\" >> "+box.path("log")+" ;;\n"+
		"is-active) exit 3 ;;\nesac\n")
	return box
}

func runDetach(t *testing.T, box *scriptBox) string {
	t.Helper()
	script := strings.NewReplacer("/etc/crowdsec", box.path("cs"), "/run/systemd/system", box.path("systemd")).Replace(crowdsecDetachBody())
	known := lapiAddresses([]domain.CrowdSecLapi{{URL: "http://LAPI.example:8080/"}, {URL: "https://lapi.example:8080"}, {URL: "http://10.0.0.7:8080"}})
	code, out := box.run("set -u\nLCM_LAPIS='"+strings.Join(known, " ")+"'\n"+script, "")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	return out
}

func TestBereinigungTrenntVonDerZentrale(t *testing.T) {
	box := detachBox(t, "http://lapi.example:8080", "http://127.0.0.1:8080/")
	out := runDetach(t, box)
	if box.read("cs/local_api_credentials.yaml") != "" {
		t.Error("zugangsdaten nicht gelöscht")
	}
	for _, want := range []string{"stop crowdsec\n", "disable crowdsec\n", "stop crowdsec-firewall-bouncer", "disable crowdsec-firewall-bouncer"} {
		if !strings.Contains(box.read("log"), want) {
			t.Errorf("es fehlt %q:\n%s", want, box.read("log"))
		}
	}
	if len(CleanupFailures(out)) != 0 {
		t.Errorf("fehler: %q", CleanupFailures(out))
	}
}

// TestBereinigungLaesstEigenstaendigesCrowdSec: LAPI auf diesem Rechner, auch
// unter eigener Adresse oder eigenem Namen, und eine Zentrale, die LCM nicht kennt.
func TestBereinigungLaesstEigenstaendigesCrowdSec(t *testing.T) {
	for _, url := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://10.0.0.7:8080",
		"http://web01:8080", "/run/crowdsec.sock", "http://andere.example:8080", "http://lapi.example:9090"} {
		box := detachBox(t, url, "http://127.0.0.1:8080/")
		runDetach(t, box)
		if box.read("cs/local_api_credentials.yaml") == "" || box.read("log") != "" {
			t.Errorf("%s: angefasst: %s", url, box.read("log"))
		}
	}
}

// TestBereinigungLoeschtBouncerSchluessel: Ein Bouncer, der direkt an der
// Zentrale hängt, verliert seinen Schlüssel und wird abgeschaltet; ein
// eigenständiges CrowdSec daneben läuft weiter.
func TestBereinigungLoeschtBouncerSchluessel(t *testing.T) {
	box := detachBox(t, "http://127.0.0.1:8080", "https://lapi.example:8080/")
	runDetach(t, box)
	got := box.read("cs/bouncers/crowdsec-firewall-bouncer.yaml")
	if strings.Contains(got, "schluessel") || !strings.Contains(got, "mode: nftables") {
		t.Errorf("bouncer-datei: %q", got)
	}
	log := box.read("log")
	if !strings.Contains(log, "stop crowdsec-firewall-bouncer") || strings.Contains(log, "stop crowdsec\n") {
		t.Errorf("dienste: %s", log)
	}
}

func TestBereinigungMeldetLaufendenDienst(t *testing.T) {
	box := detachBox(t, "http://lapi.example:8080", "http://127.0.0.1:8080/")
	box.fake("systemctl", "exit 0\n")
	out := runDetach(t, box)
	if got := CleanupFailures(out); len(got) == 0 || !strings.Contains(got[0], "läuft noch") {
		t.Errorf("fehler: %q", got)
	}
}
