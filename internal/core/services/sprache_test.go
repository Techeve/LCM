package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runForeign führt ein Kommando auf einem System aus, dessen Programme übersetzt
// antworten, solange LC_ALL nicht C ist. texts nennt je Programm die übersetzte und
// die englische Ausgabe.
func runForeign(t *testing.T, texts map[string][2]string, cmd string) string {
	t.Helper()
	bin := t.TempDir()
	for name, text := range texts {
		body := "#!/bin/sh\nif [ \"$LC_ALL\" = C ]; then cat <<'EN'\n" + text[1] + "\nEN\nelse cat <<'XX'\n" + text[0] + "\nXX\nfi\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := exec.Command("sh", "-c", cmd)
	c.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "LANG=de_DE.UTF-8", "LANGUAGE=de_DE:de"}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// TestScanAufDeutschemSystem: Auf einem deutsch eingerichteten Server fehlten
// Arbeitsspeicher und Prozessor, und bei Snaps geriet die Kopfzeile in den Bestand.
func TestScanAufDeutschemSystem(t *testing.T) {
	texts := map[string][2]string{
		"free": {"               gesamt     benutzt\nSpeicher:        7941        1200\nAuslager:           0           0",
			"               total        used\nMem:             7941        1200\nSwap:              0           0"},
		"lscpu": {"Architektur:   aarch64\nModellname:    Cortex-A76", "Architecture:  aarch64\nModel name:    Cortex-A76"},
		"snap": {"Nom  Version  Rév    Suivi        Éditeur    Notes\nlxd  5.21     31000  5.21/stable  canonical  -",
			"Name  Version  Rev    Tracking     Publisher  Notes\nlxd   5.21     31000  5.21/stable  canonical  -"},
	}
	if total, used := parseTwoInts(runForeign(t, texts, memoryScanCmd)); total != 7941 || used != 1200 {
		t.Errorf("arbeitsspeicher = %d/%d", used, total)
	}
	if out := runForeign(t, texts, hardwareScanCmd); !strings.Contains(out, "cpu=Cortex-A76\n") {
		t.Errorf("prozessor fehlt: %q", out)
	}
	if snaps := parseSnapList(runForeign(t, texts, snapListCmd)); len(snaps) != 1 || snaps[0].Name != "lxd" {
		t.Errorf("snaps = %+v", snaps)
	}
}

// TestUfwAktivInJederSprache: ufw übersetzt „Status: active“ und hört dabei auf
// LANGUAGE. Diese Variable setzt sudo auf Ubuntu selbst, LCM kann sie im
// eingeschränkten Modus nicht vorgeben. Abgeschaltet meldet ufw nur eine Zeile.
func TestUfwAktivInJederSprache(t *testing.T) {
	cases := map[string]bool{
		"Status: active\n":   true,
		"Status: inactive\n": false,
		"Status: Aktiv\nProtokollierung: on (low)\nVoreinstellung: deny (eingehend), allow (abgehend), deny (gesendet)\nNeue Profile: skip\n\nZu                         Aktion      Von\n--                         ------      ---\n22/tcp                     ALLOW IN    Anywhere\n": true,
		"Status: Inaktiv\n":                         false,
		"État : actif\nJournalisation : on (low)\n": true,
		"État : inactif\n":                          false,
		"":                                          false,
	}
	for out, want := range cases {
		if got := ufwActiveFromOutput(out); got != want {
			t.Errorf("%q: aktiv = %v, erwartet %v", out, got, want)
		}
	}
}

// TestAusgewerteteBefehleLaufenEnglisch: Diese Befehle übersetzen Spaltentitel
// oder Wörter, nach denen LCM sucht.
func TestAusgewerteteBefehleLaufenEnglisch(t *testing.T) {
	for _, mgr := range []string{"dnf", "zypper", "pacman", "apk", "apt"} {
		if cmd := pkgVersionsCommand(mgr, "bash"); !strings.HasPrefix(cmd, "LC_ALL=C ") {
			t.Errorf("%s: %q", mgr, cmd)
		}
	}
	// LANG=C verliert gegen ein LC_TIME aus /etc/default/locale.
	if script := usersScanScript(); strings.Contains(script, "LANG=C") {
		t.Error("die Anmeldezeiten hängen an LC_TIME des Servers")
	}
}
