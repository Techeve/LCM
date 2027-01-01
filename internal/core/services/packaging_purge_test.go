package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// „apt purge lcm“ muss die Dateien der Kanalumstellung mitnehmen: Im Paketskript
// stehen ihre Pfade ein zweites Mal.

func postremoveScript(t *testing.T) string {
	t.Helper()
	script, err := os.ReadFile("../../../packaging/scripts/postremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	return string(script)
}

func TestPurgeKenntDieKanalDateien(t *testing.T) {
	script := postremoveScript(t)
	for _, path := range []string{subAptAuthFile, subAptEntList, subAptBetaList, subAptPrefFile} {
		if !strings.Contains(script, path) {
			t.Errorf("postremove.sh entfernt %s nicht", path)
		}
	}
	// Nur beim purge: remove und upgrade behalten den Kanal.
	_, purge, _ := strings.Cut(script, `if [ "$1" = "purge" ]; then`)
	purge, _, _ = strings.Cut(purge, "\nfi\n")
	if !strings.Contains(purge, "remove_channel_files\n") {
		t.Error("remove_channel_files läuft nicht im purge-Zweig")
	}
	if strings.Count(script, "remove_channel_files") != 2 {
		t.Error("remove_channel_files wird auch außerhalb des purge-Zweigs aufgerufen")
	}
}

// Die Startvorgabe zeigt auf die gelöschte Regeldatei: Bliebe sie,
// scheiterte nftables bei jedem Start. Eine fremde Vorgabe daneben bleibt.
func TestPurgeEntferntDieStartvorgabeVonNftables(t *testing.T) {
	for name, other := range map[string]bool{"nur LCM": false, "fremde Vorgabe daneben": true} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "nftables.service.d")
			writeFiles := map[string]string{"lcm.conf": nftOpenRCMark + "\n"}
			if other {
				writeFiles["eigene.conf"] = "[Service]\n"
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			for file, content := range writeFiles {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			log := runPurgeFunction(t, "remove_nftables_start", filepath.Dir(nftSystemdOverride), dir)
			if log != "disable nftables\n" {
				t.Errorf("systemctl lief mit %q", log)
			}
			left, _ := filepath.Glob(dir + "*/*")
			if _, err := os.Stat(dir); (err == nil) != other || (len(left) == 1) != other {
				t.Errorf("übrig: %v (Ordner: %v)", left, err)
			}
			if log := runPurgeFunction(t, "remove_nftables_start", filepath.Dir(nftSystemdOverride), dir); log != "" {
				t.Errorf("ohne Vorgabe lief systemctl mit %q", log)
			}
		})
	}
}

// runPurgeFunction führt eine Funktion aus postremove.sh aus, mit from auf to
// umgelenkt, und liefert die Aufrufe von systemctl.
func runPurgeFunction(t *testing.T, name, from, to string) string {
	t.Helper()
	_, body, found := strings.Cut(postremoveScript(t), "\n"+name+"() {\n")
	body, _, closed := strings.Cut(body, "\n}\n")
	if !found || !closed {
		t.Fatalf("%s fehlt in postremove.sh", name)
	}
	log := filepath.Join(t.TempDir(), "systemctl")
	script := "set -e\nsystemctl() { echo \"$*\" >> '" + log + "'; }\n" + name + "() {\n" +
		strings.ReplaceAll(body, from, to) + "\n}\n" + name + "\n"
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	calls, _ := os.ReadFile(log)
	return string(calls)
}

// Auf schlanken Systemen scheitert deluser --remove-home, und ohne -f scheitert
// userdel an der noch offenen Sitzung von LCM. Das Konto bliebe.
func TestPurgeEntferntDasVerwaltungskonto(t *testing.T) {
	script := postremoveScript(t)
	if !strings.Contains(script, "userdel -rf lcm-svc") || strings.Contains(script, "\tdeluser --remove-home") {
		t.Error("postremove.sh entfernt lcm-svc mit deluser --remove-home")
	}
}

// purgeChannelFiles legt die Dateien an, führt den Skript-Teil mit umgelenktem
// /etc/apt aus und liefert, was danach dort liegt.
func purgeChannelFiles(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	apt := t.TempDir()
	for name, content := range files {
		path := filepath.Join(apt, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, function, found := strings.Cut(postremoveScript(t), "\nremove_channel_files() {\n")
	function, _, closed := strings.Cut(function, "\n}\n")
	if !found || !closed {
		t.Fatal("remove_channel_files fehlt in postremove.sh")
	}
	script := "set -e\nremove_channel_files() {\n" + function + "\n}\nremove_channel_files\n"
	script = strings.ReplaceAll(script, "/etc/apt/", apt+"/")
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	left := map[string]string{}
	paths, err := filepath.Glob(apt + "/*/*")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		left[strings.TrimPrefix(path, apt+"/")] = string(content)
	}
	return left
}

func TestPurgeRaeumtDieKanalDateienAb(t *testing.T) {
	const com = "deb https://repo.techeve.de community main\n"
	gone := []string{
		"auth.conf.d/lcm-enterprise.conf", "auth.conf.d/lcm-enterprise.conf.lcm-prev",
		"sources.list.d/lcm-enterprise.list", "sources.list.d/lcm-enterprise.list.lcm-prev",
		"sources.list.d/lcm-beta.list", "preferences.d/lcm-enterprise.pref",
	}
	cases := map[string]struct{ before, after map[string]string }{
		"community bleibt": {
			map[string]string{"sources.list.d/techeve.list": com, "keyrings/techeve.gpg": "k"},
			map[string]string{"sources.list.d/techeve.list": com, "keyrings/techeve.gpg": "k"},
		},
		"stillgelegte liste": {
			map[string]string{"sources.list.d/techeve.list.disabled": com},
			map[string]string{"sources.list.d/techeve.list": com},
		},
		"stillgelegte deb822-quelle": {
			map[string]string{"sources.list.d/techeve.sources": "Types: deb\nEnabled: no\n"},
			map[string]string{"sources.list.d/techeve.sources": "Types: deb\n"},
		},
		// Eine neu eingerichtete Quelle gilt; die alte daneben ergäbe zwei.
		"neue quelle gilt": {
			map[string]string{"sources.list.d/techeve.sources": "Types: deb\n", "sources.list.d/techeve.list.disabled": com},
			map[string]string{"sources.list.d/techeve.sources": "Types: deb\n", "sources.list.d/techeve.list.disabled": com},
		},
		"nichts eingerichtet": {map[string]string{}, map[string]string{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, path := range gone {
				tc.before[path] = "x"
			}
			left := purgeChannelFiles(t, tc.before)
			if len(left) != len(tc.after) {
				t.Errorf("übrig: %v", left)
			}
			for path, want := range tc.after {
				if left[path] != want {
					t.Errorf("%s = %q, erwartet %q", path, left[path], want)
				}
			}
		})
	}
}
