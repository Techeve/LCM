package services

import (
	"os"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// hardenBox ist ein Server, auf dem readlink als Ziel des geöffneten Objekts
// resolved meldet; chmod und chgrp schreiben nur mit.
func hardenBox(t *testing.T, resolved string) (*scriptBox, string) {
	t.Helper()
	box := newScriptBox(t, "runuser")
	box.write("daten/.keep", "", 0o644)
	target := box.path("daten")
	if resolved == "" {
		resolved = target
	}
	note := "echo \"$(basename \"$0\") $*\" >> " + box.path("log") + "\n"
	for _, tool := range []string{"chgrp", "chmod"} {
		if err := os.Remove(box.path("bin/" + tool)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		box.fake(tool, note)
	}
	box.fake("stat", "echo '750 root'\n")
	box.fake("readlink", "echo "+resolved+"\n")
	return box, target
}

// TestRechteNurAmGeprueftenObjekt: Führt der Pfad beim Öffnen woandershin
// (Link weiter oben), wird nichts geändert; sonst trifft jede Änderung das
// geöffnete Objekt, nicht den Namen.
func TestRechteNurAmGeprueftenObjekt(t *testing.T) {
	scripts := map[string]func(path string) string{
		"haerten": func(p string) string { return hardenScript(p, "www-data", "") },
		"ruecknahme": func(p string) string {
			return restoreScript(&domain.HardenedPath{Path: p, PrevMode: "755", PrevGroup: "root"})
		},
		"korrektur": func(p string) string {
			paths := []domain.HardenedPath{{Path: p, Mode: "750", Group: "app"}}
			return hardenedFixScript(paths, map[int][]string{0: hardenedFix(&paths[0], &pathState{mode: 0o777, group: "root"})})
		},
	}
	for name, script := range scripts {
		t.Run(name, func(t *testing.T) {
			box, target := hardenBox(t, "/etc")
			box.run(script(target), "")
			if log := box.read("log"); log != "" {
				t.Errorf("geändert, obwohl der pfad woandershin führt:\n%s", log)
			}
			box, target = hardenBox(t, "")
			code, out := box.run(script(target), "")
			log := box.read("log")
			if code != 0 || !strings.Contains(log, "chmod") || !strings.Contains(log, "chgrp") {
				t.Fatalf("exit %d, ausgabe %q, log %q", code, out, log)
			}
			if strings.Contains(log, target) {
				t.Errorf("änderung über den namen:\n%s", log)
			}
		})
	}
}

// TestHaertungPfadInKurzerForm: Mit Schrägstrich am Ende sähe die Prüfung
// einen Link nicht, und der Vergleich mit dem geöffneten Objekt schlüge fehl.
func TestHaertungPfadInKurzerForm(t *testing.T) {
	for name, script := range map[string]string{
		"haerten":    hardenScript("/srv/daten//", "", ""),
		"ruecknahme": restoreScript(&domain.HardenedPath{Path: "/srv/daten/", PrevMode: "755"}),
	} {
		if !strings.Contains(script, "lcm_bind '/srv/daten' ||") || strings.Contains(script, "/srv/daten/") {
			t.Errorf("%s: %s", name, script)
		}
	}
}
