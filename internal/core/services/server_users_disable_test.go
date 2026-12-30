package services

import (
	"strings"
	"testing"
)

// toggleScripts sind Sperren und Freigeben der Benutzer-Übersicht in beiden Modi.
func toggleScripts() map[string]struct{ disable, enable string } {
	return map[string]struct{ disable, enable string }{
		"voll":   {disableUserScript("max"), enableUserScript("max")},
		"helper": {helperCall("user_disable max"), helperCall("user_enable max")},
	}
}

// shadowTools ersetzt usermod durch eine Fassung, die die shadow-Datei des
// Testservers wirklich ändert - der Nachweis liest sie.
func (b *scriptBox) shadowTools() {
	edit := "awk -F: -v OFS=: -v op=\"$1\" -v val=\"$2\" -v name=\"$3\" '" +
		"op==\"-L\" && $1==val { $2 = \"!\" $2 } " +
		"op==\"-U\" && $1==val { sub(/^!/, \"\", $2) } " +
		"op==\"-e\" && $1==name { $8 = val } " +
		"{ print }' " + b.path("etc/shadow") + " > " + b.path("tmp") + " && mv " + b.path("tmp") + " " + b.path("etc/shadow") + "\n"
	b.fake("usermod", "echo \"usermod $*\" >> "+b.path("log")+"\n"+edit)
}

func (b *scriptBox) shadowLine() string { return strings.TrimSpace(b.read("etc/shadow")) }

// TestSperrenUndFreigebenWirken: Der Erfolg steht für einen Zustand, der in der
// shadow-Datei nachzulesen ist.
func TestSperrenUndFreigebenWirken(t *testing.T) {
	for mode, script := range toggleScripts() {
		t.Run(mode, func(t *testing.T) {
			box := newScriptBox(t, "runuser")
			box.shadowTools()
			box.process(100, 1, 1000)
			if code, out := box.run(script.disable, ""); code != 0 {
				t.Fatalf("sperren: exit %d, ausgabe %q", code, out)
			}
			if got := box.shadowLine(); got != "max:!$y$hash:1:::::1:" {
				t.Errorf("shadow nach dem Sperren: %q", got)
			}
			if !strings.Contains(box.read("log"), "kill -TERM 100") {
				t.Errorf("sitzungen nicht beendet:\n%s", box.read("log"))
			}
			if code, out := box.run(script.enable, ""); code != 0 {
				t.Fatalf("freigeben: exit %d, ausgabe %q", code, out)
			}
			if got := box.shadowLine(); got != "max:$y$hash:1::::::" {
				t.Errorf("shadow nach dem Freigeben: %q", got)
			}
		})
	}
}

// TestSperrenOhneWirkungIstEinFehler: Scheitert die Sperre oder der Ablauf,
// darf der Lauf nicht als erledigt gelten. Die Sitzungen enden trotzdem.
func TestSperrenOhneWirkungIstEinFehler(t *testing.T) {
	cases := []struct {
		name, want string
		prepare    func(b *scriptBox)
	}{
		{"konto aus dem verzeichnisdienst", "kein lokales Konto", func(b *scriptBox) {
			b.write("etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644)
			b.write("etc/shadow", "root:*:1::::::\n", 0o644)
			b.fake("usermod", "exit 6\n")
		}},
		{"werkzeuge scheitern", "liess sich nicht", func(b *scriptBox) {
			b.fake("usermod", "exit 1\n")
		}},
		{"ohne usermod und chage", "Paket shadow", func(b *scriptBox) {
			b.fake("passwd", "exit 0\n")
			b.write("etc/shadow", "max:!$y$hash:1::::::\n", 0o644)
			b.remove("bin/usermod")
		}},
	}
	for _, tc := range cases {
		for mode, script := range toggleScripts() {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				box := newScriptBox(t, "runuser")
				tc.prepare(box)
				box.process(100, 1, 1000)
				code, out := box.run(script.disable, "")
				if code == 0 || !strings.Contains(out, tc.want) || strings.Contains(out, "benutzer max deaktiviert") {
					t.Errorf("exit %d, ausgabe %q", code, out)
				}
				if !strings.Contains(box.read("log"), "kill -TERM 100") {
					t.Errorf("sitzungen nicht beendet:\n%s", box.read("log"))
				}
			})
		}
	}
}

// TestFreigebenOhneWirkungIstEinFehler: Bleibt das Konto gesperrt oder
// abgelaufen, meldet LCM keine Freigabe.
func TestFreigebenOhneWirkungIstEinFehler(t *testing.T) {
	cases := []struct{ name, shadow, passwd, want string }{
		{"passwort bleibt gesperrt", "max:!$y$hash:1::::::\n", "max:x:1000:1000::/home/max:/bin/sh\n", "nicht entsperren"},
		{"bleibt abgelaufen", "max:$y$hash:1:::::1:\n", "max:x:1000:1000::/home/max:/bin/sh\n", "weiterhin abgelaufen"},
		{"konto aus dem verzeichnisdienst", "root:*:1::::::\n", "root:x:0:0::/root:/bin/sh\n", "kein lokales Konto"},
	}
	for _, tc := range cases {
		for mode, script := range toggleScripts() {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				box := newScriptBox(t, "runuser")
				box.write("etc/passwd", tc.passwd, 0o644)
				box.write("etc/shadow", tc.shadow, 0o644)
				box.fake("usermod", "exit 1\n")
				if code, out := box.run(script.enable, ""); code == 0 || !strings.Contains(out, tc.want) {
					t.Errorf("exit %d, ausgabe %q", code, out)
				}
			})
		}
	}
}
