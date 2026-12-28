package services

import (
	"os"
	"strings"
	"testing"
)

const maxGrant = "etc/sudoers.d/lcm-max"

// forEachAccountBox läuft je Modus auf einem Konto mit Schlüsselblock und
// vollem sudo-Recht. Den Benutzerwechsel prüfen die Schlüssel-Tests.
func forEachAccountBox(t *testing.T, check func(t *testing.T, box *scriptBox, script userScript)) {
	for mode, script := range userScripts() {
		t.Run(mode, func(t *testing.T) {
			box := newScriptBox(t, "runuser")
			box.write(userKeys, ownKey+wantBlock, 0o600)
			box.write(maxGrant, "max ALL=(ALL) NOPASSWD:ALL\n", 0o600)
			check(t, box, script)
		})
	}
}

func (b *scriptBox) assertWithdrawn(wants ...string) {
	b.t.Helper()
	if b.read(maxGrant) != "" {
		b.t.Error("sudo-recht nicht entzogen")
	}
	log := b.read("log")
	for _, want := range wants {
		if !strings.Contains(log, want) {
			b.t.Errorf("es fehlt %q:\n%s", want, log)
		}
	}
}

// TestProzesseNurDesKontos: Die Sitzungen enden mit der Sperre - samt der
// root-Shell hinter einem sudo, aber nie die von root oder des
// Management-Zugangs.
func TestProzesseNurDesKontos(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.process(100, 1, 1000)
		box.process(101, 100, 0) // root-Shell hinter sudo
		box.process(102, 101, 0)
		box.process(200, 1, 0)
		box.process(300, 1, 1001)
		if code, _ := box.run(script.lock, ""); code != 0 {
			t.Fatalf("sperren: exit %d", code)
		}
		for pid, want := range map[string]bool{"100": false, "101": false, "102": false, "200": true, "300": true} {
			_, err := os.Stat(box.path("proc/" + pid))
			if alive := err == nil; alive != want {
				t.Errorf("prozess %s läuft=%v, erwartet %v\n%s", pid, alive, want, box.read("log"))
			}
		}
		box.assertWithdrawn("loginctl terminate-user max")
	})
}

// TestUeberlebendeProzesseSindEinFehler: Lässt sich ein Prozess nicht beenden,
// gilt die Sperre nicht als erledigt und das Konto wird nicht gelöscht.
func TestUeberlebendeProzesseSindEinFehler(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.write("unkillable", "", 0o644)
		box.process(100, 1, 1000)
		for _, run := range []string{script.lock, script.remove} {
			if code, out := box.run(run, ""); code == 0 || !strings.Contains(out, "Prozesse") {
				t.Errorf("exit %d, ausgabe %q", code, out)
			}
		}
		if strings.Contains(box.read("log"), "userdel") {
			t.Errorf("konto mit laufendem prozess gelöscht:\n%s", box.read("log"))
		}
		box.assertWithdrawn("usermod -L max", "usermod -e 1 max")
	})
}

// TestEntfernenEntziehtVorDemLoeschen: Scheitert das Löschen, ist der Zugang
// trotzdem weg, und der Lauf meldet den Fehler.
func TestEntfernenEntziehtVorDemLoeschen(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.fake("userdel", "exit 8\n")
		if code, out := box.run(script.remove, ""); code == 0 || !strings.Contains(out, "besteht weiterhin") {
			t.Errorf("exit %d, ausgabe %q", code, out)
		}
		box.assertWithdrawn("usermod -L max", "usermod -e 1 max", "gpasswd -d max lcm-prof-web")
		if got := box.read(userKeys); got != ownKey {
			t.Errorf("schlüsselblock steht noch: %q", got)
		}
	})
}

// TestEntfernenNachProzessende: Mit laufendem Prozess gelingt das Entfernen,
// weil er vorher endet.
func TestEntfernenNachProzessende(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.process(100, 1, 1000)
		box.fake("userdel", "[ ! -e "+box.path("proc/100")+" ] || exit 8\nrm -f "+box.path(boxUID)+"\n")
		if code, out := box.run(script.remove, ""); code != 0 {
			t.Errorf("exit %d, ausgabe %q", code, out)
		}
		box.assertWithdrawn()
	})
}

// TestGruppenAustrittWirdBelegt: Bleibt das Konto in einer Profilgruppe,
// behielte es deren sudo-Regeln - das ist ein Fehler.
func TestGruppenAustrittWirdBelegt(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.fake("gpasswd", "exit 1\n")
		if code, out := box.run(script.lock, ""); code == 0 || !strings.Contains(out, "lcm-prof-web") {
			t.Errorf("exit %d, ausgabe %q", code, out)
		}
		box.assertWithdrawn("usermod -L max", "usermod -e 1 max")
	})
}

// TestSystemkontoBleibt: Konten unter UID_MIN verlieren die Rechte aus LCM,
// werden aber weder abgelaufen gesetzt noch beendet oder gelöscht.
func TestSystemkontoBleibt(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.write(boxUID, "33\n", 0o644)
		box.process(100, 1, 33)
		for _, run := range []string{script.lock, script.remove} {
			if code, out := box.run(run, ""); code != 0 || !strings.Contains(out, "LCM-WARNUNG") {
				t.Errorf("exit %d, ausgabe %q", code, out)
			}
		}
		box.assertWithdrawn("usermod -L max", "gpasswd -d max lcm-prof-web")
		for _, never := range []string{"userdel", "usermod -e 1", "kill ", "loginctl"} {
			if strings.Contains(box.read("log"), never) {
				t.Errorf("%q auf einem systemkonto:\n%s", never, box.read("log"))
			}
		}
	})
}

// TestManagementZugangUnberuehrt: Ein Konto mit der UID des Management-Zugangs
// bleibt, wie es ist - sonst sperrte sich LCM selbst aus.
func TestManagementZugangUnberuehrt(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		box.write(boxUID, "1001\n", 0o644)
		for _, run := range []string{script.lock, script.remove} {
			if code, _ := box.run(run, ""); code == 0 {
				t.Error("erfolg gemeldet")
			}
		}
		if log := box.read("log"); strings.Contains(log, "usermod") || strings.Contains(log, "userdel") {
			t.Errorf("management-zugang verändert:\n%s", log)
		}
	})
}

// TestProfilwechselEntziehtZuerst: Ein unbrauchbares ~/.ssh hält die Rücknahme
// der alten Rechte nicht auf, auch ohne Namen und Passwort.
func TestProfilwechselEntziehtZuerst(t *testing.T) {
	box := newScriptBox(t, "runuser")
	box.write(userKeys+"/x", "x", 0o600)
	box.write(maxGrant, "max ALL=(ALL) NOPASSWD:ALL\n", 0o600)
	user := *scriptUser
	user.FullName = ""
	script, _ := provisionScript(&user, "", profileEffect{GroupSlug: "db"})
	code, _ := box.run(script, "")
	if code == 0 {
		t.Error("fehler am ~/.ssh verschluckt")
	}
	box.assertWithdrawn("gpasswd -d max lcm-prof-web", "usermod -aG lcm-prof-db max")

	// Die gewünschte Gruppe bleibt, wie sie ist.
	kept := newScriptBox(t, "runuser")
	script, _ = provisionScript(&user, "", profileEffect{GroupSlug: "web"})
	if code, out := kept.run(script, ""); code != 0 || strings.Contains(kept.read("log"), "gpasswd") {
		t.Errorf("exit %d, ausgabe %q, log:\n%s", code, out, kept.read("log"))
	}
}

// TestGruppenAustrittAufBusyBox: Dort fehlt gpasswd, und deluser kennt nur
// "deluser USER" - bleibt delgroup.
func TestGruppenAustrittAufBusyBox(t *testing.T) {
	forEachAccountBox(t, func(t *testing.T, box *scriptBox, script userScript) {
		if err := os.Remove(box.path("bin/gpasswd")); err != nil {
			t.Fatal(err)
		}
		box.fake("deluser", "[ $# -eq 1 ]\n")
		box.fake("delgroup", "echo \"delgroup $*\" >> "+box.path("log")+"\necho 'max users' > "+box.path(boxGroups)+"\n")
		if code, out := box.run(script.lock, ""); code != 0 {
			t.Fatalf("sperren: exit %d %s", code, out)
		}
		box.assertWithdrawn("delgroup max lcm-prof-web")
	})
}
