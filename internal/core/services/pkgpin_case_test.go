package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// RPM- und Arch-Namen tragen Großbuchstaben. Früher angelegte Pins liegen
// kleingeschrieben vor und müssen trotzdem greifen - mit dem echten Namen in
// den Schutz- und Sperrdateien.

const mixedCaseInstalled = `printf 'Leap-release\nNetworkManager\nbash\n'`

func TestPinNamesKeepTheirCase(t *testing.T) {
	got, err := validPinName(" NetworkManager ")
	if err != nil || got != "NetworkManager" {
		t.Errorf("validPinName = %q, %v", got, err)
	}
}

func TestPinScriptsMatchRealPackageNames(t *testing.T) {
	cases := []struct {
		name string
		pins []domain.PackagePin
	}{
		{"alt, klein", []domain.PackagePin{{Name: "networkmanager", NoRemove: true, Hold: true}, {Name: "leap-*", Hold: true}}},
		{"neu", []domain.PackagePin{{Name: "NetworkManager", NoRemove: true, Hold: true}, {Name: "Leap-*", Hold: true}}},
	}
	for _, c := range cases {
		for _, restricted := range []bool{false, true} {
			for _, mgr := range []string{pkgDnf, pkgZypper} {
				a := newHoldAttrappe(t)
				a.schreib("rpm", "#!/bin/sh\n"+mixedCaseInstalled+"\n", 0o755)
				cmd := exec.Command(a.sh, "-c", pinTestRedirect(pkgPinScript(restricted, mgr, c.pins), a.dir))
				cmd.Env = []string{"PATH=" + a.bin + ":/usr/bin:/bin"}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s %s restricted=%v: %v\n%s", c.name, mgr, restricted, err, out)
				}
				if got := a.holds(); got != "Leap-release,NetworkManager" {
					t.Errorf("%s %s restricted=%v: Holds %q", c.name, mgr, restricted, got)
				}
				if mgr == pkgDnf {
					if got := a.menge(a.dir + dnfPinFile); got != "NetworkManager" {
						t.Errorf("%s restricted=%v: Schutzdatei %q", c.name, restricted, got)
					}
				}
			}
		}
	}
}

func TestPacmanPinFileNamesRealPackages(t *testing.T) {
	a := newHoldAttrappe(t)
	a.schreib("pacman", "#!/bin/sh\n"+mixedCaseInstalled+"\n", 0o755)
	pins := []domain.PackagePin{{Name: "networkmanager", NoRemove: true}, {Name: "bash", Hold: true}}
	cmd := exec.Command(a.sh, "-c", pinTestRedirect(pkgPinScript(false, pkgPacman, pins), a.dir))
	cmd.Env = []string{"PATH=" + a.bin + ":/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	file, _ := os.ReadFile(a.dir + pacmanPinFile)
	for _, want := range []string{"HoldPkg = networkmanager NetworkManager\n", "IgnorePkg = bash\n"} {
		if !strings.Contains(string(file), want) {
			t.Errorf("pacman-Datei ohne %q:\n%s", want, file)
		}
	}
}

func TestAutoremoveKeepsMixedCasePins(t *testing.T) {
	pins := []domain.PackagePin{{Name: "networkmanager", NoRemove: true}, {Name: "leap-*", NoRemove: true}}
	for _, mgr := range []string{pkgZypper, pkgPacman} {
		a := newHoldAttrappe(t)
		log := filepath.Join(a.dir, "removed")
		// Probelauf und Entfernen sehen nur, was kein Pin hält: htop.
		a.schreib("zypper", "#!/bin/sh\ncase \"$*\" in *--unneeded*) "+
			`printf 'S | R | Name\n--+---+-----\ni | r | Leap-release\ni | r | NetworkManager\ni | r | htop\n'`+
			" ;; *--dry-run*) "+`printf '<to-remove>\n<solvable type="package" name="htop"/>\n</to-remove>\n</install-summary>\n'`+
			" ;; *remove*) echo \"$@\" > "+log+" ;; esac\n", 0o755)
		a.schreib("pacman", "#!/bin/sh\ncase \"$*\" in -Qdtq) "+
			`printf 'Leap-release\nNetworkManager\nhtop\n'`+
			" ;; *--print*) echo htop ;; *) echo \"$@\" > "+log+" ;; esac\n", 0o755)
		cmd := exec.Command(a.sh, "-c", pkgAutoremoveScriptWithPins(mgr, pins))
		cmd.Env = []string{"PATH=" + a.bin + ":/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", mgr, err, out)
		}
		removed, _ := os.ReadFile(log)
		if strings.Contains(string(removed), "NetworkManager") || strings.Contains(string(removed), "Leap") ||
			!strings.Contains(string(removed), "htop") {
			t.Errorf("%s entfernt: %q", mgr, removed)
		}
	}
}
