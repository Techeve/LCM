package services

import (
	"strings"
	"testing"
)

// TestSchreibenImServiceHomeNurAlsServiceUser: Das Home gehört dem
// Service-User. Als root folgte jeder Schreibzugriff einem Link, den er dort
// hinlegt.
func TestSchreibenImServiceHomeNurAlsServiceUser(t *testing.T) {
	steps := append(serviceKeySteps("lcm-svc", "ssh-ed25519 AAAA lcm"), restrictedProvisionScript("lcm-svc")...)
	for _, step := range steps {
		asUser := strings.HasPrefix(step, "{ if command -v runuser")
		ownDir := strings.HasPrefix(step, "{ [ ! -d ") && strings.Contains(step, "chown -h ")
		if strings.Contains(step, "/home/lcm-svc") && !asUser && !ownDir {
			t.Errorf("schritt fasst das home als root an: %.120s", step)
		}
	}
}

// TestServiceSchluesselUndWrapper führt die Schritte aus.
func TestServiceSchluesselUndWrapper(t *testing.T) {
	box := newScriptBox(t, "runuser")
	const pubLine = "ssh-ed25519 AAAA lcm@web's"
	steps := append(serviceKeySteps("lcm-svc", pubLine), shimSteps("lcm-svc")...)
	if code, out := box.run(strings.Join(steps, " && "), ""); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	home := "falle/lcm-svc/"
	if got := box.read(home + ".ssh/authorized_keys"); got != pubLine+"\n" {
		t.Errorf("schlüssel: %q", got)
	}
	if got := box.read(home + ".lcm/sudo-bin/lcm-helper"); got != "#!/bin/sh\nexec sudo -n "+lcmHelperPath+" \"$@\"\n" {
		t.Errorf("wrapper: %q", got)
	}
}
