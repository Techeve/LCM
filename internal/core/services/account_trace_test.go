package services

import (
	"slices"
	"strings"
	"testing"
)

// TestEntfernenNurMitSpur: Ohne laufenden Abgleich entfernt LCM ein Konto nur,
// wenn es auf dem Server Schlüsselblock, sudo-Datei oder Profilgruppe von LCM
// trägt.
func TestEntfernenNurMitSpur(t *testing.T) {
	scripts := map[string]string{
		"voll":   accountScript("lcm_remove_traced_account max lcm-svc"),
		"helper": helperCall("SUDO_USER=lcm-svc; user_remove_traced max"),
	}
	for _, tc := range []struct {
		name    string
		keys    string
		grant   bool
		group   string
		removed bool
	}{
		{name: "ohne spur", keys: ownKey},
		{name: "ohne schlüsseldatei"},
		{name: "schlüsselblock", keys: ownKey + wantBlock, removed: true},
		{name: "sudo-datei", keys: ownKey, grant: true, removed: true},
		{name: "profilgruppe", keys: ownKey, group: "lcm-prof-web", removed: true},
	} {
		for mode, script := range scripts {
			for _, switcher := range []string{"runuser", "su"} {
				t.Run(tc.name+"/"+mode+"/"+switcher, func(t *testing.T) {
					box := newScriptBox(t, switcher)
					box.write(boxGroups, "max users "+tc.group+"\n", 0o644)
					if tc.keys != "" {
						box.write(userKeys, tc.keys, 0o600)
					}
					if tc.grant {
						box.write(maxGrant, "max ALL=(ALL) NOPASSWD:ALL\n", 0o600)
					}

					code, out := box.run(script, "")

					if code != 0 {
						t.Fatalf("exit %d: %s", code, out)
					}
					log := box.read("log")
					if removed := strings.Contains(log, "userdel -r max"); removed != tc.removed {
						t.Errorf("entfernt=%v, erwartet %v\n%s", removed, tc.removed, log)
					}
					var kept []string
					if !tc.removed {
						kept = []string{"max"}
						if strings.Contains(log, "usermod") || box.read(userKeys) != tc.keys {
							t.Errorf("konto ohne spur angefasst:\n%s", log)
						}
					}
					if got := KeptAccounts(out); !slices.Equal(got, kept) {
						t.Errorf("gemeldet %v, erwartet %v: %s", got, kept, out)
					}
				})
			}
		}
	}
}
