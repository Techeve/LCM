package services

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

var acceptTarget = domain.FirewallOpening{Kind: "target", Entry: "ACCEPT"}

// targetBox ist eine Zone mit freigegebenem SSH-Port und dem genannten Ziel zur
// Laufzeit bzw. dauerhaft ("" = default).
func targetBox(t *testing.T, runtime, permanent string) *scriptBox {
	t.Helper()
	box := newFirewalldBox(t)
	zone{ports: "2222/tcp\n"}.write(box)
	for file, target := range map[string]string{"fw/run/target": runtime, "fw/target": permanent} {
		if target != "" {
			box.write(file, target+"\n", 0o644)
		}
	}
	return box
}

// targetModes sind Voll- und eingeschränkter Modus.
var targetModes = map[string]bool{"voll": false, "helper": true}

func targetStatus(box *scriptBox, restricted bool) string {
	cmd := firewalldStatusCmd
	if restricted {
		cmd = helperCall("firewall_status firewalld")
	}
	_, out := box.run(cmd, "")
	return out
}

// TestFirewalldZielAcceptWirdGemeldet: Erlaubt die Zone alles, nennt LCM das,
// ob zur Laufzeit oder erst nach dem nächsten Neuladen. Andere Ziele sperren.
func TestFirewalldZielAcceptWirdGemeldet(t *testing.T) {
	cases := map[string]struct {
		runtime, permanent string
		open               bool
	}{
		"ohne ziel":     {"", "", false},
		"default":       {"default", "default", false},
		"drop":          {"DROP", "DROP", false},
		"reject":        {"%%REJECT%%", "%%REJECT%%", false},
		"beide":         {"ACCEPT", "ACCEPT", true},
		"nur laufzeit":  {"ACCEPT", "default", true},
		"nur dauerhaft": {"default", "ACCEPT", true},
	}
	for name, c := range cases {
		for mode, restricted := range targetModes {
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				status := targetStatus(targetBox(t, c.runtime, c.permanent), restricted)
				got := 0
				for _, o := range firewalldOpenings(status) {
					if o == acceptTarget {
						got++
					}
				}
				if want := map[bool]int{true: 1}[c.open]; got != want {
					t.Errorf("%d mal gemeldet, erwartet %d:\n%s", got, want, status)
				}
			})
		}
	}
}

// TestFirewalldAnwendenAendertDasZielNie: Ohne Bestätigung bleibt ACCEPT, das
// Anwenden nennt es aber als offen.
func TestFirewalldAnwendenAendertDasZielNie(t *testing.T) {
	ssh := sshFirewallRule(2222, domain.FirewallSSHSources{})
	quoted := []string{}
	for _, a := range firewalldApplyArgs(ssh, nil) {
		quoted = append(quoted, shellQuote(a))
	}
	scripts := map[string]string{
		"voll":   firewalldEnableScript(ssh, nil),
		"helper": helperCall("firewall_apply firewalld " + strings.Join(quoted, " ")),
	}
	for mode, script := range scripts {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			box := targetBox(t, "ACCEPT", "ACCEPT")
			code, out := box.run(script, "")
			if code != 0 || !strings.Contains(out, "LCM: offen - target ACCEPT") {
				t.Errorf("exit %d: %s", code, out)
			}
			if got := box.read("fw/target"); got != "ACCEPT\n" {
				t.Errorf("ziel geändert: %q", got)
			}
		})
	}
}

// TestFirewalldZielZuruecksetzen: Bestätigt stellt LCM das Ziel auf default,
// aber nur, wenn SSH vorher eigens freigegeben ist.
func TestFirewalldZielZuruecksetzen(t *testing.T) {
	for _, released := range []bool{true, false} {
		box := targetBox(t, "ACCEPT", "ACCEPT")
		if !released {
			zone{ports: "443/tcp\n"}.write(box)
		}
		server := *firewalldServer
		output, after, err := closeAndReread(newBoxConn(t, box), &server, []domain.FirewallOpening{acceptTarget}, func() error { return nil })
		if (err == nil) != released {
			t.Fatalf("ssh frei %v: %v\n%s", released, err, output)
		}
		if open := slices.Contains(firewalldOpenings(after), acceptTarget); open == released {
			t.Errorf("ssh frei %v, noch offen %v:\n%s", released, open, output)
		}
	}
}

// TestFirewalldZielRueckweg: Kommt LCM danach nicht mehr neu hinein, gilt
// wieder ACCEPT.
func TestFirewalldZielRueckweg(t *testing.T) {
	box := targetBox(t, "ACCEPT", "ACCEPT")
	server := *firewalldServer
	output, after, err := closeAndReread(newBoxConn(t, box), &server, []domain.FirewallOpening{acceptTarget},
		func() error { return errors.New("zeitüberschreitung") })
	if err == nil || !slices.Contains(firewalldOpenings(after), acceptTarget) || !strings.Contains(output, "wieder auf ACCEPT") {
		t.Errorf("%v\n%s", err, output)
	}
}

// TestHelperZielNurBekannteWerte: Der Helper setzt nur default oder ACCEPT.
func TestHelperZielNurBekannteWerte(t *testing.T) {
	for _, value := range []string{"DROP", "ACCEPT; id", "", "--reload"} {
		box := targetBox(t, "", "")
		if code, out := box.run(helperCall("firewall_target "+shellQuote(value)), ""); code == 0 {
			t.Errorf("%q angenommen: %s", value, out)
		}
		if got := box.read("fw/target"); got != "" {
			t.Errorf("%q: ziel geändert: %q", value, got)
		}
	}
	box := targetBox(t, "ACCEPT", "ACCEPT")
	if code, out := box.run(helperCall("firewall_target default"), ""); code != 0 || box.read("fw/run/target") != "default\n" {
		t.Errorf("exit %d: %s", code, out)
	}
}
