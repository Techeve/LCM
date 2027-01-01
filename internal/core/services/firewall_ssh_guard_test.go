package services

import (
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// zone sind die SSH-Freigaben eines Falls; dieselben gelten dauerhaft und zur
// Laufzeit, solange runtimeOnly bzw. permanentOnly nicht gesetzt ist.
type zone struct {
	ports, richRules, services string
	runtimeOnly, permanentOnly bool
}

func (z zone) write(box *scriptBox) {
	for kind, content := range map[string]string{"ports": z.ports, "rich-rules": z.richRules, "services": z.services} {
		dauerhaft, laufzeit := content, content
		if z.runtimeOnly {
			dauerhaft = ""
		}
		if z.permanentOnly {
			laufzeit = ""
		}
		box.write("fw/"+kind, dauerhaft, 0o644)
		box.write("fw/run/"+kind, laufzeit, 0o644)
	}
}

// TestFirewalldEntfernenKapptDenSSHZugangNicht: Protokoll TCP und TCP-Quell-Ports
// bleiben, solange der SSH-Port nicht eigens freigegeben ist. Alles andere aus
// derselben Anfrage wird entfernt.
func TestFirewalldEntfernenKapptDenSSHZugangNicht(t *testing.T) {
	carriers := []domain.FirewallOpening{
		{Kind: domain.FirewallProtocol, Entry: "tcp"},
		{Kind: domain.FirewallProtocol, Entry: "6"},
		{Kind: domain.FirewallSourcePort, Entry: "53/tcp"},
	}
	harmless := []domain.FirewallOpening{
		{Kind: domain.FirewallProtocol, Entry: "gre"},
		{Kind: domain.FirewallSourcePort, Entry: "53/udp"},
	}
	rich := func(middle string) string { return "rule " + middle + " accept\n" }
	const port = `port port="2222" protocol="tcp"`
	cases := map[string]struct {
		zone     zone
		sshPort  int
		lcmIP    string
		released bool
	}{
		"nichts":                   {zone{ports: "443/tcp\n2222/udp\n"}, 2222, "10.0.0.5", false},
		"port":                     {zone{ports: "2222/tcp\n"}, 2222, "10.0.0.5", true},
		"portbereich":              {zone{ports: "2000-3000/tcp\n"}, 2222, "", true},
		"nur zur laufzeit":         {zone{ports: "2222/tcp\n", runtimeOnly: true}, 2222, "10.0.0.5", false},
		"nur dauerhaft":            {zone{ports: "2222/tcp\n", permanentOnly: true}, 2222, "10.0.0.5", false},
		"dienst ssh":               {zone{services: "ssh\n"}, 22, "10.0.0.5", true},
		"dienst ssh, anderer port": {zone{services: "ssh\n"}, 2222, "10.0.0.5", false},
		"rich-rule":                {zone{richRules: rich(`family="ipv4" ` + port)}, 2222, "10.0.0.5", true},
		"rich-rule dienst":         {zone{richRules: "rule service name=\"ssh\" accept\n"}, 22, "", true},
		"quelle deckt lcm":         {zone{richRules: rich(`family="ipv4" source address="10.0.0.0/24" ` + port)}, 2222, "10.0.0.5", true},
		"quelle ist lcm":           {zone{richRules: rich(`family="ipv6" source address="fd00::5" ` + port)}, 2222, "fd00::5", true},
		"fremde quelle":            {zone{richRules: rich(`family="ipv4" source address="192.0.2.0/24" ` + port)}, 2222, "10.0.0.5", false},
		"quelle verneint":          {zone{richRules: rich(`family="ipv4" source NOT address="10.0.0.0/24" ` + port)}, 2222, "10.0.0.5", false},
		"lcm unbekannt":            {zone{richRules: rich(`family="ipv4" source address="10.0.0.0/24" ` + port)}, 2222, "", false},
		"andere familie":           {zone{richRules: rich(`family="ipv6" ` + port)}, 2222, "10.0.0.5", false},
		"rich-rule verwirft":       {zone{richRules: "rule family=\"ipv4\" " + port + " drop\n"}, 2222, "10.0.0.5", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			box := newFirewalldBox(t)
			c.zone.write(box)
			for _, file := range []string{"fw/", "fw/run/"} {
				box.write(file+"protocols", "tcp\n6\ngre\n", 0o644)
				box.write(file+"source-ports", "53/tcp\n53/udp\n", 0o644)
			}
			server := *firewalldServer
			server.SSHPort, server.LCMSourceIP = c.sshPort, c.lcmIP

			output, after, err := closeAndReread(newBoxConn(t, box), &server, slices.Concat(carriers, harmless), nil)

			left := firewalldOpenings(after)
			for _, o := range harmless {
				if slices.Contains(left, o) {
					t.Errorf("%s %s blieb stehen: %s", o.Kind, o.Entry, output)
				}
			}
			for _, o := range carriers {
				if slices.Contains(left, o) == c.released {
					t.Errorf("%s %s: noch offen %v, SSH eigens frei %v", o.Kind, o.Entry, !c.released, c.released)
				}
				if !c.released && !strings.Contains(output, "LCM: nicht entfernt - "+o.Kind+" "+o.Entry) {
					t.Errorf("ausgabe nennt %s %s nicht: %s", o.Kind, o.Entry, output)
				}
			}
			if (err != nil) == c.released {
				t.Errorf("fehler %v, SSH eigens frei %v: %s", err, c.released, output)
			}
			if !c.released && !strings.Contains(output, "Firewall-Regeln anwenden") {
				t.Errorf("ausgabe sagt nicht, was zu tun ist: %s", output)
			}
		})
	}
}

// TestHelperLiestDenDauerhaftenStand: Auch eingeschränkt sieht LCM, was nach
// einem Neustart gilt.
func TestHelperLiestDenDauerhaftenStand(t *testing.T) {
	box := newFirewalldBox(t)
	zone{ports: "2222/tcp\n", permanentOnly: true}.write(box)
	code, out := box.run(helperCall("firewall_status firewalld-permanent"), "")
	if code != 0 || !strings.Contains(out, "2222/tcp") {
		t.Errorf("exit %d: %s", code, out)
	}
	if _, out = box.run(helperCall("firewall_status firewalld"), ""); strings.Contains(out, "2222/tcp") {
		t.Errorf("laufzeit nennt den nur dauerhaften port: %s", out)
	}
}
