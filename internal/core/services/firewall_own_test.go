package services

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

func ownListeners(ports map[int][]string) func() ([]domain.ListeningPort, error) {
	return func() ([]domain.ListeningPort, error) {
		var out []domain.ListeningPort
		for _, p := range []int{80, 9310, 9320, 9330} {
			if roles, ok := ports[p]; ok {
				out = append(out, domain.ListeningPort{Port: p, Proto: "tcp", LcmRoles: roles})
			}
		}
		return out, nil
	}
}

// TestEigenePortsAmLcmHost: Ohne die eigenen Ports sperrte „Anwenden“ auf dem
// LCM-Host die Oberfläche aus. Ein abgeschalteter Dienst steht nicht in der
// Liste und wird nicht freigegeben, eine eigene Regel des Betreibers bleibt.
func TestEigenePortsAmLcmHost(t *testing.T) {
	host := &domain.Server{Host: "127.0.0.1", SSHPort: 22}
	own := ownListeners(map[int][]string{9310: {domain.LcmRoleUI}, 9320: {domain.LcmRoleAgent}})
	mine := domain.FirewallRule{Port: 9310, Proto: "tcp", SourceIPs: []string{"10.0.0.0/8"}}

	rules := []domain.FirewallRule{mine}
	got, err := withOwnPorts(host, rules, rules, own)
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.FirewallRule{mine, {Port: 9320, Proto: "tcp", IPVersion: "any", Comment: "LCM selbst: Agent"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("regeln = %+v, erwartet %+v", got, want)
	}

	other := &domain.Server{Host: "10.0.0.5", SSHPort: 22}
	if got, _ = withOwnPorts(other, nil, nil, own); len(got) != 0 {
		t.Errorf("fremder Server bekam LCM-Ports: %+v", got)
	}
	// Ohne die Liste wird nicht angewendet, sonst sperrt LCM sich aus.
	broken := func() ([]domain.ListeningPort, error) { return nil, errors.New("kaputt") }
	if _, err := withOwnPorts(host, nil, nil, broken); err == nil {
		t.Error("Fehler verschluckt")
	}
}

const gewachsenesRegelwerk = `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif "lo" accept
		tcp dport 22 accept
		tcp dport { 80, 443 } accept comment "Web"
		ip saddr 10.0.0.0/8 tcp dport 5432 accept comment "Datenbank"
		udp dport 51820 counter packets 3 bytes 120 accept
		tcp dport 9000-9002 accept
		tcp dport 23 drop
		jump dienste
	}

	chain dienste {
		meta nfproto ipv4 tcp dport 8443 accept
	}

	chain ausgang {
		type filter hook output priority filter; policy accept;
		tcp dport 25 accept
	}

	chain unbenutzt {
		tcp dport 6666 accept
	}
}
table inet lcm {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 9310 accept comment "LCM selbst: GUI"
		ip saddr { 192.0.2.1, 192.0.2.2 } tcp dport 3000 accept
		ip6 saddr { 2001:db8::/32 } tcp dport 3000 accept
	}
}
`

// TestParseNftRuleset liest, was auf dem System eingehend freigegeben ist: aus
// allen Tabellen, mit Protokoll, Quellen und Bemerkung. SSH ist immer frei,
// Ausgehendes und unbenutzte Ketten zählen nicht.
func TestParseNftRuleset(t *testing.T) {
	want := []domain.FirewallRule{
		{Port: 80, Proto: "tcp", IPVersion: "any", Comment: "Web"},
		{Port: 443, Proto: "tcp", IPVersion: "any", Comment: "Web"},
		{Port: 3000, Proto: "tcp", IPVersion: "any", SourceIPs: []string{"192.0.2.1", "192.0.2.2", "2001:db8::/32"}},
		{Port: 5432, Proto: "tcp", IPVersion: "any", SourceIPs: []string{"10.0.0.0/8"}, Comment: "Datenbank"},
		{Port: 8443, Proto: "tcp", IPVersion: "v4"},
		{Port: 9000, Proto: "tcp", IPVersion: "any"},
		{Port: 9001, Proto: "tcp", IPVersion: "any"},
		{Port: 9002, Proto: "tcp", IPVersion: "any"},
		{Port: 9310, Proto: "tcp", IPVersion: "any", Comment: "LCM selbst: GUI"},
		{Port: 51820, Proto: "udp", IPVersion: "any"},
	}
	got := parseNftRuleset(gewachsenesRegelwerk, 22)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseNftRuleset:\n got %+v\nwant %+v", got, want)
	}
	if got := parseNftRuleset("", 22); len(got) != 0 {
		t.Errorf("leeres Regelwerk: %+v", got)
	}
}

// TestNftOwnDrop: Nur eine eingehende Kette des Betreibers, die alles Übrige
// sperrt, zählt als eigene Firewall.
func TestNftOwnDrop(t *testing.T) {
	chain := func(table, policy string, rules ...string) string {
		return "table " + table + " {\n\tchain input {\n\t\ttype filter hook " + policy + "\n\t\t" +
			strings.Join(rules, "\n\t\t") + "\n\t}\n}\n"
	}
	const accept, drop = "input priority filter; policy accept;", "input priority filter; policy drop;"
	cases := map[string]struct {
		out  string
		want bool
	}{
		"Vorgabe sperren":            {chain("inet filter", drop, "tcp dport 22 accept"), true},
		"letzte Regel sperrt":        {chain("ip filter", accept, "tcp dport 22 accept", "counter packets 3 bytes 180 drop"), true},
		"letzte Regel weist ab":      {chain("inet filter", accept, "reject with icmpx admin-prohibited"), true},
		"sperrt nur eine Quelle":     {chain("ip crowdsec", accept, "ip saddr @blacklists drop"), false},
		"Sperre steht nicht zuletzt": {chain("ip filter", accept, "tcp dport 23 drop", "tcp dport 22 accept"), false},
		"nur weitergeleitet":         {chain("ip filter", "forward priority filter; policy drop;", "accept"), false},
		"nur IPv6":                   {chain("ip6 filter", drop, "accept"), false},
		"nur LCMs Tabelle":           {chain("inet lcm", drop, "tcp dport 22 accept"), false},
		"kein Regelwerk":             {"", false},
	}
	for name, c := range cases {
		if got := nftOwnDrop(c.out); got != c.want {
			t.Errorf("%s: %v, erwartet %v", name, got, c.want)
		}
	}
}

// TestAusgelesenesAlsRegeln: Angezeigt wird alles Ausgelesene. Als Regel des
// Betreibers zählen die eigenen Ports von LCM nicht, sie folgen den Diensten.
func TestAusgelesenesAlsRegeln(t *testing.T) {
	found := firewallRulesJSON([]domain.FirewallRule{
		{Port: 51820, Proto: "udp"}, {Port: 9310, Proto: "tcp", Comment: "LCM selbst: GUI"},
	})
	got := firewallRulesFromServer(&domain.Server{FirewallFound: found, FirewallAllowedPorts: "9310,51820"})
	if len(got) != 1 || got[0].Port != 51820 || got[0].Proto != "udp" {
		t.Errorf("regeln = %+v", got)
	}
	// Der Portscan vergleicht mit dem, was offen ist, also auch mit den eigenen.
	view := firewallView(&domain.Server{SSHPort: 22, FirewallRules: "[]", FirewallFound: found})
	if !view.covers(9310, "v4") || view.covers(9999, "v4") {
		t.Errorf("portvergleich: %+v", view.rules)
	}
}
