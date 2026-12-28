package domain

import "testing"

// TestPointsToOwnMachine: Alles, womit eine Verbindung auf dem eigenen Rechner
// landet - auch Schreibweisen, die nicht als LCM-Host gelten.
func TestPointsToOwnMachine(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{" LocalHost ", true},
		{"localhost.", true},
		{"lcm.localhost", true},
		{"localhost.localdomain", true},
		{"ip6-localhost", true},
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"127.1", true},
		{"127.0x1", true},
		{"0x7f000001", true},
		{"0.0.0.0", true},
		{"::1", true},
		{"[::1]", true},
		{"::1%lo", true},
		{"0:0:0:0:0:0:0:1", true},
		{"::ffff:127.0.0.1", true},
		{"::", true},
		{"10.0.0.5", false},
		{"2001:db8::1", false},
		{"web01.example.com", false},
		{"localhost.example.com", false},
		{"db1", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := PointsToOwnMachine(tc.host); got != tc.want {
			t.Errorf("PointsToOwnMachine(%q) = %v, erwartet %v", tc.host, got, tc.want)
		}
	}
}

// TestFindLcmHost: Nur ein eindeutiger Treffer ist der LCM-Host. Bei mehreren
// entschiede sonst die Sortierung nach Namen, wohin Dienste und Zugangsdaten
// gehen.
func TestFindLcmHost(t *testing.T) {
	local := Server{Name: "lcm", Host: "localhost", SSHPort: 22}
	second := Server{Name: "aaa", Host: "127.0.0.1", SSHPort: 22}
	remote := Server{Name: "web", Host: "10.0.0.5", SSHPort: 22}
	forward := Server{Name: "nat", Host: "127.0.0.1", SSHPort: 2222}
	agent := Server{Name: "aaa", Host: "127.0.0.1", SSHPort: 22, Transport: TransportAgent}
	cases := []struct {
		name    string
		servers []Server
		want    string
	}{
		{"keiner", []Server{remote, forward}, ""},
		{"genau einer", []Server{remote, local, forward}, "lcm"},
		{"zwei Kandidaten", []Server{second, local}, ""},
		{"Agent-Server zählt nie", []Server{agent}, ""},
		{"Agent-Server macht nicht mehrdeutig", []Server{agent, local}, "lcm"},
		{"leer", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if host := FindLcmHost(tc.servers); host != nil {
				got = host.Name
			}
			if got != tc.want {
				t.Errorf("FindLcmHost = %q, erwartet %q", got, tc.want)
			}
		})
	}
}
