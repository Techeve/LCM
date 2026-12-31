package synology

import (
	"net/url"
	"testing"
)

func TestAdresseDerSchnittstelle(t *testing.T) {
	cases := []struct{ host, want string }{
		{"nas.example.org", "nas.example.org:5001"},
		{"192.0.2.5", "192.0.2.5:5001"},
		{"2001:db8::5", "[2001:db8::5]:5001"},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			u, err := url.Parse(New(Config{Host: tc.host, Port: 5001}).base)
			if err != nil {
				t.Fatalf("Adresse ist ungültig: %v", err)
			}
			if u.Host != tc.want {
				t.Errorf("Host = %q, erwartet %q", u.Host, tc.want)
			}
		})
	}
}
