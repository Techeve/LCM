package main

import "testing"

// TestListenHostOfWeitetNieAus: Ein Tippfehler in shared_tls_listen darf den
// gemeinsamen Port nicht auf alle Adressen legen.
func TestListenHostOfWeitetNieAus(t *testing.T) {
	cases := []struct{ addr, want string }{
		{"", ""},
		{":443", ""},
		{"443", ""},
		{"127.0.0.1:8443", "127.0.0.1"},
		{"[::1]:443", "::1"},
		{"127.0.0.1", "127.0.0.1"},
		{"::1:443", "127.0.0.1"},
		{"192.168.1.5", "127.0.0.1"},
		{"localhost;443", "127.0.0.1"},
	}
	for _, tc := range cases {
		if got := listenHostOf(tc.addr); got != tc.want {
			t.Errorf("%q: %q, erwartet %q", tc.addr, got, tc.want)
		}
	}
}
