package router_test

import (
	"fmt"
	"testing"
)

// failedLogins versucht je Adresse eine Anmeldung mit einem anderen Namen, damit
// die Sperre je Konto nicht greift, und zählt die gebremsten.
func failedLogins(t *testing.T, addrs []string) (blocked int) {
	t.Helper()
	app, _, _ := networkApp(t, &hubStub{})
	for i, addr := range addrs {
		body := fmt.Sprintf(`{"username":"rate-%d","password":"falsch-falsch"}`, i)
		if doRequestWithHeaders(t, app, "POST", "/api/v1/auth/login", "", body, fromAddr(addr)).StatusCode == 429 {
			blocked++
		}
	}
	return blocked
}

func addresses(n int, format string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i+1)
	}
	return out
}

// Ein IPv6-Anschluss hat ein ganzes /64. Wer je Versuch die Adresse wechselt,
// umginge sonst die Bremse. Fünf Vertipper sperren dagegen nicht das ganze Netz.
func TestAnmeldebremseZaehltIPv6JeNetz(t *testing.T) {
	cases := []struct {
		name  string
		addrs []string
		want  int
	}{
		{"wechselnde Adressen eines Netzes", addresses(20, "2001:db8:1:1::%x"), 5},
		{"verschiedene Netze", addresses(20, "2001:db8:1:%x::1"), 0},
		{"verschiedene IPv4-Adressen", addresses(20, "192.0.2.%d"), 0},
		{"einige Vertipper im selben Netz", addresses(14, "2001:db8:1:1::%x"), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := failedLogins(t, tc.addrs); got != tc.want {
				t.Errorf("%d gebremst, erwartet %d", got, tc.want)
			}
		})
	}
}

// Der Passwort-Reset verschickt Mails und zählt genauso.
func TestPasswortResetBremseZaehltIPv6JeNetz(t *testing.T) {
	app, _, _ := networkApp(t, &hubStub{})
	blocked := 0
	for _, addr := range addresses(20, "2001:db8:1:1::%x") {
		if doRequestWithHeaders(t, app, "POST", "/api/v1/auth/password-reset", "", `{"email":"nicht@example.org"}`, fromAddr(addr)).StatusCode == 429 {
			blocked++
		}
	}
	if blocked != 5 {
		t.Errorf("%d gebremst, erwartet 5", blocked)
	}
}
