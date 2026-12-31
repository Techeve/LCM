package router_test

import (
	"net/http"
	"testing"

	"LCM/internal/api/router"
	"LCM/internal/netfilter"
)

// Ist LCM über IPv4 und IPv6 erreichbar, wählt der Browser den Weg je
// Verbindung: Die Fahrkarte kommt dann von einer anderen Adresse als der
// WebSocket.
const (
	clientV4 = "192.0.2.10"
	clientV6 = "2001:db8::10"
)

// localProxy lässt die Kopfzeilen des Tests als Angaben eines Proxys gelten.
func localProxy(t *testing.T) func(*router.Deps) {
	t.Helper()
	proxies, err := netfilter.Parse([]string{"0.0.0.0/32", "127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	return func(d *router.Deps) {
		d.ProxyTrust = netfilter.NewProxyTrustHolder(netfilter.ProxyTrust{Enabled: true, Proxies: proxies})
	}
}

// wantDial öffnet die Konsole und erwartet diesen Status.
func (s *consoleStage) wantDial(t *testing.T, ticket string, header http.Header, want int) {
	t.Helper()
	ws, resp, err := s.dialWith(ticket, header)
	if ws != nil {
		_ = ws.Close()
	}
	if resp == nil {
		t.Fatal(err)
	}
	if resp.StatusCode != want {
		t.Errorf("status %d, erwartet %d", resp.StatusCode, want)
	}
}

func TestKonsoleUeberIPv4UndIPv6(t *testing.T) {
	s := startConsoleStage(t, localProxy(t))
	ticket := s.ticketWith(t, http.Header{"X-Lcm-Session": {s.admin}, "X-Forwarded-For": {clientV4}})
	s.wantDial(t, ticket, http.Header{"X-Forwarded-For": {clientV6}}, 101)
	s.wantDial(t, ticket, http.Header{"X-Forwarded-For": {clientV6}}, 401) // schon eingelöst
}

// Meldet sich der Browser per Cookie an, kommt es beim Verbinden mit. Ohne das
// Cookie derselben Sitzung nützt eine mitgelesene Fahrkarte nichts.
func TestKonsoleVerlangtDasCookieDerSitzung(t *testing.T) {
	s := startConsoleStage(t, localProxy(t))
	setSessionMode(t, s.app, "cookie", true)
	login := func(from string) http.Header {
		b := cookieBrowser(t, s.app)
		b.login(nil)
		return http.Header{
			"Cookie":            {sessionCookie + "=" + b.cookies[sessionCookie].Value + "; " + csrfCookie + "=" + b.cookies[csrfCookie].Value},
			"X-Csrf-Token":      {b.cookies[csrfCookie].Value},
			"X-Forwarded-Proto": {"https"},
			"X-Forwarded-For":   {from},
		}
	}
	mine, other := login(clientV4), login(clientV4)
	ticket := s.ticketWith(t, mine)

	s.wantDial(t, ticket, http.Header{"X-Forwarded-For": {clientV4}}, 401)
	s.wantDial(t, ticket, other, 401)
	moved := mine.Clone()
	moved.Set("X-Forwarded-For", clientV6)
	s.wantDial(t, ticket, moved, 101)
}
