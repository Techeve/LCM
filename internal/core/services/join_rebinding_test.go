package services_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"LCM/internal/core/services"
	"LCM/internal/infrastructure/netguard"
	"LCM/internal/storage/repositories"
)

// switchingDNS beantwortet die erste Frage nach einer IPv4-Adresse mit first
// (leer = unbekannter Name) und jede weitere mit 127.0.0.1.
func switchingDNS(t *testing.T, first string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(r)
		if q := r.Question[0]; q.Qtype == dns.TypeA {
			ip := "127.0.0.1"
			if asked.Add(1) == 1 {
				ip = first
			}
			if rr, err := dns.NewRR(q.Name + " 0 IN A " + ip); ip != "" && err == nil {
				reply.Answer = append(reply.Answer, rr)
			}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	resolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() {
		net.DefaultResolver = resolver
		_ = pc.Close()
	})
}

// Ein Name, der bei der Prüfung noch woandershin zeigt oder unbekannt ist,
// bringt einen Verwalter trotzdem nicht auf den LCM-Rechner.
func TestVerwalterKommtNichtPerWechselndemNamenAufDenLcmRechner(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	env := newTestEnv(t)
	for name, first := range map[string]string{"andere Adresse": "192.0.2.1", "unbekannt": ""} {
		t.Run(name, func(t *testing.T) {
			switchingDNS(t, first)
			fp, err := env.Servers.ProbeDSM(repositories.ScopeManager(7), "wechselt.angreifer.test", port)
			if fp != "" || !errors.Is(err, services.ErrLoopbackAdminOnly) {
				t.Errorf("fingerprint %q, Fehler %v", fp, err)
			}
			if fp, err := env.Servers.ProbeDSM(repositories.ScopeAll(), "wechselt.angreifer.test", port); fp == "" {
				t.Errorf("administrator: %v", err)
			}
		})
	}
}

// Dasselbe gilt für SSH in jedem Weg, auf dem ein Verwalter eine Adresse
// eingibt. Administratoren betrifft die Sperre nicht.
func TestVerwalterVerbindetNurGeprueft(t *testing.T) {
	env := newTestEnv(t)
	env.Dialer.FailGuarded = netguard.ErrBlocked
	manager := repositories.ScopeManager(7)
	router := services.RouterOSRequest{Scope: manager, Name: "router", Host: "router.test", LoginUser: "admin",
		LoginPassword: "geheim", ConfirmedFingerprint: env.Dialer.Fingerprint}
	for name, run := range map[string]func() error{
		"Fingerprint": func() error { _, err := env.Servers.Probe(manager, "web.test", 22); return err },
		"SSH":         func() error { _, err := env.Servers.Join(joinRequest(env, manager, "web", "web.test")); return err },
		"RouterOS":    func() error { _, err := env.Servers.CreateRouterOSServer(router); return err },
	} {
		if err := run(); !errors.Is(err, services.ErrLoopbackAdminOnly) {
			t.Errorf("%s: erwartet ErrLoopbackAdminOnly, bekam %v", name, err)
		}
	}
	if env.Dialer.LoginAuth != "" {
		t.Error("es wurde angemeldet")
	}
	joinTestServer(t, env, "web") // als Administrator
}

// Den LCM-Rechner trägt nur ein Administrator ein. Seine Verwalter verbinden ihn
// weiter neu - aber keinen anderen Rechner, auf den der Name inzwischen zeigt.
func TestVerwalterVerbindetBestehendenLcmRechnerNeu(t *testing.T) {
	for name, tc := range map[string]struct {
		fingerprint string
		want        error
	}{
		"bekannter Schlüssel": {"", nil},
		"anderer Schlüssel":   {"SHA256:lcm-rechner", services.ErrLoopbackAdminOnly},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			scope := managerOf(t, env, id)
			markUnreachable(t, env, id)
			env.Dialer.FailGuarded = netguard.ErrBlocked
			if tc.fingerprint != "" {
				env.Dialer.Fingerprint = tc.fingerprint
			}
			_, err := env.Servers.Reconnect(scope, services.ReconnectRequest{
				ID: id, LoginPassword: "geheim", ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "tester",
			})
			if !errors.Is(err, tc.want) {
				t.Errorf("Fehler %v, erwartet %v", err, tc.want)
			}
		})
	}
}
