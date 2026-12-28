package router_test

import (
	"context"
	"net/http"
	"runtime"
	"sync"
	"testing"

	"LCM/internal/core/services"
)

// Sind alle Plätze für Passwortprüfungen belegt, wird die Anmeldung abgewiesen,
// ohne zu rechnen - und zählt nicht als Fehlversuch.
func TestAnmeldungBeiVollerAuslastung(t *testing.T) {
	app := newTestApp(t)
	const body = `{"username":"admin","password":"test-admin-passwort"}`
	login := func() *http.Response { return doRequest(t, app, "POST", "/api/v1/auth/login", "", body) }

	release := make(chan struct{})
	var running, held sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		running.Add(1)
		held.Go(func() {
			_ = services.WithPasswordSlot(context.Background(), func() {
				running.Done()
				<-release
			})
		})
	}
	running.Wait()

	var attempts sync.WaitGroup
	for range 5 {
		attempts.Go(func() {
			r := login()
			if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
				t.Errorf("bei voller auslastung: %d, Retry-After %q", r.StatusCode, r.Header.Get("Retry-After"))
			}
		})
	}
	attempts.Wait()
	close(release)
	held.Wait()

	if r := login(); r.StatusCode != http.StatusOK {
		t.Errorf("danach: %d", r.StatusCode)
	}
}
