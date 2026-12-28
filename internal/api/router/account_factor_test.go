package router_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"LCM/internal/infrastructure/totp"

	"github.com/gofiber/fiber/v3"
)

const (
	aktuellesPasswort = `{"current_password":"test-admin-passwort"}`
)

// antwortCode liest den Fehlercode einer Antwort.
func antwortCode(t *testing.T, r *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return errorCode(body)
}

func startTOTP(t *testing.T, app *fiber.App, token string) (secret string) {
	t.Helper()
	r := doRequest(t, app, "POST", "/api/v1/auth/2fa/setup", token, aktuellesPasswort)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("2fa setup: %d", r.StatusCode)
	}
	var setup struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&setup); err != nil {
		t.Fatal(err)
	}
	return setup.Secret
}

// Ein zweiter Faktor lässt sich nur mit dem aktuellen Passwort einrichten: Wer
// bloß eine Sitzung hat, sperrte sonst den Inhaber aus. Raten ist begrenzt.
func TestZweitfaktorEinrichtenVerlangtPasswort(t *testing.T) {
	app := newTestApp(t)
	token := loginToken(t, app, "admin", "test-admin-passwort")
	setup := func(body string) *http.Response {
		return doRequest(t, app, "POST", "/api/v1/auth/2fa/setup", token, body)
	}

	for i, body := range []string{`{}`, `{"current_password":"geraten"}`, `{"current_password":"geraten"}`, `{"current_password":"geraten"}`, `{"current_password":"geraten"}`} {
		if r := setup(body); r.StatusCode != http.StatusUnauthorized || antwortCode(t, r) != "auth.password_incorrect" {
			t.Fatalf("versuch %d: erwartet 401 auth.password_incorrect, bekam %d", i+1, r.StatusCode)
		}
	}
	if r := setup(aktuellesPasswort); r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") == "" {
		t.Errorf("nach fünf fehlversuchen: erwartet 429 mit Retry-After, bekam %d", r.StatusCode)
	}
}

// Das Einschalten beendet alle anderen Sitzungen: Sie entstanden ohne den
// zweiten Faktor. Die eigene bleibt.
func TestZweitfaktorBeendetAndereSitzungen(t *testing.T) {
	app := newTestApp(t)
	other := loginToken(t, app, "admin", "test-admin-passwort")
	token := loginToken(t, app, "admin", "test-admin-passwort")

	code, err := totp.Code(startTOTP(t, app, token), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r := doRequest(t, app, "POST", "/api/v1/auth/2fa/enable", token, `{"code":"`+code+`"}`); r.StatusCode != http.StatusOK {
		t.Fatalf("2fa enable: %d", r.StatusCode)
	}

	if r := doRequest(t, app, "GET", "/api/v1/auth/me", token, ""); r.StatusCode != http.StatusOK {
		t.Errorf("eigene sitzung: %d", r.StatusCode)
	}
	if r := doRequest(t, app, "GET", "/api/v1/auth/me", other, ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("andere sitzung lebt weiter: %d", r.StatusCode)
	}
}

// Alle Stellen, die in einer Sitzung das Passwort verlangen, teilen sich einen
// Zähler: Ein Wechsel des Endpunkts umgeht die Sperre nicht.
func TestPasswortRatenIstBegrenzt(t *testing.T) {
	app := newTestApp(t)
	token := loginToken(t, app, "admin", "test-admin-passwort")
	var me struct {
		ID uint `json:"id"`
	}
	if err := json.NewDecoder(doRequest(t, app, "GET", "/api/v1/auth/me", token, "").Body).Decode(&me); err != nil {
		t.Fatal(err)
	}
	konto := fmt.Sprintf("/api/v1/users/%d", me.ID)
	stellen := []struct{ method, path, body string }{
		{"PATCH", konto + "/profile", `{"email":"neu@example.org","current_password":"geraten"}`},
		{"POST", konto + "/reset-password", `{"password":"Regen9-Amsel!Turmfalk","current_password":"geraten"}`},
		{"POST", "/api/v1/auth/2fa/setup", `{"current_password":"geraten"}`},
	}
	for i := range 5 {
		s := stellen[i%len(stellen)]
		if r := doRequest(t, app, s.method, s.path, token, s.body); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("versuch %d (%s): erwartet 401, bekam %d", i+1, s.path, r.StatusCode)
		}
	}
	for _, s := range stellen {
		right := strings.Replace(s.body, "geraten", "test-admin-passwort", 1)
		r := doRequest(t, app, s.method, s.path, token, right)
		if r.StatusCode != http.StatusTooManyRequests || antwortCode(t, r) != "auth.password_locked" {
			t.Errorf("%s nach fünf fehlversuchen: erwartet 429, bekam %d", s.path, r.StatusCode)
		}
	}
}
