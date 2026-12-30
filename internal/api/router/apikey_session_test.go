package router_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
)

// Schlüssel stellt und widerruft nur, wer sich mit einer Browser-Sitzung
// angemeldet hat: Ein abgegriffener Schlüssel soll keinen zweiten anlegen, der
// seinen Widerruf überlebt.
func TestAPISchluesselNurMitSitzung(t *testing.T) {
	app := newTestApp(t)
	session := loginToken(t, app, "admin", "test-admin-passwort")
	r := doRequest(t, app, "POST", "/api/v1/apikeys", session, `{"name":"skript","current_password":"test-admin-passwort"}`)
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("anlegen mit sitzung: %d", r.StatusCode)
	}
	var created struct {
		Key    string `json:"key"`
		APIKey struct {
			ID uint `json:"id"`
		} `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/apikeys/" + strconv.FormatUint(uint64(created.APIKey.ID), 10)
	withKey := map[string]string{"X-API-Key": created.Key}

	if r := doRequestWithHeaders(t, app, "GET", "/api/v1/apikeys", "", "", withKey); r.StatusCode != http.StatusOK {
		t.Errorf("liste mit schlüssel: %d", r.StatusCode)
	}
	for _, request := range []struct{ method, path, body string }{
		{"POST", "/api/v1/apikeys", `{"name":"zweiter"}`},
		{"DELETE", path, ""},
	} {
		r := doRequestWithHeaders(t, app, request.method, request.path, "", request.body, withKey)
		if r.StatusCode != http.StatusBadRequest || antwortCode(t, r) != "apikey.needs_session" {
			t.Errorf("%s mit schlüssel: erwartet 400 apikey.needs_session, bekam %d", request.method, r.StatusCode)
		}
	}
	if r := doRequest(t, app, "DELETE", path, session, ""); r.StatusCode != http.StatusNoContent {
		t.Errorf("widerruf mit sitzung: %d", r.StatusCode)
	}
}
