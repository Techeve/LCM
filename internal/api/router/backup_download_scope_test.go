package router_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// Ein Nur-Lesen-Schlüssel sieht die Liste der Sicherungen, lädt aber kein
// Archiv herunter: Darin stecken Datenbank und Master-Key. Schlüssel mit
// Schreibrecht und Sitzungen dürfen weiter.
func TestNurLesenSchluesselLaedtKeineSicherung(t *testing.T) {
	app := newTestApp(t)
	admin := loginToken(t, app, "admin", "test-admin-passwort")
	created := doRequest(t, app, "POST", "/api/v1/system/backups/trigger-now", admin, `{"passphrase":"Korrekt-Pferd-Batterie-42"}`)
	var backup struct {
		FileName string `json:"file_name"`
	}
	if err := json.NewDecoder(created.Body).Decode(&backup); err != nil || backup.FileName == "" {
		t.Fatalf("sicherung anlegen: status %d, %v", created.StatusCode, err)
	}
	key := func(scope string) string {
		return createAPIKey(t, app, admin, `{"name":"`+scope+`","scope":"`+scope+`","current_password":"test-admin-passwort"}`)
	}
	read, write := key("read"), key("readwrite")

	download := "/api/v1/system/backups/" + backup.FileName + "/download"
	// Dieselbe Route in anderer Schreibweise, wie sie der Router annimmt.
	for _, path := range []string{download, strings.ToUpper("/api/v1/system/backups/") + backup.FileName + "/Download/"} {
		resp := apiKeyRequest(t, app, "GET", path, read, "")
		if resp.StatusCode != 403 {
			t.Errorf("%s: status %d, erwartet 403", path, resp.StatusCode)
			continue
		}
		assertErrorCode(t, resp, "auth.key_read_only_backup")
	}
	if resp := apiKeyRequest(t, app, "HEAD", download, read, ""); resp.StatusCode != 403 {
		t.Errorf("HEAD: status %d, erwartet 403", resp.StatusCode)
	}
	for _, path := range []string{"/api/v1/system/backups", "/api/v1/system/backups/staged-restore"} {
		if resp := apiKeyRequest(t, app, "GET", path, read, ""); resp.StatusCode != 200 {
			t.Errorf("GET %s mit Lese-Schlüssel: status %d", path, resp.StatusCode)
		}
	}
	if resp := apiKeyRequest(t, app, "GET", download, write, ""); resp.StatusCode != 200 {
		t.Errorf("Schlüssel mit Schreibrecht: status %d", resp.StatusCode)
	}
	if resp := doRequest(t, app, "GET", download, admin, ""); resp.StatusCode != 200 {
		t.Errorf("Sitzung: status %d", resp.StatusCode)
	}
}
