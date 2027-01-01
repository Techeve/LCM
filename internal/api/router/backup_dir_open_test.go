package router_test

import (
	"encoding/json"
	"os"
	"testing"

	"LCM/internal/core/domain"
)

// Dürfen Gruppe oder andere in den eigenen Sicherungsordner schreiben, sagen es
// die Einstellungen. Die Rechte bleiben, wie sie sind.
func TestSettingsMeldenOffenenSicherungsordner(t *testing.T) {
	app, db := buildTestApp(t, 0, nil)
	admin := loginToken(t, app, "admin", "test-admin-passwort")
	dir := t.TempDir()
	if err := db.Model(&domain.GlobalSettings{}).Where("id = 1").Update("backup_dir", dir).Error; err != nil {
		t.Fatal(err)
	}

	for mode, want := range map[os.FileMode]bool{0o700: false, 0o750: false, 0o770: true, 0o702: true} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		resp := doRequest(t, app, "GET", "/api/v1/settings/global", admin, "")
		var body struct {
			Open bool `json:"backup_dir_writable_by_others"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || body.Open != want {
			t.Errorf("Rechte %04o: status %d, offen = %v, erwartet %v", mode, resp.StatusCode, body.Open, want)
		}
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != mode {
			t.Errorf("Rechte %04o wurden verändert: %v", mode, info.Mode().Perm())
		}
	}
}
