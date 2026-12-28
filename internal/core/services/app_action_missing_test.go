package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// appWithBackup legt eine Anwendung samt Sicherungs- und Update-Aktion an und
// meldet sie auf dem Server als erkannt.
func appWithBackup(t *testing.T, env *testEnv, serverID uint) (backup, update *domain.CustomAction) {
	t.Helper()
	backup, err := env.CustomActions.Create("Eigenbau sichern", "", "eigenbau-backup", "admin")
	if err != nil {
		t.Fatal(err)
	}
	update, err = env.CustomActions.Create("Eigenbau aktualisieren", "", "eigenbau-update", "admin")
	if err != nil {
		t.Fatal(err)
	}
	entry := &domain.AppCatalogEntry{
		Slug: "eigenbau", Name: "Eigenbau", Markers: "path /opt/eigenbau",
		BackupActionID: &backup.ID, UpdateActionID: &update.ID,
	}
	if err := env.Apps.Create(entry, "admin"); err != nil {
		t.Fatal(err)
	}
	found := []domain.DetectedApp{{Slug: "eigenbau", Name: "Eigenbau", Path: "/opt/eigenbau", Marker: "path", Version: "1.0"}}
	if err := repositories.NewAppRepository(env.DB()).ReplaceDetected(serverID, found); err != nil {
		t.Fatal(err)
	}
	return backup, update
}

// TestAktionEinerAnwendungLaesstSichNichtLoeschen: Der Katalog verweist auf die
// Aktion wie eine Regel. Ohne sie liefe das Update ohne Sicherung.
func TestAktionEinerAnwendungLaesstSichNichtLoeschen(t *testing.T) {
	env := newTestEnv(t)
	backup, update := appWithBackup(t, env, joinTestServer(t, env, "web01"))
	for name, id := range map[string]uint{"Sicherung": backup.ID, "Update": update.ID} {
		if err := env.CustomActions.Delete(id, "admin"); !errors.Is(err, services.ErrCustomActionInUse) {
			t.Errorf("%s: erwartet ErrCustomActionInUse, war %v", name, err)
		}
	}
}

// TestUpdateOhneHinterlegteSicherungBrichtAb: Ein Verweis, der ins Leere geht
// (Altbestand), darf die gewünschte Sicherung nicht still überspringen.
func TestUpdateOhneHinterlegteSicherungBrichtAb(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	backup, _ := appWithBackup(t, env, id)
	if err := env.DB().Delete(&domain.CustomAction{}, backup.ID).Error; err != nil {
		t.Fatal(err)
	}
	server, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}

	_, err = env.Executor.RunAppAction(server, "eigenbau", services.AppActionUpdate, true, "admin")
	if !errors.Is(err, services.ErrAppActionMissing) {
		t.Fatalf("erwartet ErrAppActionMissing, war %v", err)
	}
	// Ausdrücklich ohne Sicherung bleibt das Update möglich.
	job, err := env.Executor.RunAppAction(server, "eigenbau", services.AppActionUpdate, false, "admin")
	if err != nil {
		t.Fatalf("Update ohne Sicherung: %v", err)
	}
	waitForJob(t, env, job.ID)
}
