package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// Reißt die Verbindung während der Bestandsaufnahme ab, bleibt der letzte gute
// Stand: Ein leerer sähe aus wie ein Server ohne Pakete und Sicherheitslücken.
func TestAbgerissenerScanLaesstDenBestandStehen(t *testing.T) {
	cases := map[string]string{
		"am Anfang":            "/etc/os-release",
		"in der Paketliste":    "dpkg-query",
		"nach der Paketliste":  "command -v snap",
		"bei der Zeitprüfung":  "ntp_service",
		"nur das letzte Stück": "SSH_CONNECTION",
	}
	for name, dropAt := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			before, _ := env.Servers.Get(repositories.ScopeAll(), id)

			env.Dialer.DropAt = dropAt
			if _, err := env.Servers.RefreshAll(repositories.ScopeAll(), id, "admin"); err != nil {
				t.Fatal(err)
			}
			done := waitServerJob(t, env, id, services.JobTypeFullRefresh)
			if done.Status != domain.JobStatusFailed || !strings.Contains(done.Output, "der bisherige Stand bleibt") {
				t.Errorf("Job %s:\n%s", done.Status, done.Output)
			}
			assertInventoryKept(t, env, before)
		})
	}
}

// Der tägliche Abgleich liest denselben Bestand.
func TestAbgerissenerAbgleichLaesstDenBestandStehen(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	before, _ := env.Servers.Get(repositories.ScopeAll(), id)

	env.Dialer.DropAt = "dpkg-query"
	if _, err := env.Prov.SyncServer(before, services.SessionContext{ServerID: id}); err == nil {
		t.Error("abgerissener Abgleich gilt als gelungen")
	}
	assertInventoryKept(t, env, before)
}

func assertInventoryKept(t *testing.T, env *testEnv, before *domain.Server) {
	t.Helper()
	after, err := env.Servers.Get(repositories.ScopeAll(), before.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.OSName != before.OSName || after.MemTotalMB != before.MemTotalMB || after.OSName == "" {
		t.Errorf("Angaben verloren: %q, %d MB", after.OSName, after.MemTotalMB)
	}
	packages, err := repositories.NewServerRepository(env.DB()).FindPackages(before.ID)
	if err != nil || len(packages) == 0 {
		t.Errorf("Pakete verloren: %d, %v", len(packages), err)
	}
}
