package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestUninstallMeldetVerbliebenesPaket: Das Ergebnis kommt aus dem
// nachgemessenen Zustand; ein noch installiertes Werkzeug ist ein Fehler.
func TestUninstallMeldetVerbliebenesPaket(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	toolInstalled(env)

	job, err := env.Servers.ManageSecurityTool(repositories.ScopeAll(), id,
		services.SecurityToolManageInput{Tool: "fail2ban", Action: "uninstall"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	done := waitForJob(t, env, job.ID)
	if done.Status != domain.JobStatusFailed {
		t.Errorf("status %q, erwartet fehlgeschlagen", done.Status)
	}
	if strings.Contains(done.Output, "ist entfernt") || !strings.Contains(done.Output, "fail2ban ist noch installiert") {
		t.Errorf("ausgabe: %s", done.Output)
	}
}
