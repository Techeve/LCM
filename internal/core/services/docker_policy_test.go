package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// disableDockerUpdates legt den Schalter „keine Docker-Updates" für einen
// Server um - über denselben Weg wie die Einstellungsseite.
func disableDockerUpdates(t *testing.T, env *testEnv, id uint) {
	t.Helper()
	on := true
	if _, err := env.Servers.UpdateSettings(repositories.ScopeAll(), id,
		services.ServerSettingsInput{DockerUpdatesDisabled: &on}, "admin"); err != nil {
		t.Fatalf("einstellung setzen: %v", err)
	}
}

// TestDockerUpdatesDisabledBlocksManualActions: Ist der Schalter gesetzt,
// lehnt jede einspielende Aktion ab - egal ob Compose-Projekt, einzelnes
// Image oder alle Images auf einmal.
func TestDockerUpdatesDisabledBlocksManualActions(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServer(t, env, "docker-locked")
	disableDockerUpdates(t, env, id)

	if _, err := env.Servers.UpdateComposeProject(repositories.ScopeAll(), id, "webshop", "", "admin"); !errors.Is(err, services.ErrDockerUpdatesDisabled) {
		t.Errorf("compose-update sollte abgelehnt werden, bekam: %v", err)
	}
	if _, err := env.Servers.PullDockerImage(repositories.ScopeAll(), id, "nginx:1.25", "admin"); !errors.Is(err, services.ErrDockerUpdatesDisabled) {
		t.Errorf("image-pull sollte abgelehnt werden, bekam: %v", err)
	}
	if _, err := env.Servers.PullAllDockerImages(repositories.ScopeAll(), id, "admin"); !errors.Is(err, services.ErrDockerUpdatesDisabled) {
		t.Errorf("pull-all sollte abgelehnt werden, bekam: %v", err)
	}
}

// TestDockerUpdatesDisabledKeepsMonitoring: Abgeschaltet ist das Einspielen,
// nicht das Hinsehen. Der Inventar-Rescan muss weiter laufen - sonst wüsste
// niemand mehr, was auf dem Server liegt und was es an Updates gäbe.
func TestDockerUpdatesDisabledKeepsMonitoring(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServer(t, env, "docker-watched")
	disableDockerUpdates(t, env, id)

	if _, err := env.Servers.RefreshDocker(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatalf("inventar-rescan muss weiterhin möglich sein: %v", err)
	}
	report, err := env.Servers.Docker(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatalf("docker-bericht: %v", err)
	}
	if len(report.Images) == 0 {
		t.Error("der bericht sollte weiterhin images ausweisen")
	}
}

// TestDockerUpdatesEnabledByDefault: Ohne den Schalter ändert sich nichts -
// die Sperre darf nicht versehentlich zum Normalzustand werden.
func TestDockerUpdatesEnabledByDefault(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServer(t, env, "docker-open")

	if _, err := env.Servers.PullAllDockerImages(repositories.ScopeAll(), id, "admin"); errors.Is(err, services.ErrDockerUpdatesDisabled) {
		t.Error("ohne den schalter darf nichts gesperrt sein")
	}
}

// TestDockerPruneRuleSkipsServerWithoutDockerUpdates: Die geplante
// Aufräum-Regel lässt einen Server mit dem Schalter ganz in Ruhe - auch wenn
// jemand die Regel von Hand auslöst oder ihren Lauf wiederholt. Der Knopf am
// Server bleibt erlaubt.
func TestDockerPruneRuleSkipsServerWithoutDockerUpdates(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServer(t, env, "docker-locked")
	rule := scheduledRule(t, env, id, domain.RuleTypeDockerPrune, "")
	disableDockerUpdates(t, env, id)
	server, err := repositories.NewServerRepository(env.DB()).FindByID(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}

	env.Dialer.Commands = nil
	env.Executor.RunRule(rule, "admin")
	assertPruneSkipped(t, env, latestJob(t, env, id, domain.RuleTypeDockerPrune))

	again, err := env.Executor.RunRuleOnServer(rule, server, "admin")
	if err != nil {
		t.Fatal(err)
	}
	assertPruneSkipped(t, env, *waitForJob(t, env, again.ID))

	if _, err := env.Servers.PruneDockerImages(repositories.ScopeAll(), id, "", "admin"); err != nil {
		t.Fatalf("prune von hand: %v", err)
	}
	waitServerJob(t, env, id, domain.RuleTypeDockerUpdate)
	if !strings.Contains(strings.Join(env.Dialer.Commands, "\n"), "docker image prune") {
		t.Error("der knopf von hand muss auch mit dem schalter aufräumen")
	}
}

// assertPruneSkipped: Der Lauf ist übersprungen, sagt warum und hat auf dem
// Server nichts gelöscht.
func assertPruneSkipped(t *testing.T, env *testEnv, job domain.Job) {
	t.Helper()
	if job.Status != domain.JobStatusSuccess || !strings.Contains(job.Output, "abgeschaltet - übersprungen") {
		t.Errorf("job nicht mit grund übersprungen: status %q, ausgabe %q", job.Status, job.Output)
	}
	if all := strings.Join(env.Dialer.Commands, "\n"); strings.Contains(all, "docker image prune") {
		t.Errorf("auf dem server wurde aufgeräumt:\n%s", all)
	}
}
