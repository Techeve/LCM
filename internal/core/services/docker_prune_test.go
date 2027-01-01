package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// ranCommands sind die Befehle, die seit dem letzten Leeren auf den Servern
// ankamen, als ein Text.
func ranCommands(env *testEnv) string {
	return strings.Join(env.Dialer.Commands, "\n")
}

// assertPruned prüft, welches Aufräumen auf dem Server ankam. „-af“ entfernt
// alle ungenutzten Images, „-f“ nur die namenlosen Reste.
func assertPruned(t *testing.T, env *testEnv, want string) {
	t.Helper()
	all := ranCommands(env)
	if !strings.Contains(all, want) {
		t.Errorf("%q fehlt:\n%s", want, all)
	}
	if want != "docker image prune -af" && strings.Contains(all, "docker image prune -af") {
		t.Errorf("es wurden alle ungenutzten images gelöscht:\n%s", all)
	}
}

// TestDockerPruneRuleVariants: Die Regel löscht je nach Variante nur die
// namenlosen Reste oder alle ungenutzten Images. Ohne Angabe bleibt es beim
// bisherigen Verhalten.
func TestDockerPruneRuleVariants(t *testing.T) {
	for _, tc := range []struct{ variant, want string }{
		{"", "docker image prune -af"},
		{"all", "docker image prune -af"},
		{"dangling", "docker image prune -f"},
	} {
		t.Run("variante "+tc.variant, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinDockerServer(t, env, "docker01")
			rule := scheduledRule(t, env, id, domain.RuleTypeDockerPrune, tc.variant)

			env.Dialer.Commands = nil
			env.Executor.RunRule(rule, "admin")

			assertPruned(t, env, tc.want)
		})
	}
}

// TestDockerPruneRuleDanglingRunsRestricted: Im eingeschränkten Modus läuft
// auch die schmale Variante über den docker-Shim.
func TestDockerPruneRuleDanglingRunsRestricted(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServerWith(t, env, "docker01", standaloneResponses())
	rule := scheduledRule(t, env, id, domain.RuleTypeDockerPrune, "dangling")
	restrictDockerServer(t, env, id)

	env.Executor.RunRule(rule, "admin")

	assertPruned(t, env, "docker image prune -f")
	if !strings.Contains(ranCommands(env), "/.lcm/sudo-bin:") {
		t.Errorf("prune läuft nicht über den Shim:\n%s", ranCommands(env))
	}
}

// TestDockerPruneRuleVariantValidation: Unbekannte Werte werden abgelehnt.
// Ändert jemand über die API nur den Namen, bleibt die Variante stehen - sonst
// löschte die Regel danach mehr als vorher.
func TestDockerPruneRuleVariantValidation(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServer(t, env, "docker01")
	rule := scheduledRule(t, env, id, domain.RuleTypeDockerPrune, "dangling")

	_, err := env.Groups.DefineRule(repositories.ScopeAll(), rule.GroupID, "x", domain.RuleTypeDockerPrune, "alles", rule.ScheduleID, false, "admin")
	if !errors.Is(err, services.ErrInvalidPruneVariant) {
		t.Errorf("anlegen mit unbekanntem wert: %v", err)
	}
	if _, err := env.Groups.UpdateRule(repositories.ScopeAll(), rule.ID, "", "alles", "admin"); !errors.Is(err, services.ErrInvalidPruneVariant) {
		t.Errorf("ändern auf unbekannten wert: %v", err)
	}
	renamed, err := env.Groups.UpdateRule(repositories.ScopeAll(), rule.ID, "neu", "", "admin")
	if err != nil || renamed.Command != "dangling" {
		t.Errorf("umbenennen: %+v, %v", renamed, err)
	}
	changed, err := env.Groups.UpdateRule(repositories.ScopeAll(), rule.ID, "", "all", "admin")
	if err != nil || changed.Command != "all" {
		t.Errorf("auf alle stellen: %+v, %v", changed, err)
	}
}

// TestPruneDockerImagesVariants: Der Knopf am Server und seine Vorschau folgen
// der gewählten Variante; unbekannte Werte starten nichts.
func TestPruneDockerImagesVariants(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServer(t, env, "docker01")

	preview, err := env.Servers.PreviewAction(repositories.ScopeAll(), id, services.PreviewDockerPrune,
		services.PreviewArgs{Variant: "dangling"})
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Commands) != 1 || !strings.Contains(preview.Commands[0].Run, "docker image prune -f") {
		t.Errorf("vorschau zeigt nicht die schmale variante: %+v", preview.Commands)
	}
	if len(preview.Notes) == 0 || preview.Notes[0].Code != "preview.docker_prune_dangling" {
		t.Errorf("vorschau erklärt die variante nicht: %+v", preview.Notes)
	}

	env.Dialer.Commands = nil
	job, err := env.Servers.PruneDockerImages(repositories.ScopeAll(), id, "dangling", "admin")
	if err != nil {
		t.Fatal(err)
	}
	waitForJob(t, env, job.ID)
	assertPruned(t, env, "docker image prune -f")

	env.Dialer.Commands = nil
	if _, err := env.Servers.PruneDockerImages(repositories.ScopeAll(), id, "alles", "admin"); !errors.Is(err, services.ErrInvalidPruneVariant) {
		t.Errorf("unbekannte variante: %v", err)
	}
	if strings.Contains(ranCommands(env), "prune") {
		t.Errorf("es wurde trotzdem aufgeräumt:\n%s", ranCommands(env))
	}
}
