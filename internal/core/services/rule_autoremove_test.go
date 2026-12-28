package services_test

import (
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestAutoremoveRegelSchuetztGepinntePakete: Die geplante Regel räumt wie der
// Klick von Hand auf und schreibt vorher den Schutz.
func TestAutoremoveRegelSchuetztGepinntePakete(t *testing.T) {
	env := newTestEnv(t)
	serverID, group, sched, _ := skriptZeitplan(t, env)
	scope := repositories.ScopeAll()
	pin := services.PackagePinInput{Name: "linux-image-6.1-amd64", NoRemove: true}
	if _, err := env.Servers.CreatePackagePin(scope, serverID, pin, "admin"); err != nil {
		t.Fatal(err)
	}
	rule, err := env.Groups.DefineRule(scope, group.ID, "Aufräumen", domain.RuleTypeAutoremove, "", &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	env.Dialer.Commands = nil

	env.Executor.RunRule(rule, "admin")

	if !ranCommand(env, "autoremove") {
		t.Fatal("die regel hat nicht aufgeräumt")
	}
	if !ranCommand(env, pin.Name) {
		t.Errorf("der pin wurde nicht durchgesetzt: %q", env.Dialer.Commands)
	}
}
