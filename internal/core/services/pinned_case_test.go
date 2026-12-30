package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestOldLowercasePinStillProtects: Ein früher kleingeschrieben gespeicherter
// Pin greift, und erneutes Anlegen mit richtiger Schreibung ersetzt ihn.
func TestOldLowercasePinStillProtects(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	setPackageManager(t, env, id, "dnf")
	addInventory(t, env, id, "NetworkManager")
	old := domain.PackagePin{ServerID: id, Name: "networkmanager", NoRemove: true}
	if err := env.DB().Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	scope := repositories.ScopeAll()

	_, err := env.Servers.RemovePackages(scope, id, []string{"NetworkManager"}, "admin")
	if !errors.Is(err, services.ErrPinnedPackage) {
		t.Errorf("alter Pin greift nicht: %v", err)
	}

	addPin(t, env, id, services.PackagePinInput{Name: "NetworkManager", NoRemove: true})
	view, err := env.Servers.ListPackagePins(scope, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Server) != 1 || view.Server[0].Name != "NetworkManager" {
		t.Errorf("Pins: %+v", view.Server)
	}
}
