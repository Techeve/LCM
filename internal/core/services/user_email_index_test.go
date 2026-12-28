package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// Die E-Mail-Adresse wird über ihren Suchindex gefunden. Er muss jeder
// Änderung folgen, sonst bleibt die alte Adresse belegt und die neue frei.
func TestEMailIndexFolgtDerAdresse(t *testing.T) {
	env := newTestEnv(t)
	roles := []string{domain.RoleManager}
	first, err := env.Users.CreateUser("erika", "alt@example.org", "Sommer7-Leuchtfeuer!", "", "", roles, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Users.UpdateProfile(first.ID, "neu@example.org", "", "", "erika"); err != nil {
		t.Fatal(err)
	}
	second, err := env.Users.CreateUser("fritz", "", "Winter7-Leuchtfeuer!", "", "", roles, "admin")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.Users.UpdateProfile(second.ID, "Neu@example.org", "", "", "fritz"); !errors.Is(err, services.ErrEmailTaken) {
		t.Errorf("neue adresse ein zweites mal vergeben: %v", err)
	}
	if _, err := env.Users.UpdateProfile(second.ID, "alt@example.org", "", "", "fritz"); err != nil {
		t.Errorf("alte adresse bleibt belegt: %v", err)
	}
}
