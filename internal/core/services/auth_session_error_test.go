package services_test

import (
	"errors"
	"testing"
	"time"

	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestSitzungUeberstehtEinenDatenbankfehler: Lässt sich der Benutzer gerade
// nicht laden, ist die Anfrage abzulehnen - die Sitzung aber nicht zu verwerfen.
// Sonst sähe jeder Schluckauf der Datenbank wie ein Entzug aus.
func TestSitzungUeberstehtEinenDatenbankfehler(t *testing.T) {
	env := newTestEnv(t)
	db := env.DB()
	repo := repositories.NewUserRepository(db)
	auth := services.NewAuthService(repo, time.Hour)
	user, err := repo.FindByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	_, sessionID, _, err := auth.StartSession(user, services.TransportHeader)
	if err != nil {
		t.Fatal(err)
	}

	if err := db.Exec("ALTER TABLE users RENAME TO users_weg").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CheckSession(sessionID); err == nil || errors.Is(err, services.ErrInvalidSession) {
		t.Errorf("bei gestörter Datenbank erwartet einen anderen Fehler, bekam %v", err)
	}
	if err := env.DB().Exec("ALTER TABLE users_weg RENAME TO users").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CheckSession(sessionID); err != nil {
		t.Errorf("die Sitzung ist nach der Störung weg: %v", err)
	}
}
