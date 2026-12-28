package services_test

import (
	"errors"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// Die Anmeldung mit zweitem Faktor gilt für den Passwortstand, mit dem sie
// begann - unabhängig davon, in welcher Sekunde er gesetzt wurde.
func TestChallengeFolgtDemPasswortstand(t *testing.T) {
	env := newTestEnv(t)
	user, err := env.Auth.VerifyPassword("admin", "test-admin-passwort")
	if err != nil {
		t.Fatal(err)
	}
	setChanged := func(at time.Time) {
		t.Helper()
		if err := env.DB().Model(&domain.User{}).Where("id = ?", user.ID).Update("password_changed_at", at).Error; err != nil {
			t.Fatal(err)
		}
		if user, err = repositories.NewUserRepository(env.DB()).FindByID(user.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Am Anfang einer Sekunde, damit Setzen und Anmelden in dieselbe fallen.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	// Später in der laufenden Sekunde als jeder auf Sekunden gekürzte Zeitpunkt.
	setChanged(time.Now().Truncate(time.Second).Add(999 * time.Millisecond))
	challenge, err := env.Auth.IssueChallenge(user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Auth.ValidateChallenge(challenge); err != nil {
		t.Errorf("anmeldung nach dem passwortwechsel: %v", err)
	}

	setChanged(time.Now().Add(time.Millisecond))
	if _, err := env.Auth.ValidateChallenge(challenge); !errors.Is(err, services.ErrInvalidToken) {
		t.Errorf("anmeldung von vor dem passwortwechsel: %v", err)
	}
}
