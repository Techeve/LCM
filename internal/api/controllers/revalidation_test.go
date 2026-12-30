package controllers

import (
	"testing"
	"time"

	"LCM/internal/config"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage"
	"LCM/internal/storage/repositories"
)

// Die Wiederprüfung offener Verbindungen (Ereigniskanal, Konsole, Logstrom)
// legt an ein Konto denselben Maßstab an wie eine neue Anfrage.
func TestWiederpruefungKenntDenPflichtschritt(t *testing.T) {
	cases := []struct {
		name     string
		change   map[string]any // am Konto
		required string         // Rollen mit 2FA-Pflicht
		allowed  bool
	}{
		{"unverändert", nil, "", true},
		{"Passwortwechsel erzwungen", map[string]any{"must_change_password": true}, "", false},
		{"2FA Pflicht, nicht eingerichtet", nil, domain.RoleAdmin, false},
		{"2FA Pflicht und eingerichtet", map[string]any{"totp_enabled": true}, domain.RoleAdmin, true},
		{"2FA nur für andere Rollen Pflicht", nil, domain.RoleManager, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := storage.Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			if err := storage.Migrate(db); err != nil {
				t.Fatal(err)
			}
			if err := storage.Seed(db, &config.Config{AdminInitialPassword: "test-admin-passwort", DevMode: true}); err != nil {
				t.Fatal(err)
			}
			users := repositories.NewUserRepository(db)
			admin, err := users.FindByUsername("admin")
			if err != nil {
				t.Fatal(err)
			}
			if err := users.UpdateFields(admin.ID, map[string]any{"must_change_password": false}); err != nil {
				t.Fatal(err)
			}
			auth := services.NewAuthService(users, time.Hour)
			apiKeys := services.NewAPIKeyService(repositories.NewAPIKeyRepository(db))
			settings := services.NewSettingsService(repositories.NewSettingsRepository(db), nil, nil, nil)
			key, _, err := apiKeys.Create("skript", admin.ID, "", nil, "test")
			if err != nil {
				t.Fatal(err)
			}
			_, sessionID, _, err := auth.StartSession(admin, services.TransportHeader)
			if err != nil {
				t.Fatal(err)
			}

			if tc.change != nil {
				if err := users.UpdateFields(admin.ID, tc.change); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Model(&domain.GlobalSettings{}).Where("id = 1").Update("Require2FARoles", tc.required).Error; err != nil {
				t.Fatal(err)
			}

			validate := credentialValidator(auth, apiKeys, settings)
			for name, cred := range map[string]credential{"Sitzung": {credSession, sessionID}, "Schlüssel": {credAPIKey, key}} {
				if _, err := validate(cred); (err == nil) != tc.allowed {
					t.Errorf("%s: Fehler %v, erlaubt erwartet: %v", name, err, tc.allowed)
				}
			}
		})
	}
}
