package services_test

import (
	"errors"
	"testing"
	"time"

	"LCM/internal/core/services"
	"LCM/internal/infrastructure/totp"
)

// Eine begonnene Einrichtung lässt sich nur 15 Minuten lang bestätigen.
func TestTOTPEinrichtungLaeuftAb(t *testing.T) {
	cases := []struct {
		name string
		age  time.Duration
		want error
	}{
		{"sofort", 0, nil},
		{"kurz vor ablauf", 15 * time.Minute, nil},
		{"abgelaufen", 15*time.Minute + time.Second, services.ErrTOTPSetupExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, userRepo, _, adminID := newTOTPEnv(t)
			now := time.Now()
			svc.WithClock(func() time.Time { return now })
			setup, err := svc.Setup(adminID)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(tc.age)
			code, _ := totp.Code(setup.Secret, time.Now())
			if err := svc.Enable(adminID, code); !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
			user, _ := userRepo.FindByID(adminID)
			if user.TOTPEnabled != (tc.want == nil) {
				t.Errorf("aktiv: %v", user.TOTPEnabled)
			}
			if tc.want != nil && user.TOTPSecretEnc != "" {
				t.Error("das abgelaufene geheimnis liegt noch da")
			}
			if user.TOTPSetupStartedAt != nil {
				t.Error("der zeitpunkt liegt noch da")
			}
		})
	}
}

// Nach dem Ablauf beginnt eine neue Einrichtung mit neuer Frist.
func TestTOTPNachAblaufNeuBeginnen(t *testing.T) {
	svc, _, _, adminID := newTOTPEnv(t)
	now := time.Now()
	svc.WithClock(func() time.Time { return now })
	if _, err := svc.Setup(adminID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	setup, err := svc.Setup(adminID)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.Code(setup.Secret, time.Now())
	if err := svc.Enable(adminID, code); err != nil {
		t.Fatalf("aktivieren: %v", err)
	}
}

// Ein vor dem Update begonnenes Geheimnis trägt keinen Zeitpunkt und gilt als
// abgelaufen.
func TestTOTPEinrichtungOhneZeitpunktIstAbgelaufen(t *testing.T) {
	svc, userRepo, _, adminID := newTOTPEnv(t)
	setup, err := svc.Setup(adminID)
	if err != nil {
		t.Fatal(err)
	}
	if err := userRepo.UpdateFields(adminID, map[string]any{"totp_setup_started_at": nil}); err != nil {
		t.Fatal(err)
	}
	code, _ := totp.Code(setup.Secret, time.Now())
	if err := svc.Enable(adminID, code); !errors.Is(err, services.ErrTOTPSetupExpired) {
		t.Fatalf("erwartet ErrTOTPSetupExpired, bekam %v", err)
	}
}

// Ein aktiver zweiter Faktor aus der Zeit vor dem Update hat keinen Zeitpunkt
// und darf davon nichts merken.
func TestTOTPAktiverFaktorOhneZeitpunktBleibt(t *testing.T) {
	svc, userRepo, cipher, adminID := newTOTPEnv(t)
	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := cipher.EncryptString(secret)
	if err := userRepo.UpdateFields(adminID, map[string]any{"totp_enabled": true, "totp_secret_enc": enc}); err != nil {
		t.Fatal(err)
	}
	svc.WithClock(func() time.Time { return time.Now().Add(24 * time.Hour) })
	code := func(offset time.Duration) string {
		c, _ := totp.Code(secret, time.Now().Add(offset))
		return c
	}
	if err := svc.Enable(adminID, code(0)); !errors.Is(err, services.ErrTOTPAlreadyOn) {
		t.Fatalf("erneutes aktivieren: %v", err)
	}
	if err := svc.Verify(adminID, code(0)); err != nil {
		t.Fatalf("anmeldung: %v", err)
	}
	user, _ := userRepo.FindByID(adminID)
	if !user.TOTPEnabled || user.TOTPSecretEnc != enc {
		t.Fatal("der aktive zweite faktor wurde verändert")
	}
	if err := svc.Disable(adminID, code(30*time.Second)); err != nil {
		t.Fatalf("abschalten: %v", err)
	}
}

func TestTOTPAbbruchLeertDenZeitpunkt(t *testing.T) {
	svc, userRepo, _, adminID := newTOTPEnv(t)
	if _, err := svc.Setup(adminID); err != nil {
		t.Fatal(err)
	}
	if user, _ := userRepo.FindByID(adminID); user.TOTPSetupStartedAt == nil {
		t.Fatal("der beginn wurde nicht festgehalten")
	}
	if err := svc.Disable(adminID, ""); err != nil {
		t.Fatal(err)
	}
	if user, _ := userRepo.FindByID(adminID); user.TOTPSecretEnc != "" || user.TOTPSetupStartedAt != nil {
		t.Error("die abgebrochene einrichtung liegt noch da")
	}
}
