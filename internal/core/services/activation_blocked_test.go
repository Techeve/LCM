package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// Ein Link für ein Konto, das ihn nicht einlösen kann, wird gar nicht erst
// ausgestellt: Er käme beim Empfänger als Fehler an.
func TestKeinLinkFuerGesperrteKonten(t *testing.T) {
	cases := []struct {
		name  string
		field string
		value bool
	}{
		{"gesperrt", "active", false},
		{"Systemkonto", "is_system", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinkKonto(t)
			if err := k.env.DB().Model(&domain.User{}).Where("id = ?", k.id).Update(tc.field, tc.value).Error; err != nil {
				t.Fatal(err)
			}
			if _, _, err := k.env.Activation.Generate(k.id, 0, "admin"); !errors.Is(err, services.ErrActivationAccountBlocked) {
				t.Errorf("link ausgestellt: %v", err)
			}
		})
	}
}

func TestKeinLinkFuerGesperrteLinuxBenutzer(t *testing.T) {
	env, id, _ := linuxLink(t)
	if _, err := env.LinuxUsers.Update(id, services.LinuxUserUpdateInput{Active: bp(false)}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.LinuxUsers.GenerateActivation(id, 0, "admin"); !errors.Is(err, services.ErrActivationAccountBlocked) {
		t.Errorf("link ausgestellt: %v", err)
	}
}
