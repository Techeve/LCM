package services_test

import (
	"testing"

	"LCM/internal/core/services"
)

// linuxLink legt einen Linux-Benutzer mit offenem Aktivierungslink an.
func linuxLink(t *testing.T) (*testEnv, uint, string) {
	t.Helper()
	env := newTestEnv(t)
	lu, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: "activ", FullName: "Aktiv User", Shell: "/bin/bash"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := env.LinuxUsers.GenerateActivation(lu.ID, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return env, lu.ID, token
}

func TestLinuxAktivierungslinkGleichzeitig(t *testing.T) {
	env, id, token := linuxLink(t)
	einloesen := func() error {
		_, _, err := env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{Password: linkPassword, GenerateKey: true})
		return err
	}
	if got := gleichzeitigEingeloest(t, einloesen, einloesen); got != 1 {
		t.Errorf("%d von 2 einlösungen gelingen, erwartet 1", got)
	}
	user, err := env.LinuxUsers.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(user.SSHKeys) != 1 {
		t.Errorf("%d schlüssel hinterlegt, erwartet 1", len(user.SSHKeys))
	}
}

// Passwort und Schlüssel werden nur gemeinsam mit dem Verbrauch gespeichert.
func TestLinuxEinloesenScheitertOhneVerbrauch(t *testing.T) {
	env, id, token := linuxLink(t)
	input := services.LinuxActivationInput{Password: linkPassword, GenerateKey: true}
	mitDefekt(t, env.DB(), "BEFORE INSERT ON linux_user_ssh_keys", func() {
		if _, _, err := env.LinuxUsers.ConsumeActivation(token, input); err == nil {
			t.Fatal("einlösen trotz defekt gelungen")
		}
	})
	user, err := env.LinuxUsers.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if user.HasPassword {
		t.Error("das passwort wurde trotz fehler gespeichert")
	}
	if _, _, err := env.LinuxUsers.ConsumeActivation(token, input); err != nil {
		t.Errorf("link nach dem fehler verbraucht: %v", err)
	}
}
