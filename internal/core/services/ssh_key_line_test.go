package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/services"
)

const (
	ersterSchluessel  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIerstererstererstererstererstererster eins@host"
	zweiterSchluessel = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIzweiterzweiterzweiterzweiterzweiter zwei@host"
	blockEnde         = "# <<< LCM managed keys <<<"
)

// Ein hinterlegter Schlüssel ist genau eine Zeile. Sonst läge ein Teil davon
// außerhalb des verwalteten Blocks und überlebte das Entfernen in LCM.
func TestSSHSchluesselNurEineZeile(t *testing.T) {
	cases := []struct {
		name string
		key  string
		ok   bool
	}{
		{"ein Schlüssel", ersterSchluessel, true},
		{"mit Zeilenende", ersterSchluessel + "\n", true},
		{"Kommentar mit Leerzeichen", ersterSchluessel + " vom Laptop", true},
		{"zwei Zeilen", ersterSchluessel + "\n" + zweiterSchluessel, false},
		{"Endmarke dazwischen", ersterSchluessel + "\n" + blockEnde + "\n" + zweiterSchluessel, false},
		{"Endmarke im Kommentar", ersterSchluessel + " " + blockEnde, false},
		{"Wagenrücklauf", ersterSchluessel + "\r" + zweiterSchluessel, false},
		{"Nullbyte", ersterSchluessel + "\x00", false},
	}
	env, id, _ := linuxLink(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, addErr := env.LinuxUsers.AddSSHKey(id, "test", tc.key, "admin")
			token, _, err := env.LinuxUsers.GenerateActivation(id, 0, "admin")
			if err != nil {
				t.Fatal(err)
			}
			_, _, consumeErr := env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{PublicKey: tc.key})
			for weg, err := range map[string]error{"anlegen": addErr, "einlösen": consumeErr} {
				if tc.ok && err != nil {
					t.Errorf("%s: %v", weg, err)
				}
				if !tc.ok && !errors.Is(err, services.ErrInvalidSSHKey) {
					t.Errorf("%s: erwartet ErrInvalidSSHKey, bekam %v", weg, err)
				}
			}
		})
	}
}
