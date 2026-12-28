package services_test

import (
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// linuxKonto ist ein Linux-Benutzer samt offenem Link, mit Server und Gruppe,
// aus denen er sich entfernen lässt.
type linuxKonto struct {
	env      *testEnv
	id       uint
	serverID uint
	groupID  uint
	keyID    uint
	token    string
}

func neuesLinuxKonto(t *testing.T) *linuxKonto {
	t.Helper()
	env := newTestEnv(t)
	serverID := joinTestServer(t, env, "link01")
	user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: "activ", FullName: "Aktiv User", Email: "activ@example.org"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	k := &linuxKonto{env: env, id: user.ID, serverID: serverID}
	key, _, err := env.LinuxUsers.GenerateSSHKey(user.ID, "laptop", "admin")
	if err != nil {
		t.Fatal(err)
	}
	k.keyID = key.ID
	k.zuordnen(t)
	k.token = k.ausstellen(t)
	return k
}

// zuordnen setzt den Benutzer direkt auf den Server und in eine Gruppe.
func (k *linuxKonto) zuordnen(t *testing.T) {
	t.Helper()
	server, err := k.env.Servers.Get(repositories.ScopeAll(), k.serverID)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.env.Prov.AssignLinuxUserToServer(repositories.ScopeAll(), server, k.id, "admin"); err != nil {
		t.Fatal(err)
	}
	group, err := k.env.Groups.Create("linkgruppe", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	k.groupID = group.ID
	if err := k.env.LinuxUsers.AssignToGroup(repositories.ScopeAll(), k.id, group.ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
}

func (k *linuxKonto) ausstellen(t *testing.T) string {
	t.Helper()
	token, _, err := k.env.LinuxUsers.GenerateActivation(k.id, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (k *linuxKonto) einloesen(token string) error {
	_, _, err := k.env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{Password: linkPassword, GenerateKey: true})
	return err
}

// zugang sind die Zugangsdaten, die ein toter Link nicht verändern darf.
func (k *linuxKonto) zugang(t *testing.T) (password string, keys int) {
	t.Helper()
	user, err := k.env.LinuxUsers.Get(k.id)
	if err != nil {
		t.Fatal(err)
	}
	return user.PasswordEnc, len(user.SSHKeys)
}

func (k *linuxKonto) aendern(t *testing.T, in services.LinuxUserUpdateInput) {
	t.Helper()
	if _, err := k.env.LinuxUsers.Update(k.id, in, "admin"); err != nil {
		t.Fatal(err)
	}
}

// linuxAenderungen sind die Ereignisse, nach denen ein früher ausgegebener
// Link eines Linux-Benutzers nichts mehr setzen darf.
var linuxAenderungen = []struct {
	name   string
	ändere func(t *testing.T, k *linuxKonto)
}{
	{"neu ausgestellt", func(t *testing.T, k *linuxKonto) { k.ausstellen(t) }},
	{"gesperrt", func(t *testing.T, k *linuxKonto) { k.aendern(t, services.LinuxUserUpdateInput{Active: bp(false)}) }},
	{"gesperrt und wieder entsperrt", func(t *testing.T, k *linuxKonto) {
		k.aendern(t, services.LinuxUserUpdateInput{Active: bp(false)})
		k.aendern(t, services.LinuxUserUpdateInput{Active: bp(true)})
	}},
	{"nur das Sperrkennzeichen gesetzt", func(t *testing.T, k *linuxKonto) {
		if err := k.env.DB().Model(&domain.LinuxUser{}).Where("id = ?", k.id).Update("active", false).Error; err != nil {
			t.Fatal(err)
		}
	}},
	{"E-Mail-Adresse geändert", func(t *testing.T, k *linuxKonto) {
		email := "neu@example.org"
		k.aendern(t, services.LinuxUserUpdateInput{Email: &email})
	}},
	{"Schlüssel entzogen", func(t *testing.T, k *linuxKonto) {
		if err := k.env.LinuxUsers.RemoveSSHKey(k.keyID, "admin"); err != nil {
			t.Fatal(err)
		}
	}},
	{"von einem Server genommen", func(t *testing.T, k *linuxKonto) {
		server, err := k.env.Servers.Get(repositories.ScopeAll(), k.serverID)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.env.Prov.RemoveLinuxUserFromServer(server, k.id, "admin"); err != nil {
			t.Fatal(err)
		}
	}},
	{"aus einer Gruppe genommen", func(t *testing.T, k *linuxKonto) {
		if err := k.env.LinuxUsers.RemoveFromGroup(repositories.ScopeAll(), k.id, k.groupID, "admin"); err != nil {
			t.Fatal(err)
		}
	}},
	{"von allen Servern entfernt", func(t *testing.T, k *linuxKonto) {
		if _, err := k.env.LinuxUsers.RemoveFromAllServers(k.id, "admin"); err != nil {
			t.Fatal(err)
		}
	}},
}

func TestLinuxAktivierungslinkVerfaellt(t *testing.T) {
	for _, tc := range linuxAenderungen {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinuxKonto(t)
			tc.ändere(t, k)
			password, keys := k.zugang(t)

			if err := k.einloesen(k.token); !toterLink(err) {
				t.Errorf("alter link: %v", err)
			}
			if after, afterKeys := k.zugang(t); after != password || afterKeys != keys {
				t.Error("der alte link hat die zugangsdaten verändert")
			}
		})
	}
}

// Zwischen Prüfung und Schreiben rechnet LCM. Eine Sperre in dieser Zeit gilt
// trotzdem.
func TestLinuxEinloesenWaehrendDerSperre(t *testing.T) {
	k := neuesLinuxKonto(t)
	nachErsterAbfrage(t, k.env.DB(), "linux_users", func() {
		if err := k.env.DB().Model(&domain.LinuxUser{}).Where("id = ?", k.id).Update("active", false).Error; err != nil {
			t.Fatal(err)
		}
	})
	password, keys := k.zugang(t)
	if err := k.einloesen(k.token); !toterLink(err) {
		t.Errorf("einlösen trotz sperre: %v", err)
	}
	if after, afterKeys := k.zugang(t); after != password || afterKeys != keys {
		t.Error("die sperre hielt die zugangsdaten nicht fest")
	}
}

func TestLinuxAktivierungslinkBleibtGueltig(t *testing.T) {
	name, shell, email := "Neuer Name", "/bin/sh", "Activ@Example.org"
	cases := []struct {
		name string
		in   services.LinuxUserUpdateInput
	}{
		{"Name geändert", services.LinuxUserUpdateInput{FullName: &name}},
		{"Shell geändert", services.LinuxUserUpdateInput{Shell: &shell}},
		{"nur die Schreibweise der E-Mail geändert", services.LinuxUserUpdateInput{Email: &email}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinuxKonto(t)
			k.aendern(t, tc.in)
			if err := k.einloesen(k.token); err != nil {
				t.Errorf("einlösen: %v", err)
			}
		})
	}
}
