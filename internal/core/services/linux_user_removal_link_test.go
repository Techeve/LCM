package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestAbgelehntesEntfernenBehaeltDenLink: Ein offener Aktivierungslink
// verfällt erst, wenn wirklich von einem Server entfernt wird - auch dann,
// wenn dieser gerade nicht mitmacht.
func TestAbgelehntesEntfernenBehaeltDenLink(t *testing.T) {
	const unknownServer = 9999
	cases := []struct {
		name      string
		viaGroup  bool
		offline   bool
		pick      func(serverID uint) []uint
		linkValid bool
	}{
		{"nicht zugeordnet", false, false, func(uint) []uint { return []uint{unknownServer} }, true},
		{"über eine Gruppe", true, false, func(id uint) []uint { return []uint{id} }, true},
		{"ein Server bearbeitet", false, false, func(id uint) []uint { return []uint{unknownServer, id} }, false},
		{"Server nicht erreichbar", false, true, func(id uint) []uint { return []uint{id} }, false},
		{"von allen Servern", true, false, func(uint) []uint { return nil }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, serverID, u := lockTestSetup(t)
			if tc.viaGroup {
				assignViaGroup(t, env, serverID, u.ID)
			}
			token, _, err := env.LinuxUsers.GenerateActivation(u.ID, 0, "admin")
			if err != nil {
				t.Fatal(err)
			}
			if tc.offline {
				env.Dialer.FailKey = errors.New("keine verbindung")
			}

			if _, err := env.LinuxUsers.RemoveFromServers(u.ID, tc.pick(serverID), "admin"); err != nil {
				t.Fatal(err)
			}

			env.Dialer.FailKey = nil
			_, _, err = env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{Password: linkPassword})
			if valid := err == nil; valid != tc.linkValid {
				t.Errorf("Link gültig = %v, erwartet %v (%v)", valid, tc.linkValid, err)
			}
		})
	}
}

// assignViaGroup ordnet den Benutzer dem Server zusätzlich über eine Gruppe zu.
func assignViaGroup(t *testing.T, env *testEnv, serverID, userID uint) {
	t.Helper()
	group, err := env.Groups.Create("linkgrp", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := env.LinuxUsers.AssignToGroup(repositories.ScopeAll(), userID, group.ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
}

// TestEntfernenMitOffenemRueckstand: Ist die Zuordnung schon gelöst, das Konto
// aber noch nicht vom Server, lässt sich das Entfernen erneut anstoßen. Ein
// inzwischen neu ausgestellter Link bleibt dabei gültig.
func TestEntfernenMitOffenemRueckstand(t *testing.T) {
	env, serverID, u := lockTestSetup(t)
	server, err := env.Servers.Get(repositories.ScopeAll(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	env.Dialer.FailKey = errors.New("keine verbindung")
	if err := env.Prov.RemoveLinuxUserFromServer(server, u.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	token, _, err := env.LinuxUsers.GenerateActivation(u.ID, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}

	if err := env.Prov.RemoveLinuxUserFromServer(server, u.ID, "admin"); err != nil {
		t.Fatalf("erneutes entfernen: %v", err)
	}
	env.Dialer.FailKey = nil
	if err := env.Prov.RemoveLinuxUserFromServer(server, u.ID, "admin"); err != nil {
		t.Fatalf("entfernen nach wiederkehr: %v", err)
	}

	if open, err := env.Prov.PendingUserSyncs(serverID); err != nil || len(open) != 0 {
		t.Errorf("rückstand: %v %v", open, err)
	}
	if err := env.Prov.RemoveLinuxUserFromServer(server, u.ID, "admin"); !errors.Is(err, repositories.ErrNotFound) {
		t.Errorf("nichts mehr zu entfernen: %v, erwartet nicht gefunden", err)
	}
	if _, _, err := env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{Password: linkPassword}); err != nil {
		t.Errorf("neuer link: %v", err)
	}
}
