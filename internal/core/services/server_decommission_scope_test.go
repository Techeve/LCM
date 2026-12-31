package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestAbbauNurMitAllenGruppen: Ein Server, der auch zu fremden Gruppen gehört,
// verschwindet nicht durch den Manager einer davon - weder aus LCM noch mit den
// Konten vom Server. Die System-Gruppe, der jeder Server angehört, zählt nicht.
func TestAbbauNurMitAllenGruppen(t *testing.T) {
	const manager = 4711 // ID des Manager-Kontos im Test
	for _, tc := range []struct {
		name            string
		managed, others []string
		scope           repositories.AccessScope
		allowed         bool
	}{
		{"eigene Gruppe und System-Gruppe", []string{"team-a"}, nil, repositories.ScopeManager(manager), true},
		{"alle Gruppen verwaltet", []string{"team-a", "team-b"}, nil, repositories.ScopeManager(manager), true},
		{"auch in fremder Gruppe", []string{"team-a"}, []string{"geheim"}, repositories.ScopeManager(manager), false},
		{"Administrator", nil, []string{"geheim"}, repositories.ScopeAll(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			if err := env.DB().Create(&domain.User{ID: manager, Username: "mia"}).Error; err != nil {
				t.Fatal(err)
			}
			addToGroup := func(name string) *domain.ServerGroup {
				group, err := env.Groups.Create(name, "", nil, "admin")
				if err != nil {
					t.Fatal(err)
				}
				if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, id, "admin"); err != nil {
					t.Fatal(err)
				}
				return group
			}
			for _, name := range tc.managed {
				group := addToGroup(name)
				if err := env.DB().Exec("INSERT INTO server_group_managers (server_group_id, user_id) VALUES (?, ?)", group.ID, manager).Error; err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range tc.others {
				addToGroup(name)
			}
			env.Prov.WaitReconcilesForTest() // der Abgleich nach AssignServer läuft im Hintergrund
			env.Dialer.Commands = nil

			_, err := env.Servers.Decommission(tc.scope, id, "mia", services.DecommissionOptions{PurgeTarget: true})
			_, gone := env.Servers.Get(repositories.ScopeAll(), id)
			if tc.allowed {
				if err != nil || !errors.Is(gone, repositories.ErrNotFound) {
					t.Fatalf("abbau: %v, danach %v", err, gone)
				}
				return
			}
			if !errors.Is(err, services.ErrServerSharedGroups) || strings.Contains(err.Error(), "geheim") {
				t.Fatalf("abbau: %v", err)
			}
			if gone != nil || len(env.Dialer.Commands) != 0 {
				t.Errorf("server %v, kommandos %q", gone, env.Dialer.Commands)
			}
		})
	}
}
