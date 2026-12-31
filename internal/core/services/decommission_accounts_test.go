package services_test

import (
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// purgeTarget ist ein Server mit einem zugeordneten Konto (purgeme) und einem,
// dessen Entzug noch im Rückstand liegt (gone).
func purgeTarget(t *testing.T, env *testEnv, agent bool, state map[string]any) uint {
	t.Helper()
	var id uint
	if agent {
		server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "node01", "tester", "lcm.example")
		if err != nil {
			t.Fatal(err)
		}
		hub := &onlineHub{fakeHub: fakeHub{online: map[string]bool{server.AgentID: true}}, dialer: env.Dialer}
		env.Servers.WithAgentHub(hub)
		id = server.ID
	} else {
		id = joinTestServer(t, env, "node01")
	}
	user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: "purgeme", Shell: "/bin/bash"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := repositories.NewLinuxUserRepository(env.DB()).AssignToServer(user.ID, id); err != nil {
		t.Fatal(err)
	}
	if err := env.Pending.Queue(id, "gone"); err != nil {
		t.Fatal(err)
	}
	if len(state) > 0 {
		if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).Updates(state).Error; err != nil {
			t.Fatal(err)
		}
	}
	env.Dialer.Reset()
	return id
}

// TestBereinigungNurVerteilteKonten: Die Zuordnung allein sagt nicht, dass LCM
// ein Konto auf diesem Server angelegt hat.
func TestBereinigungNurVerteilteKonten(t *testing.T) {
	proxmox := map[string]any{"proxmox_type": "pve"}
	syncOff := map[string]any{"user_sync_disabled": true}
	for _, tc := range []struct {
		name  string
		agent bool
		state map[string]any
		want  []string
		never []string
	}{
		{name: "abgleich aktiv",
			want:  []string{"lcm_remove_account purgeme ", "lcm_remove_account gone "},
			never: []string{"lcm_remove_traced_account purgeme "}},
		{name: "proxmox", state: proxmox,
			want:  []string{"lcm_remove_traced_account gone "},
			never: []string{"account purgeme "}},
		{name: "proxmox mit agent", agent: true, state: proxmox,
			want:  []string{"lcm_remove_traced_account gone "},
			never: []string{"account purgeme "}},
		{name: "abgleich aus", state: syncOff,
			want:  []string{"lcm_remove_traced_account purgeme ", "lcm_remove_traced_account gone "},
			never: []string{"lcm_remove_account purgeme ", "lcm_remove_account gone "}},
		{name: "abgleich aus mit agent", agent: true, state: syncOff,
			want:  []string{"lcm_remove_traced_account purgeme "},
			never: []string{"lcm_remove_account purgeme "}},
		{name: "abgleich aus, eingeschränkt", state: map[string]any{"user_sync_disabled": true, "restricted_sudo": true},
			want:  []string{`user-remove-traced '\''purgeme`, "lcm-helper version"},
			never: []string{`user-remove '\''purgeme`}},
		{name: "abgleich aktiv, eingeschränkt", state: map[string]any{"restricted_sudo": true},
			want:  []string{`user-remove '\''purgeme`},
			never: []string{"user-remove-traced", "lcm-helper version"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id := purgeTarget(t, env, tc.agent, tc.state)

			if _, err := env.Servers.Decommission(repositories.ScopeAll(), id, "admin", services.DecommissionOptions{PurgeTarget: true}); err != nil {
				t.Fatal(err)
			}

			commands, _ := env.Dialer.Recorded()
			all := strings.Join(commands, "\n")
			for _, want := range tc.want {
				if !strings.Contains(all, want) {
					t.Errorf("bereinigung ohne %q", want)
				}
			}
			for _, never := range tc.never {
				if strings.Contains(all, never) {
					t.Errorf("bereinigung mit %q", never)
				}
			}
		})
	}
}

// TestBereinigungNenntStehengebliebeneKonten: Was bleibt, steht in der Ausgabe
// und im Audit-Log.
func TestBereinigungNenntStehengebliebeneKonten(t *testing.T) {
	env := newTestEnv(t)
	id := purgeTarget(t, env, false, map[string]any{"user_sync_disabled": true})
	env.Dialer.Responses["lcm_remove_traced_account"] = sshx.FakeResponse{
		Output: "LCM-KONTO-BLEIBT: purgeme - keine Spur von LCM auf diesem Server\n"}

	out, err := env.Servers.Decommission(repositories.ScopeAll(), id, "admin", services.DecommissionOptions{PurgeTarget: true})

	if err != nil {
		t.Fatal(err)
	}
	if got := services.KeptAccounts(out); !slices.Equal(got, []string{"purgeme"}) {
		t.Errorf("stehengebliebene Konten = %v\n%s", got, out)
	}
	var entry domain.AuditLog
	if err := env.DB().Where("action = ?", "server.decommission").First(&entry).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(entry.Details, "purgeme") {
		t.Errorf("audit nennt das Konto nicht: %q", entry.Details)
	}
}
