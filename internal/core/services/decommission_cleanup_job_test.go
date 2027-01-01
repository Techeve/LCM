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

func knownLapi() ([]domain.CrowdSecLapi, error) {
	return []domain.CrowdSecLapi{{URL: "http://lapi.example:8080"}}, nil
}

// TestBereinigungRaeumtCacheUndCrowdSecAuf: Beides steht vor dem Entfernen des
// LCM-Zugangs im Lauf, voll und eingeschränkt.
func TestBereinigungRaeumtCacheUndCrowdSecAuf(t *testing.T) {
	for name, tc := range map[string]struct {
		state         map[string]any
		wants         []string
		accessRemoval string
	}{
		"voll": {nil, []string{"rm -f /etc/apt/apt.conf.d/02lcm-apt-cache", "local_api_credentials.yaml"}, "userdel -rf"},
		"eingeschränkt": {map[string]any{"restricted_sudo": true},
			[]string{"lcm-helper apt-proxy", "lcm-helper crowdsec-detach 'http://lapi.example:8080'"}, "lcm-helper self-remove"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := purgeTarget(t, env, false, tc.state)
			env.Servers.WithCrowdSecLapis(knownLapi)
			if _, err := env.Servers.Decommission(repositories.ScopeAll(), id, "admin", services.DecommissionOptions{PurgeTarget: true}); err != nil {
				t.Fatal(err)
			}
			commands, _ := env.Dialer.Recorded()
			all := strings.ReplaceAll(strings.Join(commands, "\n"), `'\''`, `'`)
			access := strings.LastIndex(all, tc.accessRemoval)
			for _, want := range tc.wants {
				want = strings.Replace(want, "lcm-helper apt-proxy", "lcm-helper apt-proxy 'off'", 1)
				if at := strings.Index(all, want); at < 0 || at > access {
					t.Errorf("%q fehlt vor dem entfernen des zugangs:\n%s", want, all)
				}
			}
		})
	}
}

// TestBereinigungFehlerHaeltDasEntfernenNichtAuf: Was nicht gelang, steht im
// Ergebnis, der Server ist trotzdem entfernt.
func TestBereinigungFehlerHaeltDasEntfernenNichtAuf(t *testing.T) {
	env := newTestEnv(t)
	env.Servers.WithCrowdSecLapis(knownLapi)
	id := purgeTarget(t, env, false, nil)
	env.Dialer.Responses["local_api_credentials"] = sshx.FakeResponse{Output: "LCM-FEHLER: Dienst crowdsec läuft noch\n"}
	out, err := env.Servers.Decommission(repositories.ScopeAll(), id, "admin", services.DecommissionOptions{PurgeTarget: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := services.CleanupFailures(out); !slices.Equal(got, []string{"Dienst crowdsec läuft noch"}) {
		t.Errorf("fehler = %q", got)
	}
	if _, err := env.Servers.Get(repositories.ScopeAll(), id); err == nil {
		t.Error("server ist noch da")
	}
}
