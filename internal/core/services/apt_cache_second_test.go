package services_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// Regeln ohne Auswahl meinen den einzigen Cache. Kommt ein zweiter dazu, von
// Hand oder durch die Einrichtung auf dem LCM-Host, steht danach der bisherige
// in der Regel.
func TestSecondAptCachePinsRulesWithoutChoice(t *testing.T) {
	cases := map[string]func(env *testEnv) error{
		"von hand": func(env *testEnv) error {
			_, err := env.Settings.SaveAptCache(services.AptCacheInput{Name: "Standort B", URL: "http://b.example:3142"}, "admin")
			return err
		},
		"einrichtung auf dem lcm-host": func(env *testEnv) error {
			return env.Settings.AdoptHostAptCache("http://lcm.example:3142")
		},
	}
	for name, addSecond := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			_, groupID := aptProxyTestGroup(t, env)
			first, err := env.Settings.ListAptCaches()
			if err != nil {
				t.Fatal(err)
			}
			want := strconv.FormatUint(uint64(first[0].ID), 10)
			sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), groupID, "nächtlich", "0 3 * * *", 0, "admin")
			if err != nil {
				t.Fatal(err)
			}
			rules := []*domain.Rule{
				aptProxyRule(t, env, groupID, "pflicht", "", nil),
				aptProxyRule(t, env, groupID, "geplant", "0", &sched.ID),
			}

			if err := addSecond(env); err != nil {
				t.Fatal(err)
			}

			for _, rule := range rules {
				var stored domain.Rule
				if err := env.DB().First(&stored, rule.ID).Error; err != nil {
					t.Fatal(err)
				}
				if stored.Command != want {
					t.Errorf("regel %s: auswahl %q, erwartet %q", stored.Name, stored.Command, want)
				}
			}
		})
	}
}

// Gibt es schon mehrere Caches, nennt jeder Weg ohne Auswahl den Grund.
func TestAptCacheWithoutChoiceAmongSeveral(t *testing.T) {
	env := newTestEnv(t)
	serverID, groupID := aptProxyTestGroup(t, env)
	addAptCache(t, env, "Standort B", "http://b.example:3142")
	sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), groupID, "nächtlich", "0 3 * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	rule := aptProxyRule(t, env, groupID, "geplant", "", &sched.ID)

	env.Executor.RunRule(rule, "admin")
	var job domain.Job
	if err := env.DB().Where("server_id = ? AND type = ?", serverID, domain.RuleTypeAptProxy).Last(&job).Error; err != nil {
		t.Fatal(err)
	}
	if job.Status != domain.JobStatusFailed || !strings.Contains(job.Output, "mehrere APT-Caches") {
		t.Errorf("zeitplan-regel: status %s, ausgabe: %s", job.Status, job.Output)
	}
	_, err = env.Servers.ConfigureAptProxy(repositories.ScopeAll(), serverID, true, 0, "admin")
	if !errors.Is(err, services.ErrAptCacheNotChosen) {
		t.Errorf("handaktion: %v", err)
	}
}

// Der Zeitplaner hält die Regeln im Speicher - ein neuer Cache lädt sie neu.
func TestNewAptCacheReloadsSchedules(t *testing.T) {
	env := newTestEnv(t)
	reloads := 0
	audit := services.NewAuditService(repositories.NewAuditRepository(env.DB()))
	settings := services.NewSettingsService(nil, nil, audit, func() error { reloads++; return nil }).
		WithAptCaches(repositories.NewAptCacheRepository(env.DB()))

	cache, err := settings.SaveAptCache(services.AptCacheInput{Name: "Standort A", URL: "http://a.example:3142"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := settings.SaveAptCache(services.AptCacheInput{ID: cache.ID, Name: "Zentrale", URL: cache.URL}, "admin"); err != nil {
		t.Fatal(err)
	}
	if reloads != 1 {
		t.Errorf("neu geladen: %d, erwartet 1", reloads)
	}
}
