package services_test

import (
	"strconv"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// aptProxyRule legt eine apt-proxy-Regel an; ohne Zeitplan als Grundsatz-Regel.
func aptProxyRule(t *testing.T, env *testEnv, groupID uint, name, command string, scheduleID *uint) *domain.Rule {
	t.Helper()
	rule, err := env.Groups.DefineRule(repositories.ScopeAll(), groupID, name, domain.RuleTypeAptProxy,
		command, scheduleID, scheduleID == nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return rule
}

// Solange eine Regel den Cache nutzt, lässt er sich nicht löschen - auch nicht,
// wenn die Regel abgeschaltet ist oder ihn als einzigen ohne Auswahl meint.
func TestAptCacheInUseCannotBeDeleted(t *testing.T) {
	cases := map[string]struct {
		others  int
		command func(id uint) string
		inUse   bool
	}{
		"gewählt":                    {others: 1, command: func(id uint) string { return strconv.FormatUint(uint64(id), 10) }, inUse: true},
		"einziger ohne auswahl":      {others: 0, command: func(uint) string { return "" }, inUse: true},
		"ohne auswahl, zwei caches":  {others: 1, command: func(uint) string { return "" }},
		"regel meint anderen caches": {others: 1, command: func(id uint) string { return strconv.FormatUint(uint64(id+1), 10) }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			cache := addAptCache(t, env, "Standort A", "http://a.example:3142")
			for range tc.others {
				addAptCache(t, env, "Standort B", "http://b.example:3142")
			}
			group, err := env.Groups.Create("Web", "", nil, "admin")
			if err != nil {
				t.Fatal(err)
			}
			rule := aptProxyRule(t, env, group.ID, "pflicht", tc.command(cache.ID), nil)
			if err := env.Groups.SetRuleEnabled(repositories.ScopeAll(), rule.ID, false, "admin"); err != nil {
				t.Fatal(err)
			}

			err = env.Settings.DeleteAptCache(cache.ID, "admin")
			if !tc.inUse {
				if err != nil {
					t.Fatalf("ungenutzter cache nicht löschbar: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "Web / pflicht") {
				t.Fatalf("genutzter cache gelöscht oder regel nicht genannt: %v", err)
			}
			if err := env.Groups.RemoveRule(repositories.ScopeAll(), rule.ID, "admin"); err != nil {
				t.Fatal(err)
			}
			if err := env.Settings.DeleteAptCache(cache.ID, "admin"); err != nil {
				t.Fatalf("nach dem entfernen der regel nicht löschbar: %v", err)
			}
		})
	}
}

// Zeigt eine Grundsatz-Regel auf einen Cache, den es nicht gibt, scheitert der
// Health-Check sichtbar statt die Regel still zu überspringen.
func TestAptProxyEnforceRuleWithoutCacheFails(t *testing.T) {
	env := newTestEnv(t)
	serverID, groupID := aptProxyTestGroup(t, env)
	aptProxyRule(t, env, groupID, "pflicht", "99", nil)
	sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), groupID, "ping", "*/15 * * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	health, err := env.Groups.DefineRule(repositories.ScopeAll(), groupID, "ping", domain.RuleTypeHealth, "", &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}

	env.Executor.RunRule(health, "admin")

	var job domain.Job
	if err := env.DB().Where("server_id = ? AND type = ?", serverID, domain.RuleTypeHealth).Last(&job).Error; err != nil {
		t.Fatal(err)
	}
	if job.Status != domain.JobStatusFailed || !strings.Contains(job.Output, `FEHLER: grundsatz-regel "pflicht": kein APT-Cache`) {
		t.Errorf("status %s, ausgabe: %s", job.Status, job.Output)
	}
}

// Die Nummer eines gelöschten Caches geht an keinen neuen, solange eine Regel
// sie noch nennt: Sonst bände diese ihre Server still an den neuen.
func TestAptCacheIDNamedByRuleIsNotReused(t *testing.T) {
	env := newTestEnv(t)
	addAptCache(t, env, "Standort A", "http://a.example:3142")
	gone := addAptCache(t, env, "Standort B", "http://b.example:3142")
	group, err := env.Groups.Create("Web", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	aptProxyRule(t, env, group.ID, "pflicht", strconv.FormatUint(uint64(gone.ID), 10), nil)
	// Altbestand: gelöscht, bevor es die Sperre gab.
	if err := env.DB().Delete(&domain.AptCache{}, gone.ID).Error; err != nil {
		t.Fatal(err)
	}

	if fresh := addAptCache(t, env, "Standort C", "http://c.example:3142"); fresh.ID == gone.ID {
		t.Errorf("nummer %d erneut vergeben", fresh.ID)
	}
}
