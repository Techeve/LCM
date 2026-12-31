package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// Sicherung und Bereinigung führen als Gruppen-Regel nichts aus und lassen sich
// deshalb nicht anlegen.
func TestRuleTypesWithoutActionAreRejected(t *testing.T) {
	env := newTestEnv(t)
	group, err := env.Groups.Create("Web", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "nachts", "0 3 * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, ruleType := range []string{domain.RuleTypeBackup, domain.RuleTypeCleanup} {
		for name, scheduleID := range map[string]*uint{"zeitplan": &sched.ID, "grundsatz": nil} {
			_, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "alt", ruleType, "", scheduleID, scheduleID == nil, "admin")
			if !errors.Is(err, services.ErrInvalidRuleType) {
				t.Errorf("%s als %s: %v", ruleType, name, err)
			}
		}
	}
}

// Eine früher angelegte Regel dieser Typen bleibt bedienbar, ihr Lauf erscheint
// aber nicht als Erfolg.
func TestLegacyRuleWithoutActionFailsRun(t *testing.T) {
	cases := map[string]struct{ ruleType, hint string }{
		"sicherung":   {domain.RuleTypeBackup, "Einstellungen → Backups"},
		"bereinigung": {domain.RuleTypeCleanup, "Einstellungen → Allgemein"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			serverID := joinTestServer(t, env, "web01")
			group, err := env.Groups.Create("Web", "", nil, "admin")
			if err != nil {
				t.Fatal(err)
			}
			if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, serverID, "admin"); err != nil {
				t.Fatal(err)
			}
			sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "nachts", "0 3 * * *", 0, "admin")
			if err != nil {
				t.Fatal(err)
			}
			rule := &domain.Rule{GroupID: group.ID, ScheduleID: &sched.ID, Name: "alt", Type: tc.ruleType, Enabled: true}
			if err := env.DB().Create(rule).Error; err != nil {
				t.Fatal(err)
			}
			env.Executor.RunRule(rule, "admin")

			var job domain.Job
			if err := env.DB().Where("server_id = ? AND type = ?", serverID, tc.ruleType).Last(&job).Error; err != nil {
				t.Fatal(err)
			}
			if job.Status != domain.JobStatusFailed || !strings.Contains(job.Output, tc.hint) {
				t.Errorf("status %s, ausgabe: %s", job.Status, job.Output)
			}
			if _, err := env.Groups.UpdateRule(repositories.ScopeAll(), rule.ID, "umbenannt", "", "admin"); err != nil {
				t.Errorf("ändern: %v", err)
			}
			if err := env.Groups.SetRuleEnabled(repositories.ScopeAll(), rule.ID, false, "admin"); err != nil {
				t.Errorf("abschalten: %v", err)
			}
			if err := env.Groups.RemoveRule(repositories.ScopeAll(), rule.ID, "admin"); err != nil {
				t.Errorf("löschen: %v", err)
			}
		})
	}
}
