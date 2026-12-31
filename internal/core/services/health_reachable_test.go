package services_test

import (
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Antwortet der Server auf den Ping, ist er erreichbar - auch wenn danach eine
// Grundsatz-Regel scheitert. Nur der Job endet als Fehler.
func TestHealthPingMarksReachableDespiteEnforceFailure(t *testing.T) {
	cases := map[string]struct {
		cacheID string
		answers map[string]sshx.FakeResponse
	}{
		"regel ohne gültigen cache": {cacheID: "99"},
		"durchsetzung am server scheitert": {answers: map[string]sshx.FakeResponse{
			"apt-get": {Output: "kaputt", ExitCode: 100},
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			serverID, groupID := aptProxyTestGroup(t, env)
			aptProxyRule(t, env, groupID, "pflicht", tc.cacheID, nil)
			sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), groupID, "ping", "*/15 * * * *", 0, "admin")
			if err != nil {
				t.Fatal(err)
			}
			health, err := env.Groups.DefineRule(repositories.ScopeAll(), groupID, "ping", domain.RuleTypeHealth, "", &sched.ID, false, "admin")
			if err != nil {
				t.Fatal(err)
			}
			for cmd, answer := range tc.answers {
				env.Dialer.Responses[cmd] = answer
			}
			offlineSince := time.Now().Add(-7 * time.Hour)
			if err := env.DB().Model(&domain.Server{}).Where("id = ?", serverID).Updates(map[string]any{
				"reachable": false, "failed_checks": 2, "last_error": "timeout", "last_seen_at": offlineSince,
			}).Error; err != nil {
				t.Fatal(err)
			}

			env.Executor.RunRule(health, "admin")

			var job domain.Job
			if err := env.DB().Where("server_id = ? AND type = ?", serverID, domain.RuleTypeHealth).Last(&job).Error; err != nil {
				t.Fatal(err)
			}
			if job.Status != domain.JobStatusFailed {
				t.Errorf("status %s, ausgabe: %s", job.Status, job.Output)
			}
			var server domain.Server
			if err := env.DB().First(&server, serverID).Error; err != nil {
				t.Fatal(err)
			}
			if !server.Reachable || server.FailedChecks != 0 || server.LastError != "" {
				t.Errorf("reachable=%v failed=%d error=%q", server.Reachable, server.FailedChecks, server.LastError)
			}
			if server.LastSeenAt == nil || !server.LastSeenAt.After(offlineSince.Add(time.Hour)) {
				t.Errorf("letzter kontakt nicht fortgeschrieben: %v", server.LastSeenAt)
			}
		})
	}
}
