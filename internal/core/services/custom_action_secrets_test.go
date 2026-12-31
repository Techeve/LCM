package services_test

import (
	"encoding/json"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// Die Geheimnisse einer eigenen Aktion stehen weder in der Job-Ausgabe noch im
// SSH-Protokoll oder im Audit-Log - gelaufen ist sie trotzdem unverändert.
func TestEigeneAktionHinterlaesstKeineGeheimnisse(t *testing.T) {
	env := newTestEnv(t)
	serverID := joinTestServer(t, env, "web01")
	_, rule := customRule(t, env, serverID, "deploy --token geheim123\n"+
		"echo 'sehr geheim123' | sudo -S true\ncscli console enroll geheim123")
	env.Dialer.Commands = nil
	env.Executor.RunRule(rule, "admin")

	if !strings.Contains(strings.Join(env.Dialer.Commands, "\n"), "deploy --token geheim123") {
		t.Fatalf("das kommando lief nicht unverändert: %v", env.Dialer.Commands)
	}
	var jobs []domain.Job
	var sessions []domain.SSHSession
	var audit []domain.AuditLog
	for _, load := range []error{
		env.DB().Where("type = ?", domain.RuleTypeCustom).Find(&jobs).Error,
		env.DB().Preload("Commands").Find(&sessions).Error,
		env.DB().Find(&audit).Error,
	} {
		if load != nil {
			t.Fatal(load)
		}
	}
	// Die Ausgabe steht nicht im JSON des Jobs, sie hat einen eigenen Endpunkt.
	if len(jobs) != 1 || !strings.Contains(jobs[0].Output, "$ deploy --token") {
		t.Fatalf("job-ausgabe fehlt: %+v", jobs)
	}
	for name, value := range map[string]any{"Job-Ausgabe": jobs[0].Output, "Sitzungen": sessions, "Audit-Log": audit} {
		stored, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.Index(string(stored), "geheim123"); i >= 0 {
			t.Errorf("%s nennen das geheimnis: …%s", name, stored[max(0, i-80):i+9])
		}
	}
}
