package services_test

import (
	"encoding/json"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// TestCacheZugangsdatenBleibenVerborgen: Stehen im Cache Zugangsdaten, nennen
// sie weder Ausgabe und Vorschau der Aktion noch der Server, die Jobs, die
// Sitzungsprotokolle oder das Audit-Log. Gespeichert bleibt die ganze Adresse.
func TestCacheZugangsdatenBleibenVerborgen(t *testing.T) {
	const cacheURL = "http://cacheuser:geheim@cache.local:3142"
	env := newTestEnv(t)
	scope := repositories.ScopeAll()
	serverID := joinTestServer(t, env, "web01")
	addAptCache(t, env, "Standort A", cacheURL)
	env.Dialer.Responses["02lcm-apt-cache"] = sshx.FakeResponse{Output: "LCM: apt-anfragen laufen jetzt ueber den cache " + cacheURL + "\n"}

	output, err := env.Servers.ConfigureAptProxy(scope, serverID, true, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	preview, err := env.Servers.PreviewAction(scope, serverID, services.PreviewAptCacheOn, services.PreviewArgs{})
	if err != nil {
		t.Fatal(err)
	}
	server, err := env.Servers.Get(scope, serverID)
	if err != nil {
		t.Fatal(err)
	}
	if server.AptProxyURL != cacheURL {
		t.Errorf("gespeichert: %q", server.AptProxyURL)
	}

	// Die Grundsatz-Regel findet kein Drop-in und bindet neu an.
	group, err := env.Groups.Create("Web", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(scope, group.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Groups.DefineRule(scope, group.ID, "pflicht", domain.RuleTypeAptProxy, "", nil, true, "admin"); err != nil {
		t.Fatal(err)
	}
	sched, err := env.Groups.DefineSchedule(scope, group.ID, "ping", "*/15 * * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	health, err := env.Groups.DefineRule(scope, group.ID, "ping", domain.RuleTypeHealth, "", &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	bind, err := env.Groups.DefineRule(scope, group.ID, "anbinden", domain.RuleTypeAptProxy, "", &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	env.Executor.RunRule(health, "admin")
	env.Executor.RunRule(bind, "admin")
	// Das Drop-in zeigt schon auf den Cache: die Regel meldet nur „ok".
	env.Dialer.Responses["cat /etc/apt/apt.conf.d/02lcm-apt-cache"] = sshx.FakeResponse{
		Output: `Acquire::http::Proxy "` + cacheURL + `";` + "\n",
	}
	env.Executor.RunRule(health, "admin")

	var audit []domain.AuditLog
	if err := env.DB().Where("action = ?", "rule.enforce").Find(&audit).Error; err != nil || len(audit) == 0 {
		t.Fatalf("durchsetzung nicht im audit-log: %v", err)
	}
	var jobs []domain.Job
	if err := env.DB().Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	// Die Ausgabe steht nicht im JSON des Jobs, sie hat einen eigenen Endpunkt.
	var jobOutput strings.Builder
	for _, job := range jobs {
		jobOutput.WriteString(job.Output)
	}
	if !strings.Contains(jobOutput.String(), "cache.local") {
		t.Fatalf("keine job-ausgabe zum cache: %q", jobOutput.String())
	}
	var sessions []domain.SSHSession
	if err := env.DB().Preload("Commands").Find(&sessions).Error; err != nil || len(sessions) == 0 {
		t.Fatalf("keine sitzungsprotokolle: %v", err)
	}
	for name, value := range map[string]any{
		"Ausgabe": output, "Vorschau": preview, "Server": server, "Audit-Log": audit, "Job-Ausgaben": jobOutput.String(),
		"Sitzungen": sessions,
	} {
		shown, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(shown), "geheim") {
			t.Errorf("%s nennt das Passwort: %s", name, shown)
		}
		// Die Befehlsprotokolle zeigen, was lief: dort bleibt der Benutzername.
		if name != "Vorschau" && name != "Sitzungen" && strings.Contains(string(shown), "cacheuser") {
			t.Errorf("%s nennt den Benutzer: %s", name, shown)
		}
	}
}
