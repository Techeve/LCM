package services_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// restrictedSSHServer legt einen Server an, dessen SSH-Freigabe nur auf die
// gelieferte Allowlist beschränkt ist.
func restrictedSSHServer(t *testing.T, env *testEnv) (uint, *domain.IPAllowlist) {
	t.Helper()
	id := joinTestServer(t, env, "web01")
	list, err := env.Settings.SaveIPAllowlist(domain.IPAllowlist{Name: "Büro", Entries: "192.0.2.10"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sources, _ := json.Marshal(domain.FirewallSSHSources{AllowlistIDs: []uint{list.ID}})
	fields := map[string]any{"firewall_ssh_sources": string(sources), "firewall_active": true, "firewall_tool": domain.FirewallToolUfw}
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).Updates(fields).Error; err != nil {
		t.Fatal(err)
	}
	env.Dialer.Responses["then echo ufw"] = sshx.FakeResponse{Output: "ufw\n"}
	env.Dialer.Responses["ufw status verbose"] = sshx.FakeResponse{Output: "Status: active\n"}
	return id, list
}

// emptyAllowlist leert die Liste an der Speicher-Sperre vorbei, so wie sie in
// einem Bestand schon leer sein kann.
func emptyAllowlist(t *testing.T, env *testEnv, id uint) {
	t.Helper()
	if err := env.DB().Model(&domain.IPAllowlist{}).Where("id = ?", id).Update("entries", "").Error; err != nil {
		t.Fatal(err)
	}
}

func assertFirewallUntouched(t *testing.T, commands []string) {
	t.Helper()
	all := strings.Join(commands, "\n")
	for _, forbidden := range []string{"ufw --force reset", "ufw --force enable", "ufw allow", "ufw default"} {
		if strings.Contains(all, forbidden) {
			t.Errorf("firewall wurde angefasst (%q):\n%s", forbidden, all)
		}
	}
}

// TestEmptySSHRestrictionStopsFirewallRules: Löst die Einschränkung der
// SSH-Freigabe zu keiner Adresse auf, bleibt der alte Regelsatz stehen und der
// Job endet als Fehler - mit und ohne weitere Regeln.
func TestEmptySSHRestrictionStopsFirewallRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   string
		enforce bool
	}{
		{"grundsatz-regel mit port", "443", true},
		{"grundsatz-regel nur ssh", "[]", true},
		{"zeitplan-regel mit port", "443", false},
		{"zeitplan-regel nur ssh", "[]", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id, list := restrictedSSHServer(t, env)
			group, err := env.Groups.Create("Webserver", "", nil, "admin")
			if err != nil {
				t.Fatal(err)
			}
			if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, id, "admin"); err != nil {
				t.Fatal(err)
			}
			var scheduleID *uint
			if !tc.enforce {
				schedule, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "nachts", "0 3 * * *", 0, "admin")
				if err != nil {
					t.Fatal(err)
				}
				scheduleID = &schedule.ID
			}
			rule, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "web-fw", domain.RuleTypeFirewall, tc.rules, scheduleID, tc.enforce, "admin")
			if err != nil {
				t.Fatal(err)
			}
			jobType := string(domain.RuleTypeFirewall)
			if tc.enforce {
				rule, jobType = findSystemHealthRule(t, env), string(domain.RuleTypeHealth)
			}
			emptyAllowlist(t, env, list.ID)

			env.Dialer.Commands = nil
			env.Executor.RunRule(rule, "admin")

			job := waitServerJob(t, env, id, jobType)
			if job.Status != domain.JobStatusFailed || !strings.Contains(job.Output, "aussperren") {
				t.Errorf("job: status %s, ausgabe:\n%s", job.Status, job.Output)
			}
			assertFirewallUntouched(t, env.Dialer.Commands)
			if tc.enforce && !strings.Contains(strings.Join(env.Dialer.Commands, "\n"), "df -BM /") {
				t.Error("der health-lauf hat seine übrigen aufgaben ausgelassen")
			}
		})
	}
}

func TestEmptySSHRestrictionStopsPortChange(t *testing.T) {
	env := newTestEnv(t)
	id, list := restrictedSSHServer(t, env)
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).Update("firewall_rules", "443").Error; err != nil {
		t.Fatal(err)
	}
	emptyAllowlist(t, env, list.ID)

	env.Dialer.Commands = nil
	_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
	if !errors.Is(err, services.ErrSSHSourcesEmpty) {
		t.Errorf("portwechsel: %v", err)
	}
	if all := strings.Join(env.Dialer.Commands, "\n"); strings.Contains(all, "2222") {
		t.Errorf("am server wurde schon umgestellt:\n%s", all)
	}
	if server, _ := env.Servers.Get(repositories.ScopeAll(), id); server.SSHPort != 22 {
		t.Errorf("gespeicherter port: %d", server.SSHPort)
	}
}

func TestEmptySSHRestrictionStopsPreviews(t *testing.T) {
	cases := []struct {
		action string
		args   services.PreviewArgs
	}{
		{services.PreviewSSHPort, services.PreviewArgs{Port: 2222}},
		{services.PreviewFirewallApply, services.PreviewArgs{}},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			env := newTestEnv(t)
			id, list := restrictedSSHServer(t, env)
			emptyAllowlist(t, env, list.ID)
			_, err := env.Servers.PreviewAction(repositories.ScopeAll(), id, tc.action, tc.args)
			if !errors.Is(err, services.ErrSSHSourcesEmpty) {
				t.Errorf("vorschau: %v", err)
			}
		})
	}
}

// TestSaveIPAllowlistKeepsSSHRestriction: Eine Liste, die eine SSH-Freigabe
// beschränkt, lässt sich nicht leeren.
func TestSaveIPAllowlistKeepsSSHRestriction(t *testing.T) {
	env := newTestEnv(t)
	_, list := restrictedSSHServer(t, env)

	_, err := env.Settings.SaveIPAllowlist(domain.IPAllowlist{ID: list.ID, Name: list.Name, Entries: "  "}, "admin")
	var restricts *services.AllowlistRestrictsSSHError
	if !errors.As(err, &restricts) || len(restricts.Servers) != 1 || restricts.Servers[0] != "web01" {
		t.Fatalf("leeren: %v", err)
	}
	if _, err := env.Settings.SaveIPAllowlist(domain.IPAllowlist{ID: list.ID, Name: list.Name, Entries: "192.0.2.11"}, "admin"); err != nil {
		t.Errorf("ändern: %v", err)
	}
}
