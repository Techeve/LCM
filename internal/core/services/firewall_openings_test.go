package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

const openForward = "port=80:proto=tcp:toport=8080:toaddr="

var forwardOpening = domain.FirewallOpening{Kind: domain.FirewallForwardPort, Entry: openForward}

// firewalldTestServer ist ein Server mit firewalld, dessen Status eine
// Weiterleitung meldet.
func firewalldTestServer(t *testing.T, fields map[string]any) (*testEnv, uint) {
	t.Helper()
	env := newTestEnv(t)
	id := joinTestServer(t, env, "rocky01")
	setServerFields(t, env, id, map[string]any{"os_id": "rocky", "package_manager": "dnf", "firewall_tool": "firewalld", "firewall_active": true})
	setServerFields(t, env, id, fields)
	status := sshx.FakeResponse{Output: "running\n22/tcp\nLCM-SERVICES: \nLCM-FORWARD-PORT: " + openForward + "\n"}
	env.Dialer.Responses["then echo ufw"] = sshx.FakeResponse{Output: "firewalld\n"}
	env.Dialer.Responses["LCM-SOURCE-PORTS"] = status
	env.Dialer.Commands = nil
	return env, id
}

func openingsOf(t *testing.T, env *testEnv, id uint) []domain.FirewallOpening {
	t.Helper()
	server, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}
	return server.FirewallOpenings()
}

// TestFirewallAnwendenMerktFremdeFreigaben: Klick und Gruppen-Regel halten die
// Freigaben fest, Deaktivieren vergisst sie.
func TestFirewallAnwendenMerktFremdeFreigaben(t *testing.T) {
	scope := repositories.ScopeAll()
	env, id := firewalldTestServer(t, nil)
	job, err := env.Servers.ConfigureFirewall(scope, id, true, "", domain.FirewallSSHSources{}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	waitForJob(t, env, job.ID)
	if got := openingsOf(t, env, id); len(got) != 1 || got[0] != forwardOpening {
		t.Fatalf("nach dem anwenden: %+v", got)
	}

	job, err = env.Servers.ConfigureFirewall(scope, id, false, "", domain.FirewallSSHSources{}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	waitForJob(t, env, job.ID)
	if got := openingsOf(t, env, id); len(got) != 0 {
		t.Errorf("nach dem deaktivieren: %+v", got)
	}

	group, err := env.Groups.Create("Web", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(scope, group.ID, id, "admin"); err != nil {
		t.Fatal(err)
	}
	rule, err := env.Groups.DefineRule(scope, group.ID, "web-fw", domain.RuleTypeFirewall, "[]", nil, true, "admin")
	if err != nil {
		t.Fatal(err)
	}
	env.Executor.RunRule(rule, "admin")
	if got := openingsOf(t, env, id); len(got) != 1 {
		t.Errorf("nach der regel: %+v", got)
	}
}

func TestCloseFirewallOpeningsLehntAb(t *testing.T) {
	sshForward := domain.FirewallOpening{Kind: domain.FirewallForwardPort, Entry: "port=22:proto=tcp:toport=2222:toaddr="}
	cases := []struct {
		name     string
		fields   map[string]any
		openings []domain.FirewallOpening
		want     error
	}{
		{"SSH-Weiterleitung", nil, []domain.FirewallOpening{forwardOpening, sshForward}, services.ErrFirewallOpeningSSH},
		{"nichts genannt", nil, nil, services.ErrInvalidFirewallOpening},
		{"fremde Art", nil, []domain.FirewallOpening{{Kind: "service", Entry: "ssh"}}, services.ErrInvalidFirewallOpening},
		{"ufw", map[string]any{"firewall_tool": "ufw"}, []domain.FirewallOpening{forwardOpening}, services.ErrInvalidFirewallOpening},
		{"Proxmox", map[string]any{"proxmox_type": "pve"}, []domain.FirewallOpening{forwardOpening}, services.ErrProxmoxRestricted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, id := firewalldTestServer(t, tc.fields)
			if _, err := env.Servers.CloseFirewallOpenings(repositories.ScopeAll(), id, tc.openings, "admin"); !errors.Is(err, tc.want) {
				t.Errorf("lauf: %v, erwartet %v", err, tc.want)
			}
			args := services.PreviewArgs{Openings: tc.openings}
			if _, err := env.Servers.PreviewAction(repositories.ScopeAll(), id, services.PreviewFirewallClose, args); !errors.Is(err, tc.want) {
				t.Errorf("vorschau: %v, erwartet %v", err, tc.want)
			}
			if len(env.Dialer.Commands) != 0 {
				t.Errorf("trotz ablehnung verbunden: %v", env.Dialer.Commands)
			}
		})
	}
}

// TestCloseFirewallOpeningsWieDieVorschau: Der Lauf setzt genau die Befehle der
// Vorschau ab. Meldet der Server den Eintrag danach weiter, scheitert der Job.
func TestCloseFirewallOpeningsWieDieVorschau(t *testing.T) {
	for _, restricted := range []bool{false, true} {
		env, id := firewalldTestServer(t, map[string]any{"restricted_sudo": restricted})
		env.Dialer.Responses["firewall-status"] = env.Dialer.Responses["LCM-SOURCE-PORTS"]
		openings := []domain.FirewallOpening{forwardOpening}
		var job *domain.Job
		p := assertActionMatchesPreview(t, env, id, services.PreviewFirewallClose, services.PreviewArgs{Openings: openings}, false, func() (*domain.Job, error) {
			var err error
			job, err = env.Servers.CloseFirewallOpenings(repositories.ScopeAll(), id, openings, "admin")
			return job, err
		})
		if p.Reversible || !hasNote(p, "preview.firewall_close") {
			t.Errorf("vorschau: %+v", p)
		}
		if done := waitForJob(t, env, job.ID); done.Status != domain.JobStatusFailed {
			t.Errorf("eintrag blieb stehen, job trotzdem %s: %s", done.Status, done.Output)
		}
		if got := openingsOf(t, env, id); len(got) != 1 {
			t.Errorf("echter stand nicht gespeichert: %+v", got)
		}
	}
}

// TestCloseFirewallOpeningsAlterHelper: Ein veralteter Helper ergibt die
// bekannte Meldung, es wird nichts entfernt.
func TestCloseFirewallOpeningsAlterHelper(t *testing.T) {
	env, id := firewalldTestServer(t, map[string]any{"restricted_sudo": true})
	env.Dialer.Responses["grep -qF"] = sshx.FakeResponse{Output: "LCM-FEHLER: Der LCM-Helper auf diesem Server ist veraltet\n", ExitCode: 1}
	job, err := env.Servers.CloseFirewallOpenings(repositories.ScopeAll(), id, []domain.FirewallOpening{forwardOpening}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	done := waitForJob(t, env, job.ID)
	if done.Status != domain.JobStatusFailed || !strings.Contains(done.Output, "veraltet") {
		t.Errorf("job: %s %s", done.Status, done.Output)
	}
	if all := strings.Join(env.Dialer.Commands, "\n"); strings.Contains(all, "firewall-close") {
		t.Errorf("trotzdem entfernt:\n%s", all)
	}
}
