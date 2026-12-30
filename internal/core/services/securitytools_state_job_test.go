package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// serviceProbe trifft die Abfrage, ob ein Dienst läuft.
const serviceProbe = "&& echo active || echo inactive"

const serviceLogLine = "level=fatal msg=\"lapi: connection refused\" password=geheim123\n"

// toolService stellt installierte Werkzeuge nach, deren Dienst state meldet.
func toolService(env *testEnv, state string) {
	toolInstalled(env)
	env.Dialer.Responses[serviceProbe] = sshx.FakeResponse{Output: state + "\n"}
	env.Dialer.Responses["journalctl"] = sshx.FakeResponse{Output: serviceLogLine}
}

func assertJobState(t *testing.T, done *domain.Job, ok bool, want string) {
	t.Helper()
	if (done.Status == domain.JobStatusSuccess) != ok || !strings.Contains(done.Output, want) {
		t.Errorf("status %q, erwartet ok=%v mit %q:\n%s", done.Status, ok, want, done.Output)
	}
	if strings.Contains(done.Output, "geheim123") {
		t.Errorf("Geheimnis in der Ausgabe:\n%s", done.Output)
	}
}

// TestDienstAktionRichtetSichNachDemZustand: Start und Stopp zählen nur, wenn
// der Dienst danach wirklich läuft bzw. steht.
func TestDienstAktionRichtetSichNachDemZustand(t *testing.T) {
	cases := []struct {
		action, state string
		exit          map[string]int
		ok            bool
		want          string
	}{
		{"start", "inactive", nil, false, "connection refused"},
		{"restart", "inactive", nil, false, "connection refused"},
		{"restart", "active", nil, true, "laeuft."},
		{"stop", "active", nil, false, "läuft trotz Stopp noch"},
		{"stop", "inactive", nil, true, "laeuft NICHT."},
		{"enable", "active", map[string]int{"systemctl enable": 1}, false, "Autostart"},
		{"disable", "inactive", nil, true, "laeuft NICHT."},
		{"unban", "active", nil, true, "laeuft."},
		{"unban", "active", map[string]int{"cscli decisions delete": 1}, false, "nicht entsperrt"},
		{"allowlist", "active", nil, true, "laeuft."},
		{"allowlist", "active", map[string]int{"lcm-whitelist.yaml": 1}, false, "nicht übernommen"},
		{"allowlist", "inactive", nil, false, "connection refused"},
	}
	for _, tc := range cases {
		t.Run(tc.action+"/"+tc.state, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			toolService(env, tc.state)
			for command, code := range tc.exit {
				env.Dialer.Responses[command] = sshx.FakeResponse{ExitCode: code}
			}
			input := services.SecurityToolManageInput{Tool: "crowdsec", Action: tc.action}
			if tc.action == "unban" {
				input.UnbanIP = "192.0.2.7"
			}
			job, err := env.Servers.ManageSecurityTool(repositories.ScopeAll(), id, input, "admin")
			if err != nil {
				t.Fatal(err)
			}
			assertJobState(t, waitForJob(t, env, job.ID), tc.ok, tc.want)
			if server, _ := env.Servers.Get(repositories.ScopeAll(), id); server.CrowdSecActive != (tc.state == "active") {
				t.Errorf("am Server steht aktiv=%v, gemessen war %q", server.CrowdSecActive, tc.state)
			}
		})
	}
}

// Scheitert die Einrichtung nach dem Anlegen des Kontos, gilt auf dem Host schon
// das neue Passwort. LCM muss es kennen, das Protokoll darf es nicht zeigen.
func TestLapiEinrichtungBrichtNachDemKontoAb(t *testing.T) {
	env := newTestEnv(t)
	var adopted string
	env.Servers.WithCrowdSecLapiSetter(func(_, _, password string) error {
		adopted = password
		return nil
	})
	id := joinTestServer(t, env, "lcm")
	setServerFields(t, env, id, map[string]any{"host": "localhost", "package_manager": "apt"})
	env.Dialer.Responses["cscli machines add"] = sshx.FakeResponse{Output: "LCM-LAPI-PW: deadbeef1234\nE: Bouncer fehlt\n", ExitCode: 1}

	job, err := env.Servers.InstallCrowdSecLapi(repositories.ScopeAll(), id, services.LapiInstallInput{Bouncer: true}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	done := waitForJob(t, env, job.ID)
	assertJobState(t, done, false, "exit-code 1")
	if adopted != "deadbeef1234" || strings.Contains(done.Output, "deadbeef1234") {
		t.Errorf("übernommen %q, Ausgabe:\n%s", adopted, done.Output)
	}
}

// Die Einrichtung ist erst gelungen, wenn das Werkzeug läuft; der gemessene
// Zustand steht in jedem Fall am Server.
func TestEinrichtungOhneLaufendenDienstScheitert(t *testing.T) {
	for state, ok := range map[string]bool{"inactive": false, "active": true} {
		t.Run(state, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			toolService(env, state)
			job, err := env.Servers.ConfigureSecurityTool(repositories.ScopeAll(), id,
				services.SecurityToolInput{Tool: "crowdsec"}, "admin")
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if !ok {
				want = "läuft aber nicht"
			}
			assertJobState(t, waitForJob(t, env, job.ID), ok, want)
			server, err := env.Servers.Get(repositories.ScopeAll(), id)
			if err != nil {
				t.Fatal(err)
			}
			if !server.CrowdSecInstalled || server.CrowdSecActive != ok {
				t.Errorf("Zustand am Server: installiert %v, aktiv %v", server.CrowdSecInstalled, server.CrowdSecActive)
			}
		})
	}
}

// Das Maschinen-Passwort ist auf dem Host auch dann schon neu, wenn CrowdSec
// danach nicht läuft - LCM muss es also in jedem Fall übernehmen.
func TestLapiEinrichtungOhneLaufendenDienstScheitert(t *testing.T) {
	env := newTestEnv(t)
	var adopted string
	env.Servers.WithCrowdSecLapiSetter(func(_, _, password string) error {
		adopted = password
		return nil
	})
	id := joinTestServer(t, env, "lcm")
	setServerFields(t, env, id, map[string]any{"host": "localhost", "package_manager": "apt"})
	toolService(env, "inactive")
	env.Dialer.Responses["cscli machines add"] = sshx.FakeResponse{Output: "LCM-LAPI-PW: deadbeef1234\n"}

	job, err := env.Servers.InstallCrowdSecLapi(repositories.ScopeAll(), id, services.LapiInstallInput{}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	done := waitForJob(t, env, job.ID)
	assertJobState(t, done, false, "läuft aber nicht")
	if adopted != "deadbeef1234" {
		t.Errorf("übernommenes Passwort %q, erwartet das neue", adopted)
	}
	if strings.Contains(done.Output, "deadbeef1234") || strings.Contains(done.Output, "können jetzt") {
		t.Errorf("Ausgabe verrät das Passwort oder verspricht zu viel:\n%s", done.Output)
	}
}
