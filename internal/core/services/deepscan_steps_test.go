package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// deepScanResponses beantwortet einen vollständigen Lauf mit beiden Werkzeugen.
func deepScanResponses(env *testEnv) {
	env.Dialer.Responses["for t in needrestart lynis"] = sshx.FakeResponse{Output: "HAVE needrestart\nHAVE lynis\n"}
	env.Dialer.Responses["needrestart -b"] = sshx.FakeResponse{Output: "NEEDRESTART-VER: 3.6\nNEEDRESTART-SVC: cron.service\n"}
	// Lynis endet auch nach einem vollständigen Audit ungleich 0.
	env.Dialer.Responses["lynis audit system"] = sshx.FakeResponse{ExitCode: 1,
		Output: "lynis_version=3.0.8\nwarning[]=SSH-7408|Harden SSH|-|-|\nhardening_index=67\nfinish=true\n"}
}

func runDeepScan(t *testing.T, env *testEnv, id uint) (domain.Job, *domain.Server) {
	t.Helper()
	env.Executor.RunDeepScanServer(id, "admin")
	job := waitServerJob(t, env, id, domain.RuleTypeDeepScan)
	server, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}
	return job, server
}

// Ein Schritt ohne Beleg, dass er lief, ergibt keinen Bericht: „keine Befunde"
// hieße sonst, die früheren seien behoben.
func TestDeepScanOhneBelegSpeichertKeinenBericht(t *testing.T) {
	noLynis := sshx.FakeResponse{Output: "HAVE needrestart\nMISS lynis\n"}
	cases := map[string]struct {
		step      string
		dropAt    string
		responses map[string]sshx.FakeResponse
	}{
		"needrestart ohne Ausgabe": {step: "needrestart",
			responses: map[string]sshx.FakeResponse{"needrestart -b": {ExitCode: 1}}},
		"needrestart nach der Kopfzeile abgebrochen": {step: "needrestart",
			responses: map[string]sshx.FakeResponse{"needrestart -b": {Output: "NEEDRESTART-VER: 3.6\n", ExitCode: 137}}},
		"lynis ohne Bericht": {step: "lynis",
			responses: map[string]sshx.FakeResponse{"lynis audit system": {}}},
		"lynis mittendrin beendet": {step: "lynis",
			responses: map[string]sshx.FakeResponse{"lynis audit system": {Output: "lynis_version=3.0.8\n"}}},
		"eigene Prüfungen gescheitert": {step: "curated",
			responses: map[string]sshx.FakeResponse{"for t in needrestart lynis": noLynis, "LCMFIND": {ExitCode: 1}}},
		"Verbindung bricht bei needrestart": {step: "needrestart", dropAt: "needrestart -b"},
		"Verbindung bricht bei lynis":       {step: "lynis", dropAt: "lynis audit system"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			deepScanResponses(env)
			first, before := runDeepScan(t, env, id)
			if first.Status != domain.JobStatusSuccess {
				t.Fatalf("erster lauf: %s", first.Output)
			}

			for k, v := range c.responses {
				env.Dialer.Responses[k] = v
			}
			env.Dialer.DropAt = c.dropAt
			job, after := runDeepScan(t, env, id)

			if job.Status != domain.JobStatusFailed || !strings.Contains(after.DeepScanError, "„"+c.step+"“") {
				t.Errorf("job %s, fehler %q", job.Status, after.DeepScanError)
			}
			if after.DeepScanAt == nil || !after.DeepScanAt.Equal(*before.DeepScanAt) {
				t.Errorf("zeitpunkt wurde überschrieben: %v", after.DeepScanAt)
			}
			repo := repositories.NewServerRepository(env.DB())
			reports, _ := repo.FindDeepScanReports(id, 10)
			findings, _ := repo.FindDeepScanFindings(id)
			if len(reports) != 1 || len(findings) != 2 {
				t.Errorf("%d berichte, %d befunde", len(reports), len(findings))
			}
		})
	}
}
