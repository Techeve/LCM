package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// dockerDown sind die Antworten eines Servers, auf dem Docker installiert ist,
// der Dienst aber nicht antwortet.
var dockerDown = map[string]sshx.FakeResponse{
	"docker ps -a --no-trunc": {ExitCode: 1},
	"docker inspect":          {ExitCode: 123},
	"docker images":           {ExitCode: 1},
}

// joinDockerServerWithFinding liefert einen Server mit Docker-Bestand und
// einem Docker-CVE-Fund.
func joinDockerServerWithFinding(t *testing.T, env *testEnv) uint {
	t.Helper()
	id := joinDockerServer(t, env, "docker01")
	err := repositories.NewServerRepository(env.DB()).ReplaceVulnerabilities(id, domain.VulnSourceDocker,
		[]domain.Vulnerability{{CVEID: "CVE-2026-0001", PackageName: "openssl", ImageRef: "nginx:1.25"}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func assertDockerKept(t *testing.T, env *testEnv, id uint) {
	t.Helper()
	repo := repositories.NewServerRepository(env.DB())
	containers, _ := repo.FindDockerContainers(id)
	images, _ := repo.FindDockerImages(id)
	vulns, _ := repo.FindVulnerabilities(id)
	if len(containers) != 1 || len(images) != 2 || len(vulns) != 1 {
		t.Errorf("bestand verloren: %d container, %d images, %d funde", len(containers), len(images), len(vulns))
	}
}

// Ein gestoppter Docker-Dienst liefert leere Listen; die sind kein Bestand.
func TestDockerNichtAuslesbarLaesstDenBestandStehen(t *testing.T) {
	cases := map[string]map[string]sshx.FakeResponse{
		"dienst gestoppt":       dockerDown,
		"nur ps scheitert":      {"docker ps -a --no-trunc": {ExitCode: 1}},
		"nur images scheitert":  {"docker images": {ExitCode: 1}},
		"nur inspect scheitert": {"docker inspect": {ExitCode: 123}},
	}
	for name, failing := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinDockerServerWithFinding(t, env)
			for k, v := range failing {
				env.Dialer.Responses[k] = v
			}

			if _, err := env.Servers.RefreshDocker(repositories.ScopeAll(), id, "admin"); err != nil {
				t.Fatal(err)
			}
			job := waitServerJob(t, env, id, domain.RuleTypeDockerUpdate)
			if job.Status != domain.JobStatusFailed || !strings.Contains(job.Output, "nicht auslesen") {
				t.Errorf("job %s: %s", job.Status, job.Output)
			}
			assertDockerKept(t, env, id)
		})
	}
}

// Voll-Scan und Abgleich übernehmen alles andere, nur den Docker-Bestand nicht.
func TestDockerNichtAuslesbarBeiVollScanUndAbgleich(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServerWithFinding(t, env)
	for k, v := range dockerDown {
		env.Dialer.Responses[k] = v
	}

	if _, err := env.Servers.RefreshAll(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	job := waitServerJob(t, env, id, services.JobTypeFullRefresh)
	if job.Status != domain.JobStatusSuccess || !strings.Contains(job.Output, "Warnung: docker") {
		t.Errorf("job %s: %s", job.Status, job.Output)
	}
	assertDockerKept(t, env, id)

	server, _ := env.Servers.Get(repositories.ScopeAll(), id)
	out, err := env.Prov.SyncServer(server, services.SessionContext{ServerID: id})
	if err != nil || !strings.Contains(out, "Warnung: docker") {
		t.Errorf("abgleich: %v\n%s", err, out)
	}
	assertDockerKept(t, env, id)

	// Reconnect gibt es nur für einen Server, der nicht mehr antwortet.
	if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, map[string]any{"reachable": false}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Servers.Reconnect(repositories.ScopeAll(), services.ReconnectRequest{
		ID: id, LoginUser: "root", LoginPassword: "secret",
		ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "admin",
	}); err != nil {
		t.Fatal(err)
	}
	assertDockerKept(t, env, id)
}

// Eine gelungene Aktion bleibt gelungen, auch wenn das Nachlesen scheitert.
func TestDockerAktionWarntBeiUnlesbaremBestand(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServerWithFinding(t, env)
	for k, v := range dockerDown {
		env.Dialer.Responses[k] = v
	}

	if _, err := env.Servers.PruneDockerImages(repositories.ScopeAll(), id, "", "admin"); err != nil {
		t.Fatal(err)
	}
	job := waitServerJob(t, env, id, domain.RuleTypeDockerUpdate)
	if job.Status != domain.JobStatusSuccess || !strings.Contains(job.Output, "Warnung: docker") {
		t.Errorf("job %s: %s", job.Status, job.Output)
	}
	assertDockerKept(t, env, id)
}

// Ein deinstalliertes Docker nimmt seinen Bestand weiterhin mit.
func TestDockerEntferntRaeumtDenBestand(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServerWithFinding(t, env)
	env.Dialer.Responses["command -v docker"] = sshx.FakeResponse{}

	if _, err := env.Servers.RefreshAll(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	waitServerJob(t, env, id, services.JobTypeFullRefresh)
	repo := repositories.NewServerRepository(env.DB())
	containers, _ := repo.FindDockerContainers(id)
	images, _ := repo.FindDockerImages(id)
	if len(containers) != 0 || len(images) != 0 {
		t.Errorf("bestand blieb: %d container, %d images", len(containers), len(images))
	}
}
