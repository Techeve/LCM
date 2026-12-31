package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// dockerProbeMark kommt nur in der Prüfung vor, ob Docker auf Dauer weg ist.
const dockerProbeMark = "off docker.service && off docker.socket"

func assertDockerCounts(t *testing.T, env *testEnv, id uint, containers, images, vulns int) {
	t.Helper()
	repo := repositories.NewServerRepository(env.DB())
	c, _ := repo.FindDockerContainers(id)
	i, _ := repo.FindDockerImages(id)
	v, _ := repo.FindVulnerabilities(id)
	if len(c) != containers || len(i) != images || len(v) != vulns {
		t.Errorf("%d container, %d images, %d funde - erwartet %d, %d, %d",
			len(c), len(i), len(v), containers, images, vulns)
	}
}

// Ist der Docker-Dienst entfernt oder abgeschaltet, verschwindet der Bestand
// samt Funden wie bei deinstalliertem Docker.
func TestDockerAufDauerWegRaeumtDenBestand(t *testing.T) {
	cases := map[string]struct {
		refresh func(env *testEnv, id uint) error
		jobType string
		output  string
	}{
		"voll-scan": {
			refresh: func(env *testEnv, id uint) error {
				_, err := env.Servers.RefreshAll(repositories.ScopeAll(), id, "admin")
				return err
			},
			jobType: services.JobTypeFullRefresh, output: "0 Container, 0 Images",
		},
		"docker neu einlesen": {
			refresh: func(env *testEnv, id uint) error {
				_, err := env.Servers.RefreshDocker(repositories.ScopeAll(), id, "admin")
				return err
			},
			jobType: domain.RuleTypeDockerUpdate, output: "Container und Images sind entfernt",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinDockerServerWithFinding(t, env)
			for k, v := range dockerDown {
				env.Dialer.Responses[k] = v
			}
			env.Dialer.Responses[dockerProbeMark] = sshx.FakeResponse{Output: "gone\n"}

			if err := tc.refresh(env, id); err != nil {
				t.Fatal(err)
			}
			job := waitServerJob(t, env, id, tc.jobType)
			if job.Status != domain.JobStatusSuccess || !strings.Contains(job.Output, tc.output) {
				t.Errorf("job %s: %s", job.Status, job.Output)
			}
			assertDockerCounts(t, env, id, 0, 0, 0)
			server, _ := env.Servers.Get(repositories.ScopeAll(), id)
			if server.HasDocker || server.HasCompose {
				t.Errorf("docker gilt noch als vorhanden")
			}
		})
	}
}

// Ein deinstalliertes Docker nimmt Bestand und Funde auf beiden Wegen mit.
func TestDockerDeinstalliertNimmtFundeMit(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServerWithFinding(t, env)
	env.Dialer.Responses["command -v docker"] = sshx.FakeResponse{}

	if _, err := env.Servers.RefreshDocker(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	waitServerJob(t, env, id, domain.RuleTypeDockerUpdate)
	assertDockerCounts(t, env, id, 0, 0, 0)
}

// Bei unlesbarem Docker nennt die Zusammenfassung keine Nullen.
func TestScanSummaryNamesUnreadableDocker(t *testing.T) {
	env := newTestEnv(t)
	id := joinDockerServerWithFinding(t, env)
	for k, v := range dockerDown {
		env.Dialer.Responses[k] = v
	}
	const want = "Docker nicht lesbar"

	if _, err := env.Servers.RefreshAll(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	job := waitServerJob(t, env, id, services.JobTypeFullRefresh)
	if first, _, _ := strings.Cut(job.Output, "\n"); !strings.Contains(first, want) || strings.Contains(first, "0 Container") {
		t.Errorf("voll-scan: %s", first)
	}

	server, _ := env.Servers.Get(repositories.ScopeAll(), id)
	out, err := env.Prov.SyncServer(server, services.SessionContext{ServerID: id})
	if err != nil || !strings.Contains(out, want) || strings.Contains(out, "0 Container") {
		t.Errorf("abgleich: %v\n%s", err, out)
	}
	assertDockerKept(t, env, id)
}

// Ein neuer Host-Key heißt andere Maschine: Von deren Vorgängerin bleibt weder
// Bestand noch Fund, auch wenn Docker dort nicht antwortet. Bei gleichem
// Host-Key bleibt beides.
func TestReconnectDockerInventoryFollowsHostKey(t *testing.T) {
	cases := map[string]struct {
		newKey, down             bool
		containers, images, vuln int
		output                   string
	}{
		"gleicher key, docker stumm": {down: true, containers: 1, images: 2, vuln: 1,
			output: "der bisherige stand bleibt"},
		"neuer key, docker stumm":  {newKey: true, down: true, output: "nicht auslesen"},
		"neuer key, docker lesbar": {newKey: true, containers: 1, images: 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinDockerServerWithFinding(t, env)
			if tc.down {
				for k, v := range dockerDown {
					env.Dialer.Responses[k] = v
				}
			}
			if tc.newKey {
				env.Dialer.Fingerprint = "SHA256:andere-maschine"
			}
			if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, map[string]any{"reachable": false}); err != nil {
				t.Fatal(err)
			}

			if _, err := env.Servers.Reconnect(repositories.ScopeAll(), services.ReconnectRequest{
				ID: id, LoginUser: "root", LoginPassword: "secret",
				ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "admin",
			}); err != nil {
				t.Fatal(err)
			}

			assertDockerCounts(t, env, id, tc.containers, tc.images, tc.vuln)
			job := waitServerJob(t, env, id, domain.JobTypeReconnect)
			if !strings.Contains(job.Output, tc.output) {
				t.Errorf("ausgabe ohne %q: %s", tc.output, job.Output)
			}
			if tc.newKey && strings.Contains(job.Output, "bisherige stand bleibt") {
				t.Errorf("ausgabe verspricht den alten stand: %s", job.Output)
			}
		})
	}
}
