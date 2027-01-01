package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

const (
	techeveSuite = "https://repo.techeve.de community/main amd64 Packages"
	foreignSuite = "https://pakete.example.org/apt stable/main amd64 Packages"
)

func madisonLine(ver, source string) string { return " lcm-agent | " + ver + " | " + source + "\n" }

// runAgentUpdate startet das Update und gibt Job und Installationskommandos.
func runAgentUpdate(t *testing.T, env *testEnv, host *agentHost, id uint) (*domain.Job, string) {
	t.Helper()
	job, err := env.Servers.StartAgentUpdate(repositories.ScopeAll(), id, "tester")
	if err != nil {
		t.Fatal(err)
	}
	done := waitForJob(t, env, job.ID)
	host.mu.Lock()
	defer host.mu.Unlock()
	var installs []string
	for _, c := range host.commands {
		if strings.Contains(c, "lcm_apt install") || strings.Contains(c, "install lcm-agent-") ||
			strings.Contains(c, "zypper -n install") || strings.Contains(c, "apk add lcm-agent") {
			installs = append(installs, c)
		}
	}
	// Ohne die Quotierung der sudo-Hülle.
	return done, strings.ReplaceAll(strings.Join(installs, "\n"), `'\''`, `'`)
}

// TestAgentUpdateNimmtNurDieTecheveQuelle: Eine höhere Version aus einer fremden
// Quelle bleibt außen vor.
func TestAgentUpdateNimmtNurDieTecheveQuelle(t *testing.T) {
	env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
	host.madison = madisonLine("2.3.9", foreignSuite) + madisonLine("2.3.0", techeveSuite)
	host.reaction = agentReports("2.3.0", "")
	done, install := runAgentUpdate(t, env, host, server.ID)
	if done.Status != domain.JobStatusSuccess || !strings.Contains(install, "lcm-agent=2.3.0") {
		t.Fatalf("status %s, installiert %q:\n%s", done.Status, install, done.Output)
	}
	if !strings.Contains(done.Output, "fremde Quelle, zählt nicht") {
		t.Errorf("protokoll nennt die fremde quelle nicht:\n%s", done.Output)
	}
}

// TestAgentUpdateBrichtBeiFremderQuelleAb: Gibt es die Version nur fremd oder
// käme sie auch von dort, wird nichts installiert und die Quelle genannt.
func TestAgentUpdateBrichtBeiFremderQuelleAb(t *testing.T) {
	cases := map[string]string{
		"nur fremd":      madisonLine("2.3.0", foreignSuite) + madisonLine("2.2.0", techeveSuite),
		"auch fremd":     madisonLine("2.3.0", techeveSuite) + madisonLine("2.3.0", foreignSuite),
		"lokale datei":   madisonLine("2.3.0", "file:/srv/pakete ./ Packages"),
		"fremder pfad":   madisonLine("2.3.0", "http://pakete.example.org:3142/HTTPS///repo.techeve.de/apt stable/main amd64 Packages"),
		"name als konto": madisonLine("2.3.0", "https://repo.techeve.de@pakete.example.org/apt stable/main amd64 Packages"),
	}
	for name, madison := range cases {
		t.Run(name, func(t *testing.T) {
			env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
			host.madison = madison
			host.reaction = agentReports("2.3.0", "")
			done, install := runAgentUpdate(t, env, host, server.ID)
			if done.Status != domain.JobStatusFailed || install != "" {
				t.Fatalf("status %s, installiert %q:\n%s", done.Status, install, done.Output)
			}
			if !strings.Contains(done.Output, "fremden Paketquelle") {
				t.Errorf("meldung: %q", done.Output)
			}
		})
	}
}

// TestAgentUpdateDnfSchaltetFremdeQuelleAb: dnf installiert ohne die fremde
// Quelle, alle anderen bleiben für Abhängigkeiten da.
func TestAgentUpdateDnfSchaltetFremdeQuelleAb(t *testing.T) {
	env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
	setPackageManager(t, env, server.ID, "dnf")
	host.reaction = agentReports("2.3.0", "")
	versions := "LCM_AGENT_REPO\ttecheve-lcm\thttps://repo.techeve.de/rpm\n" +
		"LCM_AGENT_REPO\tfremd\thttps://pakete.example.org/el9\n" +
		"LCM_AGENT_INSTALLED=2.2.0-1\nLCM_AGENT_VERSIONS\nlcm-agent 2.3.0-1 techeve-lcm\nlcm-agent 2.3.0-1 fremd\n"
	pkgHostScript(host, versions, "install lcm-agent-", "2.3.0-1", 0)
	done, install := runAgentUpdate(t, env, host, server.ID)
	if done.Status != domain.JobStatusSuccess || !strings.Contains(install, "--disablerepo='fremd' install lcm-agent-2.3.0") {
		t.Fatalf("status %s, installiert %q:\n%s", done.Status, install, done.Output)
	}
}

// TestAgentUpdateZypperBindetDieQuelle: zypper installiert mit --from.
func TestAgentUpdateZypperBindetDieQuelle(t *testing.T) {
	env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
	setPackageManager(t, env, server.ID, "zypper")
	host.reaction = agentReports("2.3.0", "")
	versions := "LCM_AGENT_ZYPPER_REPO 1 | techeve-lcm | LCM Agent | Yes | Yes | No | https://repo.techeve.de/rpm\n" +
		"LCM_AGENT_ZYPPER_REPO 2 | fremd | Fremdes Repo | Yes | Yes | No | https://pakete.example.org/suse\n" +
		"LCM_AGENT_INSTALLED=2.2.0-1\nLCM_AGENT_VERSIONS\n" +
		"  | lcm-agent | package | 2.3.0-1 | x86_64 | LCM Agent\n  | lcm-agent | package | 2.3.9-1 | x86_64 | Fremdes Repo\n"
	pkgHostScript(host, versions, "zypper -n install", "2.3.0-1", 0)
	done, install := runAgentUpdate(t, env, host, server.ID)
	if done.Status != domain.JobStatusSuccess || !strings.Contains(install, "--from 'LCM Agent' lcm-agent=2.3.0") {
		t.Fatalf("status %s, installiert %q:\n%s", done.Status, install, done.Output)
	}
}

// TestAgentUpdateApkBrichtAb: apk kann die Quelle nicht wählen.
func TestAgentUpdateApkBrichtAb(t *testing.T) {
	env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
	setPackageManager(t, env, server.ID, "apk")
	versions := "LCM_AGENT_INSTALLED=2.2.0-r1\nLCM_AGENT_VERSIONS\nlcm-agent policy:\n  2.3.0-r1:\n" +
		"    https://repo.techeve.de/alpine/stable\n    https://pakete.example.org/alpine\n"
	pkgHostScript(host, versions, "apk add lcm-agent", "2.3.0-r1", 0)
	done, _ := runAgentUpdate(t, env, host, server.ID)
	if done.Status != domain.JobStatusFailed || !strings.Contains(done.Output, "pakete.example.org") {
		t.Fatalf("status %s:\n%s", done.Status, done.Output)
	}
}

// TestAgentUpdateFreigegebeneQuellen: Ein freigegebener Spiegel und der eigene
// APT-Cache zählen.
func TestAgentUpdateFreigegebeneQuellen(t *testing.T) {
	cases := map[string]string{
		"spiegel": "https://spiegel.example.org/apt stable/main amd64 Packages",
		"cache":   "http://cache.lan:3142/HTTPS///repo.techeve.de/apt stable/main amd64 Packages",
	}
	for name, source := range cases {
		t.Run(name, func(t *testing.T) {
			env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
			env.Servers.WithAgentSourceHosts(func() services.AgentSourceHosts {
				return services.AgentSourceHosts{Mirrors: []string{"spiegel.example.org"}, Caches: []string{"cache.lan:3142"}}
			})
			host.madison = madisonLine("2.3.0", source)
			host.reaction = agentReports("2.3.0", "")
			done, install := runAgentUpdate(t, env, host, server.ID)
			if done.Status != domain.JobStatusSuccess || !strings.Contains(install, "lcm-agent=2.3.0") {
				t.Fatalf("status %s, installiert %q:\n%s", done.Status, install, done.Output)
			}
		})
	}
}

// TestAgentUpdatePlanNenntFremdeQuelle: Schon der Plan sagt, warum nichts geht.
func TestAgentUpdatePlanNenntFremdeQuelle(t *testing.T) {
	env, host, server := agentUpdateEnv(t, "2.2.0", "2.3.0")
	host.madison = madisonLine("2.3.0", foreignSuite) + madisonLine("2.2.0", techeveSuite)
	plan, err := env.Servers.AgentUpdatePlan(repositories.ScopeAll(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Action != "none" || plan.Reason != "foreign_source" || len(plan.ForeignSources) != 1 {
		t.Errorf("%+v", plan)
	}
}
