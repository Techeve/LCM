package services_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Ein öffentlicher Host-Schlüssel und sein Fingerabdruck laut ssh-keygen -l.
const (
	ownHostKeyLine     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOFc475FBkM1lCHmRV6PdIlMf4EP5GdNMUNcp+RUB7aC root@lcm\n"
	ownHostFingerprint = "SHA256:AwsuxV5pla7AGX5eS5YmroNg6DelL47eWvaQRBtCye4"
)

// useOwnHostKey gibt dem Rechner von LCM einen Host-Schlüssel, daneben eine
// unlesbare Datei.
func useOwnHostKey(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"ssh_host_ed25519_key.pub": ownHostKeyLine,
		"ssh_host_dsa_key.pub":     "kein schlüssel",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	services.SetOwnHostKeysForTest(t, filepath.Join(dir, "ssh_host_*_key.pub"))
}

func serverByID(t *testing.T, env *testEnv, id uint) *domain.Server {
	t.Helper()
	server, err := repositories.NewServerRepository(env.DB()).FindByID(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

// movedLcmHost ist der LCM-Host, nachdem LCM seinen SSH-Port umgestellt hat.
func movedLcmHost(t *testing.T) (*testEnv, uint) {
	t.Helper()
	env := newTestEnv(t)
	id := lcmHostTest(t, env)
	env.Executor.WithLcmListeners(func() ([]domain.ListeningPort, error) {
		return []domain.ListeningPort{{Port: 9310, Proto: "tcp", LcmRoles: []string{domain.LcmRoleUI}}}, nil
	})
	if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err != nil {
		t.Fatal(err)
	}
	env.Dialer.Responses["then echo ufw"] = sshx.FakeResponse{Output: "ufw\n"}
	env.Dialer.Responses["ufw status verbose"] = sshx.FakeResponse{Output: "Status: active\n"}
	setServerFields(t, env, id, map[string]any{"firewall_tool": "ufw", "firewall_active": true})
	env.Dialer.Commands = nil
	return env, id
}

// Nach dem Portwechsel bleibt der Rechner der LCM-Host, und jeder Weg, der die
// Firewall anwendet, hält die Oberfläche offen.
func TestEigenePortsNachPortwechselAmLcmHost(t *testing.T) {
	scope := repositories.ScopeAll()
	cases := []struct {
		name string
		run  func(t *testing.T, env *testEnv, id uint) string
	}{
		{"Anwenden", func(t *testing.T, env *testEnv, id uint) string {
			job, err := env.Servers.ConfigureFirewall(scope, id, true, "[]", domain.FirewallSSHSources{}, "admin")
			if err != nil {
				t.Fatal(err)
			}
			waitForJob(t, env, job.ID)
			return strings.Join(env.Dialer.Commands, "\n")
		}},
		{"Vorschau", func(t *testing.T, env *testEnv, id uint) string {
			return previewText(previewOf(t, env, id, services.PreviewFirewallApply, services.PreviewArgs{FirewallRules: "[]"}))
		}},
		{"Vorschau des nächsten Portwechsels", func(t *testing.T, env *testEnv, id uint) string {
			return previewText(previewOf(t, env, id, services.PreviewSSHPort, services.PreviewArgs{Port: 2223}))
		}},
		{"Gruppenregel", func(t *testing.T, env *testEnv, id uint) string {
			env.Executor.RunRule(firewallGroupRule(t, env, id, "443"), "admin")
			return strings.Join(env.Dialer.Commands, "\n")
		}},
		{"Grundsatz-Regel beim Health-Check", func(t *testing.T, env *testEnv, id uint) string {
			firewallGroupRule(t, env, id, "443")
			env.Executor.RunRule(findSystemHealthRule(t, env), "admin")
			return strings.Join(env.Dialer.Commands, "\n")
		}},
		{"zweiter Portwechsel", func(t *testing.T, env *testEnv, id uint) string {
			if _, err := env.Servers.ChangeSSHPort(scope, id, 2223, "admin"); err != nil {
				t.Fatal(err)
			}
			if !serverByID(t, env, id).IsLcmHost() {
				t.Error("nach dem zweiten Wechsel nicht mehr LCM-Host")
			}
			return strings.Join(env.Dialer.Commands, "\n")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, id := movedLcmHost(t)
			if !serverByID(t, env, id).IsLcmHost() {
				t.Error("nach dem Portwechsel nicht mehr LCM-Host")
			}
			if out := tc.run(t, env, id); !strings.Contains(out, "to any port 9310") {
				t.Errorf("Port der Oberfläche fehlt:\n%s", out)
			}
		})
	}
}

// Der Portwechsel selbst baut die Firewall neu auf und lässt die Oberfläche offen.
func TestPortwechselAmLcmHostBehaeltEigenePorts(t *testing.T) {
	env := newTestEnv(t)
	id := lcmHostTest(t, env)
	setServerFields(t, env, id, map[string]any{"firewall_tool": "ufw", "firewall_active": true})
	env.Dialer.Commands = nil
	if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(env.Dialer.Commands, "\n")
	for _, port := range []string{"2222", "9310", "9320"} {
		if !strings.Contains(all, "to any port "+port) {
			t.Errorf("Port %s fehlt:\n%s", port, all)
		}
	}
}

func previewText(p *services.ActionPreview) string {
	var lines []string
	for _, c := range p.Commands {
		lines = append(lines, c.Run)
	}
	return strings.Join(lines, "\n")
}

// firewallGroupRule legt eine durchgesetzte Firewall-Regel für die Gruppe des
// Servers an.
func firewallGroupRule(t *testing.T, env *testEnv, id uint, command string) *domain.Rule {
	t.Helper()
	group, err := env.Groups.Create("Produkte", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, id, "admin"); err != nil {
		t.Fatal(err)
	}
	rule, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "fw", domain.RuleTypeFirewall, command, nil, true, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return rule
}

// Der Portwechsel macht aus einer Weiterleitung auf eine andere Maschine keinen
// LCM-Host, und im Container ist localhost der Container.
func TestPortwechselMachtKeinenLcmHost(t *testing.T) {
	cases := []struct {
		name      string
		port      int
		container bool
	}{
		{"Weiterleitung", 2221, false},
		{"im Container", 22, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id := lcmHostTest(t, env)
			setServerFields(t, env, id, map[string]any{"ssh_port": tc.port})
			env.Servers.SetContainerCheckForTest(func() bool { return tc.container })
			if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err != nil {
				t.Fatal(err)
			}
			if server := serverByID(t, env, id); server.SSHPort != 2222 || server.IsLcmHost() {
				t.Errorf("port %d, LCM-Host %v", server.SSHPort, server.IsLcmHost())
			}
		})
	}
}

// Beim Start erkennt LCM den eigenen Rechner am Host-Schlüssel, auch wenn sein
// Port schon früher umgestellt wurde.
func TestEigenerRechnerBeimStart(t *testing.T) {
	const foreign = "SHA256:fremd"
	cases := []struct {
		name      string
		server    domain.Server
		container bool
		want      bool
	}{
		{"eigener Schlüssel", domain.Server{Host: "localhost", HostKeyFingerprint: ownHostFingerprint}, false, true},
		{"fremder Schlüssel", domain.Server{Host: "127.0.0.1", HostKeyFingerprint: foreign}, false, false},
		{"ohne Schlüssel", domain.Server{Host: "127.0.0.1"}, false, false},
		{"andere Adresse", domain.Server{Host: "10.0.0.5", HostKeyFingerprint: ownHostFingerprint}, false, false},
		{"Agent", domain.Server{Host: "localhost", HostKeyFingerprint: ownHostFingerprint, Transport: domain.TransportAgent}, false, false},
		{"RouterOS", domain.Server{Host: "localhost", HostKeyFingerprint: ownHostFingerprint, OSID: domain.OSIDRouterOS}, false, false},
		{"Demo", domain.Server{Host: "localhost", HostKeyFingerprint: ownHostFingerprint, IsDemo: true}, false, false},
		{"im Container", domain.Server{Host: "localhost", HostKeyFingerprint: ownHostFingerprint}, true, false},
		{"schon erkannt, Schlüssel nicht lesbar", domain.Server{Host: "localhost", HostKeyFingerprint: foreign, OwnHost: true}, false, true},
		{"schon erkannt, in den Container umgezogen", domain.Server{Host: "localhost", HostKeyFingerprint: ownHostFingerprint, OwnHost: true}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useOwnHostKey(t)
			env := newTestEnv(t)
			server := tc.server
			server.Name, server.SSHPort, server.ServiceUser, server.PrivateKeyEnc = "eigen", 2222, "lcm-svc", "x"
			if err := repositories.NewServerRepository(env.DB()).Create(&server); err != nil {
				t.Fatal(err)
			}

			services.RecognizeOwnHost(repositories.NewServerRepository(env.DB()), tc.container)

			if got := serverByID(t, env, server.ID); got.IsLcmHost() != tc.want || got.OwnHost != tc.want {
				t.Errorf("LCM-Host %v, Merkmal %v, erwartet %v", got.IsLcmHost(), got.OwnHost, tc.want)
			}
		})
	}
}

// Auf einer weitergeleiteten fremden Maschine laufen keine Host-Aktionen, auf
// dem eigenen Rechner unter demselben Port schon.
func TestHostAktionenNurAufDemEigenenRechner(t *testing.T) {
	useOwnHostKey(t)
	env := newTestEnv(t)
	addServer(t, env, "weiterleitung", "127.0.0.1", 2221)
	services.RecognizeOwnHost(repositories.NewServerRepository(env.DB()), false)
	if _, err := env.Servers.RunLcmHostScript("test", "true", "", "admin", nil); !errors.Is(err, services.ErrNotLcmHost) {
		t.Fatalf("fremde Maschine: erwartet ErrNotLcmHost, bekam %v", err)
	}

	env.Dialer.Fingerprint = ownHostFingerprint
	own := addServer(t, env, "eigen", "127.0.0.1", 2222)
	services.RecognizeOwnHost(repositories.NewServerRepository(env.DB()), false)
	if host := services.LcmHostServer(repositories.NewServerRepository(env.DB())); host == nil || host.ID != own {
		t.Errorf("LCM-Host = %+v, erwartet Eintrag %d", host, own)
	}
}

// Das Merkmal folgt Adresse, Port und Host-Key des Eintrags.
func TestEigenerRechnerBeimBearbeiten(t *testing.T) {
	cases := []struct {
		name        string
		fingerprint string
		in          services.ServerSettingsInput
		want        bool
	}{
		{"anderer Port", ownHostFingerprint, services.ServerSettingsInput{Port: 2223}, true},
		{"andere Schreibweise", ownHostFingerprint, services.ServerSettingsInput{Host: "127.0.0.1"}, true},
		{"nur umbenannt", "SHA256:nicht-lesbar", services.ServerSettingsInput{Name: "neu"}, true},
		{"andere Adresse", ownHostFingerprint, services.ServerSettingsInput{Host: "10.0.0.5"}, false},
		{"fremder Schlüssel", "SHA256:fremd", services.ServerSettingsInput{Port: 2223}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useOwnHostKey(t)
			env := newTestEnv(t)
			env.Dialer.Fingerprint = tc.fingerprint
			id := addServer(t, env, "eigen", "localhost", 2222)
			setServerFields(t, env, id, map[string]any{"own_host": true})

			if _, err := env.Servers.UpdateSettings(repositories.ScopeAll(), id, tc.in, "admin"); err != nil {
				t.Fatal(err)
			}
			if got := serverByID(t, env, id); got.OwnHost != tc.want || got.IsLcmHost() != tc.want {
				t.Errorf("Merkmal %v, LCM-Host %v, erwartet %v", got.OwnHost, got.IsLcmHost(), tc.want)
			}
		})
	}
}

func TestEigenerRechnerBeimAufnehmenUndNeuVerbinden(t *testing.T) {
	useOwnHostKey(t)
	env := newTestEnv(t)
	joinTestServer(t, env, "web01") // setzt die Antworten eines Debian-Servers
	env.Dialer.Fingerprint = ownHostFingerprint

	server, err := env.Servers.Join(services.JoinRequest{
		Scope: repositories.ScopeAll(), Name: "eigen", Host: "localhost", Port: 2222, LoginUser: "root",
		LoginPassword: "secret", ConfirmedFingerprint: ownHostFingerprint, Actor: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !serverByID(t, env, server.ID).IsLcmHost() {
		t.Error("aufgenommen, aber nicht als LCM-Host erkannt")
	}

	env.Dialer.Fingerprint = "SHA256:fremd"
	reconnect := func() {
		t.Helper()
		markUnreachable(t, env, server.ID)
		if _, err := env.Servers.Reconnect(repositories.ScopeAll(), services.ReconnectRequest{
			ID: server.ID, LoginPassword: "secret", ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "admin",
		}); err != nil {
			t.Fatal(err)
		}
	}
	reconnect()
	if serverByID(t, env, server.ID).IsLcmHost() {
		t.Error("fremde Maschine unter derselben Adresse gilt weiter als LCM-Host")
	}
	env.Dialer.Fingerprint = ownHostFingerprint
	reconnect()
	if !serverByID(t, env, server.ID).IsLcmHost() {
		t.Error("neu verbunden, aber nicht als LCM-Host erkannt")
	}
}
