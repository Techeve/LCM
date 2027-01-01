package services_test

// Tests für das Agent-Enrollment (LCM Remote): Token-Erzeugung, Hash at
// rest, Regenerate mit Session-Trennung und das SSH-Feature-Gating.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/remote/wire"
	"LCM/internal/storage/repositories"
)

// fakeHub erfüllt services.AgentConnector für die Service-Tests.
type fakeHub struct {
	online        map[string]bool
	disconnected  []string
	newTokenCuts  int
	connRequested []string
	links         map[string]domain.AgentLink
}

func (f *fakeHub) Conn(server *domain.Server) (sshx.Conn, error) {
	f.connRequested = append(f.connRequested, server.AgentID)
	return nil, services.ErrAgentOffline
}
func (f *fakeHub) Online(agentID string) bool { return f.online[agentID] }
func (f *fakeHub) Disconnect(agentID string)  { f.disconnected = append(f.disconnected, agentID) }
func (f *fakeHub) DisconnectForNewToken(agentID string) {
	f.newTokenCuts++
	f.Disconnect(agentID)
}
func (f *fakeHub) LinkStats(agentID string) domain.AgentLink { return f.links[agentID] }

// TestAgentDownloadPin: Ohne Pin (nicht verdrahtet oder Zertifikat nicht
// lesbar) bleibt er leer - der Join-Befehl prüft dann normal, statt mit -k
// jedes Zertifikat anzunehmen.
func TestAgentDownloadPin(t *testing.T) {
	env := newTestEnv(t)
	if pin := env.Servers.AgentDownloadPin("lcm.example"); pin != "" {
		t.Errorf("unverdrahtet: Pin %q, erwartet leer", pin)
	}
	env.Servers.WithAgentTrust(func(string) services.AgentTrust { return services.AgentTrust{} })
	if pin := env.Servers.AgentDownloadPin("lcm.example"); pin != "" {
		t.Errorf("ohne Zertifikat: Pin %q, erwartet leer", pin)
	}
	env.Servers.WithAgentTrust(func(host string) services.AgentTrust {
		return services.AgentTrust{KeyPin: "c2hhMjU2LXBpbg==" + host}
	})
	if pin := env.Servers.AgentDownloadPin("lcm.example"); pin != "c2hhMjU2LXBpbg==lcm.example" {
		t.Errorf("Pin %q nicht durchgereicht", pin)
	}
}

func TestCreateAgentServer(t *testing.T) {
	env := newTestEnv(t)
	env.Servers.WithAgentTrust(func(string) services.AgentTrust {
		return services.AgentTrust{CertFingerprint: "cafe01", CAFingerprint: "ca0001"}
	})

	server, token, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !server.IsAgent() || server.ServiceUser != "root" || server.Reachable {
		t.Fatalf("server falsch angelegt: %+v", server)
	}
	if server.AgentID == "" {
		t.Fatal("agent-id fehlt")
	}

	// Token trägt AgentID, Secret und den Zertifikats-Fingerprint.
	parsed, err := services.ParseAgentToken(token)
	if err != nil {
		t.Fatalf("token parsen: %v", err)
	}
	secret := parsed.Secret
	if parsed.AgentID != server.AgentID || parsed.CertFingerprint != "cafe01" || parsed.CAFingerprint != "ca0001" {
		t.Fatalf("token-inhalt falsch: %+v", parsed)
	}
	// At rest liegt NUR der Hash; er passt zum Secret aus dem Token.
	stored, err := repositories.NewServerRepository(env.DB()).FindByAgentID(server.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AgentTokenHash != wire.HashSecret(secret) {
		t.Fatal("hash at rest passt nicht zum token-secret")
	}
	if stored.AgentTokenHash == secret || stored.AgentTokenPrefix != secret[:12] {
		t.Fatal("secret-ablage falsch (klartext oder prefix kaputt)")
	}
}

// markConnected setzt den Agent des Servers auf „hat sich schon einmal verbunden“.
func markConnected(t *testing.T, env *testEnv, id uint) {
	t.Helper()
	fields := map[string]any{"agent_last_seen_at": time.Now()}
	if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, fields); err != nil {
		t.Fatal(err)
	}
}

// Der Name eines nie verbundenen Agent-Servers ist kein „vergeben“, sondern
// ein eigener Fehler mit Weg weiter; alles andere bleibt ErrServerNameTaken.
func TestCreateAgentServerNameTaken(t *testing.T) {
	env := newTestEnv(t)
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example"); !errors.Is(err, services.ErrAgentServerPending) {
		t.Fatalf("nie verbunden: erwartete ErrAgentServerPending, got %v", err)
	}

	markConnected(t, env, server.ID)
	if _, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example"); !errors.Is(err, services.ErrServerNameTaken) {
		t.Fatalf("schon verbunden: erwartete ErrServerNameTaken, got %v", err)
	}

	seedSSHServer(t, env, "ssh01")
	if _, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "ssh01", "tester", "lcm.example"); !errors.Is(err, services.ErrServerNameTaken) {
		t.Fatalf("SSH-Server: erwartete ErrServerNameTaken, got %v", err)
	}
}

func TestRenewPendingAgentServer(t *testing.T) {
	env := newTestEnv(t)
	hub := &fakeHub{online: map[string]bool{}}
	env.Servers.WithAgentHub(hub)
	server, oldToken, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}

	renewed, newToken, err := env.Servers.RenewPendingAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example")
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if renewed.ID != server.ID || newToken == oldToken {
		t.Fatalf("erwartete denselben Server mit neuem Token, got id %d, Token gleich: %v", renewed.ID, newToken == oldToken)
	}
	old, _ := services.ParseAgentToken(oldToken)
	fresh, _ := services.ParseAgentToken(newToken)
	stored, err := repositories.NewServerRepository(env.DB()).FindByAgentID(server.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AgentTokenHash == wire.HashSecret(old.Secret) || stored.AgentTokenHash != wire.HashSecret(fresh.Secret) {
		t.Fatal("alter Hash gilt noch oder neuer Hash fehlt")
	}
}

func TestRenewPendingAgentServerRefusals(t *testing.T) {
	env := newTestEnv(t)
	connected, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "verbunden", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	markConnected(t, env, connected.ID)
	seedSSHServer(t, env, "ssh01")
	if _, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "wartet", "tester", "lcm.example"); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		scope repositories.AccessScope
		want  error
	}{
		{"verbunden", repositories.ScopeAll(), services.ErrServerNameTaken},
		{"ssh01", repositories.ScopeAll(), services.ErrServerNameTaken},
		{"wartet", repositories.ScopeManager(0), services.ErrServerNameTaken},
		{"unbekannt", repositories.ScopeAll(), repositories.ErrNotFound},
	}
	for _, tt := range tests {
		if _, _, err := env.Servers.RenewPendingAgentServer(tt.scope, tt.name, "tester", "lcm.example"); !errors.Is(err, tt.want) {
			t.Errorf("%s: erwartete %v, got %v", tt.name, tt.want, err)
		}
	}
}

// Außerhalb des Zugriffsbereichs verrät das Anlegen nicht, dass der Server wartet.
func TestHidePendingOutsideScope(t *testing.T) {
	env := newTestEnv(t)
	if _, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "wartet", "tester", "lcm.example"); err != nil {
		t.Fatal(err)
	}
	pending := services.ErrAgentServerPending

	if err := env.Servers.HidePendingOutsideScope(repositories.ScopeAll(), "wartet", pending); !errors.Is(err, pending) {
		t.Errorf("sichtbarer Server: erwartete ErrAgentServerPending, got %v", err)
	}
	if err := env.Servers.HidePendingOutsideScope(repositories.ScopeManager(0), "wartet", pending); !errors.Is(err, services.ErrServerNameTaken) {
		t.Errorf("fremder Server: erwartete ErrServerNameTaken, got %v", err)
	}
	if err := env.Servers.HidePendingOutsideScope(repositories.ScopeManager(0), "wartet", nil); err != nil {
		t.Errorf("ohne Fehler: erwartete nil, got %v", err)
	}
}

func TestRegenerateAgentToken(t *testing.T) {
	env := newTestEnv(t)
	hub := &fakeHub{online: map[string]bool{}}
	env.Servers.WithAgentHub(hub)

	server, oldToken, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent02", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := env.Servers.RegenerateAgentToken(repositories.ScopeAll(), server.ID, "tester", "lcm.example")
	if err != nil {
		t.Fatalf("regenerate: %v", err)
	}
	if newToken == oldToken {
		t.Fatal("token unverändert")
	}
	// Aktive Session wird getrennt (Revocation).
	if len(hub.disconnected) != 1 || hub.disconnected[0] != server.AgentID {
		t.Fatalf("session nicht getrennt: %v", hub.disconnected)
	}
	if hub.newTokenCuts != 1 {
		t.Errorf("laufende Jobs erfahren den Grund nicht: %d Trennungen wegen neuen Tokens", hub.newTokenCuts)
	}
	// Der alte Hash ist ersetzt.
	parsedNew, _ := services.ParseAgentToken(newToken)
	newSecret := parsedNew.Secret
	stored, _ := repositories.NewServerRepository(env.DB()).FindByAgentID(server.AgentID)
	if stored.AgentTokenHash != wire.HashSecret(newSecret) {
		t.Fatal("neuer hash nicht gespeichert")
	}

	// Nur für Agent-Server erlaubt.
	sshServer := seedSSHServer(t, env, "ssh01")
	if _, err := env.Servers.RegenerateAgentToken(repositories.ScopeAll(), sshServer.ID, "tester", "lcm.example"); !errors.Is(err, services.ErrNotAgentServer) {
		t.Fatalf("erwartete ErrNotAgentServer, got %v", err)
	}
}

// seedSSHServer legt einen klassischen SSH-Server direkt in der DB an.
func seedSSHServer(t *testing.T, env *testEnv, name string) *domain.Server {
	t.Helper()
	server := &domain.Server{
		Name: name, Host: "10.0.0.9", SSHPort: 22, ServiceUser: domain.DefaultServiceUser,
		HostKeyFingerprint: "SHA256:test", PrivateKeyEnc: "enc", Reachable: true,
	}
	if err := repositories.NewServerRepository(env.DB()).Create(server); err != nil {
		t.Fatal(err)
	}
	return server
}

func TestAgentTransportGating(t *testing.T) {
	env := newTestEnv(t)
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "gated", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	scope := repositories.ScopeAll()

	// SSH-Härtung, Root-Login, SSH-Port und offene Ports laufen als
	// root-Skript über den Agent und sind NICHT transport-gesperrt; ohne
	// verbundenen Hub scheitern sie erst am Verbindungsaufbau.
	if _, err := env.Servers.HardenSSH(scope, server.ID, "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("HardenSSH: darf für Agent-Server nicht transport-gesperrt sein")
	}
	if _, err := env.Servers.UnhardenSSH(scope, server.ID, "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("UnhardenSSH: darf für Agent-Server nicht transport-gesperrt sein")
	}
	if _, err := env.Servers.SetSSHRootLogin(scope, server.ID, true, "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("SetSSHRootLogin: darf für Agent-Server nicht transport-gesperrt sein")
	}
	if _, err := env.Servers.ChangeSSHPort(scope, server.ID, 2222, "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("ChangeSSHPort: darf für Agent-Server nicht transport-gesperrt sein")
	}
	if _, err := env.Servers.ScanListeningPortsNow(scope, server.ID, "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("ScanListeningPortsNow: darf für Agent-Server nicht transport-gesperrt sein")
	}
	if _, err := env.Servers.Reconnect(scope, services.ReconnectRequest{ID: server.ID, Actor: "tester"}); !errors.Is(err, services.ErrAgentTransport) {
		t.Fatalf("Reconnect: erwartete ErrAgentTransport, got %v", err)
	}
	// Der eingeschränkte Modus zielt auf den SSH-Service-User - auf dem
	// Agent-Kanal bliebe root root, die Umschaltung wäre nur Anschein.
	if _, err := env.Servers.RestrictSudo(scope, server.ID, "tester"); !errors.Is(err, services.ErrAgentTransport) {
		t.Fatalf("RestrictSudo: erwartete ErrAgentTransport, got %v", err)
	}
	// Die Zeit-Aktionen sind dagegen reine Shell-Aktionen und dürfen NICHT
	// am Transport scheitern: ohne verbundenen Hub kommt der Fehler erst aus
	// dem Verbindungsaufbau (R3: Zeit/NTP war fälschlich SSH-gesperrt).
	if _, err := env.Servers.SetTimezone(scope, server.ID, "Europe/Berlin", "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("SetTimezone: darf für Agent-Server nicht transport-gesperrt sein")
	}
	if _, err := env.Servers.ConfigureNTP(scope, server.ID, []string{"0.pool.ntp.org"}, "tester"); errors.Is(err, services.ErrAgentTransport) {
		t.Fatal("ConfigureNTP: darf für Agent-Server nicht transport-gesperrt sein")
	}
	// Entfernen trennt eine aktive Session.
	hub := &fakeHub{online: map[string]bool{server.AgentID: true}}
	env.Servers.WithAgentHub(hub)
	if _, err := env.Servers.Decommission(scope, server.ID, "tester", services.DecommissionOptions{}); err != nil {
		t.Fatalf("Decommission: %v", err)
	}
	if len(hub.disconnected) != 1 {
		t.Fatal("agent-session beim löschen nicht getrennt")
	}
}

// onlineHub liefert die Verbindung eines angemeldeten Agents.
type onlineHub struct {
	fakeHub
	dialer *sshx.FakeDialer
}

func (h *onlineHub) Conn(server *domain.Server) (sshx.Conn, error) {
	if !h.online[server.AgentID] {
		return nil, services.ErrAgentOffline
	}
	return h.dialer.DialKey("agent", 0, "root", "", "")
}

// TestAgentServerMitBereinigungEntfernen: Die verteilten Konten und
// Profilgruppen verschwinden über den Agent. Der Agent und das Konto root, unter
// dem er läuft, bleiben.
func TestAgentServerMitBereinigungEntfernen(t *testing.T) {
	for _, tc := range []struct {
		name    string
		online  bool
		stuck   bool
		removed bool
	}{
		{name: "verbunden", online: true, removed: true},
		{name: "nicht verbunden"},
		{name: "konto bleibt", online: true, stuck: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "notebook01", "tester", "lcm.example")
			if err != nil {
				t.Fatal(err)
			}
			hub := &onlineHub{fakeHub: fakeHub{online: map[string]bool{server.AgentID: tc.online}}, dialer: env.Dialer}
			env.Servers.WithAgentHub(hub)
			user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: "purgeme", Shell: "/bin/bash"}, "admin")
			if err != nil {
				t.Fatal(err)
			}
			if err := repositories.NewLinuxUserRepository(env.DB()).AssignToServer(user.ID, server.ID); err != nil {
				t.Fatal(err)
			}
			if tc.stuck {
				env.Dialer.Responses["lcm_remove_account"] = sshx.FakeResponse{ExitCode: 1}
			}
			env.Dialer.Reset()

			out, err := env.Servers.Decommission(repositories.ScopeAll(), server.ID, "admin", services.DecommissionOptions{PurgeTarget: true})

			if (err == nil) != tc.removed {
				t.Fatalf("entfernt=%v erwartet, Fehler: %v", tc.removed, err)
			}
			_, getErr := env.Servers.Get(repositories.ScopeAll(), server.ID)
			if errors.Is(getErr, repositories.ErrNotFound) != tc.removed {
				t.Errorf("Eintrag nach dem Aufruf: %v", getErr)
			}
			if !tc.removed {
				return
			}
			commands, _ := env.Dialer.Recorded()
			all := strings.Join(commands, "\n")
			for _, want := range []string{"lcm_remove_account purgeme ", "groupdel"} {
				if !strings.Contains(all, want) {
					t.Errorf("Bereinigung ohne %q", want)
				}
			}
			for _, never := range []string{"userdel -rf root", "/etc/sudoers.d/root", "/home/root/", "self-remove"} {
				if strings.Contains(all, never) {
					t.Errorf("Bereinigung mit %q", never)
				}
			}
			if !strings.Contains(out, "lcm-agent uninstall") {
				t.Errorf("Ausgabe nennt den Agent nicht: %q", out)
			}
		})
	}
}
