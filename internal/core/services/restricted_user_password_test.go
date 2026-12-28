package services_test

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestRestrictedPasswortNichtInHistorieUndLog: Im eingeschränkten Modus ging
// das Passwort eines neuen Linux-Benutzers base64-kodiert als Argument an den
// Helper - kodiert ist nicht geschützt, und die Schwärzung der SSH-Historie
// kannte das Argument nicht. Jetzt läuft es über stdin: Es steht weder im
// Klartext noch kodiert in der Historie, im Debug-Log oder in einem
// ausgeführten Kommando, und kommt trotzdem auf dem Server an.
func TestRestrictedPasswortNichtInHistorieUndLog(t *testing.T) {
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).Update("restricted_sudo", true).Error; err != nil {
		t.Fatal(err)
	}
	server, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}

	const secret = "supergeheimes-passwort-123"
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	lu, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: "deployer", Shell: "/bin/bash"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := env.LinuxUsers.GenerateActivation(lu.ID, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{Password: secret}); err != nil {
		t.Fatal(err)
	}
	if err := env.Prov.AssignLinuxUserToServer(repositories.ScopeAll(), server, lu.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	env.Dialer.Reset()
	if _, err := env.Prov.SyncUsers(server, "admin"); err != nil {
		t.Fatal(err)
	}

	commands, stdins := env.Dialer.Recorded()
	assertPasswordOnlyInStdin(t, commands, stdins, encoded)
	assertNoLeak(t, "Debug-Log", logBuf.String(), secret, encoded)
	if !strings.Contains(logBuf.String(), "ssh command") {
		t.Error("keine DEBUG-Zeile für SSH-Kommandos - der Test prüft das Log nicht")
	}

	sessions, err := env.SSHLogs.ServerSessions(repositories.ScopeAll(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sawEnsure bool
	for _, s := range sessions {
		full, err := env.SSHLogs.Session(repositories.ScopeAll(), s.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range full.Commands {
			assertNoLeak(t, "SSH-Historie (Kommando)", c.Command, secret, encoded)
			assertNoLeak(t, "SSH-Historie (Ausgabe)", c.Output, secret, encoded)
			sawEnsure = sawEnsure || strings.Contains(c.Command, "user-ensure-stdin")
		}
	}
	if !sawEnsure {
		t.Error("kein user-ensure-stdin in der Historie - der Test prüft den Benutzer-Sync nicht")
	}
}

func assertNoLeak(t *testing.T, where, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s enthält das Passwort (%q)", where, s)
		}
	}
}

// assertPasswordOnlyInStdin: genau ein Aufruf bekommt das Passwort über stdin,
// und kein Kommando trägt es.
func assertPasswordOnlyInStdin(t *testing.T, commands, stdins []string, encoded string) {
	t.Helper()
	var delivered int
	for i, cmd := range commands {
		assertNoLeak(t, "Kommando", cmd, "supergeheimes-passwort-123", encoded)
		if stdins[i] == encoded+"\n" && strings.Contains(cmd, "user-ensure-stdin") {
			delivered++
		}
	}
	if delivered != 1 {
		t.Errorf("passwort kam %d-mal über stdin an, erwartet 1\nkommandos: %q", delivered, commands)
	}
}
