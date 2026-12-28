package services_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

const centralUserPassword = `Regen9 Amsel'"$b\Turmfalk`

// assignWithPassword legt einen zentralen Benutzer mit Passwort an und ordnet
// ihn dem Server zu.
func assignWithPassword(t *testing.T, env *testEnv, server *domain.Server, name string) {
	t.Helper()
	user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: name, FullName: "Deployer", Shell: "/bin/bash"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := env.LinuxUsers.GenerateActivation(user.ID, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.LinuxUsers.ConsumeActivation(token, services.LinuxActivationInput{Password: centralUserPassword}); err != nil {
		t.Fatal(err)
	}
	if err := env.Prov.AssignLinuxUserToServer(repositories.ScopeAll(), server, user.ID, "admin"); err != nil {
		t.Fatal(err)
	}
}

// TestAbgleichPasswortNurUeberStdin: sudo protokolliert die Kommandozeile, und
// die Prozessliste zeigt sie jedem. Das Passwort darf dort nie stehen. Server
// mit Agent laufen wie der Dienstbenutzer root.
func TestAbgleichPasswortNurUeberStdin(t *testing.T) {
	quoted := strings.ReplaceAll(centralUserPassword, "'", `'\''`)
	forbidden := []string{
		centralUserPassword, quoted, "Turmfalk",
		base64.StdEncoding.EncodeToString([]byte(centralUserPassword)),
	}
	for _, mode := range []struct {
		name, serviceUser string
		restricted        bool
	}{{"sudo", "lcm-svc", false}, {"root", "root", false}, {"eingeschränkt", "lcm-svc", true}} {
		t.Run(mode.name, func(t *testing.T) {
			env := newTestEnv(t)
			server := joinPlainServer(t, env, "web01")
			setServerFields(t, env, server.ID, map[string]any{"service_user": mode.serviceUser, "restricted_sudo": mode.restricted})
			server.ServiceUser, server.RestrictedSudo = mode.serviceUser, mode.restricted
			assignWithPassword(t, env, server, "deployer")

			env.Dialer.Reset()
			if _, err := env.Prov.SyncUsers(server, "admin"); err != nil {
				t.Fatal(err)
			}
			delivered := 0
			commands, stdins := env.Dialer.Recorded()
			for i, cmd := range commands {
				for _, secret := range forbidden {
					if strings.Contains(cmd, secret) {
						t.Errorf("passwort im kommando: %s", cmd)
					}
				}
				if stdin := stdins[i]; stdin == centralUserPassword+"\n" || stdin == forbidden[3]+"\n" {
					delivered++
					// __run ist der Ausgabe-Wrapper, der stdin schließt.
					if strings.Contains(cmd, "__run") {
						t.Errorf("stdin geschlossen: %s", cmd)
					}
				}
			}
			if delivered != 1 {
				t.Errorf("passwort %d-mal über stdin übergeben, erwartet 1", delivered)
			}
		})
	}
}

// TestAbgleichMeldetFehlerBeimPasswort: Scheitert das Setzen, scheitert der
// Abgleich dieses Servers. Der LCM-Helper endet auch dann mit Erfolg, dort zählt
// die Meldung von chpasswd.
func TestAbgleichMeldetFehlerBeimPasswort(t *testing.T) {
	for _, mode := range []struct {
		name       string
		restricted bool
		answer     sshx.FakeResponse
		wantErr    bool
	}{
		{"voll", false, sshx.FakeResponse{Output: "LCM: Das Passwort ließ sich nicht setzen.", ExitCode: 1}, true},
		{"eingeschränkt", true, sshx.FakeResponse{Output: "chpasswd: (line 1, user deployer) password not changed\nlcm-helper: benutzer deployer provisioniert"}, true},
		{"eingeschränkt, busybox bestätigt", true, sshx.FakeResponse{Output: "chpasswd: password for 'deployer' changed\n"}, false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			env := newTestEnv(t)
			server := joinPlainServer(t, env, "web01")
			setServerFields(t, env, server.ID, map[string]any{"restricted_sudo": mode.restricted})
			server.RestrictedSudo = mode.restricted
			assignWithPassword(t, env, server, "deployer")
			env.Dialer.Responses["| chpasswd; then"] = mode.answer
			env.Dialer.Responses["user-ensure-stdin"] = mode.answer
			_, err := env.Prov.SyncUsers(server, "admin")
			if (err != nil) != mode.wantErr {
				t.Errorf("fehler = %v, erwartet %v", err, mode.wantErr)
			}
		})
	}
}
