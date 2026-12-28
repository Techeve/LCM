package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// managerOf legt einen Gruppenverwalter an, der genau den genannten Server
// sieht, und liefert seinen Sichtbereich.
func managerOf(t *testing.T, env *testEnv, serverID uint) repositories.AccessScope {
	t.Helper()
	group, err := env.Groups.Create("Mandant", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
	user, err := env.Users.CreateUser("verwalter", "verwalter@example.com",
		"Anker5-Leuchtturm!Wind", "Mana", "Ger", []string{domain.RoleManager}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignManager(repositories.ScopeAll(), group.ID, user.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	return repositories.ScopeManager(user.ID)
}

// withOnboardingKey erzeugt den Einrichtungsschlüssel und vergisst die
// Schlüssel früherer Verbindungen: Danach zeigt KeyPEMs nur noch, was der
// geprüfte Aufruf benutzt hat.
func withOnboardingKey(t *testing.T, env *testEnv) string {
	t.Helper()
	if err := env.Settings.EnsureOnboardingKey(); err != nil {
		t.Fatal(err)
	}
	priv, err := env.Settings.OnboardingPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	env.Dialer.KeyPEMs = nil
	return priv
}

func markUnreachable(t *testing.T, env *testEnv, id uint) {
	t.Helper()
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).Update("reachable", false).Error; err != nil {
		t.Fatal(err)
	}
}

// Der Einrichtungsschlüssel öffnet jede Maschine, die für LCM vorbereitet
// ist. Ein Gruppenverwalter darf die Adresse frei wählen - also nicht den
// Schlüssel dazu.
func TestJoinSystemSchluesselNurFuerAdmins(t *testing.T) {
	cases := []struct {
		name  string
		scope repositories.AccessScope
	}{
		{"Gruppenverwalter", repositories.ScopeManager(7)},
		{"ohne Sichtbereich", repositories.AccessScope{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			withOnboardingKey(t, env)
			// Schlägt schon das Auslesen des Host-Keys zu, fließt Verkehr zum Ziel.
			env.Dialer.FailProbe = errors.New("probe darf nicht laufen")

			_, err := env.Servers.Join(services.JoinRequest{
				Scope: tc.scope, Name: "fremd", Host: "10.0.0.9", LoginUser: "root",
				AuthMethod: services.AuthMethodKey, Actor: "verwalter",
			})
			if !errors.Is(err, services.ErrOnboardingKeyAdminOnly) {
				t.Fatalf("erwartet ErrOnboardingKeyAdminOnly, bekam %v", err)
			}
			if len(env.Dialer.KeyPEMs) != 0 {
				t.Error("der Einrichtungsschlüssel wurde trotzdem benutzt")
			}
		})
	}
}

// Mit eigenen Zugangsdaten nimmt ein Gruppenverwalter weiter Server auf.
func TestJoinMitPasswortBleibtFuerVerwalter(t *testing.T) {
	env := newTestEnv(t)
	env.Dialer.Responses = stdScanResponses()

	_, err := env.Servers.Join(services.JoinRequest{
		Scope: repositories.ScopeManager(7), Name: "eigen", Host: "10.0.0.9", LoginUser: "root",
		LoginPassword: "geheim", ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "verwalter",
	})
	if err != nil {
		t.Fatalf("Join mit Passwort: %v", err)
	}
}

func TestReconnectSystemSchluesselNurFuerAdmins(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	markUnreachable(t, env, id)
	scope := managerOf(t, env, id)
	priv := withOnboardingKey(t, env)
	req := services.ReconnectRequest{
		ID: id, Host: "10.0.0.9", AuthMethod: services.AuthMethodKey, Actor: "verwalter",
	}

	env.Dialer.FailProbe = errors.New("probe darf nicht laufen")
	if _, err := env.Servers.Reconnect(scope, req); !errors.Is(err, services.ErrOnboardingKeyAdminOnly) {
		t.Fatalf("Verwalter: erwartet ErrOnboardingKeyAdminOnly, bekam %v", err)
	}
	if len(env.Dialer.KeyPEMs) != 0 {
		t.Fatal("der Einrichtungsschlüssel wurde trotzdem benutzt")
	}
	server, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil || server.Host != "web01.test" {
		t.Fatalf("Server wurde verändert: %v %v", server, err)
	}

	env.Dialer.FailProbe = nil
	if _, err := env.Servers.Reconnect(repositories.ScopeAll(), req); err != nil {
		t.Fatalf("Admin: %v", err)
	}
	if len(env.Dialer.KeyPEMs) == 0 || env.Dialer.KeyPEMs[0] != priv {
		t.Error("Admin: Login lief nicht mit dem Einrichtungsschlüssel")
	}
}

// Join und Einstellungen lehnen eine belegte Adresse ab; der Reconnect darf
// kein Weg daran vorbei sein.
func TestReconnectLehntBelegteAdresseAb(t *testing.T) {
	env := newTestEnv(t)
	joinTestServer(t, env, "web01")
	id := joinTestServer(t, env, "web02")
	markUnreachable(t, env, id)

	cases := []struct {
		name  string
		scope repositories.AccessScope
		want  error
	}{
		// Der Verwalter sieht web01 nicht und erfährt nicht, dass es ihn gibt.
		{"Verwalter", managerOf(t, env, id), services.ErrJoinRejected},
		{"Admin", repositories.ScopeAll(), services.ErrServerHostTaken},
	}
	for _, tc := range cases {
		env.Dialer.LoginAuth = ""
		_, err := env.Servers.Reconnect(tc.scope, services.ReconnectRequest{
			ID: id, Host: "web01.test", LoginPassword: "geheim",
			ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "tester",
		})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: erwartet %v, bekam %v", tc.name, tc.want, err)
		}
		if env.Dialer.LoginAuth != "" {
			t.Errorf("%s: es wurde angemeldet", tc.name)
		}
	}
}
