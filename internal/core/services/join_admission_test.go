package services_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage"
	"LCM/internal/storage/repositories"
)

func joinRequest(env *testEnv, scope repositories.AccessScope, name, host string) services.JoinRequest {
	return services.JoinRequest{
		Scope: scope, Name: name, Host: host, LoginUser: "root", LoginPassword: "geheim",
		ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "tester",
	}
}

// Ohne bestätigten Fingerprint verlässt kein Zugang LCM; die Ablehnung nennt
// den vorgefundenen, damit der Aufrufer ihn prüfen kann.
func TestAufnahmeVerlangtBestaetigtenFingerprint(t *testing.T) {
	env := newTestEnv(t)
	join := joinRequest(env, repositories.ScopeAll(), "web01", "web01.test")
	join.ConfirmedFingerprint = ""

	cases := []struct {
		name string
		run  func() error
	}{
		{"SSH", func() error { _, err := env.Servers.Join(join); return err }},
		{"RouterOS mit Passwort", func() error {
			_, err := env.Servers.CreateRouterOSServer(services.RouterOSRequest{
				Scope: repositories.ScopeAll(), Name: "router", Host: "router.test", LoginUser: "admin", LoginPassword: "geheim",
			})
			return err
		}},
		{"RouterOS mit Schlüssel", func() error {
			_, err := env.Servers.CreateRouterOSServer(services.RouterOSRequest{
				Scope: repositories.ScopeAll(), Name: "router", Host: "router.test", LoginUser: "admin",
				AuthMethod: services.AuthMethodKey,
			})
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var required *services.FingerprintRequiredError
			if err := tc.run(); !errors.As(err, &required) || required.Fingerprint != env.Dialer.Fingerprint {
				t.Fatalf("erwartet FingerprintRequiredError mit Fingerprint, bekam %v", err)
			}
			if env.Dialer.LoginAuth != "" {
				t.Error("es wurde angemeldet")
			}
		})
	}
}

// Beim Neuverbinden bestätigt der gespeicherte Schlüssel sich selbst; ein
// anderer braucht die ausdrückliche Bestätigung.
func TestReconnectBestaetigtNurDenGespeichertenSchluessel(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	markUnreachable(t, env, id)

	req := services.ReconnectRequest{ID: id, LoginPassword: "geheim", Actor: "tester"}
	if _, err := env.Servers.Reconnect(repositories.ScopeAll(), req); err != nil {
		t.Fatalf("unveränderter Schlüssel: %v", err)
	}
	markUnreachable(t, env, id)
	env.Dialer.Fingerprint = "SHA256:neuer-schluessel"
	env.Dialer.LoginAuth = ""
	var required *services.FingerprintRequiredError
	if _, err := env.Servers.Reconnect(repositories.ScopeAll(), req); !errors.As(err, &required) {
		t.Fatalf("geänderter Schlüssel: erwartet FingerprintRequiredError, bekam %v", err)
	}
	if env.Dialer.LoginAuth != "" {
		t.Error("es wurde angemeldet")
	}
}

// Ein verwalteter Rechner wird an seinem Host-Key erkannt, unter welchem Namen
// er auch angegeben wird. Ein Verwalter, der ihn nicht sieht, erfährt nur, dass
// die Aufnahme nicht geht - ohne dass sein Passwort den Rechner erreicht.
func TestVerwalteterHostAmSchluesselErkannt(t *testing.T) {
	env := newTestEnv(t)
	// Der eigene Server des Verwalters hat einen anderen Schlüssel als der fremde.
	fremd := env.Dialer.Fingerprint
	env.Dialer.Fingerprint = "SHA256:eigener-schluessel"
	eigen := joinTestServer(t, env, "eigen")
	env.Dialer.Fingerprint = fremd
	joinTestServer(t, env, "fremd")
	manager := managerOf(t, env, eigen)

	cases := []struct {
		name, host string
		fp         string
		want       error
	}{
		{"fremder Rechner unter anderem Namen", "alias.test", fremd, services.ErrJoinRejected},
		{"fremde Adresse", "fremd.test", "SHA256:anderer", services.ErrJoinRejected},
		{"fremde Adresse mit Schlusspunkt", "FREMD.test.", "SHA256:anderer", services.ErrJoinRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.Dialer.Fingerprint, env.Dialer.LoginAuth, env.Dialer.Commands = tc.fp, "", nil
			_, err := env.Servers.Join(joinRequest(env, manager, "neu", tc.host))
			if !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
			if env.Dialer.LoginAuth != "" || len(env.Dialer.Commands) != 0 {
				t.Error("der Rechner wurde angefasst")
			}
		})
	}
}

// Der Rechner, den der Verwalter selbst sieht, wird als belegt benannt.
func TestEigenerHostUnterAnderemNamenIstBelegt(t *testing.T) {
	env := newTestEnv(t)
	eigen := joinTestServer(t, env, "eigen")
	_, err := env.Servers.Join(joinRequest(env, managerOf(t, env, eigen), "neu", "alias.test"))
	if !errors.Is(err, services.ErrServerHostTaken) {
		t.Fatalf("erwartet ErrServerHostTaken, bekam %v", err)
	}
}

// Ein abgelehntes Passwort klingt für den Verwalter wie ein Rechner, den er
// nicht aufnehmen darf; der Administrator erfährt den Grund.
func TestAbgelehntesPasswortBleibtFuerVerwalterNeutral(t *testing.T) {
	cases := []struct {
		name  string
		scope repositories.AccessScope
		want  error
	}{
		{"Verwalter", repositories.ScopeManager(7), services.ErrJoinRejected},
		{"Administrator", repositories.ScopeAll(), sshx.ErrPasswordRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.Dialer.FailPassword = sshx.ErrPasswordRejected
			if _, err := env.Servers.Join(joinRequest(env, tc.scope, "neu", "neu.test")); !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
		})
	}
}

// Geklonte Maschinen teilen sich den Host-Key: Der Administrator darf sie
// aufnehmen und liest im Protokoll, mit wem sie ihn teilen.
func TestAdministratorBekommtBeiGleichemSchluesselEinenHinweis(t *testing.T) {
	env := newTestEnv(t)
	joinTestServer(t, env, "vorlage")
	klon := joinTestServer(t, env, "klon")

	var job domain.Job
	if err := env.DB().Where("server_id = ? AND type = ?", klon, domain.JobTypeJoin).First(&job).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(job.Output, "Host-Key") || !strings.Contains(job.Output, "vorlage") {
		t.Errorf("hinweis fehlt im Protokoll: %.200q", job.Output)
	}
}

// Ein Verwalter wählt Adressen frei - aber nicht solche, die erst aufgelöst
// auf den LCM-Rechner zeigen.
func TestVerwalterKommtNichtPerNameAufDenLcmRechner(t *testing.T) {
	env := newTestEnv(t)
	env.Dialer.FailProbe = errors.New("probe darf nicht laufen")
	manager := repositories.ScopeManager(7)
	for _, host := range []string{"169.254.169.254", "::ffff:127.0.0.9"} {
		if _, err := env.Servers.Probe(manager, host, 22); !errors.Is(err, services.ErrLoopbackAdminOnly) {
			t.Errorf("Probe %s: erwartet ErrLoopbackAdminOnly, bekam %v", host, err)
		}
		if _, err := env.Servers.ProbeDSM(manager, host, 5001); !errors.Is(err, services.ErrLoopbackAdminOnly) {
			t.Errorf("ProbeDSM %s: erwartet ErrLoopbackAdminOnly, bekam %v", host, err)
		}
		if _, err := env.Servers.Join(joinRequest(env, manager, "neu", host)); !errors.Is(err, services.ErrLoopbackAdminOnly) {
			t.Errorf("Join %s: erwartet ErrLoopbackAdminOnly, bekam %v", host, err)
		}
	}
}

// Ändert ein Verwalter die Adresse, muss die Ablehnung für eine freie und eine
// fremde Adresse gleich lauten, sonst erfährt er, was andere angelegt haben.
func TestAdresseAendernVerraetKeineFremdenServer(t *testing.T) {
	const otherKey = "SHA256:eine-andere-maschine"
	for _, tc := range []struct {
		name        string
		host        string
		admin       bool
		otherKey    bool
		unreachable bool
		want        error
	}{
		{name: "frei, anderer Rechner", host: "frei.test", otherKey: true, want: services.ErrAddressUnverified},
		{name: "fremd, anderer Rechner", host: "fremd.test", otherKey: true, want: services.ErrAddressUnverified},
		{name: "frei, nicht erreichbar", host: "frei.test", unreachable: true, want: services.ErrAddressUnverified},
		{name: "fremd, nicht erreichbar", host: "fremd.test", unreachable: true, want: services.ErrAddressUnverified},
		{name: "fremd, gleicher Host-Key", host: "fremd.test", want: services.ErrAddressUnverified},
		{name: "frei, dieser Server", host: "frei.test"},
		{name: "eigener sichtbarer", host: "zweiter.test", unreachable: true, want: services.ErrServerHostTaken},
		{name: "Admin, fremd", host: "fremd.test", admin: true, want: services.ErrServerHostTaken},
		{name: "Admin, frei und nicht erreichbar", host: "frei.test", admin: true, unreachable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			own := addServer(t, env, "eigener", "eigener.test", 22)
			second := addServer(t, env, "zweiter", "zweiter.test", 22)
			addServer(t, env, "fremder", "fremd.test", 22)
			scope := managerOf(t, env, own)
			groups, err := env.Groups.List(scope)
			if err != nil {
				t.Fatal(err)
			}
			if err := env.Groups.AssignServer(repositories.ScopeAll(), groups[0].ID, second, "admin"); err != nil {
				t.Fatal(err)
			}
			if tc.admin {
				scope = repositories.ScopeAll()
			}
			if tc.otherKey {
				env.Dialer.Fingerprint = otherKey
			}
			if tc.unreachable {
				env.Dialer.FailProbe = errors.New("keine Antwort")
			}

			_, err = env.Servers.UpdateSettings(scope, own, services.ServerSettingsInput{Host: tc.host}, "tester")
			if !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
			want := tc.host
			if tc.want != nil {
				want = "eigener.test"
			}
			stored, err := env.Servers.Get(repositories.ScopeAll(), own)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Host != want {
				t.Errorf("Adresse %q, erwartet %q", stored.Host, want)
			}
		})
	}
}

// Beim Agent ist die Adresse keine Verbindung: Den sshd-Port trägt auch ein
// Verwalter ein, eine Adresse nur ein Admin.
func TestAgentServerEinstellungenDurchVerwalter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored string
		in     services.ServerSettingsInput
		want   error
	}{
		{name: "Port", in: services.ServerSettingsInput{Port: 2222}},
		{name: "Port, Adresse auch woanders", stored: "fremd.test", in: services.ServerSettingsInput{Port: 2222}},
		{name: "freie Adresse", in: services.ServerSettingsInput{Host: "frei.test"}, want: services.ErrAddressUnverified},
		{name: "fremde Adresse", in: services.ServerSettingsInput{Host: "fremd.test"}, want: services.ErrAddressUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			addServer(t, env, "fremder", "fremd.test", 22)
			addServer(t, env, "zweiter fremder", "fremd.test", 2222)
			server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "admin", "lcm.example")
			if err != nil {
				t.Fatal(err)
			}
			if err := repositories.NewServerRepository(env.DB()).UpdateFields(server.ID, map[string]any{"host": tc.stored}); err != nil {
				t.Fatal(err)
			}

			_, err = env.Servers.UpdateSettings(managerOf(t, env, server.ID), server.ID, tc.in, "verwalter")

			if !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
		})
	}
}

// Die neue Adresse abzufragen dauert, und wie lange, bestimmt die Gegenstelle
// mit. Was sich währenddessen ändert, darf das Speichern nicht zurückdrehen.
func TestAdresseAendernBehaeltZwischenzeitliches(t *testing.T) {
	const fresh = "SHA256:neu-verbunden"
	for _, tc := range []struct {
		name      string
		meanwhile func(t *testing.T, env *testEnv, own uint)
		want      error
		// kept prüft, was die anderen geschrieben haben.
		kept func(stored *domain.Server) bool
	}{
		{name: "nichts"},
		{name: "Schlüssel, Zähler und Wartung", meanwhile: func(t *testing.T, env *testEnv, own uint) {
			update(t, env, own, map[string]any{"public_key": "rotiert", "failed_checks": 7, "maintenance": true})
		}, kept: func(s *domain.Server) bool { return s.PublicKey == "rotiert" && s.FailedChecks == 7 && s.Maintenance }},
		{name: "aus einer von zwei Gruppen genommen", meanwhile: func(t *testing.T, env *testEnv, own uint) {
			removeFromGroup(t, env, own, "Zweite")
		}, kept: func(s *domain.Server) bool { return !inGroup(s, "Zweite") }},
		{name: "Verbindungsport inzwischen geändert", want: services.ErrAddressUnverified,
			meanwhile: func(t *testing.T, env *testEnv, own uint) {
				update(t, env, own, map[string]any{"ssh_port": 2200})
			}, kept: func(s *domain.Server) bool { return s.SSHPort == 2200 }},
		{name: "aus den Gruppen des Verwalters genommen", want: repositories.ErrNotFound,
			meanwhile: func(t *testing.T, env *testEnv, own uint) {
				removeFromGroup(t, env, own, "Mandant")
				removeFromGroup(t, env, own, "Zweite")
			}, kept: func(s *domain.Server) bool { return !inGroup(s, "Mandant") && !inGroup(s, "Zweite") }},
		{name: "Adresse inzwischen vergeben", want: services.ErrAddressUnverified, meanwhile: func(t *testing.T, env *testEnv, _ uint) {
			addServer(t, env, "schneller", "frei.test", 22)
		}},
		{name: "Server inzwischen neu verbunden", want: services.ErrAddressUnverified, meanwhile: func(t *testing.T, env *testEnv, own uint) {
			update(t, env, own, map[string]any{"host_key_fingerprint": fresh})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encryptFields(t)
			env := newTestEnv(t)
			own := addServer(t, env, "eigener", "eigener.test", 22)
			scope := managerOf(t, env, own)
			second, err := env.Groups.Create("Zweite", "", nil, "admin")
			if err != nil {
				t.Fatal(err)
			}
			if err := env.Groups.AssignServer(repositories.ScopeAll(), second.ID, own, "admin"); err != nil {
				t.Fatal(err)
			}
			if err := env.Groups.AssignManager(repositories.ScopeAll(), second.ID, scope.UserID, "admin"); err != nil {
				t.Fatal(err)
			}
			if tc.meanwhile != nil {
				env.Dialer.OnProbe = func() { tc.meanwhile(t, env, own) }
			}

			_, err = env.Servers.UpdateSettings(scope, own, services.ServerSettingsInput{Name: "Umbenannt", Host: "frei.test"}, "verwalter")

			if !errors.Is(err, tc.want) {
				t.Errorf("erwartet %v, bekam %v", tc.want, err)
			}
			assertStored(t, env, own, tc.want == nil)
			stored, err := env.Servers.Get(repositories.ScopeAll(), own)
			if err != nil {
				t.Fatal(err)
			}
			if tc.kept != nil && !tc.kept(stored) {
				t.Errorf("zwischenzeitliche Änderung zurückgedreht: %+v", stored)
			}
		})
	}
}

func removeFromGroup(t *testing.T, env *testEnv, serverID uint, group string) {
	t.Helper()
	var found domain.ServerGroup
	if err := env.DB().First(&found, "name = ?", group).Error; err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.RemoveServer(repositories.ScopeAll(), found.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
}

func inGroup(server *domain.Server, group string) bool {
	return slices.ContainsFunc(server.Groups, func(g domain.ServerGroup) bool { return g.Name == group })
}

// encryptFields schaltet die Verschlüsselung der Felder ein wie im Betrieb.
func encryptFields(t *testing.T) {
	t.Helper()
	cipher, err := crypto.NewCipher(crypto.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	storage.SetFieldCipher(cipher)
	t.Cleanup(func() { storage.SetFieldCipher(nil) })
}

func update(t *testing.T, env *testEnv, id uint, fields map[string]any) {
	t.Helper()
	if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, fields); err != nil {
		t.Fatal(err)
	}
}

// assertStored: Name und Adresse sind übernommen oder beide nicht, und alles
// andere steht so in der Datenbank wie von den anderen geschrieben.
func assertStored(t *testing.T, env *testEnv, id uint, saved bool) {
	t.Helper()
	stored, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}
	name, host := "eigener", "eigener.test"
	if saved {
		name, host = "Umbenannt", "frei.test"
	}
	if stored.Name != name || stored.Host != host {
		t.Errorf("gespeichert %q an %q, erwartet %q an %q", stored.Name, stored.Host, name, host)
	}
	if found, err := repositories.NewServerRepository(env.DB()).FindByName(name); err != nil || found.ID != id {
		t.Errorf("Server nicht über den Namen %q auffindbar: %v", name, err)
	}
	var raw struct{ Name, Host string }
	if err := env.DB().Raw("SELECT name, host FROM servers WHERE id = ?", id).Scan(&raw).Error; err != nil {
		t.Fatal(err)
	}
	if raw.Name == name || raw.Host == host {
		t.Errorf("unverschlüsselt gespeichert: %+v", raw)
	}
}

// Auch das Neuverbinden dauert so lange, wie die Gegenstelle will.
func TestNeuverbindenBehaeltZwischenzeitliches(t *testing.T) {
	for _, tc := range []struct {
		name      string
		meanwhile func(t *testing.T, env *testEnv, own uint)
		want      error
		kept      func(stored *domain.Server) bool
	}{
		{name: "Wartung und Benutzer-Sync", meanwhile: func(t *testing.T, env *testEnv, own uint) {
			update(t, env, own, map[string]any{"maintenance": true, "user_sync_disabled": true})
		}, kept: func(s *domain.Server) bool { return s.Maintenance && s.UserSyncDisabled }},
		{name: "dem Verwalter entzogen", want: repositories.ErrNotFound,
			meanwhile: func(t *testing.T, env *testEnv, own uint) { removeFromGroup(t, env, own, "Mandant") },
			kept: func(s *domain.Server) bool {
				return !inGroup(s, "Mandant") && s.PrivateKeyEnc == "x"
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			own := addServer(t, env, "eigener", "eigener.test", 22)
			scope := managerOf(t, env, own)
			env.Dialer.Responses = map[string]sshx.FakeResponse{
				"apt-get dnf zypper": {Output: "apt-get\n"},
				"command -v sudo":    {Output: "/usr/bin/sudo\n"},
				"sudo -n id -u":      {Output: "0\n"},
				"os-release":         {Output: "NAME=\"Debian GNU/Linux\"\n"},
			}
			env.Dialer.OnProbe = func() { tc.meanwhile(t, env, own) }

			_, err := env.Servers.Reconnect(scope, services.ReconnectRequest{
				ID: own, LoginPassword: "geheim", Actor: "verwalter",
			})

			if !errors.Is(err, tc.want) {
				t.Errorf("erwartet %v, bekam %v", tc.want, err)
			}
			stored, err := env.Servers.Get(repositories.ScopeAll(), own)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.kept(stored) {
				t.Errorf("zwischenzeitliche Änderung zurückgedreht: %+v", stored)
			}
		})
	}
}
