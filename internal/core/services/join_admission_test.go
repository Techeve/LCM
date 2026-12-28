package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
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
