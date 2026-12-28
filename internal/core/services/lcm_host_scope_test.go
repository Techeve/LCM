package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// addServer legt einen Eintrag direkt an, wie ihn ein Altbestand enthält.
func addServer(t *testing.T, env *testEnv, name, host string, port int) uint {
	t.Helper()
	server := &domain.Server{
		Name: name, Host: host, SSHPort: port, ServiceUser: "lcm-svc", PackageManager: "apt",
		PrivateKeyEnc: "x", HostKeyFingerprint: env.Dialer.Fingerprint,
	}
	if err := repositories.NewServerRepository(env.DB()).Create(server); err != nil {
		t.Fatal(err)
	}
	return server.ID
}

// Ein Eintrag auf der Adresse des eigenen Rechners gilt als LCM-Host und
// bekommt global wirkende Aufgaben. Anlegen darf ihn nur ein Administrator.
func TestJoinEigenerRechnerNurFuerAdmins(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "::1", "[::1]", "127.0.0.2", "0.0.0.0", "localhost."} {
		t.Run(host, func(t *testing.T) {
			env := newTestEnv(t)
			env.Dialer.FailProbe = errors.New("probe darf nicht laufen")

			_, err := env.Servers.Join(services.JoinRequest{
				Scope: repositories.ScopeManager(7), Name: "falsch", Host: host, LoginUser: "root",
				LoginPassword: "geheim", Actor: "verwalter",
			})
			if !errors.Is(err, services.ErrLoopbackAdminOnly) {
				t.Fatalf("erwartet ErrLoopbackAdminOnly, bekam %v", err)
			}
		})
	}
}

func TestReconnectAufEigenenRechnerNurFuerAdmins(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	markUnreachable(t, env, id)
	scope := managerOf(t, env, id)
	req := services.ReconnectRequest{ID: id, Host: "127.0.0.1", LoginPassword: "geheim", Actor: "verwalter"}

	if _, err := env.Servers.Reconnect(scope, req); !errors.Is(err, services.ErrLoopbackAdminOnly) {
		t.Fatalf("Verwalter: erwartet ErrLoopbackAdminOnly, bekam %v", err)
	}
	if _, err := env.Servers.Reconnect(repositories.ScopeAll(), req); err != nil {
		t.Fatalf("Admin: %v", err)
	}
}

func TestEinstellungenEigenerRechnerNurFuerAdmins(t *testing.T) {
	cases := []struct {
		name string
		host string
		port int
		in   services.ServerSettingsInput
	}{
		{"Adresse auf localhost", "10.0.0.9", 22, services.ServerSettingsInput{Host: "localhost"}},
		{"Adresse auf 127.0.0.1", "10.0.0.9", 22, services.ServerSettingsInput{Host: "127.0.0.1"}},
		{"Portweiterleitung auf Port 22", "127.0.0.1", 2222, services.ServerSettingsInput{Port: 22}},
		{"anderer Port auf dem eigenen Rechner", "127.0.0.1", 2222, services.ServerSettingsInput{Port: 2223}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id := addServer(t, env, "eigen", tc.host, tc.port)
			scope := managerOf(t, env, id)

			if _, err := env.Servers.UpdateSettings(scope, id, tc.in, "verwalter"); !errors.Is(err, services.ErrLoopbackAdminOnly) {
				t.Fatalf("Verwalter: erwartet ErrLoopbackAdminOnly, bekam %v", err)
			}
			if _, err := env.Servers.UpdateSettings(repositories.ScopeAll(), id, tc.in, "admin"); err != nil {
				t.Fatalf("Admin: %v", err)
			}
		})
	}
}

// Wer den echten LCM-Host in seiner Gruppe hat, arbeitet dort weiter wie
// bisher, solange er die Adresse nicht ändert.
func TestVerwalterAendertEinstellungenAmLcmHost(t *testing.T) {
	env := newTestEnv(t)
	id := addServer(t, env, "lcm", "localhost", 22)
	scope := managerOf(t, env, id)
	on := true

	server, err := env.Servers.UpdateSettings(scope, id, services.ServerSettingsInput{
		Name: "lcm-neu", Host: "localhost", Port: 22, Maintenance: &on,
	}, "verwalter")
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if server.Name != "lcm-neu" || !server.Maintenance {
		t.Errorf("Änderung nicht übernommen: %+v", server)
	}
}

func TestRouterOSUndDSMEigenerRechnerNurFuerAdmins(t *testing.T) {
	env := newTestEnv(t)
	manager := repositories.ScopeManager(7)
	router := services.RouterOSRequest{
		Scope: manager, Name: "router", Host: "127.0.0.1", LoginUser: "admin",
		AuthMethod: services.AuthMethodKey, Actor: "tester",
	}
	if _, err := env.Servers.CreateRouterOSServer(router); !errors.Is(err, services.ErrLoopbackAdminOnly) {
		t.Errorf("RouterOS: erwartet ErrLoopbackAdminOnly, bekam %v", err)
	}
	_, err := env.Servers.CreateDSMServer(services.DSMRequest{
		Scope: manager, Name: "nas", Host: "localhost", Port: 1, Account: "lcm", Password: "geheim", Actor: "tester",
	})
	if !errors.Is(err, services.ErrLoopbackAdminOnly) {
		t.Errorf("DSM: erwartet ErrLoopbackAdminOnly, bekam %v", err)
	}

	router.Scope, router.ConfirmedFingerprint = repositories.ScopeAll(), env.Dialer.Fingerprint
	if _, err := env.Servers.CreateRouterOSServer(router); err != nil {
		t.Errorf("RouterOS als Admin: %v", err)
	}
}

// Altbestand mit zwei Einträgen auf dem eigenen Rechner: Nichts, was global
// wirkt, darf sich dann für einen der beiden entscheiden.
func TestMehrdeutigerLcmHostLaeuftNicht(t *testing.T) {
	env := newTestEnv(t)
	real := addServer(t, env, "lcm", "localhost", 22)
	fake := addServer(t, env, "aaa", "127.0.0.1", 22)
	admin := repositories.ScopeAll()

	if host := services.LcmHostServer(repositories.NewServerRepository(env.DB())); host != nil {
		t.Errorf("LcmHostServer lieferte %q trotz Mehrdeutigkeit", host.Name)
	}
	actions := map[string]func(id uint) error{
		"Trivy": func(id uint) error { _, err := env.Servers.InstallTrivy(admin, id, "admin"); return err },
		"apt-cacher-ng": func(id uint) error {
			_, err := env.Servers.InstallAptCacher(admin, id, "admin")
			return err
		},
		"CrowdSec-LAPI": func(id uint) error {
			_, err := env.Servers.InstallCrowdSecLapi(admin, id, services.LapiInstallInput{}, "admin")
			return err
		},
	}
	for name, action := range actions {
		for _, id := range []uint{real, fake} {
			if err := action(id); !errors.Is(err, services.ErrLcmHostAmbiguous) {
				t.Errorf("%s auf Server %d: erwartet ErrLcmHostAmbiguous, bekam %v", name, id, err)
			}
		}
	}
	if _, err := env.Servers.RunLcmHostScript("test", "true", "", "admin", nil); !errors.Is(err, services.ErrNotLcmHost) {
		t.Errorf("Lauf auf dem LCM-Host: erwartet ErrNotLcmHost, bekam %v", err)
	}
	// Die Sicht des Verwalters ändert nichts: Er sieht nur seinen Eintrag.
	overview, err := env.Servers.AptCacheOverview(managerOf(t, env, fake), 0)
	if err != nil {
		t.Fatal(err)
	}
	if overview.ServerID != 0 {
		t.Errorf("APT-Cache-Übersicht wählte Server %d trotz Mehrdeutigkeit", overview.ServerID)
	}
}

func TestEindeutigerLcmHostNurSichtbarImScope(t *testing.T) {
	env := newTestEnv(t)
	host := addServer(t, env, "lcm", "localhost", 22)
	other := addServer(t, env, "web", "10.0.0.5", 22)
	scope := managerOf(t, env, other)

	for name, tc := range map[string]struct {
		scope repositories.AccessScope
		want  uint
	}{"Admin": {repositories.ScopeAll(), host}, "Verwalter ohne den Host": {scope, 0}} {
		overview, err := env.Servers.AptCacheOverview(tc.scope, 0)
		if err != nil {
			t.Fatal(err)
		}
		if overview.ServerID != tc.want {
			t.Errorf("%s: ServerID %d, erwartet %d", name, overview.ServerID, tc.want)
		}
	}
}

// Ein Verwalter, der einen von zwei Einträgen entfernt, schaltet damit nicht
// die Selbstaufnahme der Instanz ab.
func TestEntfernenBeiMehrdeutigkeitLaesstSelbstaufnahmeAn(t *testing.T) {
	env := newTestEnv(t)
	disabled := 0
	env.Servers.WithSelfRegisterOff(func() error { disabled++; return nil })
	real := addServer(t, env, "lcm", "localhost", 22)
	fake := addServer(t, env, "aaa", "127.0.0.1", 22)

	for _, step := range []struct {
		id   uint
		want int
	}{{fake, 0}, {real, 1}} {
		if _, err := env.Servers.Decommission(repositories.ScopeAll(), step.id, "admin", services.DecommissionOptions{}); err != nil {
			t.Fatal(err)
		}
		if disabled != step.want {
			t.Errorf("nach Server %d: Selbstaufnahme %d-mal abgeschaltet, erwartet %d", step.id, disabled, step.want)
		}
	}
}
