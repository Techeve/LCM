package services_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

var managerScope = repositories.ScopeManager(42)

// Jeder Anbinde-Weg verlangt die Freigabe, wenn kein Admin anbindet. DSM fehlt
// hier: Der Weg nimmt von einem Nicht-Admin keine Adresse auf diesem Rechner an,
// und nur dort läuft das nachgebaute Gerät.
func TestAnbindenSetztDieFreigabePflicht(t *testing.T) {
	paths := []struct {
		name   string
		attach func(env *testEnv, scope repositories.AccessScope) (*domain.Server, error)
	}{
		{"SSH", func(env *testEnv, scope repositories.AccessScope) (*domain.Server, error) {
			env.Dialer.Responses = stdScanResponses()
			return env.Servers.Join(joinRequest(env, scope, "web01", "web01.test"))
		}},
		{"Agent", func(env *testEnv, scope repositories.AccessScope) (*domain.Server, error) {
			server, _, err := env.Servers.CreateAgentServer(scope, "agent01", "tester", "lcm.example")
			return server, err
		}},
		{"RouterOS", func(env *testEnv, scope repositories.AccessScope) (*domain.Server, error) {
			res, err := env.Servers.CreateRouterOSServer(services.RouterOSRequest{
				Scope: scope, Name: "router", Host: "router.test", LoginUser: "admin",
				AuthMethod: services.AuthMethodKey, ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "tester",
			})
			if err != nil {
				return nil, err
			}
			return res.Server, nil
		}},
	}
	scopes := []struct {
		name    string
		scope   repositories.AccessScope
		pending bool
	}{
		{"Admin", repositories.ScopeAll(), false},
		{"Verwalter", managerScope, true},
	}
	for _, path := range paths {
		for _, who := range scopes {
			t.Run(path.name+" durch "+who.name, func(t *testing.T) {
				env := newTestEnv(t)
				server, err := path.attach(env, who.scope)
				if err != nil {
					t.Fatal(err)
				}
				stored, err := env.Servers.Get(repositories.ScopeAll(), server.ID)
				if err != nil {
					t.Fatal(err)
				}
				if stored.SystemUsersPending != who.pending {
					t.Errorf("SystemUsersPending = %v, erwartet %v", stored.SystemUsersPending, who.pending)
				}
				if !slices.ContainsFunc(stored.Groups, func(g domain.ServerGroup) bool { return g.IsSystem }) {
					t.Error("der Server fehlt in der System-Gruppe, ihre Regeln gelten nicht")
				}
			})
		}
	}
}

// systemUsersSetup: ein Server vom Admin, einer vom Verwalter. "sysops" kommt
// nur über die System-Gruppe, "direkt" zusätzlich direkt und "team" zusätzlich
// über eine andere Gruppe auf den Server des Verwalters. Die System-Gruppe
// gibt allen dreien das Profil mit vollem Root.
type systemUsersSetup struct {
	env                  *testEnv
	adminID, managedID   uint
	sysops, direkt, team *domain.LinuxUser
	fullAdmin            uint
}

func newSystemUsersSetup(t *testing.T) systemUsersSetup {
	t.Helper()
	env := newTestEnv(t)
	s := systemUsersSetup{env: env, adminID: joinTestServer(t, env, "vom-admin")}
	env.Dialer.Fingerprint = "SHA256:zweite-maschine"
	managed, err := env.Servers.Join(joinRequest(env, managerScope, "vom-verwalter", "verwalter.test"))
	if err != nil {
		t.Fatal(err)
	}
	s.managedID = managed.ID

	profiles, err := env.Profiles.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.Slug == domain.ProfileSlugFullAdmin {
			s.fullAdmin = p.ID
		}
	}
	system := systemGroup(t, env)
	team, err := env.Groups.Create("Team", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(repositories.ScopeAll(), team.ID, s.managedID, "admin"); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]**domain.LinuxUser{"sysops": &s.sysops, "direkt": &s.direkt, "team": &s.team} {
		user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: name, Shell: "/bin/bash"}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if err := env.LinuxUsers.AssignToGroup(repositories.ScopeAll(), user.ID, system, &s.fullAdmin, "admin"); err != nil {
			t.Fatal(err)
		}
		*target = user
	}
	if err := env.LinuxUsers.AssignToGroup(repositories.ScopeAll(), s.team.ID, team.ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := env.Prov.AssignLinuxUserToServer(repositories.ScopeAll(), s.server(t, s.managedID), s.direkt.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	env.Prov.WaitReconcilesForTest()
	return s
}

func systemGroup(t *testing.T, env *testEnv) uint {
	t.Helper()
	groups, err := env.Groups.List(repositories.ScopeAll())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g.IsSystem {
			return g.ID
		}
	}
	t.Fatal("System-Gruppe fehlt")
	return 0
}

func (s systemUsersSetup) server(t *testing.T, id uint) *domain.Server {
	t.Helper()
	server, err := s.env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func usernames(users []domain.LinuxUser) []string {
	names := []string{}
	for _, u := range users {
		names = append(names, u.Username)
	}
	slices.Sort(names)
	return names
}

func TestSystemGruppeZaehltErstNachDerFreigabe(t *testing.T) {
	s := newSystemUsersSetup(t)
	linux := repositories.NewLinuxUserRepository(s.env.DB())

	for name, query := range map[string]func(uint) ([]domain.LinuxUser, error){
		"AssignedForServer": linux.AssignedForServer, "ForServer": linux.ForServer,
	} {
		for id, want := range map[uint][]string{s.adminID: {"direkt", "sysops", "team"}, s.managedID: {"direkt", "team"}} {
			users, err := query(id)
			if err != nil {
				t.Fatal(err)
			}
			if got := usernames(users); !slices.Equal(got, want) {
				t.Errorf("%s(%d) = %v, erwartet %v", name, id, got, want)
			}
		}
	}
	servers, err := linux.ServersForUser(s.sysops.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].ID != s.adminID {
		t.Errorf("sysops hat %d Server, erwartet nur den vom Admin", len(servers))
	}
	if via, err := linux.AssignedViaGroup(s.sysops.ID, s.managedID); err != nil || via {
		t.Errorf("AssignedViaGroup = %v, %v", via, err)
	}

	// Auch das Profil der System-Gruppe wirkt vorher nicht.
	effective, err := linux.EffectiveProfilesForServer(s.managedID)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []*domain.LinuxUser{s.sysops, s.direkt, s.team} {
		if effective[u.ID] == s.fullAdmin {
			t.Errorf("%s hat vor der Freigabe das Profil der System-Gruppe", u.Username)
		}
	}

	out, err := s.env.Prov.SyncUsers(s.server(t, s.managedID), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "sysops") || !strings.Contains(out, "provisioniert: team") {
		t.Errorf("Abgleich vor der Freigabe: %s", out)
	}
}

func TestFreigabeNurDurchAdmin(t *testing.T) {
	s := newSystemUsersSetup(t)

	pending, names, err := s.env.Prov.WaitingSystemUsers(s.server(t, s.managedID))
	if err != nil || !pending || !slices.Equal(names, []string{"sysops"}) {
		t.Fatalf("wartend: %v %v %v", pending, names, err)
	}
	err = s.env.Prov.ApproveSystemUsers(managerScope, s.server(t, s.managedID), "verwalter")
	if !errors.Is(err, services.ErrSystemUsersAdminOnly) {
		t.Fatalf("Verwalter: %v", err)
	}
	if !s.server(t, s.managedID).SystemUsersPending {
		t.Fatal("die abgelehnte Freigabe wirkt")
	}

	s.env.Dialer.Commands = nil
	if err := s.env.Prov.ApproveSystemUsers(repositories.ScopeAll(), s.server(t, s.managedID), "admin"); err != nil {
		t.Fatal(err)
	}
	s.env.Prov.WaitReconcilesForTest()
	if !strings.Contains(strings.Join(s.env.Dialer.Commands, "\n"), "sysops") {
		t.Error("nach der Freigabe läuft kein Abgleich, der sysops anlegt")
	}
	effective, err := repositories.NewLinuxUserRepository(s.env.DB()).EffectiveProfilesForServer(s.managedID)
	if err != nil || effective[s.sysops.ID] != s.fullAdmin {
		t.Errorf("Profil nach der Freigabe: %v %v", effective, err)
	}
}

func TestNeuverbindenBehaeltDieFreigabePflicht(t *testing.T) {
	s := newSystemUsersSetup(t)
	group, err := s.env.Groups.Create("Verwaltet", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.env.Groups.AssignServer(repositories.ScopeAll(), group.ID, s.managedID, "admin"); err != nil {
		t.Fatal(err)
	}
	manager := &domain.User{Username: "verwalter", PasswordHash: "-", Active: true}
	if err := s.env.DB().Create(manager).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.env.Groups.AssignManager(repositories.ScopeAll(), group.ID, manager.ID, "admin"); err != nil {
		t.Fatal(err)
	}

	// Neu verbinden geht nur, wenn der Server nicht mehr antwortet.
	if err := repositories.NewServerRepository(s.env.DB()).UpdateFields(s.managedID, map[string]any{"reachable": false}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.env.Servers.Reconnect(repositories.ScopeManager(manager.ID), services.ReconnectRequest{
		ID: s.managedID, LoginUser: "root", LoginPassword: "geheim", Actor: "verwalter",
		ConfirmedFingerprint: s.env.Dialer.Fingerprint,
	}); err != nil {
		t.Fatal(err)
	}
	if !s.server(t, s.managedID).SystemUsersPending {
		t.Error("das Neuverbinden hebt das Kennzeichen auf")
	}
}

// Ein vor der Änderung gelesener Datensatz darf beim Speichern weder die
// Freigabe erteilen noch zurücknehmen.
func TestSpeichernDrehtDieFreigabeNichtZurueck(t *testing.T) {
	env := newTestEnv(t)
	repo := repositories.NewServerRepository(env.DB())
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	stale := *server
	for _, pending := range []bool{true, false} {
		if err := repo.UpdateFields(server.ID, map[string]any{"system_users_pending": pending}); err != nil {
			t.Fatal(err)
		}
		stale.SystemUsersPending = !pending
		if err := repo.Update(&stale); err != nil {
			t.Fatal(err)
		}
		stored, err := repo.FindByID(repositories.ScopeAll(), server.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.SystemUsersPending != pending {
			t.Errorf("gespeichert: %v, erwartet %v", stored.SystemUsersPending, pending)
		}
	}
}
