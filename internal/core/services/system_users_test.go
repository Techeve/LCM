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

// managedBy macht den Server zum Teil einer Gruppe mit eigenem Verwalter.
func (s systemUsersSetup) managedBy(t *testing.T, serverID uint) repositories.AccessScope {
	t.Helper()
	group, err := s.env.Groups.Create("Verwaltet", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.env.Groups.AssignServer(repositories.ScopeAll(), group.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
	manager := &domain.User{Username: "verwalter", PasswordHash: "-", Active: true}
	if err := s.env.DB().Create(manager).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.env.Groups.AssignManager(repositories.ScopeAll(), group.ID, manager.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	return repositories.ScopeManager(manager.ID)
}

// reconnect verbindet den Server neu; das geht nur, wenn er nicht antwortet.
func (s systemUsersSetup) reconnect(t *testing.T, scope repositories.AccessScope, serverID uint) error {
	t.Helper()
	if err := repositories.NewServerRepository(s.env.DB()).UpdateFields(serverID, map[string]any{"reachable": false}); err != nil {
		t.Fatal(err)
	}
	_, err := s.env.Servers.Reconnect(scope, services.ReconnectRequest{
		ID: serverID, LoginUser: "root", LoginPassword: "geheim", Actor: "verwalter",
		ConfirmedFingerprint: s.env.Dialer.Fingerprint,
	})
	return err
}

func TestNeuverbindenBehaeltDieFreigabePflicht(t *testing.T) {
	s := newSystemUsersSetup(t)
	if err := s.reconnect(t, s.managedBy(t, s.managedID), s.managedID); err != nil {
		t.Fatal(err)
	}
	if !s.server(t, s.managedID).SystemUsersPending {
		t.Error("das Neuverbinden hebt das Kennzeichen auf")
	}
}

// Steckt hinter dem Eintrag eine andere Maschine, hat der Verwalter dort root
// wie bei einem neuen Server: Die erteilte Freigabe gilt nicht mehr.
func TestNeuverbindenMitAndererMaschineVerlangtDieFreigabe(t *testing.T) {
	const other = "SHA256:eine-andere-maschine"
	for _, tc := range []struct {
		name        string
		manager     bool
		fingerprint string
		pending     bool
	}{
		{"Verwalter, andere Maschine", true, other, true},
		{"Verwalter, dieselbe Maschine", true, "", false},
		{"Admin, andere Maschine", false, other, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSystemUsersSetup(t)
			scope := repositories.ScopeAll()
			if tc.manager {
				scope = s.managedBy(t, s.managedID)
			}
			if err := s.env.Prov.ApproveSystemUsers(repositories.ScopeAll(), s.server(t, s.managedID), "admin"); err != nil {
				t.Fatal(err)
			}
			s.env.Prov.WaitReconcilesForTest()
			if tc.fingerprint != "" {
				s.env.Dialer.Fingerprint = tc.fingerprint
			}
			if err := s.reconnect(t, scope, s.managedID); err != nil {
				t.Fatal(err)
			}
			if got := s.server(t, s.managedID).SystemUsersPending; got != tc.pending {
				t.Errorf("Freigabe nötig: %v, erwartet %v", got, tc.pending)
			}
		})
	}
}

// Kann LCM den neuen Zugang nicht speichern, bleibt alles beim Alten, auch die
// erteilte Freigabe.
func TestGescheitertesNeuverbindenLaesstDieFreigabe(t *testing.T) {
	s := newSystemUsersSetup(t)
	scope := s.managedBy(t, s.managedID)
	if err := s.env.Prov.ApproveSystemUsers(repositories.ScopeAll(), s.server(t, s.managedID), "admin"); err != nil {
		t.Fatal(err)
	}
	s.env.Prov.WaitReconcilesForTest()
	s.env.Dialer.Fingerprint = "SHA256:eine-andere-maschine"
	s.failStoringAccess(t)
	if err := s.reconnect(t, scope, s.managedID); err == nil {
		t.Fatal("das Neuverbinden gelingt ohne gespeicherten Zugang")
	}
	if s.server(t, s.managedID).SystemUsersPending {
		t.Error("die Freigabe ist weg, obwohl der alte Zugang weiter gilt")
	}
}

// Eine Freigabe, die während des Neuverbindens erteilt wird, galt der alten
// Maschine. Scheitert das Speichern, bleibt sie ihr erhalten.
func TestFreigabeWaehrendDesNeuverbindens(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fails   bool
		pending bool
	}{
		{name: "gespeichert", pending: true},
		{name: "speichern scheitert", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSystemUsersSetup(t)
			scope := s.managedBy(t, s.managedID)
			before := s.server(t, s.managedID)
			if !before.SystemUsersPending {
				t.Fatal("der server wartet nicht auf die Freigabe")
			}
			if tc.fails {
				s.failStoringAccess(t)
			}
			s.env.Dialer.Fingerprint = "SHA256:eine-andere-maschine"
			s.env.Dialer.OnProbe = func() {
				s.env.Dialer.OnProbe = nil
				if err := s.env.Prov.ApproveSystemUsers(repositories.ScopeAll(), s.server(t, s.managedID), "admin"); err != nil {
					t.Error(err)
				}
				s.env.Prov.WaitReconcilesForTest()
			}

			err := s.reconnect(t, scope, s.managedID)

			if (err != nil) != tc.fails {
				t.Fatal(err)
			}
			if got := s.server(t, s.managedID).SystemUsersPending; got != tc.pending {
				t.Errorf("Freigabe nötig: %v, erwartet %v", got, tc.pending)
			}
		})
	}
}

// failStoringAccess lässt das Speichern eines neuen Zugangs scheitern.
func (s systemUsersSetup) failStoringAccess(t *testing.T) {
	t.Helper()
	if err := s.env.DB().Exec(`CREATE TRIGGER kein_neuer_zugang BEFORE UPDATE OF private_key_enc ON servers BEGIN SELECT RAISE(ABORT, 'platte voll'); END`).Error; err != nil {
		t.Fatal(err)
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

// Ein neues Agent-Token kann eine andere Maschine anbinden. Wer kein Admin ist,
// bekommt es nur, wenn dort keine Konten der System-Gruppe liegen, die LCM
// danach nicht mehr sperren könnte.
func TestAgentTokenDurchVerwalter(t *testing.T) {
	for _, tc := range []struct {
		name      string
		admin     bool
		connected bool
		pending   bool
		members   bool
		proxmox   bool
		want      error
	}{
		{name: "verbunden, mit System-Benutzern", connected: true, members: true, want: services.ErrAgentTokenAdminOnly},
		{name: "Proxmox bekommt keine Konten", connected: true, members: true, proxmox: true},
		{name: "verbunden, System-Gruppe leer", connected: true},
		{name: "nie verbunden", members: true},
		{name: "wartet schon", connected: true, pending: true, members: true},
		{name: "Admin", admin: true, connected: true, members: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			hub := &fakeHub{}
			env.Servers.WithAgentHub(hub)
			server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "admin", "lcm.example")
			if err != nil {
				t.Fatal(err)
			}
			if tc.connected {
				markConnected(t, env, server.ID)
			}
			if tc.pending {
				if err := repositories.NewServerRepository(env.DB()).UpdateFields(server.ID, map[string]any{"system_users_pending": true}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.members {
				addSystemGroupUser(t, env, "sysops")
			}
			if tc.proxmox {
				update(t, env, server.ID, map[string]any{"proxmox_type": "pve"})
			}
			scope := repositories.ScopeAll()
			if !tc.admin {
				scope = managerOf(t, env, server.ID)
			}

			_, err = env.Servers.RegenerateAgentToken(scope, server.ID, "tester", "lcm.example")

			if !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
			stored, err := env.Servers.Get(repositories.ScopeAll(), server.ID)
			if err != nil {
				t.Fatal(err)
			}
			refused := tc.want != nil
			if unchanged := stored.AgentTokenHash == server.AgentTokenHash; unchanged != refused {
				t.Errorf("Token unverändert: %v, erwartet %v", unchanged, refused)
			}
			if kept := len(hub.disconnected) == 0; kept != refused {
				t.Errorf("Verbindung behalten: %v, erwartet %v", kept, refused)
			}
			if wantPending := !tc.admin && !refused; stored.SystemUsersPending != wantPending {
				t.Errorf("Freigabe nötig: %v, erwartet %v", stored.SystemUsersPending, wantPending)
			}
		})
	}
}

func addSystemGroupUser(t *testing.T, env *testEnv, name string) {
	t.Helper()
	user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: name, Shell: "/bin/bash"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	var system domain.ServerGroup
	if err := env.DB().Where("is_system = ?", true).First(&system).Error; err != nil {
		t.Fatal(err)
	}
	if err := repositories.NewLinuxUserRepository(env.DB()).AssignToGroup(user.ID, system.ID); err != nil {
		t.Fatal(err)
	}
}

// Die neu verlangte Freigabe hält nur das Verteilen an: Schon verteilte Konten
// werden weder zum Entfernen vorgemerkt noch beim Abgleich angefasst.
func TestErneutVerlangteFreigabeEntferntNichts(t *testing.T) {
	s := newSystemUsersSetup(t)
	if err := s.env.Prov.ApproveSystemUsers(repositories.ScopeAll(), s.server(t, s.managedID), "admin"); err != nil {
		t.Fatal(err)
	}
	s.env.Prov.WaitReconcilesForTest()
	distributed := s.env.Prov.EntitledUsernames(s.managedID)

	if err := repositories.NewServerRepository(s.env.DB()).UpdateFields(s.managedID, map[string]any{"system_users_pending": true}); err != nil {
		t.Fatal(err)
	}
	s.env.Dialer.Commands = nil
	if err := s.env.Prov.ReconcileServerNow(s.server(t, s.managedID), s.env.Prov.EntitledUsernames(s.managedID), "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(distributed, "sysops") {
		t.Fatalf("sysops war nicht verteilt: %v", distributed)
	}
	for _, cmd := range s.env.Dialer.Commands {
		if strings.Contains(cmd, "sysops") {
			t.Errorf("der Abgleich fasst sysops an: %s", cmd)
		}
	}
}
