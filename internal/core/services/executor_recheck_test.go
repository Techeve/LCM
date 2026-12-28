package services_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// skriptZeitplan richtet eine Gruppe mit einem Server und einer Skript-Regel
// an einem Zeitplan ein.
func skriptZeitplan(t *testing.T, env *testEnv) (serverID uint, group *domain.ServerGroup, sched *domain.Schedule, rule *domain.Rule) {
	t.Helper()
	serverID = joinTestServer(t, env, "web01")
	scope := repositories.ScopeAll()
	group, err := env.Groups.Create("Web", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(scope, group.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
	if sched, err = env.Groups.DefineSchedule(scope, group.ID, "Nacht", "0 3 * * *", 0, "admin"); err != nil {
		t.Fatal(err)
	}
	rule, err = env.Groups.DefineRule(scope, group.ID, "Skript", domain.RuleTypeScript, "echo alte-fassung", &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return serverID, group, sched, rule
}

// wartendenLaufStarten belegt den Server, löst die Regel wie der Zeitplan aus,
// ändert während der Wartezeit den Stand und gibt den Server dann frei.
func wartendenLaufStarten(t *testing.T, env *testEnv, serverID uint, rule *domain.Rule, change func()) {
	t.Helper()
	busy := laufendenJobStarten(t, env, serverID)
	env.Dialer.Commands = nil
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.Executor.RunRule(rule, services.ActorScheduler)
	}()
	warteAufStatus(t, env, serverID, 1)
	change()
	env.Jobs.Complete(busy, "fertig", ptrIntTest(0), nil)
	awaitRun(t, done)
}

// awaitRun wartet mit Frist auf den Lauf: Bleibt er in der Schlange hängen,
// scheitert der Test, statt stehen zu bleiben.
func awaitRun(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("der wartende lauf kehrt nicht zurück")
	}
}

func ranCommand(env *testEnv, needle string) bool {
	return slices.ContainsFunc(env.Dialer.Commands, func(cmd string) bool { return strings.Contains(cmd, needle) })
}

// TestWartenderLaufPrueftDenHeutigenStand: Was während der Wartezeit
// abgeschaltet, herausgenommen oder in Wartung gesetzt wurde, läuft nicht.
func TestWartenderLaufPrueftDenHeutigenStand(t *testing.T) {
	type setup struct {
		env                 *testEnv
		server, group, rule uint
		schedule            uint
	}
	update := func(t *testing.T, s setup, model any, id uint, column string, value any) {
		t.Helper()
		if err := s.env.DB().Model(model).Where("id = ?", id).Update(column, value).Error; err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(t *testing.T, s setup){
		"regel abgeschaltet":    func(t *testing.T, s setup) { update(t, s, &domain.Rule{}, s.rule, "enabled", false) },
		"zeitplan abgeschaltet": func(t *testing.T, s setup) { update(t, s, &domain.Schedule{}, s.schedule, "enabled", false) },
		"server in wartung":     func(t *testing.T, s setup) { update(t, s, &domain.Server{}, s.server, "maintenance", true) },
		"server aus der gruppe": func(t *testing.T, s setup) {
			if err := s.env.Groups.RemoveServer(repositories.ScopeAll(), s.group, s.server, "admin"); err != nil {
				t.Fatal(err)
			}
		},
		"regel gelöscht": func(t *testing.T, s setup) {
			if err := s.env.DB().Delete(&domain.Rule{}, s.rule).Error; err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			serverID, group, sched, rule := skriptZeitplan(t, env)
			s := setup{env: env, server: serverID, group: group.ID, rule: rule.ID, schedule: sched.ID}
			wartendenLaufStarten(t, env, serverID, rule, func() { change(t, s) })
			if ranCommand(env, "alte-fassung") {
				t.Error("der wartende lauf wurde trotzdem ausgeführt")
			}
		})
	}
}

// TestWartenderLaufNimmtDieNeueFassung: Ein korrigiertes Skript gilt auch für
// die schon wartenden Server.
func TestWartenderLaufNimmtDieNeueFassung(t *testing.T) {
	env := newTestEnv(t)
	serverID, _, _, rule := skriptZeitplan(t, env)
	wartendenLaufStarten(t, env, serverID, rule, func() {
		if err := env.DB().Model(&domain.Rule{}).Where("id = ?", rule.ID).Update("command", "echo neue-fassung").Error; err != nil {
			t.Fatal(err)
		}
	})
	if ranCommand(env, "alte-fassung") || !ranCommand(env, "neue-fassung") {
		t.Errorf("erwartet die neue fassung: %v", env.Dialer.Commands)
	}
}

// TestAbbauRaeumtDieWarteschlange: Ein entfernter Server hat keine wartenden
// Läufe mehr, und der wartende Aufrufer kehrt zurück.
func TestAbbauRaeumtDieWarteschlange(t *testing.T) {
	env := newTestEnv(t)
	serverID, _, _, rule := skriptZeitplan(t, env)
	busy := laufendenJobStarten(t, env, serverID)
	env.Dialer.Commands = nil
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.Executor.RunRule(rule, services.ActorScheduler)
	}()
	warteAufStatus(t, env, serverID, 1)

	if _, err := env.Servers.Decommission(repositories.ScopeAll(), serverID, "admin", services.DecommissionOptions{}); err != nil {
		t.Fatal(err)
	}
	awaitRun(t, done)
	if n := len(env.Jobs.QueuedForServer(serverID)); n != 0 {
		t.Errorf("noch %d wartende läufe", n)
	}
	env.Jobs.Complete(busy, "fertig", ptrIntTest(0), nil)
	if ranCommand(env, "alte-fassung") {
		t.Error("der lauf lief auf dem entfernten server")
	}
}

// TestErneutVersuchenNurMitGueltigerRegel: Abgeschaltet oder nicht mehr
// zuständig heißt: nicht wiederholbar.
func TestErneutVersuchenNurMitGueltigerRegel(t *testing.T) {
	env := newTestEnv(t)
	repo := retryEnv(t, env)
	serverID, group, _, rule := skriptZeitplan(t, env)
	env.Dialer.Responses["alte-fassung"] = sshx.FakeResponse{Output: "kaputt\n", ExitCode: 1}
	env.Executor.RunRule(rule, services.ActorScheduler)
	waitCapability(t, repo, serverID, domain.CapabilityRules, domain.CapabilityFailed)
	scope := repositories.ScopeAll()

	retry := func() error {
		_, err := env.Servers.RetryCapability(scope, serverID, domain.CapabilityRules, "admin")
		return err
	}
	if err := env.Groups.SetRuleEnabled(scope, rule.ID, false, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := retry(); !errors.Is(err, services.ErrNotRetryable) {
		t.Errorf("abgeschaltete regel: %v", err)
	}
	if err := env.Groups.SetRuleEnabled(scope, rule.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.RemoveServer(scope, group.ID, serverID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := retry(); !errors.Is(err, services.ErrNotRetryable) {
		t.Errorf("server nicht mehr in der gruppe: %v", err)
	}
}

// TestZentraleRegelPrueftDenHeutigenStand: Sie läuft erst, wenn alle Server
// durch sind - bis dahin kann sie abgeschaltet worden sein.
func TestZentraleRegelPrueftDenHeutigenStand(t *testing.T) {
	env := newTestEnv(t)
	_, group, sched, _ := skriptZeitplan(t, env)
	rule := &domain.Rule{GroupID: group.ID, ScheduleID: &sched.ID, Name: "Docker", Type: domain.RuleTypeDockerCheck}
	if err := env.DB().Create(rule).Error; err != nil {
		t.Fatal(err)
	}
	if err := env.DB().Model(rule).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	env.Executor.RunRule(rule, services.ActorScheduler)

	var jobs int64
	env.DB().Model(&domain.Job{}).Where("type = ?", domain.RuleTypeDockerCheck).Count(&jobs)
	if jobs != 0 {
		t.Errorf("abgeschaltete zentrale regel lief: %d jobs", jobs)
	}
}
