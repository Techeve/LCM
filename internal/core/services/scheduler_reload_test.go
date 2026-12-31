package services_test

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"

	"gorm.io/gorm"
)

// naechsteLaeufe liefert den nächsten Lauf je System-Schedule der Übersicht.
func naechsteLaeufe(t *testing.T, env *testEnv) map[string]string {
	t.Helper()
	overview, err := env.Scheduler.Overview()
	if err != nil {
		t.Fatalf("übersicht: %v", err)
	}
	out := map[string]string{}
	for _, ov := range overview {
		if ov.Kind != services.KindSchedule {
			out[ov.Kind] = ov.NextRun
		}
	}
	return out
}

// abseitsEinesLaufs wartet, falls gerade ein Takt fällig wird: Läge ein Lauf
// in den nächsten Sekunden, verschöbe er den nächsten Termin während des Tests
// zu Recht - das wäre kein Fehler des Reloads.
func abseitsEinesLaufs(t *testing.T, laeufe map[string]string) {
	t.Helper()
	for _, next := range laeufe {
		at, err := time.Parse(time.RFC3339, next)
		if err == nil && time.Until(at) < 5*time.Second {
			time.Sleep(time.Until(at) + time.Second)
			return
		}
	}
}

// TestReloadVerschiebtSystemTakteNicht: Jedes Speichern einer Regel lädt den
// Scheduler neu. Bisher begann die Update-Prüfung („@every 3h") damit jedes Mal
// von vorn; die Übersicht zeigte „in drei Stunden" und hatte recht. Jetzt
// hängen die Takte an der Uhr: Nach beliebig vielen Reloads bleibt der nächste
// Lauf derselbe.
func TestReloadVerschiebtSystemTakteNicht(t *testing.T) {
	env := newTestEnv(t)
	env.Scheduler.WithUpdateCheck(func() {})
	if err := env.Scheduler.Start(); err != nil {
		t.Fatalf("scheduler starten: %v", err)
	}
	t.Cleanup(env.Scheduler.Stop)

	abseitsEinesLaufs(t, naechsteLaeufe(t, env))
	vorher := naechsteLaeufe(t, env)
	// Über eine Sekundengrenze hinweg: @every rechnet sekundengenau ab der Anlage.
	time.Sleep(1100 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if err := env.Scheduler.Reload(); err != nil {
			t.Fatalf("reload: %v", err)
		}
	}
	nachher := naechsteLaeufe(t, env)

	for _, kind := range []string{services.KindUpdate, services.KindCVEDB} {
		if vorher[kind] == "" {
			t.Fatalf("%s fehlt in der Übersicht", kind)
		}
		if nachher[kind] != vorher[kind] {
			t.Errorf("%s: nächster Lauf vor den Reloads %s, danach %s", kind, vorher[kind], nachher[kind])
		}
	}
}

// TestUebersichtZeigtDenEchtenNaechstenLauf: Ein Backup mit krummem Intervall
// (36 h) bleibt bei „@every". Die Übersicht rechnete seinen nächsten Lauf aus
// dem Ausdruck - also „jetzt plus 36 Stunden", bei jedem Aufruf neu. Der echte
// Termin steht im Cron-Eintrag und rückt zwischen zwei Aufrufen nicht weiter.
func TestUebersichtZeigtDenEchtenNaechstenLauf(t *testing.T) {
	env := newTestEnv(t)
	settings, err := env.Settings.Get()
	if err != nil {
		t.Fatalf("einstellungen: %v", err)
	}
	settings.BackupEnabled = true
	settings.BackupIntervalHours = 36
	if err := env.DB().Save(settings).Error; err != nil {
		t.Fatalf("einstellungen speichern: %v", err)
	}
	if err := env.Scheduler.Start(); err != nil {
		t.Fatalf("scheduler starten: %v", err)
	}
	t.Cleanup(env.Scheduler.Stop)

	erster := naechsteLaeufe(t, env)[services.KindBackup]
	time.Sleep(1100 * time.Millisecond)
	zweiter := naechsteLaeufe(t, env)[services.KindBackup]
	if erster == "" || zweiter != erster {
		t.Errorf("nächstes Backup erst %q, eine Sekunde später %q - erwartet derselbe Termin", erster, zweiter)
	}
}

// brokenReads lässt auf Zuruf das Lesen einer Tabelle scheitern.
func brokenReads(t *testing.T, env *testEnv, table string) *atomic.Bool {
	t.Helper()
	broken := &atomic.Bool{}
	err := env.DB().Callback().Query().Before("gorm:query").Register("test:broken", func(db *gorm.DB) {
		if broken.Load() && db.Statement.Table == table {
			_ = db.AddError(errors.New("eingespeister lesefehler"))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return broken
}

// scheduledGroup legt eine Gruppe mit einem Zeitplan an und startet den
// Zeitplaner.
func scheduledGroup(t *testing.T, env *testEnv) *domain.Schedule {
	t.Helper()
	group, err := env.Groups.Create("Web", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "nachts", "0 3 * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Scheduler.Start(); err != nil {
		t.Fatalf("scheduler starten: %v", err)
	}
	t.Cleanup(env.Scheduler.Stop)
	return sched
}

// TestReloadKeepsSchedulesOnReadError: Lässt sich beim Neuladen etwas nicht
// lesen, bleiben alle bisherigen Einträge aktiv.
func TestReloadKeepsSchedulesOnReadError(t *testing.T) {
	for _, table := range []string{"schedules", "global_settings", "agent_update_policies"} {
		t.Run(table, func(t *testing.T) {
			env := newTestEnv(t)
			env.Scheduler.WithAgentUpdates(repositories.NewAgentUpdateRepository(env.DB()).Enabled, func(uint) {})
			scheduledGroup(t, env)
			before := env.Scheduler.EntryCountForTest()

			brokenReads(t, env, table).Store(true)

			if err := env.Scheduler.Reload(); err == nil {
				t.Fatal("der lesefehler muss gemeldet werden")
			}
			if got := env.Scheduler.EntryCountForTest(); got != before {
				t.Errorf("%d einträge nach dem fehler, vorher %d", got, before)
			}
		})
	}
}

// TestReloadRetriesAfterReadError: Ohne neuen Versuch liefe ein inzwischen
// gelöschter Zeitplan weiter. Nach Stop wird nichts mehr versucht.
func TestReloadRetriesAfterReadError(t *testing.T) {
	cases := map[string]struct {
		stop    bool
		removed int // um so viele Einträge wird es weniger
	}{
		"holt das neuladen nach": {removed: 1},
		"nicht mehr nach stop":   {stop: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			interval := services.ScheduleReloadRetry
			services.ScheduleReloadRetry = 20 * time.Millisecond
			t.Cleanup(func() { services.ScheduleReloadRetry = interval })
			env := newTestEnv(t)
			sched := scheduledGroup(t, env)
			before := env.Scheduler.EntryCountForTest()
			broken := brokenReads(t, env, "global_settings")
			broken.Store(true)

			if err := env.Groups.RemoveSchedule(repositories.ScopeAll(), sched.ID, "admin"); err != nil {
				t.Fatal(err)
			}
			if tc.stop {
				env.Scheduler.Stop()
			}
			broken.Store(false)

			if tc.stop {
				time.Sleep(10 * services.ScheduleReloadRetry)
			} else {
				waitFor(t, func() bool { return env.Scheduler.EntryCountForTest() != before })
			}
			if got := env.Scheduler.EntryCountForTest(); got != before-tc.removed {
				t.Errorf("%d einträge, erwartet %d", got, before-tc.removed)
			}
		})
	}
}
