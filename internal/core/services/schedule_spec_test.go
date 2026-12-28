package services_test

import (
	"errors"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestZeitplanEingabeHatEineUntergrenze: Neue Ausdrücke, die öfter als einmal
// je Minute laufen oder nie treffen, werden abgelehnt.
func TestZeitplanEingabeHatEineUntergrenze(t *testing.T) {
	env := newTestEnv(t)
	group, err := env.Groups.Create("webserver", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		expr string
		want error
	}{
		{"@every 1s", services.ErrCronTooFrequent},
		{"@every 0s", services.ErrCronTooFrequent},
		{"@every -5m", services.ErrCronTooFrequent},
		{"@every 59s", services.ErrCronTooFrequent},
		{", * * * *", services.ErrInvalidCron},
		{"0 0 30 2 *", services.ErrInvalidCron},
		{"@every 1m", nil},
		{"* * * * *", nil},
	}
	for _, tc := range cases {
		_, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "s", tc.expr, 0, "admin")
		if !errors.Is(err, tc.want) {
			t.Errorf("%q: %v, erwartet %v", tc.expr, err, tc.want)
		}
		cve := tc.expr
		_, err = env.Settings.UpdateGlobal(services.GlobalSettingsInput{CVEScanCron: &cve}, "admin")
		if (err == nil) != (tc.want == nil) {
			t.Errorf("CVE-Scan %q: %v", tc.expr, err)
		}
	}
}

// gespeicherterZeitplan legt einen Zeitplan an der Prüfung vorbei an - so, wie
// ihn eine ältere Fassung gespeichert hat.
func gespeicherterZeitplan(t *testing.T, env *testEnv, expr string) domain.Schedule {
	t.Helper()
	group, err := env.Groups.Create("alt "+expr, "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sched := domain.Schedule{GroupID: group.ID, Name: "Altbestand", CronExpr: expr, Enabled: true}
	if err := env.DB().Create(&sched).Error; err != nil {
		t.Fatal(err)
	}
	return sched
}

func overviewOf(t *testing.T, env *testEnv, scheduleID uint) services.ScheduleOverview {
	t.Helper()
	overview, err := env.Scheduler.Overview()
	if err != nil {
		t.Fatal(err)
	}
	for _, ov := range overview {
		if ov.ScheduleID == scheduleID {
			return ov
		}
	}
	t.Fatalf("zeitplan %d fehlt in der Übersicht", scheduleID)
	return services.ScheduleOverview{}
}

// TestGespeicherterZeitplanBleibtBenutzbar: Ein früher erlaubter Ausdruck
// verhindert den Start nicht und verschwindet nicht still - er läuft höchstens
// jede Minute oder steht als fehlerhaft in der Übersicht. Umbenennen geht.
func TestGespeicherterZeitplanBleibtBenutzbar(t *testing.T) {
	env := newTestEnv(t)
	dauernd := gespeicherterZeitplan(t, env, "@every 1s")
	kaputt := gespeicherterZeitplan(t, env, ", * * * *")
	if err := env.Scheduler.Start(); err != nil {
		t.Fatalf("scheduler starten: %v", err)
	}
	t.Cleanup(env.Scheduler.Stop)

	ov := overviewOf(t, env, dauernd.ID)
	next, err := time.Parse(time.RFC3339, ov.NextRun)
	if err != nil || ov.Invalid || next.Second() != 0 {
		t.Errorf("„@every 1s“ läuft zur vollen Minute: %+v", ov)
	}
	if ov := overviewOf(t, env, kaputt.ID); !ov.Invalid || ov.NextRun != "" {
		t.Errorf("unlesbarer Ausdruck als fehlerhaft: %+v", ov)
	}
	zero := 0
	for _, sched := range []domain.Schedule{dauernd, kaputt} {
		if _, err := env.Groups.UpdateSchedule(repositories.ScopeAll(), sched.ID, "neu", sched.CronExpr, &zero, "admin"); err != nil {
			t.Errorf("umbenennen mit unverändertem %q: %v", sched.CronExpr, err)
		}
	}
}

// TestReloadVerschiebtEveryZeitplaeneNicht: Jedes Speichern lädt den
// Scheduler neu; ein „@every"-Zeitplan darf dabei nicht nach hinten rücken.
func TestReloadVerschiebtEveryZeitplaeneNicht(t *testing.T) {
	env := newTestEnv(t)
	sched := gespeicherterZeitplan(t, env, "@every 7h")
	if err := env.Scheduler.Start(); err != nil {
		t.Fatalf("scheduler starten: %v", err)
	}
	t.Cleanup(env.Scheduler.Stop)

	vorher := overviewOf(t, env, sched.ID).NextRun
	time.Sleep(1100 * time.Millisecond)
	if err := env.Scheduler.Reload(); err != nil {
		t.Fatal(err)
	}
	if nachher := overviewOf(t, env, sched.ID).NextRun; nachher != vorher || vorher == "" {
		t.Errorf("nächster Lauf vor dem Reload %q, danach %q", vorher, nachher)
	}
}
