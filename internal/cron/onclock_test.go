package cron

import (
	"testing"
	"time"
)

// TestFeldOhneEintragWirdAbgelehnt: Ein Feld nur aus Kommas träfe nie, und die
// Suche nach einem Termin liefe Minute für Minute fünf Jahre weit.
func TestFeldOhneEintragWirdAbgelehnt(t *testing.T) {
	for _, spec := range []string{", * * * *", "* ,, * * *", "0 0 , * *", "0 0 * , *", "0 0 * * ,", "TZ=UTC , * * * *"} {
		if _, err := Parse(spec); err == nil {
			t.Errorf("%q angenommen", spec)
		}
	}
	if _, err := Parse("1,,15 * * * *"); err != nil {
		t.Errorf("leere Einträge neben Werten bleiben erlaubt: %v", err)
	}
}

// TestOnClockHaengtAnDerUhr: Der Termin hängt nicht daran, wann gerechnet wird.
func TestOnClockHaengtAnDerUhr(t *testing.T) {
	sched := OnClock(15 * time.Minute)
	base := time.Date(2026, 11, 8, 10, 16, 0, 0, time.UTC)
	want := time.Date(2026, 11, 8, 10, 30, 0, 0, time.UTC)
	for _, from := range []time.Time{base, base.Add(9 * time.Minute), base.Add(13*time.Minute + 999*time.Millisecond)} {
		if got := sched.Next(from); !got.Equal(want) {
			t.Errorf("ab %s: %s, erwartet %s", from, got, want)
		}
	}
	if got := sched.Next(want); !got.Equal(want.Add(15 * time.Minute)) {
		t.Errorf("auf dem Termin: %s", got)
	}
}

// TestDelayNurBeiEvery liefert den Abstand nur für „@every".
func TestDelayNurBeiEvery(t *testing.T) {
	cases := []struct {
		spec  string
		delay time.Duration
		ok    bool
	}{
		{"@every 90s", 90 * time.Second, true},
		{"@every 0s", time.Second, true},
		{"CRON_TZ=UTC @every 2h", 2 * time.Hour, true},
		{"@hourly", 0, false},
		{"* * * * *", 0, false},
	}
	for _, tc := range cases {
		sched, err := Parse(tc.spec)
		if err != nil {
			t.Fatalf("%q: %v", tc.spec, err)
		}
		if delay, ok := Delay(sched); delay != tc.delay || ok != tc.ok {
			t.Errorf("%q: %s/%t, erwartet %s/%t", tc.spec, delay, ok, tc.delay, tc.ok)
		}
	}
}
