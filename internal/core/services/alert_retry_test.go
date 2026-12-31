package services_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// retryHook ist ein Webhook, der die ersten failures Zustellungen ablehnt.
// Jede Anfrage wartet, solange der Test hold gesperrt hält.
type retryHook struct {
	calls    atomic.Int32
	failures int32
	hold     chan struct{}
	url      string
}

func newRetryHook(t *testing.T, failures int32) *retryHook {
	t.Helper()
	h := &retryHook{failures: failures, hold: make(chan struct{})}
	close(h.hold)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := h.calls.Add(1)
		<-h.hold
		if n <= h.failures {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

func (e *alertEnv) webhookChannel(t *testing.T, url string) *uint {
	t.Helper()
	channel, err := e.notification.Create(services.ChannelInput{
		Name: "Hook", Type: domain.ChannelTypeWebhook, Enabled: true,
		Config: `{"format":"generic"}`, Secret: url,
	}, "admin")
	if err != nil {
		t.Fatalf("kanal anlegen: %v", err)
	}
	return &channel.ID
}

// heartbeatEnv ist ein seit zwei Tagen stummer Server mit passender Alarm-Regel.
func heartbeatEnv(t *testing.T) (*alertEnv, services.AlertRuleInput) {
	t.Helper()
	env := newAlertEnv(t)
	stale := time.Now().Add(-48 * time.Hour)
	env.createServer(t, "old-01", func(s *domain.Server) { s.LastSeenAt = &stale })
	return env, services.AlertRuleInput{
		Name: "Heartbeat", Type: domain.AlertTypeHeartbeat, Enabled: true,
		HeartbeatHours: 24, CooldownMinutes: 360,
	}
}

func (e *alertEnv) evaluateAndWait(t *testing.T) {
	t.Helper()
	if _, err := e.alerts.Evaluate("test"); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	e.alerts.WaitForNotifications()
}

func (e *alertEnv) onlyEvent(t *testing.T) domain.AlertEvent {
	t.Helper()
	events, err := e.alerts.ListEvents(10)
	if err != nil || len(events) != 1 {
		t.Fatalf("erwartet genau 1 ereignis, bekam %d (%v)", len(events), err)
	}
	return events[0]
}

// Eine gescheiterte Zustellung wird mit demselben Ereignis nachgeholt, eine
// gelungene nicht wiederholt.
func TestFailedNotificationIsRetried(t *testing.T) {
	env, rule := heartbeatEnv(t)
	hook := newRetryHook(t, 2)
	rule.ChannelID = env.webhookChannel(t, hook.url)
	if _, err := env.alerts.Create(rule, "admin"); err != nil {
		t.Fatal(err)
	}

	env.evaluateAndWait(t)
	first := env.onlyEvent(t)
	if first.Notified || first.NotifyError == "" {
		t.Fatalf("zustellung sollte gescheitert sein: %+v", first)
	}
	env.evaluateAndWait(t)
	env.age(t, first, 2*time.Hour)
	env.evaluateAndWait(t)
	env.evaluateAndWait(t)

	last := env.onlyEvent(t)
	if last.ID != first.ID || !last.Notified || last.NotifyError != "" {
		t.Errorf("dasselbe ereignis sollte zugestellt sein: %+v", last)
	}
	if n := hook.calls.Load(); n != 3 {
		t.Errorf("zustellversuche: %d, erwartet 3", n)
	}
}

// Solange ein Versand läuft, stößt die Auswertung keinen zweiten an - weder
// beim ersten Versuch noch bei der Wiederholung.
func TestRunningNotificationIsNotSentTwice(t *testing.T) {
	for name, failures := range map[string]int32{"first attempt": 0, "retry": 1} {
		t.Run(name, func(t *testing.T) {
			env, rule := heartbeatEnv(t)
			hook := newRetryHook(t, failures)
			rule.ChannelID = env.webhookChannel(t, hook.url)
			if _, err := env.alerts.Create(rule, "admin"); err != nil {
				t.Fatal(err)
			}
			if failures > 0 {
				env.evaluateAndWait(t)
			}
			release := make(chan struct{})
			hook.hold = release
			for range 3 {
				if _, err := env.alerts.Evaluate("test"); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			env.alerts.WaitForNotifications()

			if n := hook.calls.Load(); n != failures+1 {
				t.Errorf("zustellversuche: %d, erwartet %d", n, failures+1)
			}
		})
	}
}

// Ein Alarm ohne Kanal bleibt für die Sperrfrist erledigt, auch wenn die Regel
// danach einen Kanal bekommt.
func TestAlertWithoutChannelIsNotRetried(t *testing.T) {
	env, rule := heartbeatEnv(t)
	created, err := env.alerts.Create(rule, "admin")
	if err != nil {
		t.Fatal(err)
	}
	env.evaluateAndWait(t)

	hook := newRetryHook(t, 0)
	rule.ChannelID = env.webhookChannel(t, hook.url)
	if _, err := env.alerts.Update(created.ID, rule, "admin"); err != nil {
		t.Fatal(err)
	}
	// Auch ein Neustart macht daraus keinen offenen Versand.
	env.alerts.ReleaseInterruptedNotifications()
	env.evaluateAndWait(t)

	env.onlyEvent(t)
	if n := hook.calls.Load(); n != 0 {
		t.Errorf("zustellversuche: %d, erwartet 0", n)
	}
}

// age lässt das Ereignis so alt aussehen, als läge die Auslösung by zurück.
func (e *alertEnv) age(t *testing.T, event domain.AlertEvent, by time.Duration) {
	t.Helper()
	err := e.db.Model(&domain.AlertEvent{}).Where("id = ?", event.ID).
		Update("created_at", time.Now().Add(-by)).Error
	if err != nil {
		t.Fatal(err)
	}
}

// Ein Kanal, der immer einen Fehler meldet, verarbeitet die Meldung vielleicht
// trotzdem: Nachgeholt wird deshalb nur wenige Male und mit wachsendem Abstand.
func TestNotificationRetriesAreLimited(t *testing.T) {
	env, rule := heartbeatEnv(t)
	hook := newRetryHook(t, 100)
	rule.ChannelID = env.webhookChannel(t, hook.url)
	if _, err := env.alerts.Create(rule, "admin"); err != nil {
		t.Fatal(err)
	}
	env.evaluateAndWait(t)
	event := env.onlyEvent(t)

	for _, step := range []struct {
		age  time.Duration // Zeit seit der Auslösung
		want int32         // Zustellungen insgesamt nach der Auswertung
	}{
		{0, 2},
		{30 * time.Minute, 2},
		{61 * time.Minute, 3},
		{2 * time.Hour, 3},
		{241 * time.Minute, 4},
		{5 * time.Hour, 4},
	} {
		env.age(t, event, step.age)
		env.evaluateAndWait(t)
		if n := hook.calls.Load(); n != step.want {
			t.Errorf("nach %s: %d zustellungen, erwartet %d", step.age, n, step.want)
		}
	}
	if last := env.onlyEvent(t); last.NotifyError == "" {
		t.Error("der fehler sollte in der historie bleiben")
	}
}

// Endet LCM während eines Versands, ist der Alarm nach dem Neustart wieder
// nachholbar, und die Historie behält einen Fehler. Der hängende Versand steht
// hier für den beendeten Prozess.
func TestInterruptedNotificationIsRetriedAfterRestart(t *testing.T) {
	for name, failures := range map[string]int32{"first attempt": 0, "retry": 1} {
		t.Run(name, func(t *testing.T) {
			env, rule := heartbeatEnv(t)
			hook := newRetryHook(t, failures)
			rule.ChannelID = env.webhookChannel(t, hook.url)
			if _, err := env.alerts.Create(rule, "admin"); err != nil {
				t.Fatal(err)
			}
			if failures > 0 {
				env.evaluateAndWait(t)
			}
			release := make(chan struct{})
			hook.hold = release
			if _, err := env.alerts.Evaluate("test"); err != nil {
				t.Fatal(err)
			}

			env.alerts.ReleaseInterruptedNotifications()
			event := env.onlyEvent(t)
			if event.Notified || event.NotifyError == "" {
				t.Errorf("nach dem neustart fehlt der fehler in der historie: %+v", event)
			}
			env.age(t, event, 2*time.Hour) // der abgebrochene Versuch zählt mit
			if _, err := env.alerts.Evaluate("test"); err != nil {
				t.Fatal(err)
			}
			close(release)
			env.alerts.WaitForNotifications()

			if n := hook.calls.Load(); n != failures+2 {
				t.Errorf("zustellversuche: %d, erwartet %d", n, failures+2)
			}
		})
	}
}
