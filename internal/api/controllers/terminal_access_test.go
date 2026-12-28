package controllers

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"LCM/internal/api/apierr"
	"LCM/internal/core/services"
)

// setAccessTiming stellt Takt und Kulanz der Nachprüfung für diesen Test ein.
func setAccessTiming(t *testing.T, interval, grace time.Duration) {
	t.Helper()
	beforeInterval, beforeGrace := services.TerminalRecheckInterval, services.TerminalRecheckGrace
	services.TerminalRecheckInterval, services.TerminalRecheckGrace = interval, grace
	t.Cleanup(func() {
		services.TerminalRecheckInterval, services.TerminalRecheckGrace = beforeInterval, beforeGrace
	})
}

var errStoerung = errors.New("datenbank nicht erreichbar")

// TestAufsichtNimmtEinenKurzenFehlerHin: Ein Schluckauf der Datenbank trennt
// keine Konsole.
func TestAufsichtNimmtEinenKurzenFehlerHin(t *testing.T) {
	setAccessTiming(t, time.Millisecond, time.Minute)
	done := make(chan struct{})
	var calls atomic.Int32
	reason := watchAccess(done, nil, func() (*apierr.Error, error) {
		switch n := calls.Add(1); {
		case n < 5:
			return nil, errStoerung
		case n == 10:
			close(done)
		}
		return nil, nil
	})
	if reason != nil {
		t.Errorf("Konsole getrennt: %s", reason.Code)
	}
}

// TestAufsichtEndetBeiDauerndemFehler: Ungeprüft bleibt eine Konsole nur für
// die Kulanz offen.
func TestAufsichtEndetBeiDauerndemFehler(t *testing.T) {
	setAccessTiming(t, time.Millisecond, 50*time.Millisecond)
	start := time.Now()
	reason := watchAccess(make(chan struct{}), nil, func() (*apierr.Error, error) { return nil, errStoerung })
	if reason != errTerminalCheckFailed {
		t.Fatalf("Grund: %v", reason)
	}
	if took := time.Since(start); took < 50*time.Millisecond || took > time.Second {
		t.Errorf("Ende nach %v, erwartet nach der Kulanz von 50ms", took)
	}
}

// recheckTerm ist eine ruhige Shell, die zur Nachprüfung gerufen werden kann.
type recheckTerm struct {
	*fakeTerm
	recheck chan struct{}
}

func (t recheckTerm) Recheck() <-chan struct{} { return t.recheck }

// TestAufsichtBeendetDieKonsole: Auf den Ruf hin endet die Sitzung mit Grund -
// auch wenn weder Browser noch Shell etwas tun.
func TestAufsichtBeendetDieKonsole(t *testing.T) {
	setAccessTiming(t, time.Hour, time.Minute)
	ws, term := newFakeWS(), recheckTerm{newFakeTerm(), make(chan struct{}, 1)}
	var revoked atomic.Bool
	finished := make(chan struct{})
	go func() {
		guardedPump(ws, term, func() (*apierr.Error, error) {
			if revoked.Load() {
				return errTerminalAccessRevoked, nil
			}
			return nil, nil
		})
		close(finished)
	}()
	ws.input <- []byte("ls\n")

	revoked.Store(true)
	term.recheck <- struct{}{}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("die Sitzung bleibt offen")
	}
	if !term.isClosed() {
		t.Error("Shell nicht geschlossen")
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if !ws.closeSent {
		t.Error("dem Browser wurde kein Close gemeldet")
	}
}
