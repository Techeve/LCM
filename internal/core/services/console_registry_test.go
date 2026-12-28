package services

import (
	"errors"
	"testing"
)

// TestConsoleDoesNotBlockJobs: Eine offene Konsole belegt einen eigenen
// Platz - der ausführende Slot für LCMs Jobs bleibt frei. Mehr als
// terminalSlotsPerServer Konsolen werden sofort abgewiesen.
func TestConsoleDoesNotBlockJobs(t *testing.T) {
	l := NewConnLimiter()
	for range terminalSlotsPerServer {
		if _, err := l.AcquireTerminal(7); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.AcquireTerminal(7); !errors.Is(err, ErrTooManyConsoles) {
		t.Fatalf("weitere konsole angenommen: %v", err)
	}
	release, err := l.AcquireExec(7)
	if err != nil {
		t.Fatalf("job-slot durch konsolen blockiert: %v", err)
	}
	release()
}

// TestConsoleRegistryUnregistersOnce: Austragen ist idempotent - das Ende
// einer Sitzung kann von beiden Seiten kommen.
func TestConsoleRegistryUnregistersOnce(t *testing.T) {
	r := newConsoleRegistry()
	_, done := r.add(3, "tony")
	_, other := r.add(4, "anna")
	if got := r.list(); len(got) != 2 || got[0].Actor != "tony" {
		t.Fatalf("offen: %+v", got)
	}
	done()
	done()
	if got := r.list(); len(got) != 1 || got[0].ServerID != 4 {
		t.Fatalf("nach dem austragen: %+v", got)
	}
	other()
	if len(r.list()) != 0 {
		t.Fatal("register nicht leer")
	}
}

// TestKonsolenWerdenZurNachpruefungGerufen: Jede offene Konsole bekommt den
// Ruf, und ein zweiter vor der Antwort blockiert niemanden.
func TestKonsolenWerdenZurNachpruefungGerufen(t *testing.T) {
	r := newConsoleRegistry()
	first, doneFirst := r.add(3, "tony")
	second, doneSecond := r.add(4, "anna")
	defer doneSecond()
	r.recheckAll()
	r.recheckAll()
	for _, ch := range []<-chan struct{}{first, second} {
		if len(ch) != 1 {
			t.Errorf("erwartet genau einen anstehenden Ruf, bekam %d", len(ch))
		}
	}
	<-first
	doneFirst()
	r.recheckAll()
	if len(first) != 0 {
		t.Error("eine ausgetragene Konsole wird noch gerufen")
	}
}
