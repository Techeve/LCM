package health

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Probe hängt am öffentlichen Endpunkt: Viele Aufrufe kurz hintereinander
// prüfen nur einmal, danach wieder frisch.
func TestProbeFasstAufrufeZusammen(t *testing.T) {
	var checks atomic.Int32
	m := NewMonitor(func() error { checks.Add(1); return nil })
	m.probeFresh = 50 * time.Millisecond

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { _ = m.Probe() })
	}
	wg.Wait()
	if got := checks.Load(); got != 1 {
		t.Fatalf("20 Aufrufe: %d Prüfungen, erwartet 1", got)
	}

	time.Sleep(60 * time.Millisecond)
	_ = m.Probe()
	if got := checks.Load(); got != 2 {
		t.Errorf("nach Ablauf: %d Prüfungen, erwartet 2", got)
	}
}
