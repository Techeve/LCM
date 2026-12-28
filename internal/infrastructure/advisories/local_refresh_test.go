package advisories

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSpiegelLaeufeNacheinander: Zwei Auslöser zugleich dürfen den Index nicht
// gleichzeitig holen und schreiben.
func TestSpiegelLaeufeNacheinander(t *testing.T) {
	dump := dumpServer(t, "Debian", map[string]string{"CVE-2026-1.json": opensslRecord})
	defer dump.Close()
	var active, peak atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := active.Add(1); n > peak.Load() {
			peak.Store(n)
		}
		time.Sleep(100 * time.Millisecond)
		defer active.Add(-1)
		dump.Config.Handler.ServeHTTP(w, r)
	}))
	defer slow.Close()

	local := NewLocalOSV(t.TempDir(), slow.URL)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := local.Refresh(context.Background(), debian12); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	if peak.Load() != 1 {
		t.Errorf("%d läufe gleichzeitig", peak.Load())
	}
}
