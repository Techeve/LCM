package trivy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeFakeTrivy(t *testing.T, script string) string {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return fake
}

// Geleert wird nur der Scan-Cache: Die Schwachstellen-Datenbank neu zu laden
// kostete Netz und ließe die CVE-Prüfung bis dahin ausfallen.
func TestCleanScanCacheLeertNurDenScanCache(t *testing.T) {
	cache := t.TempDir()
	fake := writeFakeTrivy(t, `printf '%s ' "$@" > "$4/args"`)

	if err := New(fake, cache).CleanScanCache(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(cache, "args"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "clean --scan-cache --cache-dir " + cache + " "; string(got) != want {
		t.Errorf("Aufruf = %q, erwartet %q", got, want)
	}
}

func TestCleanScanCacheMeldetEinTrivyOhneClean(t *testing.T) {
	fake := writeFakeTrivy(t, `echo 'unknown command "clean"' >&2; exit 1`)

	err := New(fake, t.TempDir()).CleanScanCache(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("Meldung von Trivy fehlt: %v", err)
	}
}

// Ein laufender Scan schreibt in den Cache - das Leeren wartet auf ihn.
func TestCleanScanCacheWartetAufDenLaufendenScan(t *testing.T) {
	var calls atomic.Int32
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == PathCleanCache {
			calls.Add(1)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer sidecar.Close()
	scanner := NewRemote(sidecar.URL, "")
	release, err := scanner.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := scanner.CleanScanCache(ctx); !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 0 {
		t.Errorf("während eines Scans: %v, %d Aufrufe", err, calls.Load())
	}
	release()
	if err := scanner.CleanScanCache(context.Background()); err != nil || calls.Load() != 1 {
		t.Errorf("nach dem Scan: %v, %d Aufrufe", err, calls.Load())
	}
}
