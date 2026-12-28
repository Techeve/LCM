package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"LCM/internal/infrastructure/tlsx"
	"LCM/internal/infrastructure/tlsx/tlsxtest"
)

// keyRecorder ist eine Gegenstelle, die sich merkt, ob der Schlüssel ankam.
func keyRecorder(got *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "" {
			got.Store(true)
		}
		_, _ = w.Write([]byte(`{}`))
	})
}

// certDir ist ein Datenverzeichnis mit dem Zertifikat des Dienstes.
func certDir(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	dir := t.TempDir()
	tlsxtest.ServerCert(t, dir, time.Now().Add(-time.Hour))
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, tlsx.CertFileName), filepath.Join(dir, tlsx.KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	return dir, pair
}

func tlsServer(t *testing.T, pair tls.Certificate, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func probeClient(t *testing.T, base, dataDir string) *lcmClient {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("lcm_geheim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &lcmClient{base: base, keyFile: keyFile, dataDir: dataDir}
}

// TestSchluesselNurAnDasEigeneZertifikat: Der Schlüssel eines Administrators
// geht nur an eine Gegenstelle, die das Zertifikat aus dem Datenverzeichnis
// vorzeigt - oder an eine ausdrücklich mit http:// genannte auf Loopback.
func TestSchluesselNurAnDasEigeneZertifikat(t *testing.T) {
	dir, pair := certDir(t)
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, tlsx.CertFileName), []byte("kein PEM"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		// start liefert die Gegenstelle und die Adresse, die die Sonde fragt.
		start    func(t *testing.T, got *atomic.Bool) string
		dataDir  string
		wantSent bool
	}{
		{"richtiges Zertifikat", func(t *testing.T, got *atomic.Bool) string {
			return tlsServer(t, pair, keyRecorder(got)).URL
		}, dir, true},
		{"Klartext auf dem TLS-Port", func(t *testing.T, got *atomic.Bool) string {
			srv := httptest.NewServer(keyRecorder(got))
			t.Cleanup(srv.Close)
			return strings.Replace(srv.URL, "http://", "https://", 1)
		}, dir, false},
		{"kein Zertifikat im Datenverzeichnis", func(t *testing.T, got *atomic.Bool) string {
			return tlsServer(t, pair, keyRecorder(got)).URL
		}, t.TempDir(), false},
		{"unlesbares Zertifikat", func(t *testing.T, got *atomic.Bool) string {
			return tlsServer(t, pair, keyRecorder(got)).URL
		}, broken, false},
		{"ausdrücklich http auf Loopback", func(t *testing.T, got *atomic.Bool) string {
			srv := httptest.NewServer(keyRecorder(got))
			t.Cleanup(srv.Close)
			return srv.URL
		}, dir, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got atomic.Bool
			c := probeClient(t, tc.start(t, &got), tc.dataDir)
			_, err := c.fetch(context.Background())
			if got.Load() != tc.wantSent || (err == nil) != tc.wantSent {
				t.Errorf("Schlüssel gesendet = %v, Fehler = %v, erwartet gesendet = %v", got.Load(), err, tc.wantSent)
			}
		})
	}
}

// TestKeinSchluesselAnFremdeRechnerOhnePinnung: Außerhalb von Loopback wird
// weder im Klartext noch ohne lesbares Zertifikat gesendet.
func TestKeinSchluesselAnFremdeRechnerOhnePinnung(t *testing.T) {
	dir, _ := certDir(t)
	cases := []struct{ name, base, dataDir string }{
		{"Klartext", "http://192.0.2.1:9310", dir},
		{"ohne Zertifikat", "https://192.0.2.1:9310", t.TempDir()},
		{"anderes Schema", "ftp://192.0.2.1", dir},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := probeClient(t, tc.base, tc.dataDir).fetch(ctx)
			if err == nil || !strings.Contains(err.Error(), "nicht gesendet") {
				t.Errorf("Fehler = %v, erwartet eine Ablehnung vor dem Senden", err)
			}
		})
	}
}

// TestSchluesselFolgtKeinerUmleitung: Eine Umleitung trüge den eigenen
// Kopf X-API-Key zu einem anderen Ziel.
func TestSchluesselFolgtKeinerUmleitung(t *testing.T) {
	dir, pair := certDir(t)
	var got atomic.Bool
	other := httptest.NewServer(keyRecorder(&got))
	defer other.Close()
	srv := tlsServer(t, pair, http.RedirectHandler(other.URL, http.StatusFound))

	if _, err := probeClient(t, srv.URL, dir).fetch(context.Background()); err == nil {
		t.Error("eine Umleitung gilt als Antwort")
	}
	if got.Load() {
		t.Error("der Schlüssel ging an das Umleitungsziel")
	}
}
