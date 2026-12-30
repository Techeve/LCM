package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"LCM/internal/infrastructure/trivy"
)

// Der Sidecar fuehrt Prozesse aus und laedt Images aus fremden Registries.
// Die Tests halten deshalb vor allem fest, was er NICHT tut: ohne Token
// antworten, beliebig grosse Koerper lesen, Argumente ungeprueft
// weiterreichen.

// fakeTrivy legt ein Skript an, das sich wie Trivy verhaelt: Es schreibt die
// uebergebenen Argumente nach args.txt und gibt die vorgegebene Antwort aus.
func fakeTrivy(t *testing.T, stdout string, exitCode int) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args.txt")
	bin = filepath.Join(dir, "trivy")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n" +
		"cat <<'ENDE'\n" + stdout + "\nENDE\n" +
		"exit " + itoa(exitCode) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	return string(rune('0' + i))
}

func testServer(t *testing.T, bin string) *httptest.Server {
	t.Helper()
	s := newServer(bin, t.TempDir(), "test-token")
	srv := httptest.NewServer(s.routes())
	t.Cleanup(srv.Close)
	return srv
}

func request(t *testing.T, srv *httptest.Server, method, path, token, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	buf := make([]byte, 64<<10)
	n, _ := resp.Body.Read(buf)
	return resp, string(buf[:n])
}

// TestCleanCacheLeertNurDenScanCache: Die Schwachstellen-Datenbank bleibt.
func TestCleanCacheLeertNurDenScanCache(t *testing.T) {
	bin, argsFile := fakeTrivy(t, "", 0)
	srv := testServer(t, bin)

	resp, body := request(t, srv, http.MethodPost, trivy.PathCleanCache, "test-token", "{}")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP %d: %s", resp.StatusCode, body)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := "clean\n--scan-cache\n--cache-dir\n"; !strings.HasPrefix(string(args), want) {
		t.Errorf("Aufruf = %q", args)
	}
}

// TestOhneTokenKeineAntwort ist die wichtigste Zusage: Der Dienst startet
// Prozesse. Ein offener Endpunkt dafuer ist kein Zustand, den man
// versehentlich erreichen darf.
func TestOhneTokenKeineAntwort(t *testing.T) {
	bin, _ := fakeTrivy(t, `{"Results":[]}`, 0)
	srv := testServer(t, bin)

	for _, fall := range []struct{ method, path string }{
		{http.MethodGet, trivy.PathInfo},
		{http.MethodPost, trivy.PathScanSBOM},
		{http.MethodPost, trivy.PathScanImage},
		{http.MethodPost, trivy.PathUpdateDB},
	} {
		resp, _ := request(t, srv, fall.method, fall.path, "", "{}")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s ohne Token: erwartete 401, bekam %d", fall.method, fall.path, resp.StatusCode)
		}
		resp, _ = request(t, srv, fall.method, fall.path, "falsch", "{}")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s mit falschem Token: erwartete 401, bekam %d", fall.method, fall.path, resp.StatusCode)
		}
	}
}

// TestHealthzOhneToken: Die Lebendpruefung laeuft bewusst ohne Token - sonst
// stuende es im Klartext in der Container-Zeile, sichtbar in jedem
// `docker inspect`. Sie verraet auch nichts ausser „ich lebe".
func TestHealthzOhneToken(t *testing.T) {
	bin, _ := fakeTrivy(t, "", 0)
	srv := testServer(t, bin)

	resp, body := request(t, srv, http.MethodGet, trivy.PathHealth, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz muss ohne Token antworten, bekam %d", resp.StatusCode)
	}
	if strings.Contains(body, "test-token") {
		t.Error("die Antwort darf nichts ueber den Zugang verraten")
	}
}

// TestSbomScanLaedtNichtNach: Trivy haelt seine Datenbank nur 24 Stunden fuer
// gueltig und will danach mitten im Scan nachladen. In der Testumgebung fiel
// die CVE-Bewertung dadurch taeglich aus. --skip-db-update ist die Zusage,
// dass ein Scan auswertet, was da ist - nachgeladen wird nur ueber /db/update.
func TestSbomScanLaedtNichtNach(t *testing.T) {
	bin, argsFile := fakeTrivy(t, `{"Results":[]}`, 0)
	srv := testServer(t, bin)

	resp, _ := request(t, srv, http.MethodPost, trivy.PathScanSBOM, "test-token", `{"bomFormat":"CycloneDX"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("erwartete 200, bekam %d", resp.StatusCode)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "--skip-db-update") {
		t.Errorf("der SBOM-Scan darf nicht nachladen duerfen:\n%s", args)
	}
	if !strings.Contains(string(args), "sbom") {
		t.Errorf("erwartete einen sbom-Aufruf:\n%s", args)
	}
}

// TestImageReferenzWirdGeprueft: Die Referenz landet als Argument in einem
// Prozessaufruf. Eine Shell gibt es dazwischen nicht - ein fuehrender
// Bindestrich wuerde aber als OPTION gelesen und koennte Trivys Verhalten
// umstellen.
func TestImageReferenzWirdGeprueft(t *testing.T) {
	bin, _ := fakeTrivy(t, `{"Results":[]}`, 0)
	srv := testServer(t, bin)

	for _, ref := range []string{"", "  ", "--cache-dir=/etc"} {
		body, _ := json.Marshal(trivy.ImageRequest{Ref: ref})
		resp, _ := request(t, srv, http.MethodPost, trivy.PathScanImage, "test-token", string(body))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("Referenz %q: erwartete 400, bekam %d", ref, resp.StatusCode)
		}
	}
	body, _ := json.Marshal(trivy.ImageRequest{Ref: "nginx:1.25"})
	resp, _ := request(t, srv, http.MethodPost, trivy.PathScanImage, "test-token", string(body))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("eine gueltige Referenz muss durchgehen, bekam %d", resp.StatusCode)
	}
}

// TestInfoOhneDatenbankSagtEsDeutlich: „Noch nie geladen" ist der
// gefaehrlichste Zustand - dann hat kein Scan echte Daten gesehen, und „keine
// Funde" saehe aus wie Entwarnung.
func TestInfoOhneDatenbankSagtEsDeutlich(t *testing.T) {
	bin, _ := fakeTrivy(t, `{"Version":"0.74.0"}`, 0)
	srv := testServer(t, bin)

	_, body := request(t, srv, http.MethodGet, trivy.PathInfo, "test-token", "")
	var resp trivy.InfoResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("Antwort nicht lesbar: %v (%s)", err, body)
	}
	if !resp.Available || resp.Version != "0.74.0" {
		t.Errorf("Version fehlt: %+v", resp)
	}
	if resp.UpdatedAt != nil {
		t.Errorf("ohne DB-Block darf kein Zeitpunkt entstehen: %v", *resp.UpdatedAt)
	}
	if !strings.Contains(resp.Error, "nie geladen") {
		t.Errorf("der Zustand muss benannt werden, bekam %q", resp.Error)
	}
}

// TestScanFehlerBehaeltDieUrsache: Trivy schreibt seine Diagnose auf stderr.
// Geht die verloren, steht beim Betreiber nur „exit status 1".
func TestScanFehlerBehaeltDieUrsache(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "trivy")
	script := "#!/bin/sh\necho 'FATAL unable to find CPE indices' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := testServer(t, bin)

	resp, body := request(t, srv, http.MethodPost, trivy.PathScanSBOM, "test-token", `{"bomFormat":"CycloneDX"}`)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("erwartete 502, bekam %d", resp.StatusCode)
	}
	if !strings.Contains(body, "CPE indices") {
		t.Errorf("die Ursache ging verloren: %s", body)
	}
}

// TestLoopbackAdresse: Die Lausch-Adresse ist keine Zieladresse. „:9330" und
// „0.0.0.0:9330" muessen fuer den eigenen Healthcheck auf den Loopback zeigen.
func TestLoopbackAdresse(t *testing.T) {
	cases := map[string]string{
		":9330":          "127.0.0.1:9330",
		"0.0.0.0:9330":   "127.0.0.1:9330",
		"[::]:9330":      "127.0.0.1:9330",
		"127.0.0.1:9999": "127.0.0.1:9999",
		"kaputt":         "127.0.0.1:9330",
	}
	for ein, expected := range cases {
		if got := loopbackAddr(ein); got != expected {
			t.Errorf("%q -> %q, erwartet %q", ein, got, expected)
		}
	}
}

// Der Image-Scan darf nicht selbst nachladen: Das schriebe in die aktive
// Datenbank, während der Abgleich sie austauscht.
func TestImageScanLaedtKeineDatenbankNach(t *testing.T) {
	bin, argsFile := fakeTrivy(t, `{"Results":[]}`, 0)
	srv := testServer(t, bin)

	resp, body := request(t, srv, http.MethodPost, trivy.PathScanImage, "test-token", `{"ref":"beispiel:1"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "--skip-db-update") {
		t.Errorf("der image-scan lädt nach:\n%s", args)
	}
}

// Scans warten nicht auf den Download: Er läuft an s.mu vorbei. Der Test hält
// s.mu selbst; griffe downloadDB danach, hinge er bis zum Test-Timeout (mit
// Stack von downloadDB im Abbruch). Eine eigene Frist prüft das nicht besser -
// Lock achtet auf keinen Context - und brach unter Last nur den Fake-Trivy ab.
func TestDatenbankDownloadBrauchtKeinenScanPlatz(t *testing.T) {
	bin, argsFile := fakeTrivy(t, "", 0)
	s := newServer(bin, t.TempDir(), "test-token")
	s.mu.Lock()
	defer s.mu.Unlock()
	cacheDir := t.TempDir()

	if _, err := s.downloadDB(t.Context(), cacheDir); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), cacheDir) {
		t.Errorf("download läuft nicht im eigenen verzeichnis:\n%s", args)
	}
}

// Eine Verbindung, die ihre Anfrage nicht zu Ende schickt, hält nicht ewig -
// ein laufender Scan wird davon aber nicht abgebrochen.
func TestHTTPServerHatLesefristen(t *testing.T) {
	srv := newHTTPServer(":0", http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
		t.Errorf("Fristen fehlen: %+v", srv)
	}
	if srv.WriteTimeout != 0 {
		t.Error("eine Schreibfrist bräche lange Scans ab")
	}

	cancelled := make(chan error, 1)
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = newHTTPServer("", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		time.Sleep(300 * time.Millisecond)
		cancelled <- r.Context().Err()
	}))
	ts.Config.ReadTimeout = 100 * time.Millisecond
	ts.Start()
	defer ts.Close()
	resp, err := http.Post(ts.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if err := <-cancelled; err != nil {
		t.Errorf("die Lesefrist hat den Lauf abgebrochen: %v", err)
	}
}
