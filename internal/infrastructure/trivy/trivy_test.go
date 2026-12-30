package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"LCM/internal/core/domain"
)

func TestBuildSBOMDeb(t *testing.T) {
	data, err := BuildSBOM(Target{
		OSID: "ubuntu", OSVersionID: "22.04", PackageManager: "apt",
		Packages: []domain.Package{
			{Name: "openssl", Version: "3.0.2-0ubuntu1.15"},
			{Name: "bash", Version: "5.1-6ubuntu1"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatalf("SBOM ist kein gültiges JSON: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Errorf("falscher SBOM-Header: %+v", bom)
	}
	// Erste Komponente ist das Betriebssystem.
	if bom.Components[0].Type != "operating-system" || bom.Components[0].Name != "ubuntu" {
		t.Errorf("OS-Komponente falsch: %+v", bom.Components[0])
	}
	// Ein deb-PURL mit distro-Qualifier ist vorhanden.
	wantPURL := "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04"
	found := false
	for _, c := range bom.Components {
		if c.PURL == wantPURL {
			found = true
		}
	}
	if !found {
		t.Errorf("erwarteter PURL %q nicht gefunden in %s", wantPURL, data)
	}
	// Der Abhängigkeitsgraph verknüpft OS → Pakete (2 Pakete).
	var osDep *cdxDependency
	for i := range bom.Dependencies {
		if bom.Dependencies[i].Ref == "lcm-os" {
			osDep = &bom.Dependencies[i]
		}
	}
	if osDep == nil || len(osDep.DependsOn) != 2 {
		t.Errorf("OS-Abhängigkeiten falsch: %+v", osDep)
	}
}

func TestPurlRPMAndVersionNormalization(t *testing.T) {
	// RHEL-Familie: rpm-Typ, Major-Version im distro-Qualifier.
	got := PurlFor(Target{OSID: "rocky", OSVersionID: "9.3", PackageManager: "dnf"}, "openssl", "3.0.7-24.el9")
	if !strings.HasPrefix(got, "pkg:rpm/rocky/openssl@") {
		t.Errorf("rpm-PURL erwartet, bekam %q", got)
	}
	if !strings.HasSuffix(got, "?distro=rocky-9") {
		t.Errorf("distro-Qualifier sollte Major-Version nutzen (rocky-9), bekam %q", got)
	}
	// Ubuntu behält major.minor.
	if v := osVersion("ubuntu", "22.04"); v != "22.04" {
		t.Errorf("ubuntu-Version sollte 22.04 bleiben, bekam %q", v)
	}
	// Debian → Major.
	if v := osVersion("debian", "12"); v != "12" {
		t.Errorf("debian 12 → 12, bekam %q", v)
	}
}

// TestPurlAlpine: Alpine bekam einen deb-purl und den Zweig "alpine-3" -
// Trivy und OSV führen Alpine aber als apk je Zweig (v3.22).
func TestPurlAlpine(t *testing.T) {
	target := Target{OSID: "alpine", OSVersionID: "3.22.1", PackageManager: "apk"}
	if got := PurlFor(target, "musl", "1.2.5-r10"); got != "pkg:apk/alpine/musl@1.2.5-r10?distro=alpine-3.22" {
		t.Errorf("alpine-purl falsch: %q", got)
	}
	if v := osVersion("alpine", "3.22.1"); v != "3.22" {
		t.Errorf("alpine 3.22.1 → 3.22, bekam %q", v)
	}
	if v := osVersion("alpine", "3.21"); v != "3.21" {
		t.Errorf("alpine 3.21 → 3.21, bekam %q", v)
	}
}

func TestParseReport(t *testing.T) {
	out := `{
	  "Results": [
	    {
	      "Vulnerabilities": [
	        {"VulnerabilityID":"CVE-2023-0286","PkgName":"openssl","InstalledVersion":"3.0.2","FixedVersion":"3.0.3","Severity":"CRITICAL","Title":"type confusion","PrimaryURL":"https://x"},
	        {"VulnerabilityID":"CVE-2023-1111","PkgName":"bash","InstalledVersion":"5.1","Severity":"low"},
	        {"VulnerabilityID":"","PkgName":"leer","Severity":"HIGH"}
	      ]
	    }
	  ]
	}`
	vulns, err := parseReport([]byte(out), "apt")
	if err != nil {
		t.Fatal(err)
	}
	// Der leere Eintrag (ohne ID) wird verworfen.
	if len(vulns) != 2 {
		t.Fatalf("erwartet 2 Funde, bekam %d", len(vulns))
	}
	if vulns[0].Severity != domain.SeverityCritical {
		t.Errorf("Severity sollte normalisiert 'critical' sein, war %q", vulns[0].Severity)
	}
	if vulns[1].Severity != domain.SeverityLow {
		t.Errorf("zweite Severity 'low', war %q", vulns[1].Severity)
	}
	if vulns[0].PkgManager != "apt" {
		t.Errorf("PkgManager sollte durchgereicht werden, war %q", vulns[0].PkgManager)
	}
}

func TestAvailableMissingBinary(t *testing.T) {
	if New("definitiv-nicht-vorhandenes-binary-xyz", "").Available() {
		t.Error("nicht vorhandenes Binary darf nicht als verfügbar gelten")
	}
}

// TestScanErrorUebersetztBekannteMuster: der Ampel-Text muss dem Betreiber
// sagen, was los ist - ein roher Trivy-Stacktrace tut das nicht (R2-005).
func TestScanErrorUebersetztBekannteMuster(t *testing.T) {
	raw := `2026-08-06T04:00:00Z	FATAL	Fatal error	run error: sbom scan error: scan error: scan failed: scan failed: failed to detect vulnerabilities: unable to scan OS packages: failed vulnerability detection of OS packages: failed detection: redhat vulnerability detection error: failed to get Red Hat advisories: unable to find CPE indices. See https://github.com/aquasecurity/trivy-db/issues/435 for details`
	// Der Fehler traegt den stderr-Text - beim lokalen Lauf wie beim
	// Sidecar. Genau darauf greift die Uebersetzung zu.
	err := scanError(fmt.Errorf("%w: %s", errExit1{}, raw))
	msg := err.Error()
	for _, want := range []string{"Red-Hat-Advisories", "trivy-db#435", "CentOS Stream", "kein Fehler an Server oder LCM"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Meldung enthält %q nicht: %s", want, msg)
		}
	}
	if strings.Contains(msg, "FATAL") || strings.Contains(msg, "sbom scan error") {
		t.Errorf("roher Stacktrace darf im bekannten Fall nicht durchschlagen: %s", msg)
	}

	// Unbekannte Fehler behalten den vollen stderr - er ist die einzige Spur.
	err = scanError(fmt.Errorf("%w: FATAL something completely new", errExit1{}))
	if !strings.Contains(err.Error(), "something completely new") {
		t.Errorf("unbekannter Fehler verlor den stderr: %s", err)
	}
}

// errExit1 ist ein minimaler Fehler-Stub für scanError-Tests.
type errExit1 struct{}

func (errExit1) Error() string { return "exit status 1" }

// TestScanLaedtNichtsNach: Trivy hält seine Datenbank nur 24 Stunden für
// gültig und will danach mitten im Scan nachladen. In der Sandbox gibt es
// dafür kein Netz - der Scan endete deshalb jeden Tag zwischen Ablauf der
// Datenbank und dem nächsten Datenbank-Lauf mit einem Fatal-Fehler statt mit
// einer Bewertung (in der Testumgebung beobachtet). Der Scan muss deshalb
// ausdrücklich ohne Nachladen laufen.
func TestScanLaedtNichtsNach(t *testing.T) {
	line := strings.Join(sbomScanArgs("/var/lib/lcm/trivy", "/tmp/sbom.json"), " ")
	if !strings.Contains(line, "--skip-db-update") {
		t.Fatalf("Scan ohne --skip-db-update: %s", line)
	}
	if !strings.HasSuffix(line, "/tmp/sbom.json") {
		t.Errorf("SBOM steht nicht am Ende der Aufrufzeile: %s", line)
	}
	if !strings.Contains(line, "--cache-dir /var/lib/lcm/trivy") {
		t.Errorf("Cache-Verzeichnis fehlt: %s", line)
	}
}

// blockingRunner hält jeden schweren Lauf an, bis der Test ihn freigibt, und
// zählt dabei mit, wie viele gleichzeitig unterwegs waren.
type blockingRunner struct {
	entered chan struct{} // ein Eintrag je begonnenem Lauf
	release chan struct{} // schließen gibt alle Läufe frei

	mu   sync.Mutex
	cur  int
	peak int
}

func (r *blockingRunner) enter() {
	r.mu.Lock()
	r.cur++
	if r.cur > r.peak {
		r.peak = r.cur
	}
	r.mu.Unlock()
	r.entered <- struct{}{}
	<-r.release
	r.mu.Lock()
	r.cur--
	r.mu.Unlock()
}

func (r *blockingRunner) available() bool { return true }

func (r *blockingRunner) scanSBOM(context.Context, []byte) ([]byte, error) {
	r.enter()
	return []byte(`{"Results":[]}`), nil
}

func (r *blockingRunner) scanImage(context.Context, string) ([]byte, error) {
	r.enter()
	return []byte(`{"Results":[]}`), nil
}

func (r *blockingRunner) cleanScanCache(context.Context) error { return nil }

func (r *blockingRunner) updateDB(context.Context) (DBUpdate, error) {
	r.enter()
	return DBUpdate{}, nil
}

func (r *blockingRunner) info(context.Context) domain.CVEDBStatus {
	now := time.Now()
	return domain.CVEDBStatus{Available: true, UpdatedAt: &now}
}

// TestSchwereLaeufeLaufenNichtGleichzeitig: Trivy sperrt sein Cache-Verzeichnis
// exklusiv - überlappende Läufe scheiterten im Betrieb reihenweise mit „cache
// may be in use by another process". Und zwei Läufe nebeneinander brauchen auf
// einer kleinen Maschine mehr Speicher, als sie hat.
func TestSchwereLaeufeLaufenNichtGleichzeitig(t *testing.T) {
	r := &blockingRunner{entered: make(chan struct{}, 8), release: make(chan struct{})}
	tv := newTrivy(r)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = tv.ScanImage(context.Background(), "beispiel@sha256:abc")
		}()
	}

	// Genau EIN Lauf darf begonnen haben; die anderen warten auf die Schranke.
	<-r.entered
	select {
	case <-r.entered:
		t.Fatal("ein zweiter Trivy-Lauf ist gleichzeitig gestartet")
	case <-time.After(50 * time.Millisecond):
	}

	close(r.release)
	wg.Wait()

	r.mu.Lock()
	peak := r.peak
	r.mu.Unlock()
	if peak != 1 {
		t.Errorf("höchste Gleichzeitigkeit war %d, erlaubt ist 1", peak)
	}
}

// TestSchwereLaeufeAchtenAufDenKontext: Ein abgebrochener Job darf nicht
// weiterwarten, nur weil vor ihm noch ein Scan läuft.
func TestSchwereLaeufeAchtenAufDenKontext(t *testing.T) {
	r := &blockingRunner{entered: make(chan struct{}, 8), release: make(chan struct{})}
	defer close(r.release)
	tv := newTrivy(r)

	go func() { _, _ = tv.ScanImage(context.Background(), "beispiel@sha256:abc") }()
	<-r.entered // die Schranke ist jetzt belegt

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tv.ScanImage(ctx, "beispiel@sha256:def"); !errors.Is(err, context.Canceled) {
		t.Errorf("abgebrochener Aufruf sollte context.Canceled liefern, war %v", err)
	}
}

// firstRunRunner hat noch keine Datenbank, bis updateDB gelaufen ist.
type firstRunRunner struct {
	blockingRunner
	updates int
}

func (r *firstRunRunner) info(context.Context) domain.CVEDBStatus {
	if r.updates == 0 {
		return domain.CVEDBStatus{Available: true}
	}
	return r.blockingRunner.info(context.Background())
}

func (r *firstRunRunner) cleanScanCache(context.Context) error { return nil }

func (r *firstRunRunner) updateDB(context.Context) (DBUpdate, error) {
	r.updates++
	return DBUpdate{}, nil
}

func (r *firstRunRunner) scanImage(context.Context, string) ([]byte, error) {
	if r.updates == 0 {
		return nil, errors.New("--skip-db-update cannot be specified on the first run")
	}
	return []byte(`{"Results":[]}`), nil
}

// TestImageScanHoltFehlendeDatenbank: Auf einem frischen Host ist der
// Docker-Check der erste Trivy-Lauf.
func TestImageScanHoltFehlendeDatenbank(t *testing.T) {
	r := &firstRunRunner{}
	tv := newTrivy(r)

	for range 2 {
		if _, err := tv.ScanImage(context.Background(), "beispiel@sha256:abc"); err != nil {
			t.Fatal(err)
		}
	}
	if r.updates != 1 {
		t.Errorf("%d datenbank-abgleiche, erwartet 1", r.updates)
	}
}
