package trivy

import (
	"context"
	"os"
	"testing"

	"LCM/internal/core/domain"
)

// TestLiveScan prüft die komplette SBOM→Trivy-Kette gegen das echte Trivy-
// Binary: Es baut ein SBOM für ein bewusst veraltetes Ubuntu-Paket und
// erwartet, dass Trivy dafür bekannte CVEs meldet. Der Test wird
// übersprungen, wenn Trivy nicht installiert ist (CI/Standard-Dev-Host) -
// er ist ein manueller Verifikationslauf.
//
// Cache-Verzeichnis über TRIVY_CACHE_DIR steuerbar (Vuln-DB-Download beim
// ersten Lauf, danach gecacht).
func TestLiveScan(t *testing.T) {
	cacheDir := os.Getenv("TRIVY_CACHE_DIR")
	scanner := New("trivy", cacheDir)
	if !scanner.Available() {
		t.Skip("trivy nicht installiert - Integrationslauf übersprungen")
	}

	vulns, err := scanner.Scan(context.Background(), Target{
		OSID: "ubuntu", OSVersionID: "22.04", PackageManager: "apt",
		Packages: []domain.Package{
			// Basis-Release-Versionen von Ubuntu 22.04 - dafür gibt es
			// zahlreiche bekannte, längst behobene CVEs.
			{Name: "openssl", Version: "3.0.2-0ubuntu1"},
			{Name: "libssl3", Version: "3.0.2-0ubuntu1"},
			{Name: "curl", Version: "7.81.0-1"},
			{Name: "bash", Version: "5.1-6ubuntu1"},
		},
	})
	if err != nil {
		t.Fatalf("Scan fehlgeschlagen: %v", err)
	}
	if len(vulns) == 0 {
		t.Fatal("KEINE CVEs gefunden - SBOM/PURL-Matching greift nicht (distro-Qualifier prüfen)")
	}
	// Mindestens ein openssl/libssl-Fund erwartet.
	sawSSL := false
	sev := map[string]int{}
	for _, v := range vulns {
		sev[v.Severity]++
		if v.PackageName == "openssl" || v.PackageName == "libssl3" {
			sawSSL = true
		}
	}
	t.Logf("Trivy lieferte %d Funde: %v", len(vulns), sev)
	if !sawSSL {
		t.Errorf("erwartete openssl/libssl-Funde, bekam nur: %+v", vulns[:min(3, len(vulns))])
	}
}

// TestLiveDBRefresh prüft den Abgleich gegen das echte Trivy und die echten
// Registries: Der erste Lauf lädt in ein leeres Verzeichnis, der zweite lädt
// nichts. Er kostet rund 140 MB Download und läuft nur mit LCM_TRIVY_LIVE=1.
func TestLiveDBRefresh(t *testing.T) {
	if os.Getenv("LCM_TRIVY_LIVE") == "" {
		t.Skip("nur mit LCM_TRIVY_LIVE=1")
	}
	scanner := New("trivy", t.TempDir())
	if !scanner.Available() {
		t.Skip("trivy nicht installiert")
	}
	first, err := scanner.UpdateDB(context.Background())
	if err != nil {
		t.Fatalf("erster Abgleich: %v\n%s", err, first.Output)
	}
	if !first.Updated {
		t.Fatalf("erster Abgleich hat nichts übernommen: %s", first.Output)
	}
	info := scanner.Info(context.Background())
	if info.UpdatedAt == nil {
		t.Fatalf("Trivy liest die getauschte Datenbank nicht: %+v", info)
	}
	second, err := scanner.UpdateDB(context.Background())
	if err != nil {
		t.Fatalf("zweiter Abgleich: %v", err)
	}
	if second.Updated {
		t.Errorf("zweiter Abgleich hat neu geladen: %s", second.Output)
	}
	t.Logf("Stand %s, zweiter Lauf: %s", info.UpdatedAt, second.Output)
}

// TestLiveScanRPM prüft Rocky und AlmaLinux gegen das echte Trivy: Alte
// Versionen aus 9.3 müssen Funde bringen, ein neueres openssl-libs keinen.
// Übersprungen ohne Trivy.
func TestLiveScanRPM(t *testing.T) {
	scanner := New("trivy", os.Getenv("TRIVY_CACHE_DIR"))
	if !scanner.Available() {
		t.Skip("trivy nicht installiert - Integrationslauf übersprungen")
	}
	scan := func(osID, version string, pkgs ...domain.Package) []domain.Vulnerability {
		vulns, err := scanner.Scan(context.Background(),
			Target{OSID: osID, OSVersionID: version, PackageManager: "dnf", Packages: pkgs})
		if err != nil {
			t.Fatalf("%s: Scan fehlgeschlagen: %v", osID, err)
		}
		return vulns
	}
	const oldOpenSSL = "1:3.0.7-24.el9"
	for _, osID := range []string{"rocky", "almalinux"} {
		found := map[string]int{}
		for _, v := range scan(osID, "9.3",
			domain.Package{Name: "openssl-libs", Version: oldOpenSSL, Arch: "x86_64"},
			domain.Package{Name: "glibc", Version: "2.34-83.el9.7", Arch: "x86_64"}) {
			found[v.PackageName]++
			if v.PackageName == "openssl-libs" && v.InstalledVersion != oldOpenSSL {
				t.Errorf("%s: Fund nennt %q statt der Version des Bestands", osID, v.InstalledVersion)
			}
		}
		t.Logf("%s 9.3: Funde je Paket %v", osID, found)
		if found["openssl-libs"] == 0 || found["glibc"] == 0 {
			t.Errorf("%s: alte Versionen ohne Funde: %v", osID, found)
		}
	}
	// Ohne die Epoche gälte 99 als älter als jede Fix-Version „1:3…“.
	if newer := scan("rocky", "9.7", domain.Package{Name: "openssl-libs", Version: "1:99.0-1.el9", Arch: "x86_64"}); len(newer) != 0 {
		t.Errorf("neueres openssl-libs mit %d Funden, erster %+v", len(newer), newer[0])
	}
}
