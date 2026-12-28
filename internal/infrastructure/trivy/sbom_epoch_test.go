package trivy

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// TestSBOMNenntDieRPMEpocheAlsQualifier: Trivy übergeht eine Epoche in der
// Version und meldete dann jedes Paket mit Epoche als verwundbar.
func TestSBOMNenntDieRPMEpocheAlsQualifier(t *testing.T) {
	cases := []struct{ mgr, osID, version, want string }{
		{"dnf", "rhel", "1:3.0.7-24.el9", "/openssl@3.0.7-24.el9?distro=rhel-9&epoch=1"},
		{"dnf", "rhel", "5.1.8-9.el9", "/openssl@5.1.8-9.el9?distro=rhel-9"},
		{"apt", "debian", "1:2.0-1", "/openssl@1:2.0-1?distro=debian-9"},
	}
	for _, tc := range cases {
		target := Target{PackageManager: tc.mgr, OSID: tc.osID, OSVersionID: "9",
			Packages: []domain.Package{{Name: "openssl", Version: tc.version}}}
		sbom, err := BuildSBOM(target)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ReplaceAll(string(sbom), `\u0026`, "&"); !strings.Contains(got, tc.want) {
			t.Errorf("%s %s: %q fehlt in\n%s", tc.mgr, tc.version, tc.want, got)
		}
	}
}

// TestSBOMNenntDieRPMArchitektur: Ohne Architektur fand Trivy für Rocky nichts.
// AlmaLinux heißt dort alma, unter almalinux fand es ebenfalls nichts.
func TestSBOMNenntDieRPMArchitektur(t *testing.T) {
	cases := []struct{ mgr, osID, arch, want string }{
		{"dnf", "rocky", "x86_64", "pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64&distro=rocky-9&epoch=1"},
		{"dnf", "almalinux", "x86_64", "pkg:rpm/alma/openssl@3.0.7-24.el9?arch=x86_64&distro=alma-9&epoch=1"},
		{"dnf", "rocky", "", "pkg:rpm/rocky/openssl@3.0.7-24.el9?distro=rocky-9&epoch=1"},
		// Den Bestand meldet ein Server: Eine fremde Form verbiegt die URL nicht.
		{"dnf", "rocky", "x86_64&epoch=9", "pkg:rpm/rocky/openssl@3.0.7-24.el9?distro=rocky-9&epoch=1"},
		{"apt", "debian", "amd64", "pkg:deb/debian/openssl@1:3.0.7-24.el9?distro=debian-9"},
	}
	for _, tc := range cases {
		sbom, err := BuildSBOM(Target{PackageManager: tc.mgr, OSID: tc.osID, OSVersionID: "9.3",
			Packages: []domain.Package{{Name: "openssl", Version: "1:3.0.7-24.el9", Arch: tc.arch}}})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ReplaceAll(string(sbom), `\u0026`, "&"); !strings.Contains(got, `"`+tc.want+`"`) {
			t.Errorf("%s/%s: %q fehlt in\n%s", tc.osID, tc.arch, tc.want, got)
		}
	}
}

// TestScanCacheUnterscheidetArchitektur: Der erste Bestand nach dem Update
// nennt nur die Architektur neu. Sein Scan darf nicht das alte, leere Ergebnis
// aus dem Zwischenspeicher bekommen.
func TestScanCacheUnterscheidetArchitektur(t *testing.T) {
	target := func(arch string) Target {
		return Target{PackageManager: "dnf", OSID: "rocky", OSVersionID: "9.3",
			Packages: []domain.Package{{Name: "openssl", Version: "1:3.0.7-24.el9", Arch: arch}}}
	}
	if scanCacheKey(target("")) == scanCacheKey(target("x86_64")) {
		t.Error("gleicher Schlüssel mit und ohne Architektur")
	}
}

// TestPurlForNenntAlmaLinuxAusgeschrieben: So heißt die Distribution in der
// Online-Quelle der Frühwarnung, nur Trivy kürzt sie ab.
func TestPurlForNenntAlmaLinuxAusgeschrieben(t *testing.T) {
	got := PurlFor(Target{PackageManager: "dnf", OSID: "almalinux", OSVersionID: "9.3"}, "bash", "5.1.8-6.el9")
	if want := "pkg:rpm/almalinux/bash@5.1.8-6.el9?distro=almalinux-9"; got != want {
		t.Errorf("PurlFor = %q, erwartet %q", got, want)
	}
}
