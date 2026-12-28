package trivy

import (
	"encoding/json"
	"maps"
	"testing"

	"LCM/internal/core/domain"
)

// sbomSources liest die Angaben zum Quellpaket je Paket aus dem SBOM.
func sbomSources(t *testing.T, target Target) map[string]map[string]string {
	t.Helper()
	raw, err := BuildSBOM(target)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Name       string
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for _, c := range bom.Components {
		out[c.Name] = map[string]string{}
		for _, p := range c.Properties {
			out[c.Name][p.Name] = p.Value
		}
	}
	return out
}

func props(kv ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		out["aquasecurity:trivy:"+kv[i]] = kv[i+1]
	}
	return out
}

// TestSBOMNenntDasQuellpaket: Debian und Ubuntu führen Lücken unter dem
// Quellpaket. Ohne die Angabe fand Trivy an libssl3 keine von openssl. Die
// Version steht zerlegt darin wie in Trivys eigenen SBOMs.
func TestSBOMNenntDasQuellpaket(t *testing.T) {
	got := sbomSources(t, Target{OSID: "debian", OSVersionID: "12", PackageManager: "apt", Packages: []domain.Package{
		{Name: "openssl", Version: "3.0.11-1"},
		{Name: "libssl3", Version: "3.0.11-1", SourceName: "openssl"},
		{Name: "bash", Version: "5.2.15-2+b13", SourceVersion: "5.2.15-2"},
		{Name: "bsdutils", Version: "1:2.38.1-5", SourceName: "util-linux", SourceVersion: "2.38.1-5"},
		{Name: "libpython3-stdlib", Version: "3.11.2-1+b1", SourceName: "python3-defaults", SourceVersion: "2:3.11.2"},
	}})
	want := map[string]map[string]string{
		"openssl":           {},
		"libssl3":           props("SrcName", "openssl", "SrcVersion", "3.0.11", "SrcRelease", "1"),
		"bash":              props("SrcName", "bash", "SrcVersion", "5.2.15", "SrcRelease", "2"),
		"bsdutils":          props("SrcName", "util-linux", "SrcVersion", "2.38.1", "SrcRelease", "5"),
		"libpython3-stdlib": props("SrcName", "python3-defaults", "SrcVersion", "3.11.2", "SrcEpoch", "2"),
	}
	for name, w := range want {
		if !maps.Equal(got[name], w) {
			t.Errorf("%s: %v, erwartet %v", name, got[name], w)
		}
	}
}

// TestSBOMKernelNurAmNeuesten: Kernel-Lücken stehen am neuesten installierten
// Kernel, gesucht beim Kernel selbst statt bei der signierten Hülle. Alte Kernel,
// Header und Metapakete brächten dieselben Tausende Funde noch einmal. Läuft noch
// der alte, fehlt nur der Neustart.
func TestSBOMKernelNurAmNeuesten(t *testing.T) {
	kernel := func(running string) map[string]map[string]string {
		return sbomSources(t, Target{OSID: "ubuntu", OSVersionID: "24.04", PackageManager: "apt", RunningKernel: running, Packages: []domain.Package{
			{Name: "linux-image-6.8.0-90-generic", Version: "6.8.0-90.91", SourceName: "linux-signed", SourceVersion: "6.8.0-90.91+1"},
			{Name: "linux-image-6.8.0-88-generic", Version: "6.8.0-88.89", SourceName: "linux-signed"},
			{Name: "linux-image-generic", Version: "6.8.0-90.91", SourceName: "linux-meta"},
			{Name: "linux-modules-6.8.0-90-generic", Version: "6.8.0-90.91", SourceName: "linux"},
			{Name: "linux-libc-dev", Version: "6.8.0-90.91", SourceName: "linux"},
			{Name: "linux-firmware", Version: "20240318", SourceName: "linux-firmware"},
		}})
	}
	const newest = "linux-image-6.8.0-90-generic"
	for _, running := range []string{"6.8.0-90-generic", "6.8.0-88-generic"} {
		for name, p := range kernel(running) {
			if want := name == newest; (len(p) > 0) != want {
				t.Errorf("es läuft %s, %s: Quellpaket %v", running, name, p)
			}
		}
	}
	if got, want := kernel("6.8.0-90-generic")[newest], props("SrcName", "linux", "SrcVersion", "6.8.0", "SrcRelease", "90.91"); !maps.Equal(got, want) {
		t.Errorf("neuester Kernel: %v, erwartet %v", got, want)
	}
	// Im Container kommt der Kernel vom Host, kein Paket passt zu ihm.
	for name, p := range kernel("6.14.11-4-pve") {
		if len(p) > 0 {
			t.Errorf("fremder Kernel, trotzdem %s: %v", name, p)
		}
	}
}

// TestKernelNurMitFix: Am Kernel sind stets Tausende Lücken ohne Fix offen. Sie
// blähten die Datenbank auf, und niemand kann etwas tun.
func TestKernelNurMitFix(t *testing.T) {
	report := `{"Results":[{"Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"linux-image-6.8.0-90-generic","FixedVersion":"6.8.0-91.92"},
		{"VulnerabilityID":"CVE-2","PkgName":"linux-image-6.8.0-90-generic"},
		{"VulnerabilityID":"CVE-3","PkgName":"bash"}]}]}`
	vulns, err := parseReport([]byte(report), "apt")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 || vulns[0].CVEID != "CVE-1" || vulns[1].CVEID != "CVE-3" {
		t.Errorf("funde = %+v", vulns)
	}
}

// TestScanCacheUnterscheidetQuellpaket: Der erste Bestand nach dem Update nennt
// nur das Quellpaket neu, sein Scan darf nicht das alte Ergebnis bekommen.
func TestScanCacheUnterscheidetQuellpaket(t *testing.T) {
	target := func(source, version string) Target {
		return Target{PackageManager: "apt", OSID: "debian", OSVersionID: "12",
			Packages: []domain.Package{{Name: "libssl3", Version: "3.0.11-1", SourceName: source, SourceVersion: version}}}
	}
	keys := map[string]bool{scanCacheKey(target("", "")): true, scanCacheKey(target("openssl", "")): true, scanCacheKey(target("openssl", "3.0.11-0")): true}
	if len(keys) != 3 {
		t.Errorf("%d verschiedene Schlüssel statt 3", len(keys))
	}
}
