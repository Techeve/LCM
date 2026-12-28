package trivy

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"LCM/internal/core/domain"
)

// CycloneDX-SBOM-Erzeugung. Trivy scannt Dritt-SBOMs im CycloneDX-Format:
// Wir bauen eine minimale, aber vollständige Struktur - eine
// operating-system-Komponente (Distribution) und je Paket eine Komponente mit
// package URL (PURL) inkl. distro-Qualifier. Der Abhängigkeitsgraph verknüpft
// die Pakete mit dem Betriebssystem, damit Trivy sie als OS-Pakete der
// jeweiligen Distribution erkennt und die passende Advisory-Datenbank wählt.

// cdxBOM ist die serialisierte CycloneDX-1.5-Struktur.
type cdxBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Component cdxComponent `json:"component"`
}

type cdxComponent struct {
	BOMRef  string `json:"bom-ref"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	// Properties nennt Trivy das Quellpaket (sourceProperties).
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// BuildSBOM erzeugt ein CycloneDX-JSON-SBOM aus dem Ziel.
func BuildSBOM(target Target) ([]byte, error) {
	const rootRef, osRef = "lcm-root", "lcm-os"

	components := []cdxComponent{{
		BOMRef:  osRef,
		Type:    "operating-system",
		Name:    osFamily(target.OSID),
		Version: osVersion(target.OSID, target.OSVersionID),
	}}

	pkgRefs := make([]string, 0, len(target.Packages))
	seen := map[string]bool{}
	source := sourceLookup(target)
	for _, p := range target.Packages {
		if p.Name == "" {
			continue
		}
		purl := sbomPurl(target, p)
		if seen[purl] {
			continue
		}
		seen[purl] = true
		components = append(components, cdxComponent{
			BOMRef:     purl,
			Type:       "library",
			Name:       p.Name,
			Version:    p.Version,
			PURL:       purl,
			Properties: sourceProperties(p, source),
		})
		pkgRefs = append(pkgRefs, purl)
	}

	bom := cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: cdxMetadata{Component: cdxComponent{
			BOMRef: rootRef, Type: "application", Name: "lcm-managed-server",
		}},
		Components: components,
		Dependencies: []cdxDependency{
			{Ref: rootRef, DependsOn: []string{osRef}},
			{Ref: osRef, DependsOn: pkgRefs},
		},
	}
	return json.MarshalIndent(bom, "", "  ")
}

// sourceLookup liefert zu einem Paket Name und Version, unter denen die
// Distribution seine Lücken führt. Bei deb ist das das Quellpaket. Lücken im Kernel
// stehen nur am neuesten Kernel, gesucht beim Kernel selbst statt bei der
// signierten Hülle; die übrigen Kernel-Pakete brächten dieselben Funde noch einmal.
func sourceLookup(target Target) func(p domain.Package) (name, version string) {
	if purlType(target.PackageManager) != "deb" {
		return func(p domain.Package) (string, string) { return p.Name, p.Version }
	}
	kernels, newest := domain.KernelLines(target.Packages), newestKernel(target)
	return func(p domain.Package) (string, string) {
		if !domain.IsKernelPart(&p, kernels) {
			return p.Source(), cmp.Or(p.SourceVersion, p.Version)
		}
		if p.Name == newest {
			return domain.KernelLine(p.Source()), p.Version
		}
		return p.Name, p.Version
	}
}

// newestKernel nennt das Paket des neuesten installierten Kernels. Läuft noch ein
// älterer, sind dessen Lücken mit dem Neustart behoben, und den meldet LCM eigens.
// Leer heißt: Der laufende Kernel gehört zu keinem Paket, etwa in einem Container.
func newestKernel(target Target) string {
	var images []domain.KernelPackage
	for _, p := range target.Packages {
		if strings.HasPrefix(p.Name, domain.KernelImagePrefix) && domain.KernelReleaseFromPackage(p.Name) != "" {
			images = append(images, domain.KernelPackage{Name: p.Name, Version: p.Version})
		}
	}
	info := domain.BuildKernelInfo(target.RunningKernel, "", images)
	if !slices.ContainsFunc(info.Installed, func(k domain.KernelPackage) bool { return k.Running }) {
		return ""
	}
	return info.Installed[0].Name
}

// sourceProperties nennt Trivy das Quellpaket, wenn es vom Paket abweicht. Die
// Version steht zerlegt darin wie in Trivys eigenen SBOMs.
func sourceProperties(p domain.Package, source func(domain.Package) (name, version string)) []cdxProperty {
	name, version := source(p)
	if name == p.Name && version == p.Version {
		return nil
	}
	epoch, upstream, found := strings.Cut(version, ":")
	if !found {
		epoch, upstream = "", version
	}
	revision := ""
	if i := strings.LastIndexByte(upstream, '-'); i >= 0 {
		upstream, revision = upstream[:i], upstream[i+1:]
	}
	const prefix = "aquasecurity:trivy:"
	out := []cdxProperty{{prefix + "SrcName", name}, {prefix + "SrcVersion", upstream}}
	if revision != "" {
		out = append(out, cdxProperty{prefix + "SrcRelease", revision})
	}
	if epoch != "" {
		out = append(out, cdxProperty{prefix + "SrcEpoch", epoch})
	}
	return out
}

// PurlFor baut die package URL eines Pakets. Den Typ (deb, rpm, apk) bestimmt
// die Paketverwaltung; der distro-Qualifier nennt Trivy die Distribution.
// Exportiert, weil die Frühwarnung (Etappe B) dieselben purls fuer ihre
// Online-Abfragen braucht. SBOM und Scan-Cache nehmen sbomPurl.
func PurlFor(target Target, name, version string) string {
	typ := purlType(target.PackageManager)
	namespace := purlNamespace(target.OSID)
	distro := namespace + "-" + osVersion(target.OSID, target.OSVersionID)
	purl := "pkg:" + typ + "/" + namespace + "/" + name
	if version != "" {
		purl += "@" + version
	}
	return purl + "?distro=" + distro
}

// reArch ist die Form einer RPM-Architektur (x86_64, noarch). Den Bestand meldet
// ein Server, anderes käme als eigener Qualifier in die package URL.
var reArch = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// sbomPurl ist die package URL im SBOM. Bei RPM stehen dort Architektur und
// Epoche als Qualifier: Trivy führt Meldungen je Architektur. Ohne Angabe findet
// es für Rocky nichts und nennt für AlmaLinux auch Lücken fremder Architekturen.
// Eine Epoche in der Version übergeht es und meldet dann jedes Paket mit Epoche
// als verwundbar. In der Fundzeile nennt Trivy die Version wieder mit Epoche,
// also wie der Bestand.
func sbomPurl(target Target, p domain.Package) string {
	if purlType(target.PackageManager) != "rpm" {
		return PurlFor(target, p.Name, p.Version)
	}
	epoch, version, found := strings.Cut(p.Version, ":")
	if !found {
		epoch, version = "0", p.Version
	}
	namespace := trivyNamespace(target.OSID)
	// Qualifier nach Namen sortiert, wie es die purl-Spezifikation verlangt.
	purl := "pkg:rpm/" + namespace + "/" + p.Name + "@" + version + "?"
	if reArch.MatchString(p.Arch) {
		purl += "arch=" + p.Arch + "&"
	}
	purl += "distro=" + namespace + "-" + osVersion(target.OSID, target.OSVersionID)
	if epoch != "0" {
		purl += "&epoch=" + epoch
	}
	return purl
}

// trivyNamespace ist purlNamespace in Trivys Schreibweise: AlmaLinux heißt dort
// alma. Die Online-Quelle der Frühwarnung (PurlFor) kennt nur almalinux.
func trivyNamespace(osID string) string {
	if osFamily(osID) == "alma" {
		return "alma"
	}
	return purlNamespace(osID)
}

// purlType ist der purl-Typ der Paketverwaltung. Alpine lief früher als deb
// und bekam damit den Versionsvergleich von dpkg und keinen Bestand.
func purlType(mgr string) string {
	switch mgr {
	case "dnf", "yum", "zypper":
		return "rpm"
	case "apk":
		return "apk"
	default:
		return "deb"
	}
}

// osFamily bildet die os-release-ID auf die von Trivy erwartete OS-Klasse ab
// (best effort - bei der Live-Verifikation nachschärfbar).
func osFamily(osID string) string {
	switch strings.ToLower(osID) {
	case "ubuntu":
		return "ubuntu"
	case "debian":
		return "debian"
	case "rhel", "redhat":
		return "redhat"
	case "centos":
		return "centos"
	case "rocky":
		return "rocky"
	case "almalinux", "alma":
		return "alma"
	case "fedora":
		return "fedora"
	case "ol", "oracle":
		return "oracle"
	case "amzn", "amazon":
		return "amazon"
	case "opensuse-leap", "opensuse":
		return "opensuse.leap"
	case "sles", "suse":
		return "suse linux enterprise server"
	default:
		return strings.ToLower(osID)
	}
}

// purlNamespace ist der kurze Distributions-Token im PURL/distro-Qualifier.
func purlNamespace(osID string) string {
	switch strings.ToLower(osID) {
	case "opensuse-leap", "opensuse":
		return "opensuse.leap"
	case "sles", "suse":
		return "sles"
	case "rhel", "redhat":
		return "rhel"
	default:
		return strings.ToLower(osID)
	}
}

// osVersion normalisiert die VERSION_ID für Trivy: RPM-Familien und Debian
// werden auf die Major-Version gekürzt (Trivy adressiert Advisories je
// Major-Release), Ubuntu/SUSE behalten "major.minor". Alpine führt seine
// Meldungen je Zweig (v3.22) - "3.22.1" wird zu "3.22", aus "3" ließe sich
// kein Zweig mehr ablesen.
func osVersion(osID, versionID string) string {
	versionID = strings.TrimSpace(versionID)
	if versionID == "" {
		return ""
	}
	switch strings.ToLower(osID) {
	case "ubuntu", "opensuse-leap", "opensuse", "sles", "suse":
		return versionID // "22.04", "15.5"
	case "alpine":
		return majorMinor(versionID)
	default:
		// debian, rhel-familie, rocky, alma, fedora, oracle, amazon → Major.
		if i := strings.IndexByte(versionID, '.'); i >= 0 {
			return versionID[:i]
		}
		return versionID
	}
}

// majorMinor kürzt "3.22.1" auf "3.22"; eine Version ohne Punkt bleibt, wie
// sie ist.
func majorMinor(versionID string) string {
	major, rest, ok := strings.Cut(versionID, ".")
	if !ok {
		return versionID
	}
	minor, _, _ := strings.Cut(rest, ".")
	return major + "." + minor
}
