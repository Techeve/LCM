package advisories

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/version"
)

// LocalOSV beantwortet die Frühwarn-Abfragen aus einer lokalen Kopie der
// OSV-Datenbank statt über deren API.
//
// Der Zweck ist Vertraulichkeit: Im Online-Betrieb geht die Liste der
// installierten Pakete - wenn auch dedupliziert und ohne Serverbezug - an
// einen fremden Dienst. Wer das nicht will, spiegelt die Datenbank einmal
// täglich und fragt sie danach im Haus ab. Der Preis steht fest und wird
// nicht schöngeredet: Die Frühwarn-Latenz steigt vom Minutentakt auf den
// Rhythmus des Spiegels, also etwa einen Tag.
//
// Gespiegelt wird nur, was die eigene Flotte braucht. Der Debian-Dump allein
// umfasst über 64.000 Meldungen und rund 73 MB; ein Index über alle
// Distributionen und Versionen wäre um ein Vielfaches größer als der
// tatsächlich benötigte Ausschnitt.
type LocalOSV struct {
	dir     string
	baseURL string
	http    *http.Client

	// refreshMu reiht Spiegelläufe auf: Tageslauf und Handauslösung können
	// zusammentreffen.
	refreshMu sync.Mutex

	mu    sync.RWMutex
	index map[string][]localEntry // Schlüssel: "<Ökosystem>\x00<Paket>"
	// loadedAt hält fest, welcher Indexstand geladen ist - nach einem
	// Spiegellauf wird neu eingelesen.
	loadedAt time.Time
	// maxDump ist maxDumpBytes; die Tests setzen es anders.
	maxDump int64
}

// localEntry ist eine betroffene Versionsspanne eines Pakets.
type localEntry struct {
	AdvisoryID string `json:"id"`
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed"`
	// LastAffected steht statt Fixed, wenn nur die letzte betroffene Version
	// bekannt ist.
	LastAffected string   `json:"last_affected,omitempty"`
	Severity     string   `json:"severity"`
	Title        string   `json:"title"`
	Aliases      []string `json:"aliases,omitempty"`
	Modified     string   `json:"modified,omitempty"`
}

const osvBucketURL = "https://storage.googleapis.com/osv-vulnerabilities"

// mirrorTimeout: Der Dump ist 10 bis 100 MB groß, bei Ubuntu 1 GB, und wird einmal täglich
// geholt - großzügig, aber nicht unbegrenzt.
const mirrorTimeout = 30 * time.Minute

// Grenzen für den Spiegel: Ein Dump ist heute weit unter 2 GiB, ein einzelner
// Datensatz weit unter 16 MiB.
const (
	maxDumpBytes   = 2 << 30
	maxRecordBytes = 16 << 20
)

// indexFile ist der Name der aufbereiteten Kopie im Datenverzeichnis.
const indexFile = "osv-index.json"

func NewLocalOSV(dir, baseURL string) *LocalOSV {
	if baseURL == "" {
		baseURL = osvBucketURL
	}
	return &LocalOSV{
		dir:     dir,
		baseURL: strings.TrimSuffix(baseURL, "/"),
		http:    &http.Client{Timeout: mirrorTimeout},
		maxDump: maxDumpBytes,
	}
}

func (l *LocalOSV) Name() string { return domain.AdvisorySourceOSV }

// Local: Ja - beantwortet wird aus dem gespiegelten Index im Arbeitsspeicher.
func (l *LocalOSV) Local() bool { return true }

// Available meldet, ob eine brauchbare Kopie vorliegt. Ohne sie darf die
// Quelle NICHT als verfügbar gelten: Sie würde sonst für jedes Paket „nichts
// gefunden" melden - also ein sauberes Ergebnis für etwas, das nie geprüft
// wurde.
func (l *LocalOSV) Available() bool {
	if l == nil || l.dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(l.dir, indexFile))
	return err == nil && info.Size() > 0
}

// MirroredAt liefert den Stand der Kopie (Nullzeit = keine vorhanden).
func (l *LocalOSV) MirroredAt() time.Time {
	info, err := os.Stat(filepath.Join(l.dir, indexFile))
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// Refresh holt die Dumps für die Pakete des Bestands (purls) und baut daraus den
// Index. Heruntergeladen wird jeweils das Eltern-Ökosystem ("Debian"), OSV stellt
// die Unterökosysteme ("Debian:12") nicht mehr einzeln bereit. Der Index nimmt
// davon nur Meldungen zu Paketen des Bestands auf: Ganz Ubuntu kostete über 500 MB
// Speicher. Ein neu installiertes Paket ist ab dem nächsten Lauf dabei.
func (l *LocalOSV) Refresh(ctx context.Context, purls []string) (string, error) {
	if l.dir == "" {
		return "", fmt.Errorf("kein verzeichnis für die lokale kopie gesetzt")
	}
	wanted := map[string]string{} // indexKey(Ökosystem, Paket) → Pakettyp
	ecosystems, parents := map[string]bool{}, map[string]bool{}
	for _, purl := range purls {
		p, _ := parsePurl(purl)
		for _, eco := range p.ecosystems {
			wanted[indexKey(eco, p.name)] = p.pkgType
			ecosystems[eco] = true
			parents[parentEcosystem(eco)] = true
		}
	}
	if len(wanted) == 0 {
		return "Keine Distributionen im Bestand - nichts zu spiegeln.", nil
	}
	l.refreshMu.Lock()
	defer l.refreshMu.Unlock()
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return "", err
	}

	index := map[string][]localEntry{}
	var advisories int
	for parent := range parents {
		n, err := l.mirrorEcosystem(ctx, parent, wanted, index)
		if err != nil {
			return "", fmt.Errorf("%s: %w", parent, err)
		}
		advisories += n
	}

	if err := l.writeIndex(index); err != nil {
		return "", err
	}

	l.mu.Lock()
	l.index = index
	l.loadedAt = time.Now()
	l.mu.Unlock()

	return fmt.Sprintf("%d meldung(en) für %s gespiegelt",
		advisories, strings.Join(sortedKeys(ecosystems), ", ")), nil
}

// writeIndex schreibt erst in eine eigene Nebendatei und benennt sie dann um:
// Ein Abbruch mitten im Schreiben hinterlässt sonst einen halben Index, den die
// Abfrage für vollständig hielte.
func (l *LocalOSV) writeIndex(index map[string][]localEntry) error {
	f, err := os.CreateTemp(l.dir, indexFile+".*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // nach dem Umbenennen ohne Wirkung
	if err := json.NewEncoder(f).Encode(index); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(l.dir, indexFile))
}

// mirrorEcosystem lädt den Dump eines Eltern-Ökosystems und übernimmt daraus
// die Einträge der gewünschten Pakete.
func (l *LocalOSV) mirrorEcosystem(ctx context.Context, parent string, wanted map[string]string, index map[string][]localEntry) (int, error) {
	url := l.baseURL + "/" + parent + "/all.zip"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "LCM/"+version.Version)
	res, err := l.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("dump nicht abrufbar: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("dump nicht abrufbar: http %d", res.StatusCode)
	}

	// Der Dump geht in eine temporäre Datei: Für das Lesen des Zip-Archivs
	// wird wahlfreier Zugriff gebraucht, und zig MB im Speicher zu halten
	// wäre auf einer kleinen Maschine unhöflich.
	tmp, err := os.CreateTemp(l.dir, "osv-dump-*.zip")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	size, err := io.Copy(tmp, io.LimitReader(res.Body, l.maxDump+1))
	if err == nil && size > l.maxDump {
		err = fmt.Errorf("dump ist größer als %d bytes", l.maxDump)
	}
	if err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}

	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return 0, fmt.Errorf("dump nicht lesbar (%d bytes): %w", size, err)
	}
	defer zr.Close()

	count := 0
	for _, file := range zr.File {
		if !strings.HasSuffix(file.Name, ".json") {
			continue
		}
		rec, err := readOSVRecord(file)
		if err != nil {
			// Eine kaputte Einzeldatei darf den Spiegel nicht kippen.
			slog.Debug("osv mirror: record unreadable", "file", file.Name, "error", err)
			continue
		}
		if addRecord(rec, wanted, index) {
			count++
		}
	}
	return count, nil
}

// osvRecord ist der Ausschnitt eines OSV-Datensatzes, den der Index braucht.
type osvRecord struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Modified string `json:"modified"`
	// Withdrawn ist gesetzt, wenn die Meldung zurückgezogen wurde.
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

func readOSVRecord(file *zip.File) (*osvRecord, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var rec osvRecord
	if err := json.NewDecoder(io.LimitReader(rc, maxRecordBytes)).Decode(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// addRecord übernimmt die passenden Versionsspannen eines Datensatzes in den
// Index. Rückgabe: ob überhaupt etwas übernommen wurde.
func addRecord(rec *osvRecord, wanted map[string]string, index map[string][]localEntry) bool {
	if rec.Withdrawn != "" {
		return false
	}
	used := false
	for _, aff := range rec.Affected {
		key := indexKey(aff.Package.Ecosystem, aff.Package.Name)
		pkgType, ok := wanted[key]
		if !ok {
			continue
		}
		severity := recordSeverity(rec, aff.EcosystemSpecific.Urgency)
		for _, rng := range aff.Ranges {
			if rng.Type == rangeGit {
				continue
			}
			for _, entry := range spans(pkgType, rng.Events) {
				entry.AdvisoryID, entry.Severity, entry.Title = rec.ID, severity, rec.Summary
				entry.Aliases, entry.Modified = rec.Aliases, rec.Modified
				index[key] = append(index[key], entry)
				used = true
			}
		}
	}
	return used
}

// spans zerlegt die Ereignisse einer Spanne in die betroffenen Abschnitte. OSV
// sichert keine Reihenfolge zu, deshalb wird zuerst nach Version sortiert. Ein
// Abschnitt ohne Ende bleibt offen.
func spans(pkgType string, events []osvEvent) []localEntry {
	slices.SortStableFunc(events, func(a, b osvEvent) int {
		return compareEventVersions(pkgType, a.version(), b.version())
	})
	var out []localEntry
	var current localEntry
	// Ohne jeden Anfang gilt alles ab der ersten Version.
	open := !slices.ContainsFunc(events, func(e osvEvent) bool { return e.Introduced != "" })
	for _, ev := range events {
		switch {
		case !open && ev.Introduced != "":
			current, open = localEntry{Introduced: ev.Introduced}, true
		case open && (ev.Fixed != "" || ev.LastAffected != ""):
			current.Fixed, current.LastAffected = ev.Fixed, ev.LastAffected
			out, open = append(out, current), false
		}
	}
	if open {
		out = append(out, current)
	}
	return out
}

// compareEventVersions vergleicht wie CompareVersions; „0" steht vor allem.
func compareEventVersions(pkgType, a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "0":
		return -1
	case b == "0":
		return 1
	}
	return CompareVersions(pkgType, a, b)
}

// recordSeverity bestimmt die Schwere eines Datensatzes. Die Dringlichkeit
// kommt je Paket-Eintrag, weil dieselbe Meldung auf verschiedenen
// Distributionsstaenden verschieden dringend sein kann.
func recordSeverity(rec *osvRecord, urgency string) string {
	vectors := make([]string, 0, len(rec.Severity))
	for _, sev := range rec.Severity {
		vectors = append(vectors, sev.Score)
	}
	return severityFrom(rec.DatabaseSpecific.Severity, vectors, urgency)
}

// Query beantwortet die purl-Abfragen aus dem lokalen Index.
func (l *LocalOSV) Query(_ context.Context, purls []string) (map[string][]Advisory, error) {
	index, err := l.load()
	if err != nil {
		return nil, err
	}
	out := map[string][]Advisory{}
	for _, purl := range purls {
		p, ok := parsePurl(purl)
		if !ok {
			continue
		}
		for _, eco := range p.ecosystems {
			for _, entry := range index[indexKey(eco, p.name)] {
				if affected(p.pkgType, p.version, entry) {
					out[purl] = appendAdvisory(out[purl], Advisory{ID: entry.AdvisoryID, Modified: entry.modifiedAt()})
				}
			}
		}
	}
	return out, nil
}

// Details liest die Beschreibungen aus demselben Index - die lokale Kopie
// enthält sie bereits, ein zweiter Abruf wäre sinnlos.
func (l *LocalOSV) Details(_ context.Context, ids []string) (map[string]Detail, error) {
	index, err := l.load()
	if err != nil {
		return nil, err
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	out := make(map[string]Detail, len(ids))
	for key, entries := range index {
		ecosystem, pkg, _ := strings.Cut(key, "\x00")
		for i := range entries {
			e := &entries[i]
			if !wanted[e.AdvisoryID] {
				continue
			}
			d, seen := out[e.AdvisoryID]
			if !seen {
				d = Detail{
					ID: e.AdvisoryID, Severity: e.Severity, Title: e.Title,
					URL:           "https://osv.dev/vulnerability/" + e.AdvisoryID,
					Aliases:       e.Aliases,
					FixedVersions: map[string]string{},
				}
			}
			// Die Einträge kommen in zufälliger Reihenfolge und aus mehreren
			// Dumps: Es zählen die höchste Schwere und der neueste Stand.
			if !domain.SeverityAtLeast(d.Severity, e.Severity) {
				d.Severity = e.Severity
			}
			if t := e.modifiedAt(); t.After(d.Modified) {
				d.Modified = t
			}
			addFixed(d.FixedVersions, ecosystem, pkg, e.Fixed)
			out[e.AdvisoryID] = d
		}
	}
	return out, nil
}

// modifiedAt ist der Änderungsstempel als Zeitpunkt (Nullzeit = keiner).
func (e *localEntry) modifiedAt() time.Time {
	t, err := time.Parse(time.RFC3339, e.Modified)
	if err != nil {
		return time.Time{}
	}
	return t
}

// affected entscheidet, ob eine installierte Version in die Spanne fällt.
//
// Die Auslegung folgt OSV: „introduced" und „last_affected" sind einschließend,
// „fixed" ist ausschließend. Fehlt ein Ende, ist die Lücke offen - dann gilt alles ab
// „introduced" als betroffen. Genau dieser Fall ist der wichtige: Ein Paket
// ohne verfügbaren Fix darf nicht durchrutschen, nur weil keine Obergrenze
// dasteht.
func affected(pkgType, installed string, e localEntry) bool {
	if installed == "" {
		return false
	}
	if e.Introduced != "" && e.Introduced != "0" {
		if CompareVersions(pkgType, installed, e.Introduced) < 0 {
			return false
		}
	}
	if e.LastAffected != "" {
		return CompareVersions(pkgType, installed, e.LastAffected) <= 0
	}
	if e.Fixed == "" {
		return true
	}
	return CompareVersions(pkgType, installed, e.Fixed) < 0
}

// load liefert den Index und liest ihn bei Bedarf von der Platte.
func (l *LocalOSV) load() (map[string][]localEntry, error) {
	path := filepath.Join(l.dir, indexFile)
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("keine lokale osv-kopie vorhanden - bitte zuerst spiegeln")
	}

	l.mu.RLock()
	if l.index != nil && !info.ModTime().After(l.loadedAt) {
		defer l.mu.RUnlock()
		return l.index, nil
	}
	l.mu.RUnlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var index map[string][]localEntry
	if err := json.Unmarshal(data, &index); err != nil {
		return nil, fmt.Errorf("lokale osv-kopie nicht lesbar: %w", err)
	}

	l.mu.Lock()
	l.index = index
	l.loadedAt = time.Now()
	l.mu.Unlock()
	return index, nil
}

// --- Hilfsfunktionen ----------------------------------------------------------

// purlParts sind die für den Abgleich nötigen Bestandteile eines purl.
type purlParts struct {
	pkgType string // deb | rpm
	name    string
	version string
	// ecosystems sind die OSV-Unterökosysteme, z.B. "Debian:12". Mehrere hat nur
	// Red Hat.
	ecosystems []string
}

// parsePurl zerlegt "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12".
func parsePurl(purl string) (purlParts, bool) {
	var p purlParts
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return p, false
	}
	body, qualifiers, _ := strings.Cut(rest, "?")
	segments := strings.Split(body, "/")
	if len(segments) < 2 {
		return p, false
	}
	p.pkgType = segments[0]
	last := segments[len(segments)-1]
	p.name, p.version, _ = strings.Cut(last, "@")
	if p.name == "" {
		return p, false
	}

	var distro string
	for _, q := range strings.Split(qualifiers, "&") {
		if key, value, found := strings.Cut(q, "="); found && key == "distro" {
			distro = value
		}
	}
	p.ecosystems = ecosystemsFor(distro)
	return p, len(p.ecosystems) > 0
}

// EcosystemsForPurl liefert die OSV-Unterökosysteme eines purl - der Aufrufer
// braucht das, um zu wissen, welche Dumps überhaupt gespiegelt werden müssen.
// Leer heißt: Für diese Distribution gibt es keinen passenden Bestand.
func EcosystemsForPurl(purl string) []string {
	p, ok := parsePurl(purl)
	if !ok {
		return nil
	}
	return p.ecosystems
}

// ecosystemsFor bildet die Distro-Kennung eines purl ("debian-12") auf die
// OSV-Unterökosysteme ab ("Debian:12").
func ecosystemsFor(distro string) []string {
	name, versionID, ok := strings.Cut(distro, "-")
	if !ok || name == "" || versionID == "" {
		return nil
	}
	switch strings.ToLower(name) {
	case "debian":
		return []string{"Debian:" + versionID}
	case "ubuntu":
		return []string{ubuntuEcosystem(versionID)}
	case "rocky":
		return []string{"Rocky Linux:" + versionID}
	case "almalinux", "alma":
		return []string{"AlmaLinux:" + versionID}
	case "rhel", "redhat":
		return redHatEcosystems(versionID)
	case "opensuse.leap":
		return []string{"openSUSE:Leap " + versionID}
	case "sles":
		return []string{"SUSE:SLES " + versionID}
	case "alpine":
		// OSV führt Alpine je Zweig: "alpine-3.22" → "Alpine:v3.22".
		return []string{"Alpine:v" + versionID}
	default:
		// Unbekannte Distribution: kein Ökosystem, also keine Aussage. Das
		// ist ehrlicher, als sie einem falschen Bestand zuzuordnen.
		return nil
	}
}

// reUbuntuLTS trifft die LTS-Versionen: April eines geraden Jahres.
var reUbuntuLTS = regexp.MustCompile(`^\d[02468]\.04$`)

// ubuntuEcosystem nennt das Ökosystem einer Ubuntu-Version. LTS-Versionen tragen
// in den Daten einen Zusatz ("Ubuntu:22.04:LTS"), Zwischenversionen nicht.
func ubuntuEcosystem(versionID string) string {
	if reUbuntuLTS.MatchString(versionID) {
		return "Ubuntu:" + versionID + ":LTS"
	}
	return "Ubuntu:" + versionID
}

// redHatEcosystems nennt die Bereiche, in denen OSV die Meldungen einer
// Hauptversion führt: bis 9 je Repository, ab 10 je Unterversion. Die reicht bei
// Red Hat bis .10; einen Bereich, den es noch nicht gibt, beantwortet OSV leer.
func redHatEcosystems(major string) []string {
	base := "Red Hat:enterprise_linux:" + major
	if n, err := strconv.Atoi(major); err != nil || n < 10 {
		return []string{base + "::baseos", base + "::appstream", base + "::crb"}
	}
	var out []string
	for minor := range 11 {
		out = append(out, base+"."+strconv.Itoa(minor))
	}
	return out
}

// parentEcosystem liefert das Eltern-Ökosystem, unter dem OSV den Dump
// bereitstellt ("Debian:12" → "Debian").
func parentEcosystem(eco string) string {
	if base, _, ok := strings.Cut(eco, ":"); ok {
		return base
	}
	return eco
}

func indexKey(ecosystem, pkg string) string { return ecosystem + "\x00" + pkg }

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
