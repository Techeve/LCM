package advisories

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/version"
)

// OSV fragt api.osv.dev ab - den Aggregator der Open Source Vulnerability
// Datenbank. Er deckt Debian, Ubuntu, Alpine und die Sprach-Ökosysteme über
// ein gemeinsames Format ab und enthält als einzige der genutzten Quellen die
// MAL-Einträge über bösartige Pakete (OpenSSF Malicious Packages), die in der
// Trivy-Datenbank gar nicht vorkommen.
//
// Die API ist kostenfrei und ohne Schlüssel nutzbar; es sind derzeit keine
// Ratenlimits dokumentiert. Trotzdem wird nicht paketweise angefragt, sondern
// über querybatch: Ein Durchgang über eine ganze Flotte kommt damit mit
// wenigen Aufrufen aus.
type OSV struct {
	baseURL string
	http    *http.Client
}

// osvBaseURL ist der öffentliche Endpunkt.
const osvBaseURL = "https://api.osv.dev"

// osvBatchSize ist die Zahl der Abfragen je querybatch-Aufruf (API-Grenze 1000).
const osvBatchSize = 1000

// osvMaxPages begrenzt die Seiten eines Blocks. OSV blättert ab 1000 Treffern
// je Abfrage bzw. 3000 je Aufruf, so viele Seiten braucht kein echter Bestand.
const osvMaxPages = 100

// osvDetailWorkers begrenzt, wie viele Beschreibungen zugleich geholt werden.
const osvDetailWorkers = 8

// osvTimeout begrenzt einen einzelnen HTTP-Aufruf. Bewusst knapp: Der Poller
// läuft alle 15 Minuten, ein hängender Aufruf soll den Durchgang nicht
// blockieren - der nächste Takt holt es nach.
const osvTimeout = 30 * time.Second

// NewOSV erstellt den Client. baseURL leer = öffentlicher Endpunkt (Tests
// setzen hier ihren eigenen Server ein).
func NewOSV(baseURL string) *OSV {
	if baseURL == "" {
		baseURL = osvBaseURL
	}
	return &OSV{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		http:    &http.Client{Timeout: osvTimeout},
	}
}

func (o *OSV) Name() string { return domain.AdvisorySourceOSV }

// Local: Nein - die Abfrage geht an osv.dev.
func (o *OSV) Local() bool       { return false }
func (o *OSV) Available() bool   { return o != nil && o.baseURL != "" }
func (o *OSV) userAgent() string { return "LCM/" + version.Version }

// --- Drahtformat --------------------------------------------------------------

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version,omitempty"`
	// PageToken holt die nächste Seite derselben Abfrage.
	PageToken string `json:"page_token,omitempty"`
}

// osvPackage nennt das Paket entweder als purl oder als Name samt
// Ökosystem (dann steht die Version in osvQuery).
type osvPackage struct {
	Purl      string `json:"purl,omitempty"`
	Name      string `json:"name,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

type osvBatchResponse struct {
	// Die Antwort ist positionsgleich zur Anfrage - Ergebnis i gehört zu
	// Abfrage i. Deshalb darf die Reihenfolge nie umsortiert werden.
	Results []struct {
		Vulns []struct {
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
		} `json:"vulns"`
		// NextPageToken: Die Treffer dieser Abfrage sind noch nicht vollständig.
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// rangeGit sind Spannen aus Commit-Kennungen statt Paketversionen.
const rangeGit = "GIT"

// osvEvent ist ein Ereignis einer Versionsspanne; gesetzt ist je eines.
type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

func (e osvEvent) version() string { return cmp.Or(e.Introduced, e.Fixed, e.LastAffected) }

// osvVuln ist der Ausschnitt eines OSV-Datensatzes, den LCM auswertet.
type osvVuln struct {
	ID       string    `json:"id"`
	Summary  string    `json:"summary"`
	Modified time.Time `json:"modified"`
	Aliases  []string  `json:"aliases"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
		// EcosystemSpecific traegt bei Distributionen die Dringlichkeit
		// ihres Sicherheitsteams - bei Debian die einzige Schwere-Angabe,
		// die flaechendeckend vorliegt.
		EcosystemSpecific struct {
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	// Severity haelt CVSS-Vektoren.
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// --- Abfragen -----------------------------------------------------------------

// Query stellt die Abfragen in Blöcken und liefert je purl die Kennungen.
func (o *OSV) Query(ctx context.Context, purls []string) (map[string][]Advisory, error) {
	var queries []osvQuery
	var owners []string // owners[i] ist der purl zu queries[i]
	for _, p := range purls {
		for _, q := range queriesFor(p) {
			queries, owners = append(queries, q), append(owners, p)
		}
	}
	out := make(map[string][]Advisory, len(purls))
	for start := 0; start < len(queries); start += osvBatchSize {
		end := min(start+osvBatchSize, len(queries))
		if err := o.queryChunk(ctx, queries[start:end], owners[start:end], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// queryChunk holt einen Block samt Folgeseiten und trägt die Treffer in out ein.
// Bleibt er unvollständig, ist das ein Fehler: Ein gekürzter Stand würde
// zwischengespeichert und schlösse offene Befunde.
func (o *OSV) queryChunk(ctx context.Context, queries []osvQuery, owners []string, out map[string][]Advisory) error {
	for page := 0; len(queries) > 0; page++ {
		if page == osvMaxPages {
			return fmt.Errorf("osv querybatch: nach %d seiten noch unvollständig", osvMaxPages)
		}
		var res osvBatchResponse
		if err := o.post(ctx, "/v1/querybatch", osvBatchRequest{Queries: queries}, &res); err != nil {
			return err
		}
		// Positionsgleichheit prüfen statt annehmen: Käme eine kürzere Liste
		// zurück, würden Befunde stillschweigend dem falschen Paket
		// zugeordnet - ein Fehler, der niemandem auffiele.
		if len(res.Results) != len(queries) {
			return fmt.Errorf("osv querybatch: %d antworten auf %d anfragen", len(res.Results), len(queries))
		}
		var nextQueries []osvQuery
		var nextOwners []string
		for i, r := range res.Results {
			for _, v := range r.Vulns {
				out[owners[i]] = appendAdvisory(out[owners[i]], Advisory{ID: v.ID, Modified: v.Modified})
			}
			if r.NextPageToken != "" {
				q := queries[i]
				q.PageToken = r.NextPageToken
				nextQueries, nextOwners = append(nextQueries, q), append(nextOwners, owners[i])
			}
		}
		queries, owners = nextQueries, nextOwners
	}
	return nil
}

// queriesFor baut die Abfragen zu einem purl. Alpine und die RPM-Distributionen
// fragen über Name und Ökosystem ("Alpine:v3.22", "Rocky Linux:9"). Für einen
// apk-purl antwortet api.osv.dev mit oder ohne distro-Qualifier mit NULL Treffern
// (am 09.11.2026 nachgesehen, openssl 3.1.4-r0 - über das Ökosystem kamen 13
// Meldungen). RPM-Distributionen kennt es im purl teils unter anderen Namen, und es
// mischt dann die Meldungen ihrer Hauptversionen (am 28.12.2026 nachgesehen).
func queriesFor(purl string) []osvQuery {
	p, ok := parsePurl(purl)
	if !ok || p.pkgType == "deb" {
		return []osvQuery{{Package: osvPackage{Purl: queryPurl(purl)}}}
	}
	out := make([]osvQuery, 0, len(p.ecosystems))
	for _, eco := range p.ecosystems {
		out = append(out, osvQuery{Package: osvPackage{Name: p.name, Ecosystem: eco}, Version: p.version})
	}
	return out
}

// appendAdvisory ergänzt eine Meldung, wenn sie noch nicht in der Liste steht.
func appendAdvisory(list []Advisory, a Advisory) []Advisory {
	if slices.ContainsFunc(list, func(have Advisory) bool { return have.ID == a.ID }) {
		return list
	}
	return append(list, a)
}

// queryPurl bringt einen purl in die Form, die api.osv.dev tatsächlich
// auswertet.
//
// Der Anlass ist ein Fehlerbild, das ohne Prüfung gegen den echten Dienst
// unentdeckt geblieben wäre: Mit dem Qualifier "?distro=debian-12" - so baut
// ihn der SBOM-Pfad, und so versteht ihn Trivy - antwortet OSV mit NULL
// Treffern. Nicht mit einem Fehler, sondern mit einem sauberen Ergebnis.
// Erwartet wird dort der Codename der Veröffentlichung ("bookworm").
//
// Regel:
//   - Debian: Version auf den Codenamen abbilden.
//   - Unbekannte Debian-Version oder andere Distribution: Qualifier
//     weglassen. OSV wertet ihn dort ohnehin nicht aus; und wo doch, ist
//     eine Meldung zu viel allemal besser als eine zu wenig - ein
//     Frühwarnsystem darf sich irren, aber nicht schweigen.
func queryPurl(purl string) string {
	body, qualifiers, ok := strings.Cut(purl, "?")
	if !ok {
		return purl
	}
	var distro string
	for _, q := range strings.Split(qualifiers, "&") {
		if key, value, found := strings.Cut(q, "="); found && key == "distro" {
			distro = value
		}
	}
	name, versionID, ok := strings.Cut(distro, "-")
	if !ok || !strings.EqualFold(name, "debian") {
		return body
	}
	if codename := debianCodename(versionID); codename != "" {
		return body + "?distro=" + codename
	}
	return body
}

// debianCodename bildet die Hauptversion auf den Codenamen ab. Fehlt einer,
// wird der Qualifier weggelassen statt geraten.
func debianCodename(versionID string) string {
	switch versionID {
	case "7":
		return "wheezy"
	case "8":
		return "jessie"
	case "9":
		return "stretch"
	case "10":
		return "buster"
	case "11":
		return "bullseye"
	case "12":
		return "bookworm"
	case "13":
		return "trixie"
	case "14":
		return "forky"
	default:
		return ""
	}
}

// Details holt die Beschreibungen einzeln nach (/v1/vulns/{id}). Das ist
// vertretbar, weil es nur für Kennungen passiert, die der lokale Cache noch
// nicht kennt - im eingeschwungenen Betrieb sind das null bis eine Handvoll
// pro Durchgang. Der erste braucht Tausende, deshalb laufen mehrere zugleich.
//
// Ein Fehler bei einer einzelnen Kennung bricht den Durchgang NICHT ab: Der
// Befund selbst steht bereits fest, nur seine Beschreibung fehlt dann - und
// ein Befund ohne Titel ist immer noch besser als kein Befund.
func (o *OSV) Details(ctx context.Context, ids []string) (map[string]Detail, error) {
	out := make(map[string]Detail, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	todo := make(chan string)
	for range osvDetailWorkers {
		wg.Go(func() {
			for id := range todo {
				var v osvVuln
				if err := o.get(ctx, "/v1/vulns/"+id, &v); err != nil {
					continue
				}
				mu.Lock()
				out[id] = detailFrom(v)
				mu.Unlock()
			}
		})
	}
	for _, id := range ids {
		todo <- id
	}
	close(todo)
	wg.Wait()
	return out, nil
}

// FixedKey ist der Schlüssel in Detail.FixedVersions für die behebende Version
// eines Pakets in einer Distributionsversion.
func FixedKey(ecosystem, pkg string) string { return ecosystem + "/" + pkg }

// addFixed trägt die behebenden Versionen je Distributionsversion ein, auch leer:
// Dann gibt es dort noch keine. Mehrere Abschnitte haben je eine eigene, sie stehen
// durch Leerzeichen getrennt. Unter dem bloßen Paketnamen steht die erste überhaupt.
// Erweiterte Ausgaben, die LCM nicht abfragt, blähten nur den Zwischenspeicher auf.
func addFixed(fixes map[string]string, ecosystem, pkg, fixed string) {
	if strings.HasPrefix(ecosystem, "Ubuntu:Pro:") {
		return
	}
	if fixed != "" && fixes[pkg] == "" {
		fixes[pkg] = fixed
	}
	if ecosystem == "" || strings.HasPrefix(ecosystem, "SUSE:") {
		return
	}
	key := FixedKey(ecosystem, pkg)
	versions := strings.Fields(fixes[key])
	if fixed != "" && !slices.Contains(versions, fixed) {
		versions = append(versions, fixed)
	}
	fixes[key] = strings.Join(versions, " ")
}

// NextFix liefert aus den behebenden Versionen die nächste über der Version, die
// der purl nennt. Leer heißt: Für diesen Stand ist keine bekannt.
func NextFix(purl string, fixes []string) string {
	p, _ := parsePurl(purl)
	next := ""
	for _, v := range fixes {
		if CompareVersions(p.pkgType, v, p.version) <= 0 {
			continue
		}
		if next == "" || CompareVersions(p.pkgType, v, next) < 0 {
			next = v
		}
	}
	return next
}

// detailFrom übersetzt einen OSV-Datensatz in die Beschreibung.
func detailFrom(v osvVuln) Detail {
	d := Detail{
		ID:            v.ID,
		Title:         v.Summary,
		Modified:      v.Modified,
		URL:           "https://osv.dev/vulnerability/" + v.ID,
		FixedVersions: map[string]string{},
		Aliases:       v.Aliases,
	}
	vectors := make([]string, 0, len(v.Severity))
	for _, sev := range v.Severity {
		vectors = append(vectors, sev.Score)
	}
	urgency := ""
	for _, a := range v.Affected {
		if a.EcosystemSpecific.Urgency != "" {
			urgency = a.EcosystemSpecific.Urgency
			break
		}
	}
	d.Severity = severityFrom(v.DatabaseSpecific.Severity, vectors, urgency)
	for _, a := range v.Affected {
		name := a.Package.Name
		if name == "" {
			continue
		}
		// Auch ohne behebende Version gehört die Distributionsversion dazu.
		addFixed(d.FixedVersions, a.Package.Ecosystem, name, "")
		for _, r := range a.Ranges {
			if r.Type == rangeGit {
				continue
			}
			for _, e := range r.Events {
				addFixed(d.FixedVersions, a.Package.Ecosystem, name, e.Fixed)
			}
		}
	}
	return d
}

// --- HTTP ---------------------------------------------------------------------

func (o *OSV) post(ctx context.Context, path string, body, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return o.do(req, out)
}

func (o *OSV) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.baseURL+path, nil)
	if err != nil {
		return err
	}
	return o.do(req, out)
}

// maxOSVBytes begrenzt eine Antwort (bis zu tausend Pakete je Anfrage).
const maxOSVBytes = 32 << 20

// do führt den Aufruf aus. Der eigene User-Agent ist kein Schmuck: Anonyme
// Standard-Agents laufen bei manchen Quellen in Sperren, und wer eine
// auffällige Last verursacht, soll erkennbar sein.
func (o *OSV) do(req *http.Request, out any) error {
	req.Header.Set("User-Agent", o.userAgent())
	req.Header.Set("Accept", "application/json")
	res, err := o.http.Do(req)
	if err != nil {
		return fmt.Errorf("osv-abfrage fehlgeschlagen: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("osv-abfrage fehlgeschlagen: http %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxOSVBytes)).Decode(out)
}
