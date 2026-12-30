package advisories

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"LCM/internal/core/domain"
)

// TestOSVQueryOrdnetErgebnisseDenPurlsZu: Die Antwort von querybatch ist
// positionsgleich zur Anfrage - dieser Test hält fest, dass die Zuordnung
// darüber läuft und nicht über irgendeine Kennung im Ergebnis.
func TestOSVQueryOrdnetErgebnisseDenPurlsZu(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			t.Errorf("unerwarteter Pfad %q", r.URL.Path)
		}
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "LCM/") {
			t.Errorf("eigener User-Agent fehlt: %q", got)
		}
		body, _ := io.ReadAll(r.Body)
		var req osvBatchRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("Anfrage nicht lesbar: %v", err)
		}
		if len(req.Queries) != 3 {
			t.Fatalf("erwartet 3 Anfragen, bekam %d", len(req.Queries))
		}
		// Zweiter purl sauber, erster und dritter betroffen.
		io.WriteString(w, `{"results":[
		  {"vulns":[{"id":"CVE-2026-1","modified":"2026-08-18T06:00:00Z"}]},
		  {},
		  {"vulns":[{"id":"MAL-2026-9","modified":"2026-08-18T07:00:00Z"}]}
		]}`)
	}))
	defer srv.Close()

	purls := []string{"pkg:deb/debian/openssl@3.0.11", "pkg:deb/debian/bash@5.2", "pkg:npm/left-pad@1.0.0"}
	got, err := NewOSV(srv.URL).Query(context.Background(), purls)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("erwartet 2 betroffene purls, bekam %d", len(got))
	}
	if got[purls[0]][0].ID != "CVE-2026-1" {
		t.Errorf("erster purl falsch zugeordnet: %+v", got[purls[0]])
	}
	if _, ok := got[purls[1]]; ok {
		t.Error("sauberer purl darf keinen Eintrag haben")
	}
	if got[purls[2]][0].ID != "MAL-2026-9" {
		t.Errorf("dritter purl falsch zugeordnet: %+v", got[purls[2]])
	}
}

// TestQueryPurlUebersetztDebian hält den Fund fest, der ohne Prüfung gegen
// den echten Dienst unentdeckt geblieben wäre: Mit "?distro=debian-12"
// antwortet api.osv.dev mit NULL Treffern - nicht mit einem Fehler, sondern
// mit einem sauberen Ergebnis. Erwartet wird dort der Codename.
func TestQueryPurlUebersetztDebian(t *testing.T) {
	cases := map[string]string{
		// Debian: Version → Codename.
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=bookworm",
		"pkg:deb/debian/bash@5.2-15?distro=debian-11":              "pkg:deb/debian/bash@5.2-15?distro=bullseye",
		// Unbekannte Debian-Version: lieber ohne Qualifier fragen (und
		// womöglich zu viel melden) als still nichts zu finden.
		"pkg:deb/debian/bash@5.2-15?distro=debian-99": "pkg:deb/debian/bash@5.2-15",
		// Andere Distributionen: Qualifier weg, OSV wertet ihn nicht aus.
		"pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?distro=ubuntu-22.04": "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10",
		// Ohne Qualifier bleibt alles, wie es ist.
		"pkg:npm/left-pad@1.0.0": "pkg:npm/left-pad@1.0.0",
	}
	for in, want := range cases {
		if got := queryPurl(in); got != want {
			t.Errorf("queryPurl(%q)\n  = %q\n  erwartet %q", in, got, want)
		}
	}
}

// TestQueriesForRPMNennenDasOekosystem: Die Quelle kennt die RPM-Distributionen
// im purl unter anderen Namen und mischt dann ihre Hauptversionen.
func TestQueriesForRPMNennenDasOekosystem(t *testing.T) {
	cases := map[string][]string{
		"rocky/bash@5.1-1?distro=rocky-9":                    {"Rocky Linux:9"},
		"almalinux/bash@5.1-1?distro=almalinux-9":            {"AlmaLinux:9"},
		"opensuse.leap/bash@5.1-1?distro=opensuse.leap-15.6": {"openSUSE:Leap 15.6"},
		"rhel/bash@5.1-1?distro=rhel-9":                      {"Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9::crb"},
	}
	for purl, ecosystems := range cases {
		var want []osvQuery
		for _, eco := range ecosystems {
			want = append(want, osvQuery{Package: osvPackage{Name: "bash", Ecosystem: eco}, Version: "5.1-1"})
		}
		if got := queriesFor("pkg:rpm/" + purl); !slices.Equal(got, want) {
			t.Errorf("%s: %+v, erwartet %+v", purl, got, want)
		}
	}
}

// TestQueryFuehrtBereicheZusammen: Red Hat braucht mehrere Abfragen je Paket.
// Ihre Antworten gehören zu demselben purl, jede Meldung nur einmal, und der
// nächste purl darf nicht verrutschen.
func TestQueryFuehrtBereicheZusammen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"results":[{"vulns":[{"id":"RHSA-1"}]},{"vulns":[{"id":"RHSA-1"},{"id":"RHSA-2"}]},{},{"vulns":[{"id":"DSA-1"}]}]}`)
	}))
	defer srv.Close()

	const rhel, deb = "pkg:rpm/rhel/bash@5.1-1?distro=rhel-9", "pkg:deb/debian/bash@5.2-15?distro=debian-12"
	got, err := NewOSV(srv.URL).Query(context.Background(), []string{rhel, deb})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got[rhel]) != 2 || got[rhel][0].ID != "RHSA-1" || got[rhel][1].ID != "RHSA-2" {
		t.Errorf("rhel: %+v", got[rhel])
	}
	if len(got[deb]) != 1 || got[deb][0].ID != "DSA-1" {
		t.Errorf("debian: %+v", got[deb])
	}
}

// TestQueryForAlpineNenntDasOekosystem: Für einen apk-purl liefert
// api.osv.dev nichts, mit oder ohne Qualifier. Alpine fragt deshalb über
// Name, Ökosystem und Version; alle anderen bleiben beim purl.
func TestQueryForAlpineNenntDasOekosystem(t *testing.T) {
	got := queriesFor("pkg:apk/alpine/openssl@3.1.4-r0?distro=alpine-3.19")[0]
	want := osvQuery{Package: osvPackage{Name: "openssl", Ecosystem: "Alpine:v3.19"}, Version: "3.1.4-r0"}
	if got != want {
		t.Errorf("alpine-abfrage = %+v, erwartet %+v", got, want)
	}
	deb := queriesFor("pkg:deb/debian/bash@5.2-15?distro=debian-12")[0]
	if deb.Package.Purl != "pkg:deb/debian/bash@5.2-15?distro=bookworm" || deb.Version != "" {
		t.Errorf("debian-abfrage verändert: %+v", deb)
	}
	body, _ := json.Marshal(got)
	if strings.Contains(string(body), `"purl"`) {
		t.Errorf("leerer purl darf nicht mitgehen: %s", body)
	}
}

// TestOSVQueryMeldetVersetzteAntwort: Kommen weniger Ergebnisse zurück als
// angefragt, wäre jede Zuordnung ab der Lücke falsch - und zwar unbemerkt.
// Deshalb ist das ein Fehler und keine Kürzung.
func TestOSVQueryMeldetVersetzteAntwort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"results":[{}]}`)
	}))
	defer srv.Close()

	_, err := NewOSV(srv.URL).Query(context.Background(), []string{"a", "b"})
	if err == nil {
		t.Fatal("versetzte Antwort muss einen Fehler ergeben")
	}
	if !strings.Contains(err.Error(), "antworten auf") {
		t.Errorf("Fehlertext benennt die Ursache nicht: %v", err)
	}
}

// TestOSVDetailsLiestSchwereUndFix prüft die Übersetzung eines
// OSV-Datensatzes: Schwere normalisiert, behebende Version je Paket.
func TestOSVDetailsLiestSchwereUndFix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/CVE-2026-1" {
			t.Errorf("unerwarteter Pfad %q", r.URL.Path)
		}
		io.WriteString(w, `{
		  "id":"CVE-2026-1","summary":"Pufferueberlauf in openssl",
		  "modified":"2026-08-18T06:00:00Z",
		  "database_specific":{"severity":"CRITICAL"},
		  "affected":[{"package":{"name":"openssl"},
		    "ranges":[{"events":[{"introduced":"0"},{"fixed":"3.0.14-1"}]}]}]
		}`)
	}))
	defer srv.Close()

	got, err := NewOSV(srv.URL).Details(context.Background(), []string{"CVE-2026-1"})
	if err != nil {
		t.Fatalf("Details: %v", err)
	}
	d := got["CVE-2026-1"]
	if d.Severity != domain.SeverityCritical {
		t.Errorf("Schwere falsch: %q", d.Severity)
	}
	if d.FixedVersions["openssl"] != "3.0.14-1" {
		t.Errorf("behebende Version falsch: %+v", d.FixedVersions)
	}
	if d.Title == "" || d.URL == "" {
		t.Errorf("Titel/URL fehlen: %+v", d)
	}
}

// TestOSVDetailsUeberspringtFehler: Eine nicht abrufbare Beschreibung darf
// den Durchgang nicht abbrechen - der Befund steht ja bereits fest, es fehlt
// nur sein Titel.
func TestOSVDetailsUeberspringtFehler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "kaputt") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.WriteString(w, `{"id":"CVE-2026-2","summary":"ok","modified":"2026-08-18T06:00:00Z"}`)
	}))
	defer srv.Close()

	got, err := NewOSV(srv.URL).Details(context.Background(), []string{"kaputt", "CVE-2026-2"})
	if err != nil {
		t.Fatalf("Details darf nicht scheitern: %v", err)
	}
	if _, ok := got["kaputt"]; ok {
		t.Error("fehlgeschlagene Kennung darf kein Ergebnis liefern")
	}
	if got["CVE-2026-2"].Title != "ok" {
		t.Error("die abrufbare Beschreibung fehlt")
	}
}

// TestOSVQueryTeiltGrosseMengenAuf belegt, dass mehr als osvBatchSize purls
// über mehrere Aufrufe gehen - die API nimmt nicht mehr auf einmal an.
func TestOSVQueryTeiltGrosseMengenAuf(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		var req osvBatchRequest
		json.Unmarshal(body, &req)
		if len(req.Queries) > osvBatchSize {
			t.Errorf("Block zu groß: %d", len(req.Queries))
		}
		w.Write([]byte(`{"results":[` + strings.TrimSuffix(strings.Repeat("{},", len(req.Queries)), ",") + `]}`))
	}))
	defer srv.Close()

	purls := make([]string, osvBatchSize+5)
	for i := range purls {
		purls[i] = "pkg:deb/debian/p" + string(rune('a'+i%26))
	}
	if _, err := NewOSV(srv.URL).Query(context.Background(), purls); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if calls != 2 {
		t.Errorf("erwartet 2 Aufrufe, waren %d", calls)
	}
}

// TestOSVDetailsGleichzeitig: Der erste Durchgang braucht Tausende Beschreibungen,
// einzeln nacheinander dauerte er viele Minuten. Mehr als osvDetailWorkers gehen
// nie zugleich hinaus, und eine fehlende hält die übrigen nicht auf.
func TestOSVDetailsGleichzeitig(t *testing.T) {
	var active, peak atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		if id == "ID-7" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"id":%q}`, id)
	}))
	defer srv.Close()

	var ids []string
	for i := range 40 {
		ids = append(ids, fmt.Sprintf("ID-%d", i))
	}
	got, err := NewOSV(srv.URL).Details(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 39 || got["ID-39"].ID != "ID-39" {
		t.Errorf("%d Beschreibungen, erwartet 39", len(got))
	}
	if p := peak.Load(); p < 2 || p > osvDetailWorkers {
		t.Errorf("%d Abrufe zugleich, erlaubt 2 bis %d", p, osvDetailWorkers)
	}
}

// TestDetailFromNenntFixJeDistribution: Dieselbe Lücke ist in Debian 12 behoben und
// in Debian 13 noch offen oder in anderer Version. Erweiterte Ausgaben, die LCM
// nicht abfragt, bleiben weg.
func TestDetailFromNenntFixJeDistribution(t *testing.T) {
	var v osvVuln
	record := `{"id":"CVE-1","affected":[
		{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"events":[{"fixed":"3.0.22"}]}]},
		{"package":{"name":"openssl","ecosystem":"Debian:13"},"ranges":[{"events":[{"fixed":"3.5.7"}]}]},
		{"package":{"name":"openssl","ecosystem":"Debian:14"},"ranges":[{"events":[{"introduced":"0"}]}]},
		{"package":{"name":"openssl","ecosystem":"Ubuntu:Pro:20.04:LTS"},"ranges":[{"events":[{"fixed":"1.1.1"}]}]}]}`
	if err := json.Unmarshal([]byte(record), &v); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"openssl": "3.0.22", "Debian:12/openssl": "3.0.22", "Debian:13/openssl": "3.5.7", "Debian:14/openssl": ""}
	if got := detailFrom(v).FixedVersions; !maps.Equal(got, want) {
		t.Errorf("fix-versionen = %v, erwartet %v", got, want)
	}
}

// TestDetailFromNenntJedeBehebendeVersion: Mehrere Abschnitte haben je eine
// eigene behebende Version; Commit-Spannen (GIT) nennen keine Paketversion.
func TestDetailFromNenntJedeBehebendeVersion(t *testing.T) {
	var v osvVuln
	record := `{"id":"CVE-1","affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[
		{"type":"GIT","events":[{"introduced":"0"},{"fixed":"deadbeef"}]},
		{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2"},{"introduced":"1.5"},{"fixed":"1.7"}]}]}]}`
	if err := json.Unmarshal([]byte(record), &v); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"openssl": "1.2", "Debian:12/openssl": "1.2 1.7"}
	if got := detailFrom(v).FixedVersions; !maps.Equal(got, want) {
		t.Errorf("fix-versionen = %v, erwartet %v", got, want)
	}
}

// TestDetailFromOhneFreieVersionUnterDemPaketnamen: Eine Version aus der
// erweiterten Ausgabe gilt für keine normale Installation.
func TestDetailFromOhneFreieVersionUnterDemPaketnamen(t *testing.T) {
	var v osvVuln
	record := `{"id":"CVE-1","affected":[
		{"package":{"name":"openssl","ecosystem":"Ubuntu:Pro:18.04:LTS"},"ranges":[{"events":[{"fixed":"1.1.1"}]}]}]}`
	if err := json.Unmarshal([]byte(record), &v); err != nil {
		t.Fatal(err)
	}
	if got := detailFrom(v).FixedVersions; len(got) != 0 {
		t.Errorf("fix-versionen = %v, erwartet keine", got)
	}
}
