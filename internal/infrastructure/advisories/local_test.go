package advisories

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"LCM/internal/core/domain"
)

// dumpServer liefert ein Zip-Archiv mit den gegebenen OSV-Datensätzen unter
// dem Pfad, den auch der echte Bucket verwendet.
func dumpServer(t *testing.T, ecosystem string, records map[string]string) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range records {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	body := buf.Bytes()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+ecosystem+"/all.zip" {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
}

// debian12 ist ein Bestand mit den Paketen der Testmeldungen.
var debian12 = []string{"pkg:deb/debian/openssl?distro=debian-12", "pkg:deb/debian/bash?distro=debian-12"}

const opensslRecord = `{
  "id":"CVE-2026-1","summary":"Loch in openssl","modified":"2026-08-18T06:00:00Z",
  "aliases":["DSA-9999-1"],
  "database_specific":{"severity":"CRITICAL"},
  "affected":[
    {"package":{"name":"openssl","ecosystem":"Debian:12"},
     "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.14-1"}]}]},
    {"package":{"name":"openssl","ecosystem":"Debian:11"},
     "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.1w-1"}]}]}
  ]}`

const offenerRecord = `{
  "id":"CVE-2026-2","summary":"Ohne Fix","modified":"2026-08-18T06:00:00Z",
  "database_specific":{"severity":"HIGH"},
  "affected":[
    {"package":{"name":"bash","ecosystem":"Debian:12"},
     "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}
  ]}`

func mirrored(t *testing.T, dir string, purls ...string) *LocalOSV {
	t.Helper()
	srv := dumpServer(t, "Debian", map[string]string{
		"CVE-2026-1.json": opensslRecord,
		"CVE-2026-2.json": offenerRecord,
	})
	t.Cleanup(srv.Close)

	local := NewLocalOSV(dir, srv.URL)
	if _, err := local.Refresh(context.Background(), purls); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	return local
}

// TestLocalOhneKopieNichtVerfuegbar ist der wichtigste Test dieser Datei:
// Eine Quelle ohne Daten darf NICHT als verfügbar gelten. Täte sie es,
// meldete sie für jedes Paket „nichts gefunden" - ein sauberes Ergebnis für
// etwas, das nie geprüft wurde.
func TestLocalOhneKopieNichtVerfuegbar(t *testing.T) {
	local := NewLocalOSV(t.TempDir(), "")
	if local.Available() {
		t.Error("ohne gespiegelte Daten darf die Quelle nicht verfügbar sein")
	}
	if _, err := local.Query(context.Background(), []string{"pkg:deb/debian/openssl@3.0.11?distro=debian-12"}); err == nil {
		t.Error("Abfrage ohne Kopie muss einen Fehler ergeben, kein leeres Ergebnis")
	}
}

// TestLocalFindetBetroffeneVersion prüft den Kernfall: installierte Version
// unterhalb der behebenden gilt als betroffen, darüber nicht.
func TestLocalFindetBetroffeneVersion(t *testing.T) {
	local := mirrored(t, t.TempDir(), debian12...)
	if !local.Available() {
		t.Fatal("nach dem Spiegeln muss die Quelle verfügbar sein")
	}

	betroffen := "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"
	sauber := "pkg:deb/debian/openssl@3.0.14-1?distro=debian-12"
	got, err := local.Query(context.Background(), []string{betroffen, sauber})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got[betroffen]) != 1 || got[betroffen][0].ID != "CVE-2026-1" {
		t.Errorf("betroffene Version nicht erkannt: %+v", got[betroffen])
	}
	if len(got[sauber]) != 0 {
		t.Errorf("behobene Version darf nicht treffen: %+v", got[sauber])
	}
}

// TestLocalOhneFixBleibtBetroffen: Fehlt eine behebende Version, ist die
// Lücke offen - dann gilt jede installierte Version als betroffen. Genau
// dieser Fall darf nicht durchrutschen, nur weil keine Obergrenze dasteht.
func TestLocalOhneFixBleibtBetroffen(t *testing.T) {
	local := mirrored(t, t.TempDir(), debian12...)
	purl := "pkg:deb/debian/bash@5.2-15?distro=debian-12"
	got, err := local.Query(context.Background(), []string{purl})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got[purl]) != 1 {
		t.Errorf("offene Lücke muss treffen: %+v", got[purl])
	}
}

// TestLocalTrenntDistributionen: Dieselbe Meldung nennt je Distribution eine
// andere behebende Version. Wer das vermischt, erklärt einen Bookworm-Server
// anhand der Bullseye-Zahlen für sauber.
func TestLocalTrenntDistributionen(t *testing.T) {
	local := mirrored(t, t.TempDir(), append(debian12, "pkg:deb/debian/openssl?distro=debian-11")...)

	// 1.1.1w-1 behebt es auf Debian 11 - auf Debian 12 wäre dieselbe Version
	// weiterhin betroffen (dort behebt erst 3.0.14-1).
	bullseye := "pkg:deb/debian/openssl@1.1.1w-1?distro=debian-11"
	bookworm := "pkg:deb/debian/openssl@1.1.1w-1?distro=debian-12"
	got, err := local.Query(context.Background(), []string{bullseye, bookworm})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got[bullseye]) != 0 {
		t.Errorf("auf Debian 11 behoben, dürfte nicht treffen: %+v", got[bullseye])
	}
	if len(got[bookworm]) != 1 {
		t.Errorf("auf Debian 12 noch betroffen, müsste treffen: %+v", got[bookworm])
	}
}

// TestLocalKenntAlpine: Ohne eigenes Ökosystem fiel Alpine aus der lokalen
// Kopie ganz heraus. Der Datensatz ist wie bei OSV je Zweig geführt, die
// Vorab-Version 3.5.0_rc1 liegt unter dem Fix 3.5.0-r0.
func TestLocalKenntAlpine(t *testing.T) {
	srv := dumpServer(t, "Alpine", map[string]string{"ALPINE-CVE-2026-3.json": `{
	  "id":"ALPINE-CVE-2026-3","modified":"2026-08-18T06:00:00Z",
	  "affected":[{"package":{"name":"openssl","ecosystem":"Alpine:v3.22"},
	    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.5.0-r0"}]}]}]}`})
	t.Cleanup(srv.Close)
	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), []string{"pkg:apk/alpine/openssl?distro=alpine-3.22"}); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	vorab := "pkg:apk/alpine/openssl@3.5.0_rc1-r0?distro=alpine-3.22"
	alt := "pkg:apk/alpine/openssl@3.3.2-r0?distro=alpine-3.22"
	behoben := "pkg:apk/alpine/openssl@3.5.0-r0?distro=alpine-3.22"
	got, err := local.Query(context.Background(), []string{vorab, alt, behoben})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got[vorab]) != 1 || len(got[alt]) != 1 {
		t.Errorf("betroffene alpine-versionen nicht erkannt: %+v", got)
	}
	if len(got[behoben]) != 0 {
		t.Errorf("behobene alpine-version darf nicht treffen: %+v", got[behoben])
	}
}

// TestLocalSpiegeltNurGebrauchtes: Was nicht im Bestand vorkommt, wird auch
// nicht indiziert - sonst wäre die Kopie ein Vielfaches größer als nötig.
func TestLocalSpiegeltNurGebrauchtes(t *testing.T) {
	local := mirrored(t, t.TempDir(), debian12...)
	index, err := local.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for key := range index {
		if strings.HasPrefix(key, "Debian:11") {
			t.Errorf("nicht angefordertes Ökosystem im Index: %q", key)
		}
	}
}

// TestLocalSpiegeltNurPaketeImBestand: Der Dump von Ubuntu nennt Hunderte
// Kernel-Pakete. Alle im Index zu halten kostete LCM über 500 MB Speicher.
func TestLocalSpiegeltNurPaketeImBestand(t *testing.T) {
	local := mirrored(t, t.TempDir(), "pkg:deb/debian/bash?distro=debian-12")
	index, err := local.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(index) != 1 || len(index[indexKey("Debian:12", "bash")]) == 0 {
		t.Errorf("index = %+v, erwartet nur bash", index)
	}
}

// TestLocalLiefertBeschreibungen: Titel, Schwere, Fix-Version und Aliase
// stecken bereits im Index - ein zweiter Abruf wäre sinnlos.
func TestLocalLiefertBeschreibungen(t *testing.T) {
	local := mirrored(t, t.TempDir(), debian12...)
	got, err := local.Details(context.Background(), []string{"CVE-2026-1"})
	if err != nil {
		t.Fatalf("Details: %v", err)
	}
	d := got["CVE-2026-1"]
	if d.Severity != domain.SeverityCritical || d.Title == "" {
		t.Errorf("Beschreibung unvollständig: %+v", d)
	}
	if d.FixedVersions["openssl"] != "3.0.14-1" {
		t.Errorf("behebende Version falsch: %+v", d.FixedVersions)
	}
	if len(d.Aliases) != 1 || d.Aliases[0] != "DSA-9999-1" {
		t.Errorf("Aliase fehlen: %+v", d.Aliases)
	}
}

// TestEcosystemsForPurl prüft die Zuordnung Distro → OSV-Ökosystem, samt der
// bewussten Leerantwort für Unbekanntes: Lieber keine Aussage als eine
// falsche Zuordnung.
func TestEcosystemsForPurl(t *testing.T) {
	cases := map[string]string{
		"pkg:deb/debian/openssl@1?distro=debian-12":    "Debian:12",
		"pkg:deb/ubuntu/openssl@1?distro=ubuntu-22.04": "Ubuntu:22.04:LTS",
		"pkg:deb/ubuntu/openssl@1?distro=ubuntu-25.04": "Ubuntu:25.04",
		"pkg:deb/ubuntu/openssl@1?distro=ubuntu-24.10": "Ubuntu:24.10",
		"pkg:rpm/rocky/openssl@1?distro=rocky-9":       "Rocky Linux:9",
		"pkg:apk/alpine/openssl@1?distro=alpine-3.22":  "Alpine:v3.22",
		"pkg:rpm/rhel/openssl@1?distro=rhel-8":         "Red Hat:enterprise_linux:8::baseos Red Hat:enterprise_linux:8::appstream Red Hat:enterprise_linux:8::crb",
		"pkg:deb/exotic/openssl@1?distro=exotic-1":     "",
		"pkg:deb/debian/openssl@1":                     "",
		"kaputt":                                       "",
	}
	for purl, want := range cases {
		if got := strings.Join(EcosystemsForPurl(purl), " "); got != want {
			t.Errorf("EcosystemsForPurl(%q) = %q, erwartet %q", purl, got, want)
		}
	}
}

// TestRedHatAb10NenntDieUnterversionen: Ab Version 10 führt die Quelle keine
// Bereiche mehr, sondern jede Unterversion. Ein Server bekommt die Korrekturen
// mit der jeweils nächsten.
func TestRedHatAb10NenntDieUnterversionen(t *testing.T) {
	got := EcosystemsForPurl("pkg:rpm/rhel/openssl@1?distro=rhel-10")
	if len(got) != 11 || got[0] != "Red Hat:enterprise_linux:10.0" || got[10] != "Red Hat:enterprise_linux:10.10" {
		t.Errorf("ökosysteme = %q", got)
	}
}

// TestLocalQueryRedHatNenntMeldungenEinmal: Eine Meldung steht in mehreren
// Bereichen, der Befund aber nur einmal.
func TestLocalQueryRedHatNenntMeldungenEinmal(t *testing.T) {
	aff := func(area string) string {
		return `{"package":{"name":"bash","ecosystem":"Red Hat:enterprise_linux:9::` + area + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:5.1.8-9.el9"}]}]}`
	}
	srv := dumpServer(t, "Red Hat", map[string]string{
		"RHSA-1.json": `{"id":"RHSA-1","affected":[` + aff("baseos") + `,` + aff("appstream") + `]}`,
	})
	defer srv.Close()

	const old, fixed = "pkg:rpm/rhel/bash@5.1.8-6.el9?distro=rhel-9", "pkg:rpm/rhel/bash@5.1.8-9.el9?distro=rhel-9"
	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), []string{old}); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	got, err := local.Query(context.Background(), []string{old, fixed})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got[old]) != 1 || len(got[fixed]) != 0 {
		t.Errorf("alt %+v, behoben %+v", got[old], got[fixed])
	}
}

// TestLocalUebergehtZurueckgezogeneMeldungen: Der Dump enthält sie weiter, die
// Online-Quelle nennt sie nicht mehr.
func TestLocalUebergehtZurueckgezogeneMeldungen(t *testing.T) {
	srv := dumpServer(t, "Debian", map[string]string{
		"CVE-2026-1.json": strings.Replace(opensslRecord, "{", `{"withdrawn":"2026-11-13T19:01:04Z",`, 1),
	})
	defer srv.Close()

	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), debian12); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	got, err := local.Query(context.Background(), []string{"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("zurückgezogene Meldung gefunden: %+v", got)
	}
}

// TestLocalRefreshUeberlebtKaputteDatensaetze: Eine unlesbare Einzeldatei
// darf den ganzen Spiegellauf nicht kippen.
func TestLocalRefreshUeberlebtKaputteDatensaetze(t *testing.T) {
	srv := dumpServer(t, "Debian", map[string]string{
		"kaputt.json":     `{ das ist kein json`,
		"CVE-2026-1.json": opensslRecord,
		"liesmich.txt":    "kein datensatz",
	})
	defer srv.Close()

	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), debian12); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	purl := "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"
	got, err := local.Query(context.Background(), []string{purl})
	if err != nil || len(got[purl]) != 1 {
		t.Errorf("der lesbare Datensatz muss trotzdem ankommen: %+v (%v)", got, err)
	}
}

// TestLocalWertetJedeSpanneAus: Eine Spanne kann mehrere Abschnitte nennen, in
// beliebiger Reihenfolge und mit letzter betroffener statt behebender Version.
// Commit-Spannen (GIT) sagen über Paketversionen nichts.
func TestLocalWertetJedeSpanneAus(t *testing.T) {
	const record = `{"id":"CVE-2026-3","modified":"2026-08-18T06:00:00Z","affected":[
		{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[
			{"type":"GIT","events":[{"introduced":"0"},{"fixed":"deadbeef"}]},
			{"type":"ECOSYSTEM","events":[{"introduced":"3.0"},{"introduced":"0"},{"fixed":"1.2"},{"introduced":"1.5"},{"fixed":"1.7"}]}]},
		{"package":{"name":"bash","ecosystem":"Debian:12"},"ranges":[
			{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"last_affected":"2.0"}]}]}]}`
	srv := dumpServer(t, "Debian", map[string]string{"CVE-2026-3.json": record})
	defer srv.Close()
	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), debian12); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	cases := []struct {
		pkg, version string
		want         bool
	}{
		{"openssl", "1.0", true}, {"openssl", "1.2", false}, {"openssl", "1.4", false}, {"openssl", "1.6", true},
		{"openssl", "1.7", false}, {"openssl", "2.0", false}, {"openssl", "3.5", true},
		{"bash", "0.9", false}, {"bash", "1.0", true}, {"bash", "2.0", true}, {"bash", "2.1", false},
	}
	for _, c := range cases {
		purl := "pkg:deb/debian/" + c.pkg + "@" + c.version + "?distro=debian-12"
		got, err := local.Query(context.Background(), []string{purl})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if (len(got[purl]) > 0) != c.want {
			t.Errorf("%s %s: getroffen %v, erwartet %v", c.pkg, c.version, !c.want, c.want)
		}
	}
	details, err := local.Details(context.Background(), []string{"CVE-2026-3"})
	if err != nil {
		t.Fatalf("Details: %v", err)
	}
	if got := details["CVE-2026-3"].FixedVersions["Debian:12/openssl"]; got != "1.2 1.7" {
		t.Errorf("behebende Versionen = %q, erwartet %q", got, "1.2 1.7")
	}
}

// TestLocalNenntAenderungsstempel: Daran erkennt der Dienst, dass eine
// gespeicherte Beschreibung überholt ist.
func TestLocalNenntAenderungsstempel(t *testing.T) {
	local := mirrored(t, t.TempDir(), debian12...)
	purl := "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"
	got, err := local.Query(context.Background(), []string{purl})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	want := time.Date(2026, 8, 18, 6, 0, 0, 0, time.UTC)
	if len(got[purl]) != 1 || !got[purl][0].Modified.Equal(want) {
		t.Errorf("Änderungsstempel fehlt: %+v", got[purl])
	}
}

// TestLocalBeschreibungNimmtDieHoechsteSchwere: Dieselbe Meldung ist je
// Distributionsstand verschieden dringend. Welcher Eintrag zuerst gelesen wird,
// darf nichts ändern, sonst schwankte die Schwere je Abruf.
func TestLocalBeschreibungNimmtDieHoechsteSchwere(t *testing.T) {
	const record = `{"id":"CVE-2026-4","modified":"2026-08-18T06:00:00Z","affected":[
		{"package":{"name":"openssl","ecosystem":"Debian:12"},"ecosystem_specific":{"urgency":"low"},
		 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
		{"package":{"name":"openssl","ecosystem":"Debian:11"},"ecosystem_specific":{"urgency":"high"},
		 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	srv := dumpServer(t, "Debian", map[string]string{"CVE-2026-4.json": record})
	defer srv.Close()
	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), append(debian12, "pkg:deb/debian/openssl?distro=debian-11")); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	for range 20 {
		details, err := local.Details(context.Background(), []string{"CVE-2026-4"})
		if err != nil {
			t.Fatalf("Details: %v", err)
		}
		if got := details["CVE-2026-4"].Severity; got != domain.SeverityHigh {
			t.Fatalf("Schwere = %q, erwartet %q", got, domain.SeverityHigh)
		}
	}
}
