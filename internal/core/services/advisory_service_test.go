package services_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/advisories"
	"LCM/internal/storage/repositories"
)

// enableAdvisories schaltet die Frühwarnung ein (Standard ist aus).
func enableAdvisories(t *testing.T, env *testEnv, ttlMinutes int) {
	t.Helper()
	on := true
	if _, err := env.Settings.UpdateGlobal(services.GlobalSettingsInput{
		AdvisoryPollingEnabled:  &on,
		AdvisoryCacheTTLMinutes: &ttlMinutes,
	}, "admin"); err != nil {
		t.Fatalf("Einstellungen: %v", err)
	}
}

// verlaufsFilter liefert alle Befunde inklusive der behobenen.
func verlaufsFilter() repositories.AdvisoryFilter {
	return repositories.AdvisoryFilter{IncludeResolved: true, Page: 1, PageSize: 100}
}

// seedPackages legt einen Server mit Paketbestand an.
func seedPackages(t *testing.T, env *testEnv, name string, pkgs ...domain.Package) uint {
	t.Helper()
	id := joinTestServer(t, env, name)
	if err := repositories.NewServerRepository(env.DB()).ReplacePackages(id, pkgs); err != nil {
		t.Fatalf("Pakete setzen: %v", err)
	}
	return id
}

// TestAdvisoryPollFragtOpenSUSENachDemQuellpaket: Die Meldungen von openSUSE
// nennen das Quellpaket, installiert ist oft nur ein Teil daraus. Der Befund
// nennt das installierte Paket samt behebender Version.
func TestAdvisoryPollFragtOpenSUSENachDemQuellpaket(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 10)
	id := seedPackages(t, env, "suse01", domain.Package{Name: "libopenssl3", Version: "3.1.4-1.1", SourceName: "openssl-3"})
	servers := repositories.NewServerRepository(env.DB())
	if err := servers.UpdateFields(id, map[string]any{"os_id": "opensuse-leap", "os_version_id": "15.6", "package_manager": "zypper"}); err != nil {
		t.Fatal(err)
	}
	const purl = "pkg:rpm/opensuse.leap/openssl-3@3.1.4-1.1?distro=opensuse.leap-15.6"
	env.AdvSource.QueryFunc = func([]string) (map[string][]advisories.Advisory, error) {
		return map[string][]advisories.Advisory{purl: {{ID: "SUSE-SU-1"}}}, nil
	}
	env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) {
		return map[string]advisories.Detail{"SUSE-SU-1": {ID: "SUSE-SU-1", FixedVersions: map[string]string{"openssl-3": "3.1.4-5.1"}}}, nil
	}

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if !slices.Contains(env.AdvSource.QueriedPurls, purl) {
		t.Errorf("abgefragt: %q", env.AdvSource.QueriedPurls)
	}
	var found []domain.AdvisoryFinding
	if err := env.DB().Find(&found).Error; err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].PackageName != "libopenssl3" || found[0].FixedVersion != "3.1.4-5.1" {
		t.Errorf("befunde: %+v", found)
	}
}

// TestAdvisoryPollFragtDebianNachDemQuellpaket: Mehrere Pakete aus derselben
// Quelle ergeben eine Abfrage in deren Version und einen Befund, am Paket mit dem
// Namen der Quelle. Kernel-Pakete bleiben bei ihrem Namen, denn der Kernel hat
// Tausende Meldungen ohne Fix.
func TestAdvisoryPollFragtDebianNachDemQuellpaket(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 10)
	id := seedPackages(t, env, "deb01",
		domain.Package{Name: "bsdutils", Version: "1:2.38.1-5", SourceName: "util-linux", SourceVersion: "2.38.1-5"},
		domain.Package{Name: "linux-libc-dev", Version: "6.1-1", SourceName: "linux"},
		domain.Package{Name: "util-linux", Version: "2.38.1-5"},
		domain.Package{Name: "uuid-runtime", Version: "2.38.1-5", SourceName: "util-linux"})
	servers := repositories.NewServerRepository(env.DB())
	if err := servers.UpdateFields(id, map[string]any{"os_id": "debian", "os_version_id": "12", "package_manager": "apt"}); err != nil {
		t.Fatal(err)
	}
	const purl = "pkg:deb/debian/util-linux@2.38.1-5?distro=debian-12"
	env.AdvSource.QueryFunc = func([]string) (map[string][]advisories.Advisory, error) {
		return map[string][]advisories.Advisory{purl: {{ID: "DSA-1"}}}, nil
	}

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if want := []string{"pkg:deb/debian/linux-libc-dev@6.1-1?distro=debian-12", purl}; !slices.Equal(env.AdvSource.QueriedPurls, want) {
		t.Errorf("abgefragt: %q, erwartet %q", env.AdvSource.QueriedPurls, want)
	}
	var found []domain.AdvisoryFinding
	if err := env.DB().Find(&found).Error; err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].PackageName != "util-linux" {
		t.Errorf("befunde: %+v", found)
	}
}

// TestAdvisoryPollNenntFixDerEigenenVersion: Ein Debian 13 bekam die behebende
// Version von Debian 12 genannt, auch wenn es selbst noch keine gab.
func TestAdvisoryPollNenntFixDerEigenenVersion(t *testing.T) {
	fixes := map[string]string{"openssl": "3.0.22", "Debian:13/openssl": "3.5.7", "Debian:14/openssl": ""}
	for version, want := range map[string]string{"13": "3.5.7", "14": "", "12": ""} {
		env := newTestEnv(t)
		enableAdvisories(t, env, 10)
		id := seedPackages(t, env, "deb01", domain.Package{Name: "openssl", Version: "3.0.1"})
		if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, map[string]any{"os_id": "debian", "os_version_id": version, "package_manager": "apt"}); err != nil {
			t.Fatal(err)
		}
		env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
			return map[string][]advisories.Advisory{purls[0]: {{ID: "CVE-1"}}}, nil
		}
		env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) {
			return map[string]advisories.Detail{"CVE-1": {ID: "CVE-1", FixedVersions: fixes}}, nil
		}
		if _, err := env.Advisories.Poll(context.Background()); err != nil {
			t.Fatalf("Poll: %v", err)
		}
		var found []domain.AdvisoryFinding
		if err := env.DB().Find(&found).Error; err != nil {
			t.Fatal(err)
		}
		if len(found) != 1 || found[0].FixedVersion != want {
			t.Errorf("Debian %s: %+v, erwartet Fix %q", version, found, want)
		}
	}
}

// TestAdvisoryPollTrenntDnfModule: Eine Meldung für die Modul-Ausgabe eines
// Pakets betrifft die normale nicht und umgekehrt. Ihre Fix-Version gibt es dort
// nie, der Befund bliebe für immer offen.
func TestAdvisoryPollTrenntDnfModule(t *testing.T) {
	const normal, module = "2:1.20.1-28.el9", "2:1.24.0-4.module+el9.5.0+1"
	cases := []struct {
		installed, fixed string
		want             int
	}{
		{normal, "2:1.26.3-9.module+el9.8.0+2", 0},
		{module, "2:1.26.3-9.module+el9.8.0+2", 1},
		{module, "2:1.20.1-30.el9", 0},
		{normal, "2:1.20.1-30.el9", 1},
		{normal, "", 1},
	}
	for _, c := range cases {
		env := newTestEnv(t)
		enableAdvisories(t, env, 10)
		seedPackages(t, env, "web01", domain.Package{Name: "nginx", Version: c.installed})
		env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
			return map[string][]advisories.Advisory{purls[0]: {{ID: "RHSA-1"}}}, nil
		}
		env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) {
			return map[string]advisories.Detail{"RHSA-1": {ID: "RHSA-1", FixedVersions: map[string]string{"nginx": c.fixed}}}, nil
		}
		if _, err := env.Advisories.Poll(context.Background()); err != nil {
			t.Fatalf("Poll: %v", err)
		}
		var found []domain.AdvisoryFinding
		if err := env.DB().Find(&found).Error; err != nil {
			t.Fatal(err)
		}
		if len(found) != c.want {
			t.Errorf("%s, behoben in %q: %d Befunde, erwartet %d", c.installed, c.fixed, len(found), c.want)
		}
	}
}

// TestAdvisoryPollStandardmaessigAus: Die Frühwarnung schickt den
// Paketbestand an einen fremden Dienst - ohne ausdrückliche Zustimmung des
// Betreibers darf keine einzige Abfrage rausgehen.
func TestAdvisoryPollStandardmaessigAus(t *testing.T) {
	env := newTestEnv(t)
	seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.11"})

	out, err := env.Advisories.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if env.AdvSource.QueryCalls != 0 {
		t.Errorf("ohne Zustimmung darf nichts abgefragt werden, waren %d Aufrufe", env.AdvSource.QueryCalls)
	}
	if !strings.Contains(out, "ausgeschaltet") {
		t.Errorf("Zustand nicht benannt: %q", out)
	}
}

// TestAdvisoryPollLegtBefundAn prüft den Kernablauf: purl abfragen,
// Beschreibung nachholen, Befund je Server anlegen.
func TestAdvisoryPollLegtBefundAn(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 10)
	id := seedPackages(t, env, "web01",
		domain.Package{Name: "openssl", Version: "3.0.11"},
		domain.Package{Name: "bash", Version: "5.2"})

	env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
		out := map[string][]advisories.Advisory{}
		for _, p := range purls {
			if strings.Contains(p, "openssl") {
				out[p] = []advisories.Advisory{{ID: "CVE-2026-1"}}
			}
		}
		return out, nil
	}
	env.AdvSource.DetailsFunc = func(ids []string) (map[string]advisories.Detail, error) {
		return map[string]advisories.Detail{
			"CVE-2026-1": {
				ID: "CVE-2026-1", Severity: domain.SeverityCritical, Title: "Loch in openssl",
				FixedVersions: map[string]string{"openssl": "3.0.14"},
			},
		}, nil
	}

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}

	found, err := env.Advisories.ActiveForServer(id)
	if err != nil {
		t.Fatalf("ActiveForServer: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("erwartet 1 Befund, bekam %d", len(found))
	}
	f := found[0]
	if f.PackageName != "openssl" || f.InstalledVersion != "3.0.11" {
		t.Errorf("Paketbezug falsch: %+v", f)
	}
	if f.FixedVersion != "3.0.14" {
		t.Errorf("behebende Version fehlt: %q", f.FixedVersion)
	}
	if f.Severity != domain.SeverityCritical || f.Kind != domain.AdvisoryKindVulnerability {
		t.Errorf("Schwere/Art falsch: %+v", f)
	}
	if f.FirstSeenAt.IsZero() {
		t.Error("FirstSeenAt nicht gesetzt - ohne ihn ist kein Befund als „neu\" erkennbar")
	}
}

// TestAdvisoryPollErkenntSchadpaket: MAL-Kennungen sind Schadpakete und
// gelten immer als kritisch - auch wenn die Quelle gar keine Schwere führt.
func TestAdvisoryPollErkenntSchadpaket(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 10)
	id := seedPackages(t, env, "web01", domain.Package{Name: "leftpad", Version: "1.0.0"})

	env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
		out := map[string][]advisories.Advisory{}
		for _, p := range purls {
			out[p] = []advisories.Advisory{{ID: "MAL-2026-42"}}
		}
		return out, nil
	}
	// Bewusst OHNE Schwere-Angabe - genau der Fall, der ohne Sonderregel
	// unter jeder Schwelle durchrutschen würde.
	env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) {
		return map[string]advisories.Detail{"MAL-2026-42": {ID: "MAL-2026-42", Title: "Backdoor"}}, nil
	}

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	found, _ := env.Advisories.ActiveForServer(id)
	if len(found) != 1 {
		t.Fatalf("erwartet 1 Befund, bekam %d", len(found))
	}
	if found[0].Kind != domain.AdvisoryKindMalware {
		t.Errorf("MAL-Kennung muss als Schadpaket gelten: %+v", found[0])
	}
	if got := found[0].EffectiveSeverity(); got != domain.SeverityCritical {
		t.Errorf("Schadpaket muss kritisch wirken, war %q", got)
	}
}

// TestAdvisoryPollNutztZwischenspeicher: Beim zweiten Durchgang innerhalb der
// TTL darf kein purl erneut nach außen gehen.
func TestAdvisoryPollNutztZwischenspeicher(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 30)
	seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.11"})

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	first := len(env.AdvSource.QueriedPurls)
	if first == 0 {
		t.Fatal("der erste Durchgang muss abfragen")
	}
	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if len(env.AdvSource.QueriedPurls) != first {
		t.Errorf("zweiter Durchgang hat erneut abgefragt: %d → %d", first, len(env.AdvSource.QueriedPurls))
	}
}

// TestAdvisoryPollOhneZwischenspeicher: TTL 0 schaltet ihn ab - dann fragt
// jeder Durchgang wieder alles.
func TestAdvisoryPollOhneZwischenspeicher(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 0)
	seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.11"})

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	first := len(env.AdvSource.QueriedPurls)
	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if len(env.AdvSource.QueriedPurls) != 2*first {
		t.Errorf("ohne Zwischenspeicher muss erneut abgefragt werden: %d → %d", first, len(env.AdvSource.QueriedPurls))
	}
}

// TestAdvisoryPollFragtGleichePaketeNurEinmal: Der eigentliche Spar-Hebel -
// eine Flotte mit gleichem Bestand ergibt eine einzige Abfrage je purl.
func TestAdvisoryPollFragtGleichePaketeNurEinmal(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 10)
	pkg := domain.Package{Name: "openssl", Version: "3.0.11"}
	seedPackages(t, env, "web01", pkg)
	seedPackages(t, env, "web02", pkg)
	seedPackages(t, env, "web03", pkg)

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(env.AdvSource.QueriedPurls) != 1 {
		t.Errorf("drei gleiche Server müssen einen purl ergeben, waren %d: %v",
			len(env.AdvSource.QueriedPurls), env.AdvSource.QueriedPurls)
	}
}

// TestAdvisoryPollBehebtUndOeffnetWieder: Verschwindet ein Befund, wird er
// als behoben markiert statt gelöscht; taucht er wieder auf, wird derselbe
// Eintrag wiedereröffnet - FirstSeenAt bleibt erhalten.
func TestAdvisoryPollBehebtUndOeffnetWieder(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 0) // ohne Zwischenspeicher, damit jeder Lauf zählt
	id := seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.11"})

	betroffen := true
	env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
		out := map[string][]advisories.Advisory{}
		if betroffen {
			for _, p := range purls {
				out[p] = []advisories.Advisory{{ID: "CVE-2026-1"}}
			}
		}
		return out, nil
	}

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	before, _ := env.Advisories.ActiveForServer(id)
	if len(before) != 1 {
		t.Fatalf("erwartet 1 offenen Befund, bekam %d", len(before))
	}
	firstSeen := before[0].FirstSeenAt

	betroffen = false
	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if open, _ := env.Advisories.ActiveForServer(id); len(open) != 0 {
		t.Errorf("Befund müsste behoben sein, sind noch %d offen", len(open))
	}
	// Der Eintrag bleibt als Verlauf stehen.
	page, err := env.Advisories.Global(repositories.ScopeAll(), verlaufsFilter())
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("Verlauf fehlt: %v / %d Zeilen", err, len(page.Items))
	}
	if page.Items[0].ResolvedAt == nil {
		t.Error("behobener Befund braucht ResolvedAt")
	}

	betroffen = true
	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll 3: %v", err)
	}
	again, _ := env.Advisories.ActiveForServer(id)
	if len(again) != 1 {
		t.Fatalf("Befund müsste wiedereröffnet sein, sind %d offen", len(again))
	}
	if !again[0].FirstSeenAt.Equal(firstSeen) {
		t.Error("Wiedereröffnung darf FirstSeenAt nicht überschreiben")
	}
	all, _ := env.Advisories.Global(repositories.ScopeAll(), verlaufsFilter())
	if len(all.Items) != 1 {
		t.Errorf("Wiedereröffnung darf keinen zweiten Eintrag anlegen, sind %d", len(all.Items))
	}
}

// TestAdvisoryPollFehlerErzeugtJob: Eine unerreichbare Quelle darf nicht
// stillschweigend verpuffen - sonst hielte man sich für gewarnt, ohne es zu
// sein. Der Erfolgsfall bleibt dagegen leise (96 Läufe pro Tag).
func TestAdvisoryPollFehlerErzeugtJob(t *testing.T) {
	env := newTestEnv(t)
	// Ohne Zwischenspeicher, sonst fragt der zweite Durchgang gar nicht erst
	// an (Treffer aus dem ersten) und koennte damit auch nicht scheitern.
	enableAdvisories(t, env, 0)
	seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.11"})

	// Gezielt nach den Jobs der Fruehwarnung filtern: Das Aufnehmen des
	// Test-Servers legt selbst Jobs an.
	pollJobs := repositories.JobFilter{NameQuery: "Fruehwarnung", Limit: 10}

	env.Executor.RunAdvisoryPoll("scheduler")
	if _, total, _ := env.Jobs.HistoryFiltered(repositories.ScopeAll(), pollJobs); total != 0 {
		t.Errorf("erfolgreicher Durchgang darf keinen Job erzeugen, fand %d", total)
	}

	env.AdvSource.QueryFunc = func([]string) (map[string][]advisories.Advisory, error) {
		return nil, errors.New("osv-abfrage fehlgeschlagen: http 503")
	}
	env.Executor.RunAdvisoryPoll("scheduler")

	jobs, total, err := env.Jobs.HistoryFiltered(repositories.ScopeAll(), pollJobs)
	if err != nil || total != 1 {
		t.Fatalf("erwartet genau 1 Fehler-Job, bekam %d (%v)", total, err)
	}
	if jobs[0].Status != "failed" {
		t.Errorf("Job sollte failed sein, war %q", jobs[0].Status)
	}
}

// TestAdvisoryCacheTTLBegrenzt: Ein zu hoher Wert wird auf das Maximum
// gekappt - der Zwischenspeicher darf die Frühwarnung nicht länger blind
// machen als vorgesehen.
func TestAdvisoryCacheTTLBegrenzt(t *testing.T) {
	env := newTestEnv(t)
	zuHoch := 240
	got, err := env.Settings.UpdateGlobal(services.GlobalSettingsInput{AdvisoryCacheTTLMinutes: &zuHoch}, "admin")
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got.AdvisoryCacheTTLMinutes != domain.AdvisoryCacheTTLMax {
		t.Errorf("erwartet Deckelung auf %d, war %d", domain.AdvisoryCacheTTLMax, got.AdvisoryCacheTTLMinutes)
	}
}

// TestAdvisoryCacheTTLUnterPollTakt: Ein Wert unterhalb des Poll-Takts wird
// angehoben. Er war die stille Fehlkonfiguration schlechthin - der
// Zwischenspeicher galt als eingeschaltet, lief aber vor dem nächsten
// Durchgang ab: jeder Lauf fragte alles neu UND schrieb alles neu.
func TestAdvisoryCacheTTLUnterPollTakt(t *testing.T) {
	env := newTestEnv(t)
	for _, zuKlein := range []int{1, 10, domain.AdvisoryCacheTTLMin - 1} {
		got, err := env.Settings.UpdateGlobal(
			services.GlobalSettingsInput{AdvisoryCacheTTLMinutes: &zuKlein}, "admin")
		if err != nil {
			t.Fatalf("Einstellungen (%d): %v", zuKlein, err)
		}
		if got.AdvisoryCacheTTLMinutes != domain.AdvisoryCacheTTLMin {
			t.Errorf("TTL %d sollte auf %d angehoben werden, war %d",
				zuKlein, domain.AdvisoryCacheTTLMin, got.AdvisoryCacheTTLMinutes)
		}
	}

	// 0 bleibt 0: „aus" ist eine gültige Entscheidung, keine Fehlkonfiguration.
	aus := 0
	got, err := env.Settings.UpdateGlobal(
		services.GlobalSettingsInput{AdvisoryCacheTTLMinutes: &aus}, "admin")
	if err != nil {
		t.Fatalf("Einstellungen (0): %v", err)
	}
	if got.AdvisoryCacheTTLMinutes != 0 {
		t.Errorf("TTL 0 muss 0 bleiben, war %d", got.AdvisoryCacheTTLMinutes)
	}
}

// TestAdvisoryPollLokaleQuelleOhneZwischenspeicher: Bei der lokalen Kopie
// schreibt der Durchgang KEINE Cache-Einträge. Der Zwischenspeicher schont
// fremde Dienste - eine Abfrage im eigenen Haus hat nichts zu schonen, und
// das Schreiben aller Einträge je Durchgang war reine Last.
func TestAdvisoryPollLokaleQuelleOhneZwischenspeicher(t *testing.T) {
	env := newTestEnv(t)
	env.AdvSource.IsLocal = true
	enableAdvisories(t, env, 30)
	seedPackages(t, env, "web01",
		domain.Package{Name: "openssl", Version: "3.0.11"},
		domain.Package{Name: "bash", Version: "5.2"})

	for i := 1; i <= 2; i++ {
		if _, err := env.Advisories.Poll(context.Background()); err != nil {
			t.Fatalf("Poll %d: %v", i, err)
		}
	}

	var entries int64
	if err := env.DB().Table("advisory_cache_entries").Count(&entries).Error; err != nil {
		t.Fatalf("Cache-Einträge zählen: %v", err)
	}
	if entries != 0 {
		t.Errorf("lokale Quelle darf den Zwischenspeicher nicht füllen, waren %d Einträge", entries)
	}

	// Und die Trefferquote bleibt unberührt - eine Null dort hieße sonst
	// „wirkungslos", obwohl er schlicht nicht befragt wurde.
	rep, err := env.Advisories.CacheStats()
	if err != nil {
		t.Fatalf("CacheStats: %v", err)
	}
	if rep.Advisory.Runs != 0 {
		t.Errorf("übergangener Zwischenspeicher darf nicht mitgezählt werden: %d Durchgänge", rep.Advisory.Runs)
	}
}

// TestAdvisoryPollTTLNullSchreibtNichts: Auch der abgeschaltete
// Zwischenspeicher schrieb bisher bei jedem Durchgang alle Einträge - er war
// damit teurer als der eingeschaltete.
func TestAdvisoryPollTTLNullSchreibtNichts(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 0)
	seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.11"})

	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}

	var entries int64
	if err := env.DB().Table("advisory_cache_entries").Count(&entries).Error; err != nil {
		t.Fatalf("Cache-Einträge zählen: %v", err)
	}
	if entries != 0 {
		t.Errorf("abgeschalteter Zwischenspeicher darf nichts schreiben, waren %d Einträge", entries)
	}
}

// TestAdvisoryPollNenntNaechsteBehebendeVersion: Nennt eine Meldung mehrere
// behebende Versionen, zählt die nächste über der installierten. Gibt es keine,
// bleibt die Angabe leer.
func TestAdvisoryPollNenntNaechsteBehebendeVersion(t *testing.T) {
	for installed, want := range map[string]string{"1.0": "1.2", "1.6": "1.7", "3.5": ""} {
		env := newTestEnv(t)
		enableAdvisories(t, env, 10)
		id := seedPackages(t, env, "deb01", domain.Package{Name: "openssl", Version: installed})
		if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, map[string]any{"os_id": "debian", "os_version_id": "12", "package_manager": "apt"}); err != nil {
			t.Fatal(err)
		}
		env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
			return map[string][]advisories.Advisory{purls[0]: {{ID: "CVE-1"}}}, nil
		}
		env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) {
			return map[string]advisories.Detail{"CVE-1": {ID: "CVE-1", FixedVersions: map[string]string{"Debian:12/openssl": "1.2 1.7"}}}, nil
		}
		if _, err := env.Advisories.Poll(context.Background()); err != nil {
			t.Fatalf("Poll: %v", err)
		}
		var found []domain.AdvisoryFinding
		if err := env.DB().Find(&found).Error; err != nil {
			t.Fatal(err)
		}
		if len(found) != 1 || found[0].FixedVersion != want {
			t.Errorf("installiert %s: %+v, erwartet Fix %q", installed, found, want)
		}
	}
}
