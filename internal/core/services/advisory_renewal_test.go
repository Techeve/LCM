package services_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/advisories"
	"LCM/internal/storage/repositories"
)

// renewalEnv meldet für jedes Paket die Kennungen ids mit dem Änderungsstempel
// *modified und beschreibt sie mit der Schwere *severity.
func renewalEnv(t *testing.T, ids []string, modified *time.Time, severity *string) *testEnv {
	t.Helper()
	env := newTestEnv(t)
	enableAdvisories(t, env, 0)
	seedPackages(t, env, "web01", domain.Package{Name: "openssl", Version: "3.0.1"})
	env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
		var out []advisories.Advisory
		for _, id := range ids {
			out = append(out, advisories.Advisory{ID: id, Modified: *modified})
		}
		return map[string][]advisories.Advisory{purls[0]: out}, nil
	}
	env.AdvSource.DetailsFunc = func(asked []string) (map[string]advisories.Detail, error) {
		out := map[string]advisories.Detail{}
		for _, id := range asked {
			out[id] = advisories.Detail{ID: id, Severity: *severity, Modified: *modified}
		}
		return out, nil
	}
	return env
}

func poll(t *testing.T, env *testEnv) {
	t.Helper()
	if _, err := env.Advisories.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
}

func onlyFinding(t *testing.T, env *testEnv) domain.AdvisoryFinding {
	t.Helper()
	var found []domain.AdvisoryFinding
	if err := env.DB().Find(&found).Error; err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Fatalf("erwartet einen Befund: %+v", found)
	}
	return found[0]
}

// TestAdvisoryPollHoltGeaenderteBeschreibungNeu: Eine spätere Höherstufung
// kommt an und meldet sich auch bei einem quittierten Befund wieder.
func TestAdvisoryPollHoltGeaenderteBeschreibungNeu(t *testing.T) {
	modified := time.Date(2026, 8, 1, 0, 0, 0, 123456789, time.UTC)
	severity := domain.SeverityMedium
	env := renewalEnv(t, []string{"CVE-1"}, &modified, &severity)
	poll(t, env)
	finding := onlyFinding(t, env)
	if err := repositories.NewAdvisoryRepository(env.DB()).Acknowledge(repositories.ScopeAll(), finding.ID, "admin", time.Now()); err != nil {
		t.Fatal(err)
	}

	poll(t, env)
	if env.AdvSource.DetailCalls != 1 {
		t.Errorf("unveränderter Stand: %d Abrufe, erwartet 1", env.AdvSource.DetailCalls)
	}

	modified, severity = modified.Add(24*time.Hour), domain.SeverityCritical
	poll(t, env)
	finding = onlyFinding(t, env)
	if finding.Severity != domain.SeverityCritical || finding.Acknowledged() {
		t.Errorf("Schwere %q, quittiert %v", finding.Severity, finding.Acknowledged())
	}
}

// TestAdvisoryPollErneuertOhneAenderungsstempelNachEinerWoche: Nennt die Quelle
// keinen Stand, entscheidet das Alter.
func TestAdvisoryPollErneuertOhneAenderungsstempelNachEinerWoche(t *testing.T) {
	var modified time.Time
	severity := domain.SeverityLow
	env := renewalEnv(t, []string{"CVE-1"}, &modified, &severity)
	poll(t, env)
	severity = domain.SeverityHigh

	for _, c := range []struct {
		age  time.Duration
		want string
	}{{6 * 24 * time.Hour, domain.SeverityLow}, {8 * 24 * time.Hour, domain.SeverityHigh}} {
		if err := env.DB().Model(&domain.AdvisoryDetail{}).Where("advisory_id = ?", "CVE-1").
			Update("fetched_at", time.Now().Add(-c.age)).Error; err != nil {
			t.Fatal(err)
		}
		poll(t, env)
		if got := onlyFinding(t, env).Severity; got != c.want {
			t.Errorf("Alter %s: Schwere %q, erwartet %q", c.age, got, c.want)
		}
	}
}

// TestAdvisoryPollErneuertInStapeln: Auf einmal wird nur eine begrenzte Zahl neu
// geholt. Was nicht beschrieben werden konnte, stellt sich hinten an.
func TestAdvisoryPollErneuertInStapeln(t *testing.T) {
	const total, batch = 600, 500
	ids := make([]string, total)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-%04d", i)
	}
	modified := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	severity := domain.SeverityLow
	env := renewalEnv(t, ids, &modified, &severity)
	poll(t, env)
	if got := len(env.AdvSource.DetailedIDs); got != total {
		t.Fatalf("unbekannte Kennungen werden alle geholt: %d", got)
	}

	modified = modified.Add(time.Hour)
	describe := env.AdvSource.DetailsFunc
	env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) { return nil, nil }
	env.AdvSource.DetailedIDs = nil
	poll(t, env)
	first := env.AdvSource.DetailedIDs
	if len(first) != batch {
		t.Fatalf("erster Stapel: %d, erwartet %d", len(first), batch)
	}

	env.AdvSource.DetailsFunc = describe
	env.AdvSource.DetailedIDs = nil
	poll(t, env)
	for _, id := range ids {
		if !slices.Contains(first, id) && !slices.Contains(env.AdvSource.DetailedIDs, id) {
			t.Fatalf("%s kam nie an die Reihe", id)
		}
	}
}

// TestAdvisoryPollErneuertAltesFormat: Frühere Versionen speicherten die
// behebende Version ohne Distributionsversion. Sie gilt nicht als sicher und
// wird neu geholt, auch wenn sich die Meldung nicht geändert hat.
func TestAdvisoryPollErneuertAltesFormat(t *testing.T) {
	cases := []struct {
		name, stored  string
		before, after string
	}{
		{"ohne Distributionsversion", "openssl=3.0.22", "", "3.5.7"},
		{"nur fremde Distributionsversion", "Debian:12/openssl=3.0.22,openssl=3.0.22", "", "3.5.7"},
		{"eigene Distributionsversion", "Debian:13/openssl=3.5.1,openssl=3.0.22", "3.5.1", "3.5.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			enableAdvisories(t, env, 0)
			id := seedPackages(t, env, "deb01", domain.Package{Name: "openssl", Version: "3.0.1"})
			if err := repositories.NewServerRepository(env.DB()).UpdateFields(id, map[string]any{"os_id": "debian", "os_version_id": "13", "package_manager": "apt"}); err != nil {
				t.Fatal(err)
			}
			modified := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
			if err := env.DB().Create(&domain.AdvisoryDetail{
				AdvisoryID: "CVE-1", Source: "osv", Kind: domain.AdvisoryKindVulnerability,
				FixedVersions: c.stored, Modified: modified, FetchedAt: time.Now(),
			}).Error; err != nil {
				t.Fatal(err)
			}
			env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
				return map[string][]advisories.Advisory{purls[0]: {{ID: "CVE-1", Modified: modified}}}, nil
			}
			env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) { return nil, nil }
			poll(t, env)
			if got := onlyFinding(t, env).FixedVersion; got != c.before {
				t.Errorf("vor der Erneuerung: Fix %q, erwartet %q", got, c.before)
			}

			env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) {
				return map[string]advisories.Detail{"CVE-1": {ID: "CVE-1", Modified: modified,
					FixedVersions: map[string]string{"Debian:13/openssl": "3.5.7"}}}, nil
			}
			poll(t, env)
			poll(t, env)
			if got := onlyFinding(t, env).FixedVersion; got != c.after {
				t.Errorf("nach der Erneuerung: Fix %q, erwartet %q", got, c.after)
			}
			if env.AdvSource.DetailCalls != 2 {
				t.Errorf("%d Abrufe, erwartet 2", env.AdvSource.DetailCalls)
			}
		})
	}
}

// TestAdvisoryPollAltesFormatTrenntDnfModuleWeiter: Bis zur Erneuerung darf ein
// Befund für die Modul-Ausgabe nicht an der normalen auftauchen.
func TestAdvisoryPollAltesFormatTrenntDnfModuleWeiter(t *testing.T) {
	env := newTestEnv(t)
	enableAdvisories(t, env, 0)
	seedPackages(t, env, "web01", domain.Package{Name: "nginx", Version: "2:1.20.1-28.el9"})
	if err := env.DB().Create(&domain.AdvisoryDetail{
		AdvisoryID: "RHSA-1", Source: "osv", Kind: domain.AdvisoryKindVulnerability,
		FixedVersions: "nginx=2:1.26.3-9.module+el9.8.0+2", FetchedAt: time.Now(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	env.AdvSource.QueryFunc = func(purls []string) (map[string][]advisories.Advisory, error) {
		return map[string][]advisories.Advisory{purls[0]: {{ID: "RHSA-1"}}}, nil
	}
	env.AdvSource.DetailsFunc = func([]string) (map[string]advisories.Detail, error) { return nil, nil }
	poll(t, env)
	var count int64
	if err := env.DB().Model(&domain.AdvisoryFinding{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("%d Befunde, erwartet keinen", count)
	}
}
