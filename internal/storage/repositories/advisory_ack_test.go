package repositories_test

import (
	"path/filepath"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/storage"
	"LCM/internal/storage/repositories"
)

// TestQuittierungVerfaelltWennSichDieLageAendert: Zur Kenntnis genommen ist der
// Befund, wie er war - nicht ein neues Auftreten, eine höhere Einstufung oder
// eine inzwischen bekannte Ausnutzung.
func TestQuittierungVerfaelltWennSichDieLageAendert(t *testing.T) {
	cases := []struct {
		name  string
		event func(t *testing.T, repo *repositories.AdvisoryRepository, reconcile func(severity ...string))
		kept  bool
	}{
		{"unverändert", func(_ *testing.T, _ *repositories.AdvisoryRepository, reconcile func(...string)) {
			reconcile("medium")
		}, true},
		{"niedriger eingestuft", func(_ *testing.T, _ *repositories.AdvisoryRepository, reconcile func(...string)) {
			reconcile("low")
		}, true},
		{"höher eingestuft", func(_ *testing.T, _ *repositories.AdvisoryRepository, reconcile func(...string)) {
			reconcile("critical")
		}, false},
		{"behoben und wieder da", func(_ *testing.T, _ *repositories.AdvisoryRepository, reconcile func(...string)) {
			reconcile()
			reconcile("medium")
		}, false},
		{"neu als ausgenutzt bekannt", func(t *testing.T, repo *repositories.AdvisoryRepository, _ func(...string)) {
			if _, err := repo.SetExploited([]string{"OSV-1"}); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := storage.Open(filepath.Join(t.TempDir(), "app.db"))
			if err != nil {
				t.Fatal(err)
			}
			if err := db.AutoMigrate(&domain.Server{}, &domain.AdvisoryFinding{}); err != nil {
				t.Fatal(err)
			}
			if err := db.Create(&domain.Server{Name: "web01"}).Error; err != nil {
				t.Fatal(err)
			}
			repo := repositories.NewAdvisoryRepository(db)
			reconcile := func(severity ...string) {
				var found []domain.AdvisoryFinding
				for _, s := range severity {
					found = append(found, domain.AdvisoryFinding{AdvisoryID: "OSV-1", Kind: "vulnerability",
						PackageName: "paket", InstalledVersion: "1", Severity: s})
				}
				if _, err := repo.Reconcile(1, "osv", found, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			current := func() domain.AdvisoryFinding {
				var finding domain.AdvisoryFinding
				if err := db.First(&finding).Error; err != nil {
					t.Fatal(err)
				}
				return finding
			}
			reconcile("medium")
			if err := repo.Acknowledge(repositories.ScopeAll(), current().ID, "admin", time.Now()); err != nil {
				t.Fatal(err)
			}

			tc.event(t, repo, reconcile)

			if got := current(); got.Acknowledged() != tc.kept {
				t.Errorf("quittiert=%v, erwartet %v", got.Acknowledged(), tc.kept)
			}
		})
	}
}

// TestBekannteAusnutzungLaesstDieQuittierung: Der tägliche Abgleich setzt die
// Markierung neu, das allein hebt eine Quittierung nicht wieder auf.
func TestBekannteAusnutzungLaesstDieQuittierung(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&domain.Server{}, &domain.AdvisoryFinding{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&domain.Server{Name: "web01"}).Error; err != nil {
		t.Fatal(err)
	}
	repo := repositories.NewAdvisoryRepository(db)
	found := []domain.AdvisoryFinding{{AdvisoryID: "OSV-1", PackageName: "paket", InstalledVersion: "1"}}
	if _, err := repo.Reconcile(1, "osv", found, time.Now()); err != nil {
		t.Fatal(err)
	}
	var finding domain.AdvisoryFinding
	if _, err := repo.SetExploited([]string{"OSV-1"}); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&finding).Error; err != nil {
		t.Fatal(err)
	}
	if err := repo.Acknowledge(repositories.ScopeAll(), finding.ID, "admin", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SetExploited([]string{"OSV-1"}); err != nil {
		t.Fatal(err)
	}
	var after domain.AdvisoryFinding
	if err := db.First(&after).Error; err != nil {
		t.Fatal(err)
	}
	if !after.Acknowledged() || !after.Exploited {
		t.Errorf("quittiert=%v ausgenutzt=%v", after.Acknowledged(), after.Exploited)
	}
}
