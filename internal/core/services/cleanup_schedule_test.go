package services_test

import (
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// TestBereinigungLaeuftAuchOhneLogFrist: Die Bereinigung trägt auch die
// Aufbewahrung von Sicherungen, Routine-Protokollen und Verläufen. „Logs nie
// löschen" darf die nicht mit abschalten.
func TestBereinigungLaeuftAuchOhneLogFrist(t *testing.T) {
	env := newTestEnv(t)
	if err := env.DB().Model(&domain.GlobalSettings{}).Where("1 = 1").Update("log_retention_days", 0).Error; err != nil {
		t.Fatal(err)
	}
	if err := env.Scheduler.Reload(); err != nil {
		t.Fatal(err)
	}
	overview, err := env.Scheduler.Overview()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range overview {
		if entry.Kind == services.KindCleanup {
			return
		}
	}
	t.Error("keine bereinigung geplant")
}
