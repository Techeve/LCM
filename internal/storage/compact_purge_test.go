package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// Gelöschte Klartext-Ausgaben aus der Zeit vor der Feldverschlüsselung stehen
// noch in freien Seiten. Ein einmaliges Verdichten entfernt sie aus Datei und
// WAL, auch wenn zu wenige Seiten frei sind, als dass es sich sonst lohnte.
func TestCompactDatabaseEntferntKlartextReste(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&appliedMigration{}); err != nil {
		t.Fatal(err)
	}
	add := func(output string) *domain.Job {
		job := &domain.Job{Type: "update", Name: "t", Status: domain.JobStatusSuccess, Output: output}
		if err := db.Create(job).Error; err != nil {
			t.Fatal(err)
		}
		return job
	}
	const secret = "GEHEIMER-KLARTEXT-EINER-ALTEN-AUSGABE"
	old := add(strings.Repeat(secret+"\n", 500))
	for range 200 {
		add(strings.Repeat("bleibt ", 1000))
	}
	if err := db.Delete(old).Error; err != nil {
		t.Fatal(err)
	}
	readable := func() bool {
		for _, suffix := range []string{"", "-wal"} {
			data, err := os.ReadFile(path + suffix)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(secret)) {
				return true
			}
		}
		return false
	}
	compact := func(free uint64) CompactResult {
		res, err := CompactDatabase(db, func() (uint64, bool) { return free, true })
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if !readable() {
		t.Fatal("Vorbedingung: der gelöschte Text müsste noch in der Datei stehen")
	}
	if res := compact(1); res.BytesBefore != 0 || !readable() {
		t.Fatalf("ohne Platz darf nichts laufen: %+v", res)
	}
	// Am nächsten Tag ist Platz da.
	if res := compact(1 << 40); res.BytesBefore == 0 {
		t.Fatalf("erwartet ein Verdichten: %+v", res)
	}
	if readable() {
		t.Error("der gelöschte Klartext steht noch in Datei oder WAL")
	}
	if res := compact(1 << 40); res.BytesBefore != 0 {
		t.Errorf("zweiter Lauf hat erneut verdichtet: %+v", res)
	}
}
