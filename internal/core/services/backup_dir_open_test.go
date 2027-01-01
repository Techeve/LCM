package services

import (
	"os"
	"path/filepath"
	"testing"
)

// Gemeldet wird nur ein eigener, vorhandener Ordner: Den Standardordner hält
// der Rechte-Wächter selbst zu, und die Prüfung legt nichts an.
func TestOffenerSicherungsordner(t *testing.T) {
	env := newBackupDirEnv(t)
	open := func(dir string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(t.TempDir(), "fehlt")
	env.moveTo(t, missing)
	if got := env.bs.OpenCustomDir(); got != "" || fileExists(missing) {
		t.Errorf("fehlender Ordner: %q, angelegt = %v", got, fileExists(missing))
	}

	standard := filepath.Join(env.bs.dataDir, "backups")
	open(standard)
	env.moveTo(t, standard)
	if got := env.bs.OpenCustomDir(); got != "" {
		t.Errorf("Standardordner gemeldet: %q", got)
	}

	own := filepath.Join(t.TempDir(), "nas")
	open(own)
	env.moveTo(t, own)
	if got := env.bs.OpenCustomDir(); got != own {
		t.Errorf("eigener Ordner: %q, erwartet %q", got, own)
	}
}
