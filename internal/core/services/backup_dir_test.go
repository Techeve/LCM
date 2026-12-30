package services

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// backupDirEnv ist ein BackupService mit zwei Verzeichnissen: In oldDir wird
// gesichert, moveTo stellt die Einstellung um.
type backupDirEnv struct {
	bs             *BackupService
	repo           *repositories.SettingsRepository
	oldDir, newDir string
}

func newBackupDirEnv(t *testing.T) backupDirEnv {
	t.Helper()
	dataDir := t.TempDir()
	dbFile := filepath.Join(dataDir, "app.db")
	db, err := gorm.Open(sqlite.Open(dbFile), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&domain.Backup{}, &domain.GlobalSettings{}); err != nil {
		t.Fatal(err)
	}
	env := backupDirEnv{
		repo:   repositories.NewSettingsRepository(db),
		oldDir: filepath.Join(t.TempDir(), "alt"),
		newDir: filepath.Join(t.TempDir(), "neu"),
	}
	if err := db.Create(&domain.GlobalSettings{ID: 1, BackupDir: env.oldDir}).Error; err != nil {
		t.Fatal(err)
	}
	env.bs = NewBackupService(repositories.NewDatabaseRepository(db), env.repo, dataDir, dbFile, "")
	return env
}

func (e backupDirEnv) create(t *testing.T) *domain.Backup {
	t.Helper()
	b, err := e.bs.Create("test", "Korrekt-Pferd-Batterie-42")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e backupDirEnv) moveTo(t *testing.T, dir string) {
	t.Helper()
	if err := e.repo.UpdateFields(map[string]any{"backup_dir": dir}); err != nil {
		t.Fatal(err)
	}
}

func (e backupDirEnv) entries(t *testing.T) int {
	t.Helper()
	backups, err := e.bs.List()
	if err != nil {
		t.Fatal(err)
	}
	return len(backups)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Nach einem Wechsel des Verzeichnisses bleiben vorhandene Sicherungen
// ladbar, und Löschen wie Aufbewahrung entfernen ihre Dateien.
func TestSicherungenNachVerzeichniswechsel(t *testing.T) {
	env := newBackupDirEnv(t)
	first, second, third := env.create(t), env.create(t), env.create(t)
	env.moveTo(t, env.newDir)

	path, err := env.bs.BackupPath(first.FileName)
	if err != nil || path != filepath.Join(env.oldDir, first.FileName) {
		t.Errorf("BackupPath = %q, %v", path, err)
	}
	if err := env.bs.Delete(third.FileName); err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(env.oldDir, third.FileName)) {
		t.Error("Löschen muss die Datei im früheren Verzeichnis entfernen")
	}
	env.bs.Prune(1)
	if fileExists(filepath.Join(env.oldDir, first.FileName)) {
		t.Error("die Aufbewahrung muss die Datei im früheren Verzeichnis entfernen")
	}
	if !fileExists(filepath.Join(env.oldDir, second.FileName)) || env.entries(t) != 1 {
		t.Error("die neueste Sicherung muss bleiben")
	}
}

// Ist das Verzeichnis einer Sicherung nicht erreichbar, bleibt ihr Eintrag:
// Die Datei kann noch da sein.
func TestEintragBleibtOhneErreichbaresVerzeichnis(t *testing.T) {
	env := newBackupDirEnv(t)
	first := env.create(t)
	env.create(t)
	env.moveTo(t, env.newDir)
	away := env.oldDir + ".weg"
	if err := os.Rename(env.oldDir, away); err != nil {
		t.Fatal(err)
	}

	if err := env.bs.Delete(first.FileName); !errors.Is(err, ErrBackupDirUnavailable) {
		t.Errorf("Delete = %v, erwartet ErrBackupDirUnavailable", err)
	}
	env.bs.Prune(1)
	if got := env.entries(t); got != 2 {
		t.Fatalf("Einträge = %d, erwartet 2", got)
	}

	// Wieder erreichbar, aber ohne die Datei: Sie ist weg, der Eintrag darf gehen.
	if err := os.Rename(away, env.oldDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(env.oldDir, first.FileName)); err != nil {
		t.Fatal(err)
	}
	if err := env.bs.Delete(first.FileName); err != nil {
		t.Errorf("Delete = %v", err)
	}
}

// Wer die Dateien selbst ins neue Verzeichnis verschiebt, kommt weiter heran.
func TestUmgezogeneSicherungWirdGefunden(t *testing.T) {
	env := newBackupDirEnv(t)
	b := env.create(t)
	env.moveTo(t, env.newDir)
	if err := os.MkdirAll(env.newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(env.newDir, b.FileName)
	if err := os.Rename(filepath.Join(env.oldDir, b.FileName), moved); err != nil {
		t.Fatal(err)
	}

	if path, err := env.bs.BackupPath(b.FileName); err != nil || path != moved {
		t.Errorf("BackupPath = %q, %v", path, err)
	}
	if err := env.bs.Delete(b.FileName); err != nil || fileExists(moved) {
		t.Errorf("Delete = %v, Datei vorhanden = %v", err, fileExists(moved))
	}
}

// Einträge aus früheren Versionen bekommen das Verzeichnis, in dem ihre Datei
// liegt. Ohne Fund wird nichts geraten: Die Aufbewahrung behält den Eintrag,
// ausdrückliches Löschen entfernt ihn.
func TestAlteEintraegeOhneVerzeichnis(t *testing.T) {
	env := newBackupDirEnv(t)
	found, lost := env.create(t), env.create(t)
	env.create(t)
	for _, b := range []*domain.Backup{found, lost} {
		if err := env.repo.SetBackupDir(b.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(env.oldDir, lost.FileName)); err != nil {
		t.Fatal(err)
	}
	if err := env.bs.RememberBackupDirs(); err != nil {
		t.Fatal(err)
	}
	env.moveTo(t, env.newDir)

	if path, err := env.bs.BackupPath(found.FileName); err != nil || path != filepath.Join(env.oldDir, found.FileName) {
		t.Errorf("BackupPath = %q, %v", path, err)
	}
	env.bs.Prune(1)
	if got := env.entries(t); got != 2 {
		t.Fatalf("Einträge = %d, erwartet 2 (der ohne Fundort bleibt)", got)
	}
	if err := env.bs.Delete(lost.FileName); err != nil {
		t.Errorf("Delete = %v", err)
	}
}

// Ein Eintrag aus einer fremden Datenbank darf über Name und Verzeichnis keine
// beliebigen Dateien erreichen.
func TestFremderEintragRuehrtKeineAnderenDateienAn(t *testing.T) {
	env := newBackupDirEnv(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "wichtig.db")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, b := range []domain.Backup{
		{FileName: "wichtig.db", Dir: outside},
		{FileName: "../wichtig.db", Dir: filepath.Join(outside, "unter")},
	} {
		if err := env.repo.CreateBackup(&b); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := env.bs.BackupPath("wichtig.db"); !errors.Is(err, ErrBackupNotFound) {
		t.Errorf("BackupPath = %v", err)
	}
	env.bs.Prune(1)
	if !fileExists(victim) {
		t.Error("die Datei darf nicht gelöscht werden")
	}
}
