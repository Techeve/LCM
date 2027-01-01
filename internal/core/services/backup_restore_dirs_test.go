package services

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// editDB öffnet die Datenbankdatei eines Servers und schließt sie wieder.
func editDB(t *testing.T, path string, edit func(db *gorm.DB)) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if err := db.AutoMigrate(&domain.Backup{}, &domain.GlobalSettings{}); err != nil {
		t.Fatal(err)
	}
	edit(db)
}

// serverDB legt die Datenbank eines Servers mit seinem Sicherungsordner an.
func serverDB(t *testing.T, path, backupDir string) {
	t.Helper()
	editDB(t, path, func(db *gorm.DB) {
		if err := db.Create(&domain.GlobalSettings{ID: 1, BackupDir: backupDir}).Error; err != nil {
			t.Fatal(err)
		}
	})
}

func storedBackupDir(t *testing.T, path string) string {
	t.Helper()
	var st domain.GlobalSettings
	editDB(t, path, func(db *gorm.DB) {
		if err := db.First(&st, 1).Error; err != nil {
			t.Fatal(err)
		}
	})
	return st.BackupDir
}

// stageDBFile merkt die Datenbankdatei eines anderen Stands zum Einspielen vor.
func stageDBFile(t *testing.T, dataDir, dbFile string) {
	t.Helper()
	data, err := os.ReadFile(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := stageDB(NewBackupService(nil, nil, dataDir, "", ""), string(data), "pw"); err != nil {
		t.Fatal(err)
	}
}

func applyStaged(t *testing.T, dataDir string) {
	t.Helper()
	applied, err := ApplyStagedRestore(dataDir, "")
	if err != nil || !applied {
		t.Fatalf("applied=%v err=%v", applied, err)
	}
}

// Nach dem Einspielen sichert der Server weiter in seinen eigenen Ordner, nicht
// in den des Servers, von dem die Sicherung stammt.
func TestRestoreBehaeltDenSicherungsordner(t *testing.T) {
	foreign := filepath.Join(t.TempDir(), "backup.db")
	serverDB(t, foreign, "/srv/server-a")

	cases := map[string]struct {
		prepare func(t *testing.T, dbFile string)
		want    string
	}{
		"eigener Ordner":    {func(t *testing.T, p string) { serverDB(t, p, "/mnt/server-b") }, "/mnt/server-b"},
		"Vorgabe":           {func(t *testing.T, p string) { serverDB(t, p, "") }, ""},
		"frischer Server":   {func(*testing.T, string) {}, ""},
		"kaputte Datenbank": {func(t *testing.T, p string) { write(t, filepath.Dir(p), "app.db", 0) }, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			dbFile := filepath.Join(dataDir, "app.db")
			c.prepare(t, dbFile)
			stageDBFile(t, dataDir, foreign)
			applyStaged(t, dataDir)
			if got := storedBackupDir(t, dbFile); got != c.want {
				t.Errorf("Sicherungsordner = %q, erwartet %q", got, c.want)
			}
		})
	}
}

// Bricht der Start nach dem Austausch der Konfiguration ab, darf der zweite
// Anlauf den schon eingetragenen Ordner nicht wieder verwerfen.
func TestRestoreBehaeltDenSicherungsordnerNachAbbruch(t *testing.T) {
	foreign := filepath.Join(t.TempDir(), "backup.db")
	serverDB(t, foreign, "/srv/server-a")
	dataDir := t.TempDir()
	dbFile := filepath.Join(dataDir, "app.db")
	serverDB(t, dbFile, "/mnt/server-b")
	stageDBFile(t, dataDir, foreign)
	staging := filepath.Join(dataDir, restoreStagingName)

	keepHostBackupDirs(dataDir, filepath.Join(dataDir, "config.json"), staging)
	if err := os.Remove(dbFile); err != nil { // Pfad der bisherigen Datenbank nicht mehr auffindbar
		t.Fatal(err)
	}
	applyStaged(t, dataDir)
	if got := storedBackupDir(t, dbFile); got != "/mnt/server-b" {
		t.Errorf("Sicherungsordner = %q", got)
	}
}

// Vermerkte Ordner einer fremden Sicherung darf der Server nicht übernehmen:
// Löschen und Aufbewahrung träfen dort gleichnamige Archive. Die Ordner, die er
// selbst kannte, bleiben.
func TestRestoreVerwirftFremdeVermerkteOrdner(t *testing.T) {
	foreignDir, former, current := t.TempDir(), t.TempDir(), t.TempDir()
	entry := func(db *gorm.DB, name, dir string) {
		if err := db.Create(&domain.Backup{FileName: name, Dir: dir}).Error; err != nil {
			t.Fatal(err)
		}
	}
	foreign := filepath.Join(t.TempDir(), "backup.db")
	serverDB(t, foreign, foreignDir)
	editDB(t, foreign, func(db *gorm.DB) {
		entry(db, "fremd.lcmbak", foreignDir)
		entry(db, "frueher.lcmbak", former)
		entry(db, "jetzt.lcmbak", current)
	})
	victim := filepath.Join(foreignDir, "fremd.lcmbak")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	dbFile := filepath.Join(dataDir, "app.db")
	serverDB(t, dbFile, current)
	editDB(t, dbFile, func(db *gorm.DB) { entry(db, "frueher.lcmbak", former) })
	stageDBFile(t, dataDir, foreign)
	applyStaged(t, dataDir)

	got := map[string]string{}
	editDB(t, dbFile, func(db *gorm.DB) {
		var backups []domain.Backup
		if err := db.Find(&backups).Error; err != nil {
			t.Fatal(err)
		}
		for _, b := range backups {
			got[b.FileName] = b.Dir
		}
		bs := NewBackupService(nil, repositories.NewSettingsRepository(db), dataDir, dbFile, "")
		if err := bs.Delete("fremd.lcmbak"); err != nil {
			t.Fatal(err)
		}
	})
	want := map[string]string{"fremd.lcmbak": "", "frueher.lcmbak": former, "jetzt.lcmbak": current}
	if !maps.Equal(got, want) {
		t.Errorf("vermerkte Ordner = %v, erwartet %v", got, want)
	}
	if !fileExists(victim) {
		t.Error("Datei im Ordner des anderen Servers gelöscht")
	}
}

// Der Vermerk „schon übernommen“ gehört LCM. Bringt ein Archiv ihn mit, gilt er
// nicht, sonst bliebe der fremde Ordner stehen.
func TestRestoreUebergehtMitgebrachtenVermerk(t *testing.T) {
	foreign := filepath.Join(t.TempDir(), "backup.db")
	serverDB(t, foreign, "/srv/server-a")
	data, err := os.ReadFile(foreign)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: data}, {Name: restoreDirsKept},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	dbFile := filepath.Join(dataDir, "app.db")
	serverDB(t, dbFile, "/mnt/server-b")
	if err := NewBackupService(nil, nil, dataDir, "", "").StageRestore(archive, "pw"); err != nil {
		t.Fatal(err)
	}
	applyStaged(t, dataDir)
	if got := storedBackupDir(t, dbFile); got != "/mnt/server-b" {
		t.Errorf("Sicherungsordner = %q", got)
	}
}
