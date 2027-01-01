package repositories

import (
	"fmt"
	"os"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Die Sicherungsordner einer Datenbankdatei, die gerade niemand geöffnet hat:
// Beim Einspielen liest LCM sie aus der bisherigen Datenbank und trägt sie in
// die vorbereitete ein. Das Schema kann dabei aus jeder Version stammen.

// BackupDirs sind die Sicherungsordner, die eine Datenbank nennt.
type BackupDirs struct {
	Setting  string   // in den Einstellungen gewählt
	Recorded []string // an den Sicherungen vermerkt
}

// ReadFileBackupDirs liest die Sicherungsordner der Datenbankdatei. Fehlt die
// Datei, ist es os.ErrNotExist. Bei einem Fehler steht im Ergebnis, was sich
// noch lesen ließ.
func ReadFileBackupDirs(path string) (BackupDirs, error) {
	var dirs BackupDirs
	err := withDatabaseFile(path, func(db *gorm.DB) (err error) {
		if dirs.Setting, err = backupDirSetting(db); err != nil {
			return err
		}
		dirs.Recorded, err = recordedBackupDirs(db)
		return err
	})
	return dirs, err
}

// ApplyFileBackupDirs trägt setting als Sicherungsordner ein und leert jeden
// Vermerk, der nicht in known steht. previous ist der bisherige Ordner der
// Datei, cleared die Zahl der geleerten Vermerke.
func ApplyFileBackupDirs(path, setting string, known []string) (previous string, cleared int64, err error) {
	err = withDatabaseFile(path, func(db *gorm.DB) (err error) {
		if previous, err = backupDirSetting(db); err != nil {
			return err
		}
		if err := setBackupDirSetting(db, setting); err != nil {
			return err
		}
		cleared, err = keepRecordedBackupDirs(db, known)
		return err
	})
	return previous, cleared, err
}

func setBackupDirSetting(db *gorm.DB, dir string) error {
	columns, err := tableColumns(db, "global_settings")
	if err != nil || len(columns) == 0 || (!columns["backup_dir"] && dir == "") {
		return err
	}
	// Ein alter Stand kennt die Spalte noch nicht, der Ordner soll trotzdem gelten.
	if !columns["backup_dir"] {
		if err := db.Exec("ALTER TABLE global_settings ADD COLUMN backup_dir text").Error; err != nil {
			return err
		}
	}
	return db.Exec("UPDATE global_settings SET backup_dir = ?", dir).Error
}

func recordedBackupDirs(db *gorm.DB) ([]string, error) {
	columns, err := tableColumns(db, "backups")
	if err != nil || !columns["dir"] {
		return nil, err
	}
	var dirs []string
	err = db.Raw("SELECT DISTINCT dir FROM backups WHERE dir <> ''").Scan(&dirs).Error
	return dirs, err
}

func keepRecordedBackupDirs(db *gorm.DB, known []string) (int64, error) {
	columns, err := tableColumns(db, "backups")
	if err != nil || !columns["dir"] {
		return 0, err
	}
	res := db.Exec("UPDATE backups SET dir = '' WHERE dir <> '' AND dir NOT IN ?", known)
	return res.RowsAffected, res.Error
}

// withDatabaseFile öffnet eine vorhandene Datenbankdatei ohne Änderung an
// Schema oder Journal-Modus. Das Schließen gehört zum Ergebnis: Erst dann
// steht alles in der Datei selbst.
func withDatabaseFile(path string, use func(*gorm.DB) error) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := gorm.Open(sqlite.Open(path+"?_pragma=busy_timeout(5000)"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return fmt.Errorf("datenbank öffnen: %w", err)
	}
	conn, err := db.DB()
	if err != nil {
		return err
	}
	if err := use(db); err != nil {
		conn.Close()
		return err
	}
	return conn.Close()
}

// tableColumns liefert die Spalten einer Tabelle, leer, wenn sie fehlt.
func tableColumns(db *gorm.DB, table string) (map[string]bool, error) {
	var names []string
	if err := db.Raw("SELECT name FROM pragma_table_info(?)", table).Scan(&names).Error; err != nil {
		return nil, err
	}
	columns := map[string]bool{}
	for _, name := range names {
		columns[name] = true
	}
	return columns, nil
}

func backupDirSetting(db *gorm.DB) (string, error) {
	columns, err := tableColumns(db, "global_settings")
	if err != nil || !columns["backup_dir"] {
		return "", err
	}
	var dir string
	err = db.Raw("SELECT COALESCE(backup_dir, '') FROM global_settings ORDER BY id LIMIT 1").Scan(&dir).Error
	return dir, err
}
