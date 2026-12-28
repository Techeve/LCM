package repositories

import (
	"fmt"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

// DatabaseRepository bündelt Vorgänge, die die Datenbank als Ganzes betreffen
// statt einer Tabelle.
type DatabaseRepository struct {
	db *gorm.DB
}

func NewDatabaseRepository(db *gorm.DB) *DatabaseRepository {
	return &DatabaseRepository{db: db}
}

// SnapshotInto schreibt eine konsistente Kopie der Datenbank nach path
// (SQLite VACUUM INTO). Die Datei darf schon existieren, muss dann aber leer
// sein - so kann der Aufrufer sie vorher mit den richtigen Rechten anlegen.
func (r *DatabaseRepository) SnapshotInto(path string) error {
	return r.db.Exec("VACUUM INTO ?", path).Error
}

// ClearSnapshotPassphrase leert in der Momentaufnahme unter path die
// hinterlegte Backup-Passphrase, sofern keep sie nicht behalten will. Die
// laufende Datenbank bleibt unberührt. secure_delete überschreibt den alten
// Wert, sonst bliebe er in der Datei stehen.
func (r *DatabaseRepository) ClearSnapshotPassphrase(path string, keep func(enc string) bool) error {
	db, err := gorm.Open(sqlite.Open(path+"?_pragma=journal_mode(DELETE)&_pragma=secure_delete(ON)"), &gorm.Config{})
	if err != nil {
		return fmt.Errorf("momentaufnahme öffnen: %w", err)
	}
	conn, err := db.DB()
	if err != nil {
		return err
	}
	defer conn.Close()

	var stored []string
	if err := db.Raw("SELECT COALESCE(backup_passphrase_enc, '') FROM global_settings").Scan(&stored).Error; err != nil {
		return fmt.Errorf("momentaufnahme lesen: %w", err)
	}
	for _, enc := range stored {
		if enc == "" || keep(enc) {
			continue
		}
		if err := db.Exec("UPDATE global_settings SET backup_passphrase_enc = '' WHERE backup_passphrase_enc = ?", enc).Error; err != nil {
			return fmt.Errorf("momentaufnahme bereinigen: %w", err)
		}
	}
	return conn.Close()
}
