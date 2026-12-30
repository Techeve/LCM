package services

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"LCM/internal/core/domain"
)

// ErrBackupDirUnavailable: Das Verzeichnis einer Sicherung ist nicht
// erreichbar. Ihr Eintrag bleibt, die Datei kann noch da sein.
var ErrBackupDirUnavailable = errors.New("das verzeichnis dieser sicherung ist nicht erreichbar - anlegen bzw. einhängen und erneut löschen")

// errBackupLocationUnknown: Die Datei liegt nicht im aktuellen Verzeichnis, und
// ein anderes ist zu dem Eintrag nicht vermerkt.
var errBackupLocationUnknown = errors.New("speicherort der sicherung unbekannt")

// isBackupName meldet einen einfachen Dateinamen mit der Backup-Endung (kein
// Pfad-Traversal).
func isBackupName(name string) bool {
	return filepath.Base(name) == name && filepath.Ext(name) == BackupExt
}

// recordedDir liefert das vermerkte Verzeichnis. Eine zurückgespielte
// Datenbank kann beliebige Werte mitbringen: Es gilt nur ein bereinigter,
// absoluter Pfad.
func recordedDir(b domain.Backup) string {
	if !filepath.IsAbs(b.Dir) || filepath.Clean(b.Dir) != b.Dir {
		return ""
	}
	return b.Dir
}

// searchDirs sind die Orte einer Sicherung: das vermerkte Verzeichnis und das
// aktuelle, falls die Dateien dorthin umgezogen wurden.
func (s *BackupService) searchDirs(b domain.Backup) ([]string, error) {
	current, err := s.backupDir()
	if err != nil {
		return nil, err
	}
	if dir := recordedDir(b); dir != "" && dir != current {
		return []string{dir, current}, nil
	}
	return []string{current}, nil
}

// removeBackupFile entfernt die Datei einer Sicherung. nil heißt: Sie ist weg,
// der Eintrag darf gehen.
func (s *BackupService) removeBackupFile(b domain.Backup) error {
	if !isBackupName(b.FileName) {
		return nil // keine Sicherung von LCM: Dateien bleiben unberührt
	}
	dirs, err := s.searchDirs(b)
	if err != nil {
		return err
	}
	removed := false
	for _, dir := range dirs {
		switch err := os.Remove(filepath.Join(dir, b.FileName)); {
		case err == nil:
			removed = true
		case !os.IsNotExist(err):
			return fmt.Errorf("backup-datei löschen: %w", err)
		}
	}
	if removed {
		return nil
	}
	recorded := recordedDir(b)
	if recorded == "" {
		return errBackupLocationUnknown
	}
	if _, err := os.Stat(recorded); err != nil {
		return ErrBackupDirUnavailable
	}
	return nil
}

// RememberBackupDirs vermerkt bei Sicherungen aus früheren Versionen das
// Verzeichnis, in dem ihre Datei liegt. Ohne Fund bleibt der Eintrag offen -
// geraten wird nicht.
func (s *BackupService) RememberBackupDirs() error {
	backups, err := s.settings.FindBackups()
	if err != nil {
		return err
	}
	dir, err := s.backupDir()
	if err != nil {
		return err
	}
	for _, b := range backups {
		if b.Dir != "" || !isBackupName(b.FileName) {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, b.FileName)); err != nil {
			continue
		}
		if err := s.settings.SetBackupDir(b.ID, dir); err != nil {
			return err
		}
	}
	return nil
}

// Prune entfernt Sicherungen über der Aufbewahrungsgrenze. Ein Eintrag geht
// erst, wenn seine Datei weg ist.
func (s *BackupService) Prune(keep int) {
	stale, err := s.settings.FindBackupsBeyond(keep)
	if err != nil {
		slog.Error("backup retention: reading metadata failed", "error", err)
		return
	}
	for _, b := range stale {
		if err := s.removeBackupFile(b); err != nil {
			slog.Error("backup retention: file not deleted, entry kept", "file", b.FileName, "error", err)
			continue
		}
		if err := s.settings.DeleteBackup(b.ID); err != nil {
			slog.Error("backup retention: deleting metadata failed", "file", b.FileName, "error", err)
		}
	}
	// Bei der Gelegenheit die Reste abgebrochener Läufe mitnehmen - Prune
	// läuft nach jeder Sicherung, hier ist der Ordner ohnehin schon offen.
	s.CleanStaleTemp(staleTempAge)
}

// BackupPath liefert den absoluten Pfad eines Backups. Der Name muss ein
// einfacher Dateiname mit .lcmbak-Endung sein, und die Datei muss existieren -
// sonst ErrBackupNotFound.
func (s *BackupService) BackupPath(name string) (string, error) {
	if !isBackupName(name) {
		return "", ErrBackupNotFound
	}
	entries, err := s.settings.FindBackupsByName(name)
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		entries = []domain.Backup{{FileName: name}} // Datei ohne Eintrag
	}
	for _, b := range entries {
		dirs, err := s.searchDirs(b)
		if err != nil {
			return "", err
		}
		for _, dir := range dirs {
			path := filepath.Join(dir, name)
			if _, err := os.Stat(path); err == nil {
				return path, nil
			}
		}
	}
	return "", ErrBackupNotFound
}

// Delete entfernt ein Backup dauerhaft - Datei UND Metadaten-Eintrag. Fehlt der
// Eintrag, ist es ErrBackupNotFound; eine bereits fehlende Datei ist kein
// Fehler, solange ihr Verzeichnis erreichbar ist.
func (s *BackupService) Delete(name string) error {
	if !isBackupName(name) {
		return ErrBackupNotFound
	}
	entries, err := s.settings.FindBackupsByName(name)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return ErrBackupNotFound
	}
	for _, b := range entries {
		err := s.removeBackupFile(b)
		if errors.Is(err, errBackupLocationUnknown) {
			// Ausdrücklich gelöscht: Der Eintrag geht, das Protokoll nennt
			// die Datei, die anderswo noch liegen kann.
			slog.Warn("backup entry removed, but its file was not found - check former backup directories", "file", name)
			continue
		}
		if err != nil {
			return err
		}
	}
	if _, err := s.settings.DeleteBackupByName(name); err != nil {
		return err
	}
	slog.Info("system backup deleted", "file", name)
	return nil
}
