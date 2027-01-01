package services

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"LCM/internal/storage/repositories"
)

// restoreDirsKept vermerkt im Staging, dass die Sicherungsordner schon
// übernommen sind: Ein zweiter Anlauf nach einem Abbruch fände die bisherige
// Datenbank womöglich nicht mehr.
const restoreDirsKept = ".dirs-kept"

// keepHostBackupDirs lässt nur die Sicherungsordner dieses Servers gelten: Der
// eingestellte Ordner bleibt, und vermerkte Ordner, die dieser Server nicht
// selbst kannte, werden geleert - Löschen und Aufbewahrung träfen dort sonst
// fremde Archive. Muss vor dem ersten Austausch laufen. Eine alte oder
// unlesbare Datenbank hält das Einspielen nicht auf.
func keepHostBackupDirs(dataDir, configPath, staging string) {
	marker := filepath.Join(staging, restoreDirsKept)
	if _, err := os.Stat(marker); err == nil {
		return
	}
	previous, err := repositories.ReadFileBackupDirs(configuredDatabasePath(dataDir, configPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("restore: the previous database cannot be read - the default backup directory applies", "error", err)
	}
	configDir := configuredBackupDir(configPath)
	used, err := effectiveBackupDir(dataDir, previous.Setting, configDir)
	if err != nil {
		slog.Warn("restore: backup directory cannot be determined", "error", err)
		return
	}
	restored, cleared, err := repositories.ApplyFileBackupDirs(filepath.Join(staging, "app.db"),
		previous.Setting, append(previous.Recorded, used))
	if err != nil {
		slog.Warn("restore: the backup directory of the backup could not be replaced - check it in the settings", "error", err)
		return
	}
	if theirs, err := effectiveBackupDir(dataDir, restored, configDir); err == nil && used != theirs {
		slog.Warn("restore: this server keeps its backup directory", "used", used, "in_backup", theirs)
	}
	if cleared > 0 {
		slog.Warn("restore: backup entries pointed to directories unknown to this server - "+
			"their files are now only searched in the current backup directory", "entries", cleared, "used", used)
	}
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		slog.Warn("restore: could not note the kept backup directory", "error", err)
	}
}
