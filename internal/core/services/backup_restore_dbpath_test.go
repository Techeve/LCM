package services

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// stageConfiguredDatabasePath merkt ein Backup vor, dessen Konfiguration die
// Datenbank unter dbPath ablegt.
func stageConfiguredDatabasePath(t *testing.T, dataDir, configPath, dbPath string) error {
	t.Helper()
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("NEU-db")},
		{Name: "config.json", Data: []byte(`{"database_path":"` + dbPath + `"}`)},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return NewBackupService(nil, nil, dataDir, "", configPath).StageRestore(archive, "pw")
}

// Die Datenbank eines Backups darf nicht auf einer Datei liegen, die LCM selbst
// braucht: Das Einspielen überschriebe Schlüssel, Konfiguration oder Zertifikate.
func TestRestoreLehntBelegteNamenAlsDatenbankAb(t *testing.T) {
	dataDir := t.TempDir()
	reserved := []string{
		"lcm.key", "LCM.Key", "./lcm.key", "lcm.key.new", "lcm.key/app.db",
		"config.json", "./Config.JSON", "config.json.aus-backup",
		"lcm-cert.pem", "lcm-key.pem", "lcm-ca.pem", "lcm-ca-key.pem",
		"version.json", "daten/version.json", "self-onboard.json", "ui-port", "control.sock",
		"backups", "backups/app.db", "Backups/app.db", "tls/acme/x.db", "logs/lcm.log",
		"trivy/db/trivy.db", "osv/app.db", "restore-staging/app.db", "restore-staging-1/app.db",
		filepath.Join(dataDir, "lcm.key"), "eigene.conf",
	}
	configPath := filepath.Join(dataDir, "eigene.conf")
	for _, dbPath := range reserved {
		if err := stageConfiguredDatabasePath(t, dataDir, configPath, dbPath); !errors.Is(err, ErrBackupDatabasePath) {
			t.Errorf("%q: erwartet ErrBackupDatabasePath, bekam %v", dbPath, err)
		}
	}

	// Auch beim Anwenden, etwa bei einer Vormerkung aus einer früheren Version.
	dataDir, configPath = stageWithDatabasePath(t, "app.db", "lcm.key")
	if applied, err := ApplyStagedRestore(dataDir, configPath); err != nil || applied {
		t.Fatalf("applied=%v err=%v, erwartet abgelehnt", applied, err)
	}
	if fileExists(filepath.Join(dataDir, "lcm.key")) {
		t.Error("die Datenbank liegt auf dem Schlüssel")
	}
}

// Übliche eigene Namen bleiben möglich, ebenso der Pfad, den dieser Server
// schon eingestellt hat.
func TestRestoreNimmtEigeneDatenbanknamen(t *testing.T) {
	for _, dbPath := range []string{"app.db", "lcm.db", "daten/lcm.db", "tlsdaten/app.db", "backups/app.db"} {
		current := "app.db"
		if dbPath == "backups/app.db" {
			current = dbPath
		}
		dataDir, configPath := stageWithDatabasePath(t, current, dbPath)
		if err := stageConfiguredDatabasePath(t, dataDir, configPath, dbPath); err != nil {
			t.Errorf("%q beim Vorbereiten abgelehnt: %v", dbPath, err)
			continue
		}
		if applied, err := ApplyStagedRestore(dataDir, configPath); err != nil || !applied {
			t.Errorf("%q: applied=%v err=%v", dbPath, applied, err)
			continue
		}
		if b, err := os.ReadFile(filepath.Join(dataDir, dbPath)); err != nil || string(b) != "NEU-db" {
			t.Errorf("%q nicht wiederhergestellt: %q %v", dbPath, b, err)
		}
	}
}
