package services

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage/repositories"
)

// Das Archiv enthält Datenbank und Master-Key. Wer es mit einem anderen
// Geheimnis öffnet als der hinterlegten Passphrase, darf sie darin nicht
// finden - sie öffnet die übrigen Sicherungen.
func TestSicherungTraegtDiePassphraseNurWennSieMitIhrVerschluesseltIst(t *testing.T) {
	const stored = "Gespeicherte-Passphrase-42"
	const manual = "Nur-fuer-dieses-Archiv-7"
	pub, priv, err := GenerateBackupRecipient()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, recipients, env, manual, openWith string
		kept                                    bool
	}{
		{"mit der hinterlegten", "", "", "", stored, true},
		{"dieselbe von Hand", "", "", stored, stored, true},
		{"eigene Passphrase", "", "", manual, manual, false},
		{"an Empfänger", pub, "", "", priv, false},
		{"Passphrase aus der Umgebung", "", manual, "", manual, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvBackupPassphrase, tc.env)
			dataDir := t.TempDir()
			dbFile := filepath.Join(dataDir, "app.db")
			db, err := gorm.Open(sqlite.Open(dbFile+"?_pragma=journal_mode(WAL)"), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.AutoMigrate(&domain.Backup{}, &domain.GlobalSettings{}); err != nil {
				t.Fatal(err)
			}
			cipher, _ := crypto.NewCipher(make([]byte, 32))
			enc, _ := cipher.EncryptString(stored)
			repo := repositories.NewSettingsRepository(db)
			if err := repo.Save(&domain.GlobalSettings{BackupPassphraseEnc: enc, BackupRecipients: tc.recipients}); err != nil {
				t.Fatal(err)
			}
			bs := NewBackupService(repositories.NewDatabaseRepository(db), repo, dataDir, dbFile, "").WithCipher(cipher)

			backup, err := bs.Create("test", tc.manual)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := archivedDatabase(t, dataDir, backup.FileName, tc.openWith)
			if got := bytes.Contains(snapshot, []byte(enc)); got != tc.kept {
				t.Errorf("passphrase im archiv: %v, erwartet %v", got, tc.kept)
			}
			if cfg, err := repo.Get(); err != nil || cfg.BackupPassphraseEnc != enc {
				t.Errorf("die laufende datenbank muss die passphrase behalten: %v", err)
			}
		})
	}
}

// archivedDatabase liefert die Datenbank aus einem Archiv des Datenverzeichnisses.
func archivedDatabase(t *testing.T, dataDir, name, secret string) []byte {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(dataDir, "backups", name))
	if err != nil {
		t.Fatal(err)
	}
	files, err := openEncryptedArchive(blob, secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Name == "app.db" {
			return f.Data
		}
	}
	t.Fatal("archiv ohne datenbank")
	return nil
}

// Ein Zeitplan ohne Schlüssel wird beim Start nur abgeschaltet, solange nie
// gesichert wurde. Nach einer Wiederherstellung ohne die Passphrase bleibt er
// an, damit Oberfläche, Job-Verlauf und Alarm den fehlenden Schlüssel melden.
func TestZeitplanOhneSchluesselBleibtNachSicherungenAn(t *testing.T) {
	t.Setenv(EnvBackupPassphrase, "")
	cases := []struct {
		name         string
		backups      int
		recipients   string
		wantDisabled bool
	}{
		{"nie gesichert", 0, "", true},
		{"schon gesichert", 1, "", false},
		{"Empfänger hinterlegt", 0, "age1beispiel", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.AutoMigrate(&domain.Backup{}, &domain.GlobalSettings{}); err != nil {
				t.Fatal(err)
			}
			repo := repositories.NewSettingsRepository(db)
			if err := repo.Save(&domain.GlobalSettings{BackupEnabled: true, BackupRecipients: tc.recipients}); err != nil {
				t.Fatal(err)
			}
			for range tc.backups {
				if err := repo.CreateBackup(&domain.Backup{FileName: "alt.lcmbak"}); err != nil {
					t.Fatal(err)
				}
			}
			bs := NewBackupService(repositories.NewDatabaseRepository(db), repo, t.TempDir(), ":memory:", "")

			disabled, err := bs.DisableKeylessSchedule()
			if err != nil || disabled != tc.wantDisabled {
				t.Fatalf("abgeschaltet %v (%v), erwartet %v", disabled, err, tc.wantDisabled)
			}
			if cfg, _ := repo.Get(); cfg.BackupEnabled == tc.wantDisabled {
				t.Errorf("zeitplan aktiv: %v", cfg.BackupEnabled)
			}
		})
	}
}
