package services_test

import (
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"

	"LCM/internal/core/services"
)

// TestSicherungseinstellungenUeberschreibenNichts: Eine Änderung, die während
// des Speicherns der Sicherungseinstellungen eintrifft, geht nicht verloren.
func TestSicherungseinstellungenUeberschreibenNichts(t *testing.T) {
	env := newTestEnv(t)
	other := make(chan error, 1)
	var once sync.Once
	user := "parallel"
	err := env.DB().Callback().Update().Before("gorm:begin_transaction").Register("test:parallel", func(*gorm.DB) {
		once.Do(func() {
			go func() {
				_, err := env.Settings.UpdateGlobal(services.GlobalSettingsInput{DefaultSSHUser: &user}, "admin")
				other <- err
			}()
			// Ohne Sperre ist die andere Änderung jetzt gespeichert, mit
			// Sperre wartet sie.
			select {
			case err := <-other:
				other <- err
			case <-time.After(500 * time.Millisecond):
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.Settings.UpdateBackupSettings(services.BackupSettingsInput{Retention: 7}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Fatal(err)
	}

	got, err := env.Settings.Get()
	if err != nil {
		t.Fatal(err)
	}
	if got.DefaultSSHUser != user || got.BackupRetention != 7 {
		t.Errorf("benutzer %q, aufbewahrung %d", got.DefaultSSHUser, got.BackupRetention)
	}
}
