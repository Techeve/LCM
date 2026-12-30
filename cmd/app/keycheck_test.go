package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"LCM/internal/config"
	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage"
	"LCM/internal/storage/repositories"
)

// newSeededDir baut ein Datenverzeichnis mit Schlüsseldatei und einer
// Datenbank mit Benutzern und einem Server.
func newSeededDir(t *testing.T) (string, []byte) {
	t.Helper()
	t.Setenv(crypto.EnvKeyName, "")
	dataDir, key := shortTempDir(t), crypto.GenerateKey()
	if err := crypto.WriteKeyFile(filepath.Join(dataDir, crypto.KeyFileName), key); err != nil {
		t.Fatal(err)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	storage.SetFieldCipher(cipher)
	t.Cleanup(func() { storage.SetFieldCipher(nil) })
	db, err := storage.Open(filepath.Join(dataDir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestDB(t, db)
	if err := storage.Migrate(db); err != nil {
		t.Fatal(err)
	}
	if err := storage.Seed(db, &config.Config{AdminInitialPassword: "test-admin-passwort"}); err != nil {
		t.Fatal(err)
	}
	server := &domain.Server{Name: "web01", Host: "192.0.2.10", OSName: "Debian", FirewallTool: "ufw"}
	if err := db.Create(server).Error; err != nil {
		t.Fatal(err)
	}
	return dataDir, key
}

func closeTestDB(t *testing.T, db *gorm.DB) {
	t.Helper()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
}

// dumpDatabase liefert Schema und jede Zeile der Datenbank als Text.
func dumpDatabase(t *testing.T, dataDir string) string {
	t.Helper()
	db, err := storage.Open(filepath.Join(dataDir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestDB(t, db)
	var out strings.Builder
	var schema []struct{ Type, Name, SQL string }
	if err := db.Raw("SELECT type, name, COALESCE(sql, '') AS sql FROM sqlite_master ORDER BY type, name").Scan(&schema).Error; err != nil {
		t.Fatal(err)
	}
	for _, entry := range schema {
		fmt.Fprintln(&out, entry.Name, entry.SQL)
		if entry.Type != "table" {
			continue
		}
		var rows []map[string]any
		if err := db.Raw("SELECT * FROM `" + entry.Name + "` ORDER BY rowid").Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&out, rows)
	}
	return out.String()
}

// startLCM startet den Dienst und erwartet, dass er sofort zurückkehrt. Der
// Port ist belegt, damit er auch ohne Abbruch nicht weiterläuft.
func startLCM(t *testing.T, dataDir string) error {
	t.Helper()
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	t.Setenv("LCM_HOST", "127.0.0.1")
	t.Setenv("LCM_PORT", fmt.Sprint(taken.Addr().(*net.TCPAddr).Port))
	t.Setenv("LCM_AGENT_PORT", "0")
	done := make(chan error, 1)
	go func() { done <- run("", dataDir, false, false, false, false) }()
	select {
	case err := <-done:
		return err
	case <-time.After(time.Minute):
		t.Fatal("LCM ist gestartet, statt abzubrechen")
		return nil
	}
}

// assertReadable prüft, dass der richtige Schlüssel die Datenbank noch liest.
func assertReadable(t *testing.T, dataDir string, key []byte) {
	t.Helper()
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	storage.SetFieldCipher(cipher)
	db, err := storage.Open(filepath.Join(dataDir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestDB(t, db)
	var server domain.Server
	if err := db.First(&server).Error; err != nil {
		t.Fatal(err)
	}
	if server.Name != "web01" || server.Host != "192.0.2.10" || server.OSName != "Debian" || server.FirewallTool != "ufw" {
		t.Errorf("server nicht mehr lesbar: %q %q %q %q", server.Name, server.Host, server.OSName, server.FirewallTool)
	}
	if _, err := repositories.NewUserRepository(db).FindByUsername(domain.AdminUsername); err != nil {
		t.Errorf("admin nicht gefunden: %v", err)
	}
}

func TestStartMitUnpassendemSchluesselAendertNichts(t *testing.T) {
	foreign := crypto.KeyFileContent(crypto.GenerateKey())
	cases := []struct {
		name string
		// breakKey macht den Schlüssel unpassend und liefert, was danach in
		// lcm.key stehen muss (nil = keine Datei).
		breakKey func(t *testing.T, keyPath string) []byte
	}{
		{"fremde variable", func(t *testing.T, keyPath string) []byte {
			t.Setenv(crypto.EnvKeyName, base64.StdEncoding.EncodeToString(crypto.GenerateKey()))
			content, _ := os.ReadFile(keyPath)
			return content
		}},
		{"schlüsseldatei verloren", func(t *testing.T, keyPath string) []byte {
			if err := os.Remove(keyPath); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"fremde schlüsseldatei", func(t *testing.T, keyPath string) []byte {
			if err := os.WriteFile(keyPath, foreign, 0o600); err != nil {
				t.Fatal(err)
			}
			return foreign
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir, key := newSeededDir(t)
			before := dumpDatabase(t, dataDir)
			keyPath := filepath.Join(dataDir, crypto.KeyFileName)
			wantKeyFile := tc.breakKey(t, keyPath)

			if err := startLCM(t, dataDir); !errors.Is(err, storage.ErrMasterKeyMismatch) {
				t.Errorf("erwartet ErrMasterKeyMismatch, bekam %v", err)
			}
			if got, _ := os.ReadFile(keyPath); string(got) != string(wantKeyFile) {
				t.Errorf("lcm.key nach dem abbruch: %d bytes, erwartet %d", len(got), len(wantKeyFile))
			}
			if dumpDatabase(t, dataDir) != before {
				t.Error("die datenbank wurde verändert")
			}
			assertReadable(t, dataDir, key)
		})
	}
}

// Ohne _enc-Werte liefe die Rotation mit falschem Schlüssel durch und schriebe
// einen neuen Schlüssel, der zur Datenbank nicht passt.
func TestRotationMitUnpassendemSchluesselAendertNichts(t *testing.T) {
	dataDir, key := newSeededDir(t)
	before := dumpDatabase(t, dataDir)
	foreign := crypto.KeyFileContent(crypto.GenerateKey())
	if err := os.WriteFile(filepath.Join(dataDir, crypto.KeyFileName), foreign, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := rotateDBKey("", dataDir); !errors.Is(err, storage.ErrMasterKeyMismatch) {
		t.Errorf("erwartet ErrMasterKeyMismatch, bekam %v", err)
	}
	if string(readKeyFile(t, dataDir)) != string(foreign) {
		t.Error("die schlüsseldatei darf sich nicht ändern")
	}
	if dumpDatabase(t, dataDir) != before {
		t.Error("die datenbank wurde verändert")
	}
	assertReadable(t, dataDir, key)
}

// `lcm credentials init` vernichtet lcm.key - vorher muss der Schlüssel zur
// Datenbank passen, und eine fehlende Datenbank wird dabei nicht angelegt.
func TestSchluesselGegenVorhandeneDatenbank(t *testing.T) {
	dataDir, key := newSeededDir(t)
	dbPath := filepath.Join(dataDir, "app.db")
	if err := checkExistingDatabase(dbPath, dataDir, key, crypto.SourceFile); err != nil {
		t.Errorf("passender schlüssel: %v", err)
	}
	err := checkExistingDatabase(dbPath, dataDir, crypto.GenerateKey(), crypto.SourceFile)
	if !errors.Is(err, storage.ErrMasterKeyMismatch) {
		t.Errorf("fremder schlüssel: %v", err)
	}
	missing := filepath.Join(dataDir, "gibt-es-nicht.db")
	if err := checkExistingDatabase(missing, dataDir, key, crypto.SourceFile); err != nil {
		t.Errorf("ohne datenbank: %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Error("die datenbank wurde angelegt")
	}
}
