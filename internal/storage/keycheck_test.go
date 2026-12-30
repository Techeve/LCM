package storage_test

import (
	"errors"
	"path/filepath"
	"testing"

	"gorm.io/gorm"

	"LCM/internal/config"
	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage"
)

func keyCheckCipher(t *testing.T) *crypto.Cipher {
	t.Helper()
	cipher, err := crypto.NewCipher(crypto.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

// useFieldCipher setzt den Feld-Cipher für die Dauer des Tests.
func useFieldCipher(t *testing.T, cipher *crypto.Cipher) {
	t.Helper()
	storage.SetFieldCipher(cipher)
	t.Cleanup(func() { storage.SetFieldCipher(nil) })
}

func openFileDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func execAll(t *testing.T, db *gorm.DB, statements ...string) {
	t.Helper()
	for _, stmt := range statements {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// seededDB legt eine Datenbank mit Benutzern und einem Server an.
func seededDB(t *testing.T) (*gorm.DB, *crypto.Cipher) {
	t.Helper()
	cipher := keyCheckCipher(t)
	useFieldCipher(t, cipher)
	db := openFileDB(t)
	if err := storage.Migrate(db); err != nil {
		t.Fatal(err)
	}
	if err := storage.Seed(db, &config.Config{AdminInitialPassword: "test-admin-passwort"}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&domain.Server{Name: "web01", Host: "192.0.2.10"}).Error; err != nil {
		t.Fatal(err)
	}
	return db, cipher
}

func TestCheckMasterKey(t *testing.T) {
	// Nur ein Geheimnis in einer _enc-Spalte, sonst nichts Verschlüsseltes.
	onlySecret := func(t *testing.T) (*gorm.DB, *crypto.Cipher) {
		cipher := keyCheckCipher(t)
		secret, err := cipher.EncryptString("geheim")
		if err != nil {
			t.Fatal(err)
		}
		db := openFileDB(t)
		execAll(t, db, "CREATE TABLE linux_users (id integer PRIMARY KEY, password_enc text)",
			"INSERT INTO linux_users (password_enc) VALUES ('"+secret+"')")
		return db, cipher
	}
	cases := []struct {
		name    string
		build   func(t *testing.T) (*gorm.DB, *crypto.Cipher)
		foreign bool
		want    error
	}{
		{"leere datenbank", func(t *testing.T) (*gorm.DB, *crypto.Cipher) {
			return openFileDB(t), keyCheckCipher(t)
		}, false, nil},
		{"migriert, ohne inhalt", func(t *testing.T) (*gorm.DB, *crypto.Cipher) {
			db := openFileDB(t)
			if err := storage.Migrate(db); err != nil {
				t.Fatal(err)
			}
			return db, keyCheckCipher(t)
		}, false, nil},
		{"passender schlüssel", seededDB, false, nil},
		{"fremder schlüssel", seededDB, true, storage.ErrMasterKeyMismatch},
		{"nur _enc-spalte, passend", onlySecret, false, nil},
		{"nur _enc-spalte, fremd", onlySecret, true, storage.ErrMasterKeyMismatch},
		{"ein kaputter wert neben lesbaren", func(t *testing.T) (*gorm.DB, *crypto.Cipher) {
			db, cipher := seededDB(t)
			broken, _ := keyCheckCipher(t).EncryptString("anderer schlüssel")
			execAll(t, db, "UPDATE servers SET private_key_enc = '"+broken+"'")
			return db, cipher
		}, false, nil},
		{"klartext trotz blindindex", func(t *testing.T) (*gorm.DB, *crypto.Cipher) {
			db := openFileDB(t)
			execAll(t, db, "CREATE TABLE users (id integer PRIMARY KEY, username text, email text, username_bidx text, email_bidx text)",
				"INSERT INTO users VALUES (1, 'erika', 'erika@example.org', 'x', 'y')")
			return db, keyCheckCipher(t)
		}, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, cipher := tc.build(t)
			if tc.foreign {
				cipher = keyCheckCipher(t)
			}
			if err := storage.CheckMasterKey(db, cipher); !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
		})
	}
}

// Eine Datenbank aus der Zeit vor der Verschlüsselung der Namen läuft durch die
// Prüfung und wird wie bisher nachgezogen.
func TestCheckMasterKeyLaesstAlteKlartextDatenbankDurch(t *testing.T) {
	cipher := keyCheckCipher(t)
	useFieldCipher(t, cipher)
	db := openFileDB(t)
	execAll(t, db,
		"CREATE TABLE linux_users (id integer PRIMARY KEY, username text NOT NULL, full_name text, email text, password_enc text)",
		"INSERT INTO linux_users (id, username) VALUES (1, 'erika')")

	if err := storage.CheckMasterKey(db, cipher); err != nil {
		t.Fatalf("prüfung: %v", err)
	}
	if err := storage.Migrate(db); err != nil {
		t.Fatalf("migration: %v", err)
	}
	if err := storage.CheckMasterKey(db, cipher); err != nil {
		t.Fatalf("prüfung nach der migration: %v", err)
	}
	var name string
	if err := db.Raw("SELECT username FROM linux_users WHERE id = 1").Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	if plain, err := cipher.DecryptString(name); err != nil || plain != "erika" {
		t.Errorf("name nach der migration: %q %v", plain, err)
	}
}
