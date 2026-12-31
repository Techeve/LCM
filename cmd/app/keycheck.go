package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"gorm.io/gorm"

	"LCM/internal/config"
	"LCM/internal/i18n"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage"
)

// databasePath löst den Datenbankpfad der Konfiguration auf: relativ zum
// Datenverzeichnis, damit er nicht vom Arbeitsverzeichnis abhängt.
func databasePath(cfg *config.Config, dataDir string) string {
	if filepath.IsAbs(cfg.DatabasePath) || cfg.DatabasePath == ":memory:" {
		return cfg.DatabasePath
	}
	return filepath.Join(dataDir, cfg.DatabasePath)
}

// openDatabase öffnet die Datenbank und bricht vor jedem Schreibzugriff ab,
// wenn der Master-Key nicht zu ihr passt. Ein eben erst erzeugter Schlüssel
// wird dann wieder entfernt: Als lcm.key überstimmte er beim nächsten Start
// das richtige Credential.
func openDatabase(dbPath, dataDir string, cipher *crypto.Cipher, source crypto.KeySource) (*gorm.DB, error) {
	db, err := storage.Open(dbPath)
	var pendingHint string
	if err == nil {
		if err = storage.CheckMasterKey(db, cipher); err != nil {
			pendingHint = pendingKeyHint(db, dataDir)
			closeDatabase(db)
		}
	}
	if err == nil {
		return db, nil
	}
	if source == crypto.SourceGenerated {
		if rmErr := os.Remove(filepath.Join(dataDir, crypto.KeyFileName)); rmErr != nil {
			slog.Error("the newly created master key could not be removed", "error", rmErr)
		}
	}
	if errors.Is(err, storage.ErrMasterKeyMismatch) {
		return nil, fmt.Errorf("%w%s", keyMismatchError(dbPath, dataDir, source, err), pendingHint)
	}
	return nil, err
}

// checkExistingDatabase prüft den Schlüssel gegen eine vorhandene Datenbank,
// ohne eine anzulegen.
func checkExistingDatabase(dbPath, dataDir string, key []byte, source crypto.KeySource) error {
	if _, err := os.Stat(dbPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		return err
	}
	db, err := openDatabase(dbPath, dataDir, cipher, source)
	if err != nil {
		return err
	}
	closeDatabase(db)
	return nil
}

func closeDatabase(db *gorm.DB) {
	sqlDB, err := db.DB()
	if err == nil {
		err = sqlDB.Close()
	}
	if err != nil {
		slog.Warn("database could not be closed", "error", err)
	}
}

// pendingKeyHint ergänzt die Meldung um eine lcm.key.new aus einem
// abgebrochenen Schlüsselwechsel: ob sie zur Datenbank passt, leer ohne Datei.
func pendingKeyHint(db *gorm.DB, dataDir string) string {
	path := filepath.Join(dataDir, crypto.PendingKeyFileName)
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err == nil && keyFileReads(db, string(content)) {
		keyPath := filepath.Join(dataDir, crypto.KeyFileName)
		return "\n" + i18n.Tf("%[1]s from an interrupted key rotation matches the database: rename it to %[2]s",
			"%[1]s aus einem abgebrochenen Schlüsselwechsel passt zur Datenbank: Benenne sie in %[2]s um", path, keyPath)
	}
	return "\n" + i18n.Tf("%s from an interrupted key rotation does not match either - keep it until the database is readable again",
		"%s aus einem abgebrochenen Schlüsselwechsel passt ebenfalls nicht - behalte sie, bis die Datenbank wieder lesbar ist", path)
}

func keyFileReads(db *gorm.DB, content string) bool {
	key, err := crypto.DecodeKeyFile(content)
	if err != nil {
		return false
	}
	cipher, err := crypto.NewCipher(key)
	return err == nil && storage.CheckMasterKey(db, cipher) == nil
}

// warnLeftoverKey meldet eine lcm.key.new, die nach dem Start mit passendem
// Schlüssel übrig ist: Sie gehört zu keiner Datenbank.
func warnLeftoverKey(dataDir string) {
	path := filepath.Join(dataDir, crypto.PendingKeyFileName)
	if _, err := os.Stat(path); err == nil {
		slog.Warn("left over from an interrupted key rotation - the current master key matches the database, the file can be deleted", "file", path)
	}
}

// keyMismatchError sagt, woher der unpassende Schlüssel kam und was zu tun ist.
func keyMismatchError(dbPath, dataDir string, source crypto.KeySource, cause error) error {
	origin, remedy := keyOrigin(dataDir, source)
	message := i18n.Tf(
		"the master key does not match the database %s - LCM stops here, the database was not changed. Key used: %s. %s. "+
			"If the key is lost, set up a fresh installation (empty data directory) and restore a backup there",
		"der Master-Key passt nicht zur Datenbank %s - LCM bricht ab, an der Datenbank wurde nichts geändert. Benutzter Schlüssel: %s. %s. "+
			"Ist der Schlüssel verloren, richte eine frische Installation (leeres Datenverzeichnis) ein und spiele dort eine Sicherung ein",
		dbPath, origin, remedy)
	return fmt.Errorf("%s: %w", message, cause)
}

// keyOrigin benennt die Quelle des Schlüssels und die passende Abhilfe.
func keyOrigin(dataDir string, source crypto.KeySource) (origin, remedy string) {
	keyPath := filepath.Join(dataDir, crypto.KeyFileName)
	switch source {
	case crypto.SourceEnv:
		return crypto.EnvKeyName, i18n.T(
			"Correct the variable or remove it (then lcm.key or the systemd credential applies)",
			"Korrigiere die Variable oder entferne sie (dann gilt lcm.key bzw. das systemd-Credential)")
	case crypto.SourceCredential:
		return i18n.T("systemd credential lcm.key", "systemd-Credential lcm.key"), i18n.T(
			"Put the correct key back as lcm.key into the data directory",
			"Lege den richtigen Schlüssel als lcm.key in das Datenverzeichnis zurück")
	case crypto.SourceGenerated:
		return i18n.T("a new one, because neither lcm.key nor LCM_ENCRYPTION_KEY nor a credential was found (the new file has been removed)",
				"ein neu erzeugter, weil weder lcm.key noch LCM_ENCRYPTION_KEY noch ein Credential da war (die neue Datei wurde entfernt)"),
			i18n.Tf("Put the previous key back as %s (is the data directory persistent?)",
				"Lege den bisherigen Schlüssel als %s zurück (liegt das Datenverzeichnis dauerhaft?)", keyPath)
	}
	if crypto.CredentialStale(source) {
		return keyPath, i18n.T(
			"This file takes precedence over the systemd credential: move it elsewhere to use the credential",
			"Diese Datei hat Vorrang vor dem systemd-Credential: Verschiebe sie, damit das Credential gilt")
	}
	return keyPath, i18n.T("Put the correct lcm.key back", "Lege die richtige lcm.key zurück")
}
