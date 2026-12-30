package services

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"LCM/internal/infrastructure/crypto"
)

var (
	archiveKeyBytes = bytes.Repeat([]byte{'a'}, crypto.KeySize)
	otherKeyBytes   = bytes.Repeat([]byte{'b'}, crypto.KeySize)
)

// keyArchive baut ein Archiv mit der Datenbank "NEU"; ohne key fehlt lcm.key.
func keyArchive(t *testing.T, key []byte) []byte {
	t.Helper()
	files := []archiveFile{{Name: "app.db", Data: []byte("NEU")}}
	if key != nil {
		files = append(files, archiveFile{Name: crypto.KeyFileName, Data: crypto.KeyFileContent(key)})
	}
	archive, err := buildEncryptedArchive(files, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return archive
}

// TestRestoreMitFremdemSchluessel: LCM_ENCRYPTION_KEY überstimmt die lcm.key
// aus dem Archiv - passt sie nicht, wird schon beim Vorbereiten abgelehnt.
func TestRestoreMitFremdemSchluessel(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString
	cases := []struct {
		name       string
		env        string
		archiveKey []byte
		want       error
	}{
		{"variable nicht gesetzt", "", archiveKeyBytes, nil},
		{"derselbe schlüssel, base64", encoded(archiveKeyBytes), archiveKeyBytes, nil},
		{"derselbe schlüssel, roh", string(archiveKeyBytes), archiveKeyBytes, nil},
		{"anderer schlüssel", encoded(otherKeyBytes), archiveKeyBytes, ErrBackupForeignKey},
		{"variable unlesbar", "kein-schlüssel", archiveKeyBytes, ErrBackupForeignKey},
		{"archiv ohne schlüssel", encoded(otherKeyBytes), nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(crypto.EnvKeyName, tc.env)
			bs, dataDir := restoreEnv(t)
			err := bs.StageRestore(keyArchive(t, tc.archiveKey), "pw")
			if !errors.Is(err, tc.want) {
				t.Fatalf("erwartet %v, bekam %v", tc.want, err)
			}
			if got := RestoreStaged(dataDir); got != (tc.want == nil) {
				t.Errorf("vorgemerkt: %v", got)
			}
		})
	}
}

func TestAbgelehnterSchluesselLaesstFruehereVormerkungStehen(t *testing.T) {
	t.Setenv(crypto.EnvKeyName, base64.StdEncoding.EncodeToString(archiveKeyBytes))
	bs, dataDir := restoreEnv(t)
	if err := stageDB(bs, "FRUEHER", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := bs.StageRestore(keyArchive(t, otherKeyBytes), "pw"); !errors.Is(err, ErrBackupForeignKey) {
		t.Fatalf("erwartet ErrBackupForeignKey, bekam %v", err)
	}
	if got := readFile(t, filepath.Join(dataDir, restoreStagingName, "app.db")); got != "FRUEHER" {
		t.Errorf("frühere vormerkung ersetzt: %q", got)
	}
	if got := readFile(t, filepath.Join(dataDir, "app.db")); got != "ALT" {
		t.Errorf("laufender stand verändert: %q", got)
	}
}

// Die Variable kann zwischen Vorbereiten und Neustart gesetzt worden sein.
func TestAnwendenVerwirftFremdenSchluessel(t *testing.T) {
	t.Setenv(crypto.EnvKeyName, "")
	bs, dataDir := restoreEnv(t)
	keyPath := filepath.Join(dataDir, crypto.KeyFileName)
	if err := os.WriteFile(keyPath, []byte("ALT-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bs.StageRestore(keyArchive(t, archiveKeyBytes), "pw"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(crypto.EnvKeyName, base64.StdEncoding.EncodeToString(otherKeyBytes))

	applied, err := ApplyStagedRestore(dataDir, "")
	if err != nil || applied {
		t.Fatalf("applied=%v err=%v", applied, err)
	}
	if got := readFile(t, filepath.Join(dataDir, "app.db")); got != "ALT" {
		t.Errorf("datenbank ersetzt: %q", got)
	}
	if got := readFile(t, keyPath); got != "ALT-key" {
		t.Errorf("lcm.key ersetzt: %q", got)
	}
	if RestoreStaged(dataDir) {
		t.Error("das abgelehnte staging liegt noch da")
	}
}
