package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/control"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage"
)

// newRotationDir baut ein Datenverzeichnis mit Schlüsseldatei und migrierter
// Datenbank; geliefert werden Verzeichnis und Inhalt der Schlüsseldatei.
func newRotationDir(t *testing.T) (string, []byte) {
	t.Helper()
	t.Setenv(crypto.EnvKeyName, "")
	dataDir := shortTempDir(t)
	if err := crypto.WriteKeyFile(filepath.Join(dataDir, crypto.KeyFileName), crypto.GenerateKey()); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(dataDir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Migrate(db); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	return dataDir, readKeyFile(t, dataDir)
}

func readKeyFile(t *testing.T, dataDir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dataDir, crypto.KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Kommt der Schlüssel aus der Umgebung, hätte ein neuer in lcm.key keine
// Wirkung: Die Rotation bricht ab, bevor sie etwas ändert.
func TestRotationMitSchluesselAusDerUmgebungBrichtAb(t *testing.T) {
	dataDir, before := newRotationDir(t)
	t.Setenv(crypto.EnvKeyName, string(before))

	if err := rotateDBKey("", dataDir); err == nil {
		t.Fatal("Rotation mit Schlüssel aus der Umgebung muss abgelehnt werden")
	}
	if string(readKeyFile(t, dataDir)) != string(before) {
		t.Error("die Schlüsseldatei darf sich nicht ändern")
	}
}

// Neben einem laufenden Dienst darf nicht rotiert werden: Er schriebe weiter
// mit dem alten Schlüssel.
func TestRotationBeiLaufendemDienstWirdAbgelehnt(t *testing.T) {
	dataDir, before := newRotationDir(t)
	server, err := control.Listen(control.SocketPath(dataDir), controlCommands(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)

	if err := rotateDBKey("", dataDir); err == nil {
		t.Fatal("Rotation neben einem laufenden Dienst muss abgelehnt werden")
	}
	if string(readKeyFile(t, dataDir)) != string(before) {
		t.Error("die Schlüsseldatei darf sich nicht ändern")
	}
}

// Die Sperre des Dienstes verhindert die Rotation, auch ohne Steuerbuchse; nach
// seinem Ende geht sie.
func TestRotationWartetAufDasEndeDesDienstes(t *testing.T) {
	dataDir, before := newRotationDir(t)
	release, err := holdDataDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}

	if err := rotateDBKey("", dataDir); err == nil {
		t.Fatal("Rotation neben einem laufenden Dienst muss abgelehnt werden")
	}
	release()
	if err := rotateDBKey("", dataDir); err != nil {
		t.Fatalf("Rotation nach Ende des Dienstes: %v", err)
	}
	if string(readKeyFile(t, dataDir)) == string(before) {
		t.Error("die Rotation muss einen neuen Schlüssel schreiben")
	}
}

// Während der Rotation startet der Dienst nicht - er lüde den alten Schlüssel.
func TestDienstStartetNichtWaehrendDerRotation(t *testing.T) {
	dataDir, _ := newRotationDir(t)
	release, err := lockForRotation(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)

	if release, err := holdDataDir(dataDir); err == nil {
		release()
		t.Fatal("der Dienst darf die Sperre während der Rotation nicht bekommen")
	}
}

// assertNoPendingKey: Nach dem Lauf liegt kein zweiter Schlüssel herum.
func assertNoPendingKey(t *testing.T, dataDir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dataDir, crypto.PendingKeyFileName)); !os.IsNotExist(err) {
		t.Errorf("%s ist übrig: %v", crypto.PendingKeyFileName, err)
	}
}

func TestRotationReplacesKeyAndLeavesNoPendingKey(t *testing.T) {
	dataDir, before := newSeededDir(t)

	if err := rotateDBKey("", dataDir); err != nil {
		t.Fatal(err)
	}

	after, err := crypto.DecodeKeyFile(string(readKeyFile(t, dataDir)))
	if err != nil || string(after) == string(before) {
		t.Fatalf("kein neuer schlüssel: %v", err)
	}
	assertReadable(t, dataDir, after)
	assertNoPendingKey(t, dataDir)
}

// Der neue Schlüssel liegt auf der Platte, bevor die Datenbank umgeschrieben
// wird: Lässt er sich nicht ablegen, ändert sich nichts.
func TestRotationStopsWhenPendingKeyCannotBeStored(t *testing.T) {
	dataDir, key := newSeededDir(t)
	before := dumpDatabase(t, dataDir)
	// Ein nicht leeres Verzeichnis an der Stelle lässt das Ablegen scheitern.
	blocked := filepath.Join(dataDir, crypto.PendingKeyFileName, "blocked")
	if err := os.MkdirAll(blocked, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := rotateDBKey("", dataDir); err == nil {
		t.Fatal("Rotation ohne abgelegten Schlüssel")
	}

	if dumpDatabase(t, dataDir) != before {
		t.Error("die datenbank wurde verändert")
	}
	assertReadable(t, dataDir, key)
}

func TestFailedRewriteRemovesPendingKey(t *testing.T) {
	dataDir, key := newSeededDir(t)
	keyFile := readKeyFile(t, dataDir)
	db, err := storage.Open(filepath.Join(dataDir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER block_rewrite BEFORE UPDATE ON servers BEGIN SELECT RAISE(ABORT, 'blocked'); END").Error; err != nil {
		t.Fatal(err)
	}
	closeTestDB(t, db)

	if err := rotateDBKey("", dataDir); err == nil {
		t.Fatal("das Umschreiben muss scheitern")
	}

	if string(readKeyFile(t, dataDir)) != string(keyFile) {
		t.Error("die schlüsseldatei darf sich nicht ändern")
	}
	assertReadable(t, dataDir, key)
	assertNoPendingKey(t, dataDir)
}

// Stand nach einem Absturz zwischen Umschreiben und Umbenennen: Die Datenbank
// gehört zu lcm.key.new. Start und Rotation sagen das und lassen die Datei stehen.
func TestInterruptedRotationNamesPendingKey(t *testing.T) {
	dataDir, key := newSeededDir(t)
	if err := rotateDBKey("", dataDir); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dataDir, crypto.KeyFileName)
	pendingPath := filepath.Join(dataDir, crypto.PendingKeyFileName)
	newKeyFile := readKeyFile(t, dataDir)
	if err := os.Rename(keyPath, pendingPath); err != nil {
		t.Fatal(err)
	}
	if err := crypto.WriteKeyFile(keyPath, key); err != nil {
		t.Fatal(err)
	}

	for name, run := range map[string]func() error{
		"start":    func() error { return startLCM(t, dataDir) },
		"rotation": func() error { return rotateDBKey("", dataDir) },
	} {
		err := run()
		if !errors.Is(err, storage.ErrMasterKeyMismatch) || !strings.Contains(err.Error(), pendingPath) {
			t.Errorf("%s: meldung nennt %s nicht: %v", name, pendingPath, err)
		}
		if got, _ := os.ReadFile(pendingPath); string(got) != string(newKeyFile) {
			t.Errorf("%s: %s wurde verändert", name, pendingPath)
		}
	}
}
