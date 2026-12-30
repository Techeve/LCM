package main

import (
	"os"
	"path/filepath"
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
