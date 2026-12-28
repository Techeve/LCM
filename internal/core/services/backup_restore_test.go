package services

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/tlsx"
	"LCM/internal/storage/repositories"
)

// RestoreStaged meldet, ob ein anwendbares Staging vorliegt - reiner
// Test-Helfer (der Produktionspfad prüft den Marker in ApplyStagedRestore
// selbst, daher lebt die Funktion hier statt im Produktionscode).
func RestoreStaged(dataDir string) bool {
	_, err := os.Stat(filepath.Join(dataDir, restoreStagingName, restoreMarker))
	return err == nil
}

func TestStageAndApplyRestore(t *testing.T) {
	dataDir := t.TempDir()
	configPath := filepath.Join(dataDir, "config.json")
	// Vorhandene (alte) Dateien, die der Restore ersetzen soll.
	_ = os.WriteFile(filepath.Join(dataDir, crypto.KeyFileName), []byte("ALT-key"), 0o600)
	_ = os.WriteFile(configPath, []byte(`{"jwt_secret":"alt"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dataDir, "app.db"), []byte("ALT-db"), 0o600)

	// Ein Backup-Archiv mit neuen Inhalten bauen.
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("NEU-db-inhalt")},
		{Name: crypto.KeyFileName, Data: []byte("NEU-key")},
		{Name: "config.json", Data: []byte(`{"jwt_secret":"neues-secret-mit-mindestens-32-zeichen!"}`)},
		{Name: tlsx.CAFileName, Data: []byte("NEU-ca")},
		{Name: tlsx.CAKeyFileName, Data: []byte("NEU-ca-key")},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}

	bs := NewBackupService(nil, nil, dataDir, "", configPath)

	// Falsche Passphrase → kein Staging.
	if err := bs.StageRestore(archive, "falsch"); !errors.Is(err, ErrBackupPassphrase) {
		t.Fatalf("falsche Passphrase: erwartet ErrBackupPassphrase, bekam %v", err)
	}
	if RestoreStaged(dataDir) {
		t.Fatal("nach fehlgeschlagenem Staging sollte nichts vorbereitet sein")
	}

	// Korrekt stagen.
	if err := bs.StageRestore(archive, "pw"); err != nil {
		t.Fatalf("StageRestore: %v", err)
	}
	if !RestoreStaged(dataDir) {
		t.Fatal("Staging sollte als bereit gemeldet werden")
	}
	// Vor dem Anwenden sind die alten Dateien noch unverändert.
	if b, _ := os.ReadFile(configPath); string(b) != `{"jwt_secret":"alt"}` {
		t.Error("config.json wurde vor Apply verändert")
	}

	// Anwenden.
	applied, err := ApplyStagedRestore(dataDir, configPath)
	if err != nil {
		t.Fatalf("ApplyStagedRestore: %v", err)
	}
	if !applied {
		t.Fatal("erwartete applied=true")
	}
	if b, _ := os.ReadFile(filepath.Join(dataDir, "app.db")); string(b) != "NEU-db-inhalt" {
		t.Errorf("app.db nicht wiederhergestellt: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dataDir, crypto.KeyFileName)); string(b) != "NEU-key" {
		t.Errorf("lcm.key nicht wiederhergestellt: %q", b)
	}
	if b, _ := os.ReadFile(configPath); string(b) == `{"jwt_secret":"alt"}` {
		t.Error("config.json nicht wiederhergestellt")
	}
	for name, want := range map[string]string{tlsx.CAFileName: "NEU-ca", tlsx.CAKeyFileName: "NEU-ca-key"} {
		if b, _ := os.ReadFile(filepath.Join(dataDir, name)); string(b) != want {
			t.Errorf("%s nicht wiederhergestellt: %q", name, b)
		}
	}
	if info, err := os.Stat(filepath.Join(dataDir, tlsx.CAKeyFileName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("CA-Schlüssel nach dem Restore: %v", err)
	}
	// Staging ist aufgeräumt, ein zweiter Apply ist ein No-op.
	if RestoreStaged(dataDir) {
		t.Error("Staging sollte nach Apply entfernt sein")
	}
	if applied, _ := ApplyStagedRestore(dataDir, configPath); applied {
		t.Error("ohne Staging sollte Apply false liefern")
	}
}

// TestRestoreLegtUploadsWiederAb: Die Upload-Dateien aus dem flachen Archiv
// landen wieder unter tls/uploads/<id>/ (0600); Namen mit ungültiger ID oder
// Pfad bleiben im Staging liegen und werden nicht angewendet. Uploads, die
// nicht in der Sicherung sind, verschwinden.
func TestRestoreLegtUploadsWiederAb(t *testing.T) {
	dataDir := t.TempDir()
	configPath := filepath.Join(dataDir, "config.json")
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("db")},
		{Name: "tls-upload-0a1b2c3d-cert.pem", Data: []byte("CERT")},
		{Name: "tls-upload-0a1b2c3d-key.pem", Data: []byte("KEY")},
		{Name: "tls-upload-..-cert.pem", Data: []byte("BÖSE")},
		{Name: "tls-upload-0a1b2c3d-andere.pem", Data: []byte("BÖSE")},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	// Ein Upload, den es erst nach der Sicherung gab, und fremde Einträge.
	uploads := filepath.Join(dataDir, "tls", "uploads")
	for _, d := range []string{"deadbeef", "kein-upload"} {
		if err := os.MkdirAll(filepath.Join(uploads, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bs := NewBackupService(nil, nil, dataDir, "", configPath)
	if err := bs.StageRestore(archive, "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyStagedRestore(dataDir, configPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(uploads, "deadbeef")); !os.IsNotExist(err) {
		t.Errorf("der Upload nach der Sicherung ist noch da: %v", err)
	}
	if _, err := os.Stat(filepath.Join(uploads, "kein-upload")); err != nil {
		t.Errorf("ein Verzeichnis ohne gültige Upload-ID darf nicht angefasst werden: %v", err)
	}

	dir := filepath.Join(uploads, "0a1b2c3d")
	for name, want := range map[string]string{"cert.pem": "CERT", "key.pem": "KEY"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
		if info, _ := os.Stat(filepath.Join(dir, name)); info == nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: Rechte %v, erwartet 0600", name, info)
		}
	}
	if entries, _ := os.ReadDir(uploads); len(entries) != 2 {
		t.Errorf("unerwartete Einträge in tls/uploads: %v", entries)
	}
}

func TestBackupPathAndHistoryRestore(t *testing.T) {
	dataDir := t.TempDir()
	db, err := gorm.Open(sqlite.Open(filepath.Join(dataDir, "app.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&domain.Backup{}, &domain.GlobalSettings{}); err != nil {
		t.Fatal(err)
	}
	bs := NewBackupService(repositories.NewDatabaseRepository(db), repositories.NewSettingsRepository(db), dataDir,
		filepath.Join(dataDir, "app.db"), filepath.Join(dataDir, "config.json"))

	// Ein gültiges Archiv ins Backup-Verzeichnis legen.
	archive, err := buildEncryptedArchive([]archiveFile{{Name: "app.db", Data: []byte("db-inhalt")}}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	backupsDir := filepath.Join(dataDir, "backups")
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "lcm-backup-20250101-000000.lcmbak"
	if err := os.WriteFile(filepath.Join(backupsDir, name), archive, 0o600); err != nil {
		t.Fatal(err)
	}

	// BackupPath: gültiger Name wird aufgelöst.
	if _, err := bs.BackupPath(name); err != nil {
		t.Fatalf("BackupPath(gültig): %v", err)
	}
	// BackupPath weist Traversal, falsche Endung und fehlende Datei ab.
	for _, bad := range []string{"../etc/passwd", "foo.txt", "gibtsnicht.lcmbak", ""} {
		if _, err := bs.BackupPath(bad); !errors.Is(err, ErrBackupNotFound) {
			t.Errorf("BackupPath(%q): erwartet ErrBackupNotFound, bekam %v", bad, err)
		}
	}

	// Aus der Historie stagen: falsche Passphrase → kein Staging.
	if err := bs.StageRestoreFromHistory(name, "falsch"); !errors.Is(err, ErrBackupPassphrase) {
		t.Errorf("history falsche Passphrase: erwartet ErrBackupPassphrase, bekam %v", err)
	}
	if RestoreStaged(dataDir) {
		t.Error("nach Fehlschlag sollte kein Staging vorliegen")
	}
	// Fehlendes Backup → ErrBackupNotFound.
	if err := bs.StageRestoreFromHistory("weg.lcmbak", "pw"); !errors.Is(err, ErrBackupNotFound) {
		t.Errorf("history fehlend: erwartet ErrBackupNotFound, bekam %v", err)
	}
	// Korrekt stagen.
	if err := bs.StageRestoreFromHistory(name, "pw"); err != nil {
		t.Fatalf("StageRestoreFromHistory: %v", err)
	}
	if !RestoreStaged(dataDir) {
		t.Error("Staging sollte bereit sein")
	}
}

func TestAutoRestartEnabled(t *testing.T) {
	// Ohne Env und ohne Settings-Zeile: Default false.
	bs := NewBackupService(nil, nil, t.TempDir(), "", "")
	if bs.AutoRestartEnabled() {
		t.Error("ohne Konfiguration sollte Auto-Restart aus sein")
	}
	// Env-Override hat Vorrang (truthy → an, alles andere → aus).
	t.Setenv(EnvRestoreAutoRestart, "true")
	if !bs.AutoRestartEnabled() {
		t.Error("LCM_RESTORE_AUTO_RESTART=true → an")
	}
	t.Setenv(EnvRestoreAutoRestart, "0")
	if bs.AutoRestartEnabled() {
		t.Error("LCM_RESTORE_AUTO_RESTART=0 → aus")
	}

	// Ohne Env entscheidet die gespeicherte Einstellung.
	dataDir := t.TempDir()
	db, err := gorm.Open(sqlite.Open(filepath.Join(dataDir, "app.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&domain.GlobalSettings{}); err != nil {
		t.Fatal(err)
	}
	settings := repositories.NewSettingsRepository(db)
	if err := settings.Save(&domain.GlobalSettings{RestoreAutoRestart: true}); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv(EnvRestoreAutoRestart)
	bs2 := NewBackupService(repositories.NewDatabaseRepository(db), settings, dataDir, "", "")
	if !bs2.AutoRestartEnabled() {
		t.Error("Einstellung RestoreAutoRestart=true → an")
	}
}

// TestStageRestoreStreamsLargeArchive: Der Restore-Weg darf die Datenbank
// ebenso wenig am Stück in den Speicher legen wie der Backup-Weg. Der Test
// schickt ein mehrblockiges Archiv durch und prüft, dass die Datei im Staging
// vollständig und unverändert ankommt.
func TestStageRestoreStreamsLargeArchive(t *testing.T) {
	payload := make([]byte, 3*archiveChunkSize+777)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: payload},
		{Name: "lcm.key", Data: []byte("schluessel")},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	svc := &BackupService{dataDir: dataDir}
	if err := svc.StageRestoreReader(bytes.NewReader(archive), "pw", 0); err != nil {
		t.Fatalf("StageRestoreReader: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dataDir, restoreStagingName, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("app.db im Staging weicht ab (%d statt %d Byte)", len(got), len(payload))
	}
	if _, err := os.Stat(filepath.Join(dataDir, restoreStagingName, restoreMarker)); err != nil {
		t.Fatal("Fertig-Marker fehlt")
	}
}

// TestStageRestoreRejectsArchiveWithoutDB: Ein Archiv ohne Datenbank darf kein
// Staging hinterlassen - sonst würde der nächste Start ein halbes Restore
// anwenden.
func TestStageRestoreRejectsArchiveWithoutDB(t *testing.T) {
	archive, err := buildEncryptedArchive([]archiveFile{{Name: "lcm.key", Data: []byte("nur-key")}}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	svc := &BackupService{dataDir: dataDir}
	if err := svc.StageRestore(archive, "pw"); !errors.Is(err, ErrBackupIncomplete) {
		t.Fatalf("erwartet ErrBackupIncomplete, bekam %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, restoreStagingName)); !os.IsNotExist(err) {
		t.Fatal("unvollständiges Staging blieb liegen")
	}
}

// TestApplyStagedRestoreSurvivesReadOnlyConfig: Im Paket gehört
// /etc/lcm/config.json root, der Dienst darf sie nur lesen. Scheiterte der
// Restore daran, brach der Start ab - und weil das Staging liegen blieb, bei
// jedem weiteren Start erneut. Der Restore muss die Datenbank trotzdem
// einspielen und die Konfiguration daneben ablegen.
func TestApplyStagedRestoreSurvivesReadOnlyConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("als root greifen Dateirechte nicht")
	}
	dataDir := t.TempDir()

	// Nicht beschreibbares Konfig-Verzeichnis wie im Paket (root:lcm 0750).
	confDir := filepath.Join(t.TempDir(), "etc")
	if err := os.MkdirAll(confDir, 0o750); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(confDir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"database_path":"app.db"}`), 0o400); err != nil {
		t.Fatal(err)
	}
	// Wie im Paket: weder die Datei noch das Verzeichnis sind für den Dienst
	// beschreibbar (root:lcm 0640 in root:lcm 0750).
	if err := os.Chmod(confDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(confDir, 0o750)
		_ = os.Chmod(configPath, 0o640)
	})

	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("wiederhergestellte-datenbank")},
		{Name: "config.json", Data: []byte(`{"database_path":"app.db","jwt_secret":"aus-backup"}`)},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	svc := &BackupService{dataDir: dataDir}
	if err := svc.StageRestore(archive, "pw"); err != nil {
		t.Fatal(err)
	}

	applied, err := ApplyStagedRestore(dataDir, configPath)
	if err != nil {
		t.Fatalf("Restore bricht an der schreibgeschützten Konfiguration ab: %v", err)
	}
	if !applied {
		t.Fatal("Restore wurde nicht angewendet")
	}
	// Die Datenbank ist da - darauf kommt es an.
	db, err := os.ReadFile(filepath.Join(dataDir, "app.db"))
	if err != nil || string(db) != "wiederhergestellte-datenbank" {
		t.Fatalf("Datenbank nicht wiederhergestellt: %v / %q", err, db)
	}
	// Die Konfiguration liegt daneben, damit sie von Hand übernommen werden kann.
	aside, err := os.ReadFile(filepath.Join(dataDir, "config.json.aus-backup"))
	if err != nil {
		t.Fatalf("zurückgelegte Konfiguration fehlt: %v", err)
	}
	if !bytes.Contains(aside, []byte("aus-backup")) {
		t.Fatalf("zurückgelegte Konfiguration hat den falschen Inhalt: %s", aside)
	}
	// Das Staging ist aufgeräumt - der nächste Start zieht es nicht erneut.
	if _, err := os.Stat(filepath.Join(dataDir, restoreStagingName)); !os.IsNotExist(err) {
		t.Fatal("Staging blieb liegen - nächster Start würde es erneut anwenden")
	}
}

// TestStageRestoreEnforcesExtractLimit: Beim Upload gilt eine Obergrenze für
// die Summe der entpackten Dateien - ein komprimiertes Archiv könnte sonst mit
// wenigen MiB Upload die Platte füllen.
func TestStageRestoreEnforcesExtractLimit(t *testing.T) {
	// Gut komprimierbar: viel Inhalt, kleines Archiv.
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: bytes.Repeat([]byte("A"), 4<<20)},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	svc := &BackupService{dataDir: dataDir}
	err = svc.StageRestoreReader(bytes.NewReader(archive), "pw", 1<<20)
	if err == nil {
		t.Fatal("Entpack-Grenze wurde nicht durchgesetzt")
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, restoreStagingName)); !os.IsNotExist(statErr) {
		t.Error("abgebrochenes Staging blieb liegen")
	}
	// Ohne Grenze geht dasselbe Archiv durch.
	if err := svc.StageRestoreReader(bytes.NewReader(archive), "pw", 0); err != nil {
		t.Fatalf("ohne Grenze: %v", err)
	}
}

// stageWithDatabasePath bereitet einen Restore vor, dessen Konfiguration den
// angegebenen database_path nennt, und liefert Daten- und Konfig-Pfad. Die
// laufende Konfiguration nennt currentDBPath.
func stageWithDatabasePath(t *testing.T, currentDBPath, restoredDBPath string) (string, string) {
	t.Helper()
	dataDir := t.TempDir()
	configPath := filepath.Join(dataDir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"database_path":"`+currentDBPath+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "app.db"), []byte("ALT-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("NEU-db")},
		{Name: "config.json", Data: []byte(`{"database_path":"app.db"}`)},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := (&BackupService{dataDir: dataDir}).StageRestore(archive, "pw"); err != nil {
		t.Fatal(err)
	}
	// Einen fremden Pfad ließe schon das Hochladen nicht ins Staging. Das
	// Anwenden prüft trotzdem selbst - etwa ein Staging aus einer älteren
	// Version -, deshalb kommt der Pfad hier erst danach hinein.
	staged := filepath.Join(dataDir, restoreStagingName, "config.json")
	if err := os.WriteFile(staged, []byte(`{"database_path":"`+restoredDBPath+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dataDir, configPath
}

// TestStageRestoreLehntDatenbankpfadAusserhalbAb: Schon beim Hochladen wird
// ein Archiv abgelehnt, dessen Konfiguration die Datenbank außerhalb des
// Datenverzeichnisses ablegt - der Admin sieht den Fehler sofort, und es
// bleibt kein Staging liegen.
func TestStageRestoreLehntDatenbankpfadAusserhalbAb(t *testing.T) {
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("NEU-db")},
		{Name: "config.json", Data: []byte(`{"database_path":"../fremd.db"}`)},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	if err := (&BackupService{dataDir: dataDir}).StageRestore(archive, "pw"); !errors.Is(err, ErrBackupDatabasePath) {
		t.Fatalf("erwartet ErrBackupDatabasePath, bekam %v", err)
	}
	if RestoreStaged(dataDir) {
		t.Error("abgelehntes Staging blieb liegen")
	}
}

// TestRestoreLehntDatenbankpfadAusserhalbAb: Nennt die Konfiguration im
// Backup einen Datenbankpfad außerhalb des Datenverzeichnisses, wird der
// Restore vor dem ersten Austausch verworfen - keine fremde Datei wird
// geschrieben, Konfiguration und Datenbank bleiben beim alten Stand.
func TestRestoreLehntDatenbankpfadAusserhalbAb(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "fremd.db")
	cases := map[string]string{"absolut": outside, "daneben": "../fremd.db", "verschachtelt": "sub/../../fremd.db"}
	for name, restored := range cases {
		t.Run(name, func(t *testing.T) {
			dataDir, configPath := stageWithDatabasePath(t, "app.db", restored)
			applied, err := ApplyStagedRestore(dataDir, configPath)
			if err != nil || applied {
				t.Fatalf("applied=%v err=%v, erwartet abgelehnt ohne Fehler", applied, err)
			}
			if _, err := os.Stat(outside); !os.IsNotExist(err) {
				t.Error("Datei außerhalb des Datenverzeichnisses geschrieben")
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dataDir), "fremd.db")); !os.IsNotExist(err) {
				t.Error("Datei neben dem Datenverzeichnis geschrieben")
			}
			if b, _ := os.ReadFile(filepath.Join(dataDir, "app.db")); string(b) != "ALT-db" {
				t.Errorf("Datenbank verändert: %q", b)
			}
			if b, _ := os.ReadFile(configPath); string(b) != `{"database_path":"app.db"}` {
				t.Errorf("Konfiguration verändert: %s", b)
			}
			if RestoreStaged(dataDir) {
				t.Error("abgelehntes Staging blieb liegen - der nächste Start scheiterte erneut")
			}
		})
	}
}

// TestRestoreNimmtDatenbankpfadImDatenverzeichnis: Ein Pfad im
// Datenverzeichnis gilt, ebenso der Pfad, den die laufende Konfiguration
// schon nennt - auch außerhalb (vom Betreiber gesetzt).
func TestRestoreNimmtDatenbankpfadImDatenverzeichnis(t *testing.T) {
	dataDir, configPath := stageWithDatabasePath(t, "app.db", "lcm.db")
	if applied, err := ApplyStagedRestore(dataDir, configPath); err != nil || !applied {
		t.Fatalf("applied=%v err=%v", applied, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dataDir, "lcm.db")); string(b) != "NEU-db" {
		t.Errorf("lcm.db nicht wiederhergestellt: %q", b)
	}

	operator := filepath.Join(t.TempDir(), "betreiber.db")
	dataDir, configPath = stageWithDatabasePath(t, operator, operator)
	if applied, err := ApplyStagedRestore(dataDir, configPath); err != nil || !applied {
		t.Fatalf("Pfad des Betreibers: applied=%v err=%v", applied, err)
	}
	if b, _ := os.ReadFile(operator); string(b) != "NEU-db" {
		t.Errorf("Datenbank am Pfad des Betreibers nicht wiederhergestellt: %q", b)
	}
}

// Programme, Dateien und Ziele außerhalb des Datenverzeichnisses legt der
// Betreiber auf diesem Host fest. Ein Backup bringt sie nicht mit: Die
// Oberfläche lädt es hoch, und von dort darf niemand einen Befehl bestimmen.
func TestRestoreBehaeltDieHostWerte(t *testing.T) {
	dataDir := t.TempDir()
	configPath := filepath.Join(dataDir, "config.json")
	current := `{"trivy_path":"/usr/bin/trivy","backup_dir":"/mnt/backups","log_level":"info"}`
	if err := os.WriteFile(configPath, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}
	restored := `{"trivy_path":"/tmp/fremd","acme_dns_exec":"/tmp/fremd","log_file":"/tmp/x.log",
		"backup_dir":"/tmp/weg","trivy_url":"http://fremd.example","trivy_token":"t",
		"tls_ca_cert":"/tmp/ca","tls_ca_key":"/tmp/key","tls_certificates":[{"cert":"/tmp/c","key":"/tmp/k"}],
		"log_level":"debug"}`
	archive, err := buildEncryptedArchive([]archiveFile{
		{Name: "app.db", Data: []byte("NEU-db")},
		{Name: "config.json", Data: []byte(restored)},
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := NewBackupService(nil, nil, dataDir, "", configPath).StageRestore(archive, "pw"); err != nil {
		t.Fatal(err)
	}
	if applied, err := ApplyStagedRestore(dataDir, configPath); err != nil || !applied {
		t.Fatalf("applied=%v err=%v", applied, err)
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	// Was fehlte, ergänzt das Laden mit den Vorgaben - hier leer.
	for key, want := range map[string]any{
		"trivy_path": "/usr/bin/trivy", "backup_dir": "/mnt/backups", "log_level": "debug",
		"acme_dns_exec": "", "log_file": "", "trivy_url": "", "trivy_token": "",
		"tls_ca_cert": "", "tls_ca_key": "", "tls_certificates": []any{},
	} {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %v, erwartet %v", key, got[key], want)
		}
	}
}
