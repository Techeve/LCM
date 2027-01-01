package services

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"LCM/internal/config"
	"LCM/internal/control"
	"LCM/internal/infrastructure/acmex"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/tlsx"
	"LCM/internal/runtimeport"
	"LCM/internal/version"
)

// restoreStagingName ist das Unterverzeichnis im Datenverzeichnis, in das ein
// Restore entpackt wird. Angewendet wird es erst beim (Neu-)Start, BEVOR die
// Datenbank geöffnet wird - die laufende SQLite-Verbindung und der geladene
// Master-Key lassen sich nicht unterm Prozess tauschen.
const restoreStagingName = "restore-staging"

// restoredConfigAside nimmt die Konfiguration des Backups auf, wenn sich die
// laufende nicht überschreiben lässt.
const restoredConfigAside = "config.json.aus-backup"

// reservedDataNames belegt LCM selbst im Datenverzeichnis, als Datei oder als
// Ordner (klein geschrieben).
var reservedDataNames = []string{
	crypto.KeyFileName, crypto.PendingKeyFileName, config.DefaultFileName, restoredConfigAside,
	tlsx.CertFileName, tlsx.KeyFileName, tlsx.CAFileName, tlsx.CAKeyFileName,
	version.FileName, SelfOnboardFileName, runtimeport.FileName, control.SocketName,
	"backups", "tls", "logs", "trivy", "osv",
}

// restoreMarker wird als LETZTES geschrieben; nur wenn er existiert, gilt das
// Staging als vollständig und wird beim Start angewendet (schützt vor
// halb-entpackten Ständen nach einem Abbruch). Er nennt den Zeitpunkt der
// Vormerkung.
const restoreMarker = ".ready"

// restoreMaxAge: So lange gilt eine Vormerkung. Danach soll ein beliebiger
// Neustart nicht mehr den damals gewählten Stand einspielen.
const restoreMaxAge = 24 * time.Hour

// erlaubte Dateien im Archiv → ihr Zielname im Datenverzeichnis. app.db wird
// gesondert behandelt (Ziel ist der konfigurierte DatabasePath).
var restoreConfigFiles = []string{crypto.KeyFileName, "config.json", tlsx.CertFileName, tlsx.KeyFileName,
	tlsx.CAFileName, tlsx.CAKeyFileName}

var ErrBackupIncomplete = errors.New("backup-archiv enthält keine datenbank (app.db)")

// ErrBackupDatabasePath: Die Konfiguration im Archiv legt die Datenbank
// außerhalb des Datenverzeichnisses oder auf eine Datei von LCM (siehe
// restoredDatabasePathAllowed).
var ErrBackupDatabasePath = errors.New("backup-archiv legt die datenbank außerhalb des datenverzeichnisses oder auf eine datei von lcm")

// ErrBackupForeignKey: LCM_ENCRYPTION_KEY nennt einen anderen Schlüssel als das
// Archiv. Die Variable hat Vorrang, die Datenbank wäre danach nicht lesbar.
var ErrBackupForeignKey = errors.New("backup-archiv gehört zu einem anderen master-key als LCM_ENCRYPTION_KEY")

// StageRestore entschlüsselt ein Backup-Archiv aus dem Speicher. Bequemer
// Einstieg für Tests und kleine Archive; der Weg über StageRestoreReader
// belegt keinen Speicher in Archivgröße.
func (s *BackupService) StageRestore(archive []byte, passphrase string) error {
	return s.StageRestoreReader(bytes.NewReader(archive), passphrase, 0)
}

// StageRestoreReader entschlüsselt ein Backup-Archiv und legt seinen Inhalt im
// Staging-Verzeichnis ab. Angewendet wird es erst beim nächsten Start
// (ApplyStagedRestore). secret ist die Passphrase oder der private Schlüssel
// eines Empfängers (AGE-SECRET-KEY-1…) - keyFromSecret unterscheidet das.
// Falscher Schlüssel → ErrBackupPassphrase.
//
// Jede Datei wird einzeln aus dem Archiv in ihre Staging-Datei kopiert - die
// Datenbank liegt dabei nie vollständig im Speicher.
// maxExtracted begrenzt die Summe der entpackten Dateien (0 = unbegrenzt). Ein
// hochgeladenes Archiv ist zwar in seiner Größe begrenzt, sein Inhalt aber
// komprimiert - ohne Grenze könnte ein präpariertes Archiv die Platte füllen.
// Für Archive aus der eigenen Historie gibt es die Grenze nicht: Dort ist die
// Datenbank so groß, wie sie eben ist, und sie muss zurückspielbar bleiben.
func (s *BackupService) StageRestoreReader(archive io.Reader, secret string, maxExtracted int64) error {
	if strings.TrimSpace(secret) == "" {
		return ErrBackupNoPassphrase
	}
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	// Entpackt wird in ein eigenes Verzeichnis, das erst fertig an die Stelle
	// des Stagings tritt: Ein gescheiterter Versuch lässt eine frühere
	// Vormerkung stehen.
	removeRestoreLeftovers(s.dataDir)
	work, err := os.MkdirTemp(s.dataDir, restoreStagingName+"-*")
	if err != nil {
		return fmt.Errorf("staging anlegen: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }() // nach dem Umbenennen ohne Wirkung

	hasDB := false
	count := 0
	var extracted int64
	err = extractEncryptedArchive(archive, keyFromSecret(secret), s.dataDir, func(name string, r io.Reader) error {
		// Pfad-Traversal ausschließen: nur einfache Dateinamen zulassen.
		if filepath.Base(name) != name {
			return fmt.Errorf("ungültiger dateiname im archiv: %q", name)
		}
		f, err := os.OpenFile(filepath.Join(work, name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("staging schreiben (%s): %w", name, err)
		}
		var src io.Reader = r
		if maxExtracted > 0 {
			src = io.LimitReader(r, maxExtracted-extracted+1)
		}
		written, err := io.Copy(f, src)
		if err != nil {
			f.Close()
			return fmt.Errorf("staging schreiben (%s): %w", name, err)
		}
		extracted += written
		if maxExtracted > 0 && extracted > maxExtracted {
			f.Close()
			return fmt.Errorf("archiv überschreitet das Größenlimit (%d MiB)", maxExtracted>>20)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("staging schreiben (%s): %w", name, err)
		}
		if name == "app.db" {
			hasDB = true
		}
		count++
		return nil
	})
	if err != nil {
		return err
	}
	if !hasDB {
		return ErrBackupIncomplete
	}
	// Dieselbe Prüfung wie beim Anwenden, aber schon hier: So sieht der
	// Admin die Ablehnung sofort, statt nach dem Neustart nur den alten Stand.
	currentConfig := s.configPath
	if currentConfig == "" {
		currentConfig = filepath.Join(s.dataDir, config.DefaultFileName) // wie ApplyStagedRestore
	}
	if !restoredDatabasePathAllowed(s.dataDir, currentConfig, filepath.Join(work, "config.json")) {
		return ErrBackupDatabasePath
	}
	if !restoredKeyUsable(work) {
		return ErrBackupForeignKey
	}

	staging, err := publishStaging(s.dataDir, work)
	if err != nil {
		return err
	}
	slog.Info("restore prepared (staging) - will be applied on next start",
		"staging", staging, "files", count)
	return nil
}

// publishStaging setzt den Marker und stellt das fertig entpackte Verzeichnis
// an die Stelle des Stagings.
func publishStaging(dataDir, work string) (string, error) {
	// Den Vermerk setzt erst das Anwenden, ein Archiv bringt ihn nicht mit.
	if err := os.RemoveAll(filepath.Join(work, restoreDirsKept)); err != nil {
		return "", fmt.Errorf("staging-vermerk: %w", err)
	}
	// Marker zuletzt - signalisiert Vollständigkeit.
	now := time.Now().UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(work, restoreMarker), []byte(now+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("staging-marker: %w", err)
	}
	staging := filepath.Join(dataDir, restoreStagingName)
	if err := os.RemoveAll(staging); err != nil {
		return "", fmt.Errorf("altes staging verwerfen: %w", err)
	}
	if err := os.Rename(work, staging); err != nil {
		return "", fmt.Errorf("staging übernehmen: %w", err)
	}
	return staging, nil
}

// removeRestoreLeftovers räumt Arbeitsverzeichnisse ab, die ein abgebrochener
// Versuch hinterlassen hat - sie enthalten Schlüsselmaterial.
func removeRestoreLeftovers(dataDir string) {
	leftovers, _ := filepath.Glob(filepath.Join(dataDir, restoreStagingName+"-*"))
	for _, dir := range leftovers {
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("restore: leftover directory could not be removed", "dir", dir, "error", err)
		}
	}
}

// stagedAt liefert den Zeitpunkt der Vormerkung; false ohne vollständiges
// Staging. Marker früherer Versionen nennen keine Zeit, dann gilt die der Datei.
func stagedAt(dataDir string) (time.Time, bool) {
	marker := filepath.Join(dataDir, restoreStagingName, restoreMarker)
	info, err := os.Stat(marker)
	if err != nil {
		return time.Time{}, false
	}
	if data, err := os.ReadFile(marker); err == nil {
		if at, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data))); err == nil {
			return at, true
		}
	}
	return info.ModTime(), true
}

// StagedRestore beschreibt die vorgemerkte Wiederherstellung.
type StagedRestore struct {
	Staged    bool       `json:"staged"`
	StagedAt  *time.Time `json:"staged_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// StagedRestore meldet, ob beim nächsten Start etwas eingespielt wird.
func (s *BackupService) StagedRestore() StagedRestore {
	at, ok := stagedAt(s.dataDir)
	if !ok || time.Since(at) > restoreMaxAge {
		return StagedRestore{}
	}
	expires := at.Add(restoreMaxAge)
	return StagedRestore{Staged: true, StagedAt: &at, ExpiresAt: &expires}
}

// DiscardStagedRestore verwirft die vorgemerkte Wiederherstellung.
func (s *BackupService) DiscardStagedRestore() error {
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	if err := os.RemoveAll(filepath.Join(s.dataDir, restoreStagingName)); err != nil {
		return fmt.Errorf("vorgemerktes restore verwerfen: %w", err)
	}
	return nil
}

// ApplyStagedRestore wendet ein vorbereitetes Staging an: config.json, Master-
// Key und TLS-Material werden ersetzt, danach - anhand des WIEDERHERGESTELLTEN
// DatabasePath - die Datenbank. Muss beim Start VOR dem Öffnen der DB laufen.
// Liefert (true, nil), wenn ein Restore angewendet wurde.
func ApplyStagedRestore(dataDir, configPath string) (bool, error) {
	staging := filepath.Join(dataDir, restoreStagingName)
	removeRestoreLeftovers(dataDir)
	at, ok := stagedAt(dataDir)
	if !ok {
		return false, nil // nichts vorbereitet
	}
	if time.Since(at) > restoreMaxAge {
		slog.Warn("restore: prepared restore has expired and was discarded - LCM starts with the current data",
			"staged_at", at, "max_age", restoreMaxAge)
		if err := os.RemoveAll(staging); err != nil {
			return false, fmt.Errorf("abgelaufenes restore verwerfen: %w", err)
		}
		return false, nil
	}
	if configPath == "" {
		configPath = filepath.Join(dataDir, config.DefaultFileName)
	}

	// 0. Ein Datenbankpfad aus dem Backup darf nicht irgendwohin schreiben.
	//    Abgelehnt wird VOR dem ersten Austausch - so bleibt alles beim
	//    alten Stand, und das Staging wird verworfen, damit der nächste Start
	//    nicht erneut daran scheitert.
	if restored := filepath.Join(staging, "config.json"); !restoredDatabasePathAllowed(dataDir, configPath, restored) {
		slog.Error("Restore abgelehnt: database_path in der Konfiguration des Backups liegt außerhalb des "+
			"Datenverzeichnisses oder auf einer Datei von LCM - LCM startet mit dem bisherigen Stand, "+
			"das vorbereitete Backup wurde verworfen",
			"database_path", configuredDatabasePath(dataDir, restored), "data_dir", dataDir)
		return discardRejectedRestore(staging)
	}
	if !restoredKeyUsable(staging) {
		slog.Error("Restore abgelehnt: " + crypto.EnvKeyName + " passt nicht zum Schlüssel des Backups - LCM startet " +
			"mit dem bisherigen Stand, das vorbereitete Backup wurde verworfen")
		return discardRejectedRestore(staging)
	}

	// Der Sicherungsordner dieses Servers steht auch in der Datenbank.
	keepHostBackupDirs(dataDir, configPath, staging)

	// Programme und Pfade dieses Hosts bleiben, wie sie sind. Lässt sich die
	// Konfiguration des Backups dafür nicht lesen, wird sie nicht angewendet.
	if err := config.KeepHostValues(filepath.Join(staging, "config.json"), configPath); err != nil {
		slog.Warn("restore: configuration of the backup is not readable and was skipped", "error", err)
		if err := os.Remove(filepath.Join(staging, "config.json")); err != nil {
			return false, fmt.Errorf("restore config.json verwerfen: %w", err)
		}
	}

	// 1. Konfig-/Key-/TLS-Dateien ersetzen.
	for _, name := range restoreConfigFiles {
		src := filepath.Join(staging, name)
		if _, err := os.Stat(src); err != nil {
			continue // optionale Datei nicht im Archiv
		}
		dst := filepath.Join(dataDir, name)
		if name == "config.json" && configPath != "" {
			dst = configPath
		}
		if err := moveFile(src, dst, 0o600); err != nil {
			// config.json gehört im Paket root; ist sie für den Dienst nicht
			// beschreibbar (ältere Installationen, Handänderung), darf daran
			// nicht der ganze Restore scheitern. Das wäre das schlechteste
			// Ergebnis: Der Start bricht ab, das Staging bleibt liegen - und
			// weil es beim nächsten Start erneut gezogen wird, käme LCM
			// überhaupt nicht mehr hoch. Die Konfiguration ist der einzige
			// Teil, ohne den ein Restore trotzdem sinnvoll ist; sie wird
			// daneben abgelegt, und der Betreiber wird deutlich darauf
			// hingewiesen.
			if name != "config.json" {
				return false, fmt.Errorf("restore %s: %w", name, err)
			}
			aside := filepath.Join(dataDir, restoredConfigAside)
			if mvErr := moveFile(src, aside, 0o600); mvErr != nil {
				slog.Error("restore: configuration could neither be applied nor set aside",
					"target", dst, "error", err, "aside_error", mvErr)
			} else {
				slog.Warn("restore: configuration NOT applied - no write permission. "+
					"The restored file has been placed alongside; copy it manually as root if needed.",
					"target", dst, "restored_copy", aside, "error", err)
			}
		}
	}

	// Dazu gehören auch die hochgeladenen Zertifikate.
	if err := restoreTLSUploads(staging, dataDir); err != nil {
		return false, err
	}
	if err := restoreACMEFiles(staging, dataDir); err != nil {
		return false, err
	}

	// 2. DatabasePath aus der JETZT wiederhergestellten Konfiguration bestimmen.
	dbPath := filepath.Join(dataDir, "app.db")
	if cfg, err := config.LoadFrom(configPath); err == nil && cfg.DatabasePath != "" {
		if filepath.IsAbs(cfg.DatabasePath) {
			dbPath = cfg.DatabasePath
		} else {
			dbPath = filepath.Join(dataDir, cfg.DatabasePath)
		}
	}

	// 3. Datenbank ersetzen; alte WAL/SHM entfernen, sonst korrumpieren sie
	//    die frisch eingespielte DB.
	// Ein eigener Unterordner fehlt auf einem frischen Server noch.
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return false, fmt.Errorf("restore datenbank: %w", err)
	}
	if err := moveFile(filepath.Join(staging, "app.db"), dbPath, 0o600); err != nil {
		return false, fmt.Errorf("restore datenbank: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(dbPath + suffix)
	}

	// 4. Staging aufräumen - der Restore ist abgeschlossen.
	if err := os.RemoveAll(staging); err != nil {
		slog.Warn("restore: staging could not be removed", "error", err)
	}
	slog.Info("restore applied", "database", dbPath)
	return true, nil
}

// discardRejectedRestore verwirft ein abgelehntes Staging, damit der nächste
// Start nicht erneut daran scheitert.
func discardRejectedRestore(staging string) (bool, error) {
	if err := os.RemoveAll(staging); err != nil {
		return false, fmt.Errorf("abgelehntes restore verwerfen: %w", err)
	}
	return false, nil
}

// restoredKeyUsable prüft, ob LCM die Datenbank des Backups in dir nach dem
// Einspielen lesen kann: LCM_ENCRYPTION_KEY überstimmt die lcm.key daneben.
// Ältere Sicherungen von Installationen, deren Schlüssel nur in der Variable
// stand, enthalten keine lcm.key. Sie lassen sich nur mit gesetzter Variable
// einspielen, deshalb bleiben sie erlaubt.
func restoredKeyUsable(dir string) bool {
	keyFile, err := os.ReadFile(filepath.Join(dir, crypto.KeyFileName))
	if os.IsNotExist(err) {
		if os.Getenv(crypto.EnvKeyName) != "" {
			slog.Warn("restore: the backup contains no master key - cannot check whether " +
				crypto.EnvKeyName + " fits its database")
		}
		return true
	}
	return err == nil && !crypto.EnvKeyConflicts(keyFile)
}

// restoreTLSUploads legt die hochgeladenen Zertifikate aus dem Staging
// wieder unter <dataDir>/tls/uploads/<id>/ ab. Das Archiv ist flach: Der
// Name trägt ID und Datei (tlsx.UploadBackupPrefix), alles andere im
// Staging bleibt unberührt. Danach entsprechen die Uploads genau dem Stand
// der Sicherung: Was erst nach ihr hinzukam, wird entfernt.
func restoreTLSUploads(staging, dataDir string) error {
	entries, err := os.ReadDir(staging)
	if err != nil {
		return fmt.Errorf("restore tls-uploads: %w", err)
	}
	restored := map[string]bool{}
	for _, e := range entries {
		dst, ok := tlsx.UploadRestoreTarget(dataDir, e.Name())
		if !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fmt.Errorf("restore %s: %w", e.Name(), err)
		}
		if err := moveFile(filepath.Join(staging, e.Name()), dst, 0o600); err != nil {
			return fmt.Errorf("restore %s: %w", e.Name(), err)
		}
		restored[filepath.Base(filepath.Dir(dst))] = true // die Upload-ID
	}
	if err := tlsx.PruneUploads(dataDir, restored); err != nil {
		return fmt.Errorf("restore tls-uploads: %w", err)
	}
	return nil
}

// restoreACMEFiles legt Konto und Zertifikate von ACME aus dem Staging wieder
// unter <dataDir>/tls/acme/ ab (Namen: acmex.BackupPrefix). Was nach der
// Sicherung dazukam, räumt der nächste ACME-Lauf als nicht mehr benötigt ab.
func restoreACMEFiles(staging, dataDir string) error {
	entries, err := os.ReadDir(staging)
	if err != nil {
		return fmt.Errorf("restore acme: %w", err)
	}
	for _, e := range entries {
		dst, ok := acmex.RestoreTarget(dataDir, e.Name())
		if !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fmt.Errorf("restore %s: %w", e.Name(), err)
		}
		if err := moveFile(filepath.Join(staging, e.Name()), dst, 0o600); err != nil {
			return fmt.Errorf("restore %s: %w", e.Name(), err)
		}
	}
	return nil
}

// restoredDatabasePathAllowed prüft den Datenbankpfad, den die Konfiguration
// im Backup nennt (restoredConfig). Er gilt, wenn er im Datenverzeichnis
// liegt und keine Datei von LCM trifft, oder wenn er derselbe ist wie in der
// laufenden Konfiguration - die hat der Betreiber gesetzt, ein Backup
// derselben Installation nennt ihn wieder. Alles andere ließe ein präpariertes
// Archiv eine beliebige Datei mit den Rechten des Dienstes überschreiben. Ohne
// Konfiguration im Backup bleibt der Pfad der laufenden.
func restoredDatabasePathAllowed(dataDir, currentConfig, restoredConfig string) bool {
	if _, err := os.Stat(restoredConfig); err != nil {
		return true
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	restored := configuredDatabasePath(dataDir, restoredConfig)
	if restored == configuredDatabasePath(dataDir, currentConfig) {
		return true
	}
	if abs, err := filepath.Abs(currentConfig); err == nil && strings.EqualFold(restored, abs) {
		return false
	}
	rel, err := filepath.Rel(dataDir, restored)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
		!reservedDataPath(rel)
}

// reservedDataPath meldet, ob rel (relativ zum Datenverzeichnis) auf etwas von
// LCM liegt. Groß- und Kleinschreibung zählt nicht, weil es Dateisysteme gibt,
// die sie nicht unterscheiden.
func reservedDataPath(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	top, _, _ := strings.Cut(lower, "/")
	return slices.ContainsFunc(reservedDataNames, func(name string) bool { return strings.ToLower(name) == top }) ||
		strings.HasPrefix(top, restoreStagingName) ||
		path.Base(lower) == version.FileName // liegt neben der Datenbank
}

// configuredDatabasePath liest database_path aus einer Konfigurationsdatei
// und löst ihn wie beim Start auf: relativ zum Datenverzeichnis, ohne Angabe
// app.db. Bewusst ohne config.LoadFrom - das prüft und ergänzt die Datei,
// hier wird nur gelesen.
func configuredDatabasePath(dataDir, configFile string) string {
	var cfg struct {
		DatabasePath string `json:"database_path"`
	}
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	dbPath := strings.TrimSpace(cfg.DatabasePath)
	if dbPath == "" {
		dbPath = "app.db"
	}
	if !filepath.IsAbs(dbPath) {
		dbPath = filepath.Join(dataDir, dbPath)
	}
	return filepath.Clean(dbPath)
}

// configuredBackupDir liest backup_dir aus einer Konfigurationsdatei, wie
// configuredDatabasePath nur lesend.
func configuredBackupDir(configFile string) string {
	var cfg struct {
		BackupDir string `json:"backup_dir"`
	}
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	return cfg.BackupDir
}

// moveFile verschiebt src nach dst (Rename; bei geräteübergreifendem Ziel
// Copy+Remove) und setzt die Dateirechte.
func moveFile(src, dst string, perm os.FileMode) error {
	if err := os.Rename(src, dst); err == nil {
		return os.Chmod(dst, perm)
	}
	// Fallback: über Gerätegrenzen hinweg kopieren.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(src)
}
