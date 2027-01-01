package storage

import (
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm"

	"LCM/internal/dbmetrics"
	"LCM/internal/version"
)

// Der Speicher der Datenbank wird im nächtlichen Bereinigungslauf verdichtet
// (CompactDatabase), nicht beim Start: Auf einer gewachsenen Installation
// dauert beides Minuten, und ein Dienst, der so lange nicht hochkommt, fällt
// systemd und dem Betreiber zur Unzeit auf.
//
// Zwei Schritte:
//
//  1. Altbestand nachkomprimieren (einmalig): Werte aus der Zeit vor
//     fieldpack.go liegen unkomprimiert verschlüsselt vor. Sie werden in
//     kleinen Transaktionen neu geschrieben, damit das WAL klein bleibt und
//     der Dienst dazwischen weiterarbeitet. Ist der Durchgang komplett, hält
//     ein Eintrag in update_migrations das fest - der Aufwand fällt kein
//     zweites Mal an.
//  2. VACUUM, wenn es sich lohnt: Gelöschte Zeilen geben ihre Seiten nur
//     innerhalb der Datei frei, die Datei selbst schrumpft ohne VACUUM nie.
//     Dazu läuft es je Installation einmal ohne Rücksicht auf den Nutzen:
//     Installationen aus der Zeit vor der Feldverschlüsselung haben in freien
//     Seiten noch alte Ausgaben im Klartext.

// packMigrationName markiert den abgeschlossenen Nachkomprimier-Durchgang.
const packMigrationName = "pack-log-fields"

// purgeMigrationName markiert das einmalige VACUUM gegen Klartext-Reste.
const purgeMigrationName = "purge-free-pages"

// packBatchSize ist die Zahl der Zeilen je Transaktion.
const packBatchSize = 200

// packMinStoredBytes ist die gespeicherte Länge (Base64 von Nonce, Siegel und
// Tag), unterhalb derer ein Wert gar nicht erst packMinBytes erreicht haben
// kann - kleinere Zeilen muss der Durchgang nicht entschlüsseln.
const packMinStoredBytes = packMinBytes * 4 / 3

// vacuumFreeShare ist der Anteil freier Seiten, ab dem VACUUM läuft. Darunter
// füllen neue Zeilen die Lücken ohnehin wieder auf.
const vacuumFreeShare = 0.25

// CompactResult berichtet, was CompactDatabase getan hat.
type CompactResult struct {
	Packed      int   // nachkomprimierte Werte
	BytesBefore int64 // Dateigröße vor dem VACUUM (0 = kein VACUUM)
	BytesAfter  int64
	// PurgePostponed: Das einmalige Aufräumen steht noch aus.
	PurgePostponed bool
}

// CompactDatabase komprimiert den Altbestand nach und verkleinert die Datei.
// freeBytes liefert den freien Platz im Datenverzeichnis (ok=false: nicht
// ermittelbar) - VACUUM braucht vorübergehend etwa das Doppelte der Nutzdaten.
func CompactDatabase(db *gorm.DB, freeBytes func() (uint64, bool)) (CompactResult, error) {
	var res CompactResult
	packed, err := packLegacyFields(db)
	res.Packed = packed
	if err != nil {
		return res, err
	}
	purged, err := migrationDone(db, purgeMigrationName)
	if err != nil {
		return res, err
	}
	run, err := vacuumIfWorthwhile(db, freeBytes, !purged)
	res.BytesBefore, res.BytesAfter = run.before, run.after
	if err != nil || purged {
		return res, err
	}
	if !run.complete {
		res.PurgePostponed = true
		return res, nil
	}
	return res, markMigration(db, purgeMigrationName)
}

func migrationDone(db *gorm.DB, name string) (bool, error) {
	var done int64
	err := db.Model(&appliedMigration{}).Where("name = ?", name).Count(&done).Error
	return done > 0, err
}

func markMigration(db *gorm.DB, name string) error {
	return db.Create(&appliedMigration{Name: name, Version: version.Version, AppliedAt: time.Now()}).Error
}

// packLegacyFields schreibt unkomprimierte große Werte komprimiert neu.
func packLegacyFields(db *gorm.DB) (int, error) {
	if fieldCipher == nil {
		return 0, nil
	}
	if done, err := migrationDone(db, packMigrationName); err != nil || done {
		return 0, err
	}
	total := 0
	for _, col := range serializerColumns {
		n, err := packColumn(db, col.table, col.column)
		total += n
		if err != nil {
			return total, fmt.Errorf("%s.%s komprimieren: %w", col.table, col.column, err)
		}
	}
	slog.Info("legacy log fields packed", "values", total)
	return total, markMigration(db, packMigrationName)
}

// packColumn arbeitet eine Spalte in rowid-Reihenfolge ab - über den
// rowid-Baum, damit jeder Schritt dort weitermacht, wo der vorige aufhörte,
// statt die Tabelle erneut zu durchsuchen.
func packColumn(db *gorm.DB, table, column string) (int, error) {
	query := fmt.Sprintf("SELECT rowid AS row_id, %s AS value FROM %s WHERE rowid > ? AND length(%s) >= ? ORDER BY rowid LIMIT ?",
		column, table, column)
	update := fmt.Sprintf("UPDATE %s SET %s = ? WHERE rowid = ?", table, column)
	packed := 0
	var last int64
	for {
		var rows []struct {
			RowID int64
			Value string
		}
		if err := db.Raw(query, last, packMinStoredBytes, packBatchSize).Scan(&rows).Error; err != nil {
			return packed, err
		}
		if len(rows) == 0 {
			return packed, nil
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			for _, r := range rows {
				value, ok, err := repackValue(r.Value)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
				if err := tx.Exec(update, value, r.RowID).Error; err != nil {
					return err
				}
				packed++
			}
			return nil
		})
		if err != nil {
			return packed, err
		}
		last = rows[len(rows)-1].RowID
	}
}

// repackValue liefert den komprimiert neu verschlüsselten Wert - ok=false,
// wenn nichts zu tun ist (Legacy-Klartext, schon komprimiert, nicht
// komprimierbar).
func repackValue(stored string) (string, bool, error) {
	plain, err := fieldCipher.DecryptString(stored)
	if err != nil || isPacked(plain) {
		return "", false, nil
	}
	packed := packField(plain)
	if packed == plain {
		return "", false, nil
	}
	value, err := fieldCipher.EncryptString(packed)
	return value, err == nil, err
}

// vacuumRun hält fest, was ein VACUUM getan hat.
type vacuumRun struct {
	before, after int64 // Dateigröße (0, 0: kein VACUUM)
	complete      bool  // auch das WAL ist die alten Seiten los
}

// vacuumIfWorthwhile verkleinert die Datei, wenn genug Seiten frei sind oder
// due es verlangt, und der Platz für den Umbau reicht.
func vacuumIfWorthwhile(db *gorm.DB, freeBytes func() (uint64, bool), due bool) (vacuumRun, error) {
	pages, freePages, pageSize, err := dbmetrics.PageStats(db)
	if err != nil || pages == 0 || (!due && float64(freePages)/float64(pages) < vacuumFreeShare) {
		return vacuumRun{}, err
	}
	// VACUUM baut die Nutzdaten in einer temporären Kopie neu auf und
	// schreibt sie im WAL-Modus über das WAL zurück - vorübergehend also
	// zweimal die Nutzdaten zusätzlich.
	need := uint64(pages-freePages) * uint64(pageSize) * 2
	if avail, ok := freeBytes(); ok && avail < need {
		slog.Warn("vacuum skipped - not enough free disk space", "need_bytes", need, "free_bytes", avail)
		return vacuumRun{}, nil
	}
	run := vacuumRun{before: pages * pageSize}
	started := time.Now()
	if err := trackedExec(db, "vacuum", "VACUUM"); err != nil {
		return vacuumRun{}, fmt.Errorf("vacuum: %w", err)
	}
	// Das WAL hält nach dem VACUUM die komplette neue Datei - zurückschreiben
	// und kürzen, sonst liegt der gesparte Platz dort.
	if run.complete, err = truncateWAL(db); err != nil {
		return vacuumRun{}, fmt.Errorf("wal checkpoint: %w", err)
	}
	pages, _, pageSize, err = dbmetrics.PageStats(db)
	if err != nil {
		return vacuumRun{}, err
	}
	run.after = pages * pageSize
	slog.Info("database vacuumed", "bytes_before", run.before, "bytes_after", run.after,
		"took", time.Since(started), "first_cleanup", due)
	return run, nil
}

// truncateWAL schreibt das WAL zurück und kürzt es. complete ist false, wenn
// ein anderer Zugriff das verhindert hat - SQLite meldet das nicht als Fehler.
func truncateWAL(db *gorm.DB) (complete bool, err error) {
	var busy, frames, written int
	done := dbmetrics.Track("checkpoint", "")
	err = db.Raw("PRAGMA wal_checkpoint(TRUNCATE)").Row().Scan(&busy, &frames, &written)
	done(err)
	if err == nil && busy != 0 {
		slog.Warn("write-ahead log not truncated - the database was busy")
	}
	return busy == 0, err
}

// trackedExec führt eine Anweisung aus und hält Dauer und Ergebnis als Lauf
// fest - VACUUM und Checkpoint sind Kandidaten für Stillstände.
func trackedExec(db *gorm.DB, kind, sql string) error {
	done := dbmetrics.Track(kind, "")
	err := db.Exec(sql).Error
	done(err)
	return err
}

// String fasst das Ergebnis für den Bericht der Log-Bereinigung zusammen.
func (r CompactResult) String() string {
	s := fmt.Sprintf("datenbank: %d ältere einträge nachkomprimiert", r.Packed)
	if r.PurgePostponed {
		s += ", einmaliges aufräumen folgt beim nächsten lauf"
	}
	if r.BytesBefore == 0 {
		if r.PurgePostponed {
			return s
		}
		return s + ", kein vacuum nötig"
	}
	return s + fmt.Sprintf(", vacuum %.1f → %.1f mb", float64(r.BytesBefore)/1e6, float64(r.BytesAfter)/1e6)
}
