package storage

import (
	"errors"
	"fmt"

	"gorm.io/gorm"

	"LCM/internal/infrastructure/crypto"
)

// ErrMasterKeyMismatch: Die Datenbank enthält verschlüsselte Werte, und mit
// dem Schlüssel lässt sich keiner davon lesen.
var ErrMasterKeyMismatch = errors.New("master-key passt nicht zur datenbank")

// keyProof ist eine Spalte, deren Zeilen mit condition Chiffretext tragen.
type keyProof struct {
	table, column string
	// marker ist die Spalte, die condition zusätzlich braucht (Blindindex).
	marker string
}

// keyProofs nennt nur Spalten, die verschlüsselt geschrieben werden: die
// _enc-Spalten und die Namen, deren Blindindex die Verschlüsselung belegt.
// Felder, die in alten Versionen Klartext waren, zählen nicht.
func keyProofs() []keyProof {
	var proofs []keyProof
	for _, c := range encryptedColumns {
		proofs = append(proofs, keyProof{table: c.table, column: c.column, marker: c.column})
	}
	for _, c := range blindIndexedColumns {
		proofs = append(proofs, keyProof{table: c.table, column: c.column, marker: c.bidxColumn})
	}
	return proofs
}

// CheckMasterKey prüft, ob cipher die Datenbank lesen kann. Es liest nur und
// gehört vor den ersten Schreibzugriff: Die Nachverschlüsselung alter
// Klartextfelder hielte sonst fremden Chiffretext für Klartext und
// verschlüsselte ihn ein zweites Mal.
//
// Ein lesbarer Wert genügt, einzelne beschädigte Werte halten LCM nicht auf.
// Ohne verschlüsselte Werte (leere oder sehr alte Datenbank) gibt es nichts
// zu prüfen.
func CheckMasterKey(db *gorm.DB, cipher *crypto.Cipher) error {
	unreadable := false
	for _, proof := range keyProofs() {
		values, err := proofValues(db, proof)
		if err != nil {
			return fmt.Errorf("master-key prüfen (%s.%s): %w", proof.table, proof.column, err)
		}
		for _, value := range values {
			// Klartext trotz Blindindex (ältere Versionen) ist kein Beleg.
			if !crypto.LooksEncrypted(value) {
				continue
			}
			if _, err := cipher.DecryptString(value); err == nil {
				return nil
			}
			unreadable = true
		}
	}
	if unreadable {
		return ErrMasterKeyMismatch
	}
	return nil
}

// proofValues liest die belegenden Werte; Tabellen und Spalten, die es in
// dieser Datenbank (noch) nicht gibt, liefern nichts.
func proofValues(db *gorm.DB, proof keyProof) ([]string, error) {
	columns := []string{proof.column}
	if proof.marker != proof.column {
		columns = append(columns, proof.marker)
	}
	var found int
	if err := db.Raw("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name IN ?", proof.table, columns).
		Scan(&found).Error; err != nil || found != len(columns) {
		return nil, err
	}
	var values []string
	err := db.Raw(fmt.Sprintf("SELECT %s FROM %s WHERE %s != '' AND %s != ''",
		proof.column, proof.table, proof.column, proof.marker)).Scan(&values).Error
	return values, err
}
