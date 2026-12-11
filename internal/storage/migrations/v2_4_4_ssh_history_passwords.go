package migrations

import (
	"log/slog"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
)

// v2.4.4 schwärzt Passwörter in der gespeicherten SSH-Befehlshistorie.
//
// Bis v2.4.3 gab LCM im eingeschränkten Modus das Passwort eines neuen
// Linux-Benutzers base64-kodiert als Argument an `lcm-helper user-ensure`,
// und die Schwärzung der Historie kannte dieses Argument nicht. Kodiert ist
// nicht verschlüsselt: Wer die Historie lesen darf (jobs:read), konnte das
// Passwort zurückrechnen. Neue Läufe übergeben es über stdin; hier werden die
// bereits gespeicherten Kommandos nachgezogen.
//
// Die Historie ist at rest verschlüsselt (aesgcm), deshalb geht es nicht per
// SQL, sondern über das Modell: Lesen entschlüsselt, Schreiben verschlüsselt
// neu. Geschrieben wird nur, was sich ändert. Idempotent.
//
// Das ändert nichts daran, dass die Passwörter einmal gelesen werden konnten:
// Wer sie bisher über LCM gesetzt hat, sollte sie neu vergeben.
func init() {
	Register(Migration{
		Version: "2.4.4",
		Name:    "2.4.4-ssh-history-redact-helper-passwords",
		Run:     redactHelperPasswordsInHistory,
	})
}

const historyBatchSize = 500

// Auf großen Datenbanken dauert der Lauf Minuten. Ein Fortschritt im
// Protokoll zeigt, dass LCM arbeitet und nicht hängt.
const historyProgressEvery = 20 * historyBatchSize

func redactHelperPasswordsInHistory(tx *gorm.DB) error {
	var batch []domain.SSHCommand
	checked, redacted := 0, 0
	// Nur id und Kommando: Die Ausgabe ist groß und hier ohne Nutzen.
	err := tx.Select("id", "command").
		FindInBatches(&batch, historyBatchSize, func(tx *gorm.DB, _ int) error {
			for i := range batch {
				changed, err := redactHistoryCommand(tx, &batch[i])
				if err != nil {
					return err
				}
				if changed {
					redacted++
				}
			}
			checked += len(batch)
			if checked%historyProgressEvery == 0 {
				slog.Info("ssh history redaction running", "checked", checked, "redacted", redacted)
			}
			return nil
		}).Error
	if err != nil {
		return err
	}
	slog.Info("ssh history redaction finished", "checked", checked, "redacted", redacted)
	return nil
}

func redactHistoryCommand(tx *gorm.DB, c *domain.SSHCommand) (bool, error) {
	redacted := domain.RedactHelperUserPassword(c.Command)
	if redacted == c.Command {
		return false, nil
	}
	c.Command = redacted
	// Über die Struktur schreiben: Nur so läuft der Serializer (Verschlüsselung).
	return true, tx.Model(c).Select("command").Updates(c).Error
}
