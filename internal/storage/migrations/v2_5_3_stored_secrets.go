package migrations

import (
	"log/slog"
	"regexp"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
)

// v2.5.3 schwärzt Geheimnisse, die frühere Versionen mitgeschrieben haben:
//
//   - das erzeugte Passwort der CrowdSec-LAPI in Ausgaben,
//   - die Umgebung eines Containers: als Ausgabe von `docker inspect` und
//     base64-kodiert im Kommando, das ihn neu erstellt hat,
//   - gängige Passwort-Schreibweisen (mysql -p, sshpass, docker login, …),
//   - die Webhook-URL in Versandfehlern der Alarm-Historie.
//
// Geändert werden nur Zeilen, in denen etwas davon steht. Gelesen wird in
// Blöcken, damit große Datenbanken nicht in den Speicher müssen. Idempotent.
//
// Das ändert nichts daran, dass die Werte einmal lesbar waren und in älteren
// Sicherungen noch stehen: Betroffene Zugänge sollten gewechselt werden.
func init() {
	Register(Migration{
		Version: "2.5.3",
		Name:    "2.5.3-redact-stored-secrets",
		Run:     redactStoredSecrets,
	})
}

// Ausgaben sind bis zu 60 kB groß, deshalb kleinere Blöcke als bei reinen
// Kommandos.
const (
	storedBatchSize     = 200
	storedProgressEvery = 50 * storedBatchSize
	storedRedacted      = "«redacted»"
)

var (
	// Die Create-Anfrage, wie sie frühere Versionen in die Befehlszeile bauten.
	reStoredCreatePayload = regexp.MustCompile(`(printf %s (?:'\\''|'))[A-Za-z0-9+/=]+` +
		`((?:'\\''|') \| base64 -d \| curl -sS --fail --unix-socket /var/run/docker\.sock)`)
	// Genau der Aufruf vor dem Neuerstellen: eine ID, sonst nichts. Das
	// Inventar (--format) und eigene Pipelines bleiben unberührt.
	reStoredInspect = regexp.MustCompile(`docker inspect (?:'\\''|')[0-9a-f]{12,64}(?:'\\''|')(?:\n|'|$)`)
	// net/http und net/url nennen die Adresse in Anführungszeichen.
	reStoredWebhookURL = regexp.MustCompile(`(webhook-(?:versand|url ungültig): (?:Post|parse) )"(?:[^"\\]|\\.)*"`)
)

func redactStoredSecrets(tx *gorm.DB) error {
	if err := redactStoredCommands(tx); err != nil {
		return err
	}
	if err := redactStoredJobs(tx); err != nil {
		return err
	}
	return redactStoredNotifyErrors(tx)
}

func redactStoredText(s string) string {
	return domain.RedactCommandSecrets(domain.RedactLapiPassword(s))
}

func redactStoredCommands(tx *gorm.DB) error {
	var batch []domain.SSHCommand
	checked := 0
	return tx.Select("id", "command", "output").
		FindInBatches(&batch, storedBatchSize, func(tx *gorm.DB, _ int) error {
			for i := range batch {
				if err := redactStoredCommand(tx, &batch[i]); err != nil {
					return err
				}
			}
			checked += len(batch)
			if checked%storedProgressEvery == 0 {
				slog.Info("redacting stored ssh history", "checked", checked)
			}
			return nil
		}).Error
}

func redactStoredCommand(tx *gorm.DB, c *domain.SSHCommand) error {
	command := redactStoredText(reStoredCreatePayload.ReplaceAllString(c.Command, "${1}"+storedRedacted+"${2}"))
	output := redactStoredText(c.Output)
	if c.Output != "" && reStoredInspect.MatchString(c.Command) {
		output = domain.SSHOutputWithheld
	}
	var changed []string
	if command != c.Command {
		c.Command, changed = command, append(changed, "command")
	}
	if output != c.Output {
		c.Output, changed = output, append(changed, "output")
	}
	if len(changed) == 0 {
		return nil
	}
	// Über die Struktur schreiben: Nur so läuft der Serializer (Verschlüsselung).
	return tx.Model(c).Select(changed).UpdateColumns(c).Error
}

func redactStoredJobs(tx *gorm.DB) error {
	var batch []domain.Job
	return tx.Select("id", "output").
		FindInBatches(&batch, storedBatchSize, func(tx *gorm.DB, _ int) error {
			for i := range batch {
				output := redactStoredText(batch[i].Output)
				if output == batch[i].Output {
					continue
				}
				batch[i].Output = output
				if err := tx.Model(&batch[i]).Select("output").UpdateColumns(&batch[i]).Error; err != nil {
					return err
				}
			}
			return nil
		}).Error
}

func redactStoredNotifyErrors(tx *gorm.DB) error {
	var batch []domain.AlertEvent
	return tx.Select("id", "notify_error").Where("notify_error LIKE ?", "%webhook-%").
		FindInBatches(&batch, storedBatchSize, func(tx *gorm.DB, _ int) error {
			for i := range batch {
				msg := reStoredWebhookURL.ReplaceAllString(batch[i].NotifyError, `${1}"`+storedRedacted+`"`)
				if msg == batch[i].NotifyError {
					continue
				}
				if err := tx.Model(&batch[i]).UpdateColumn("notify_error", msg).Error; err != nil {
					return err
				}
			}
			return nil
		}).Error
}
