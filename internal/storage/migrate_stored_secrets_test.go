package storage

import (
	"strings"
	"testing"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage/migrations"
)

// Alte Protokolle, Job-Ausgaben und Versandfehler tragen Geheimnisse in Formen,
// die heute nicht mehr gespeichert werden. Die Migration schwärzt sie; alles
// andere bleibt Byte für Byte stehen, auch die Rohspalten.
func TestMigrationSchwaerztGespeicherteGeheimnisse(t *testing.T) {
	db := newMigrationTestDB(t)
	cipher, _ := crypto.NewCipher(crypto.GenerateKey())
	SetFieldCipher(cipher)
	t.Cleanup(func() { SetFieldCipher(nil) })

	// secret muss verschwinden; leer heißt: Eintrag bleibt unverändert.
	const envPayload = "eyJFbnYiOlsiREJfUEFTUz1nZWhlaW0iXX0="
	commands := []struct{ command, output, secret string }{
		{"apt-get install -y crowdsec", "cscli lapi status\nLCM-LAPI-PW: deadbeef1234\n", "deadbeef1234"},
		{`sudo sh -c '__run() (` + "\n" + `docker inspect '\''0123456789ab'\''` + "\n" + `)'`, `[{"Config":{"Env":["DB_PASS=geheim99"]}}]`, "geheim99"},
		{`sh -c '__run() (` + "\n" + `docker pull '\''nginx'\''` + "\n" + `if printf %s '\''` + envPayload + `'\'' | base64 -d | curl -sS --fail --unix-socket /var/run/docker.sock -X POST; then :; fi` + "\n" + `)'`, "ok", envPayload},
		{"mysql -uroot -pGeheim123 app", "ok", "Geheim123"},
		{"cat backup.sh", "sshpass -p Geheim456 scp a b:\n", "Geheim456"},
		{`sh -c 'echo "LCM-LAPI-PW: $PW"'`, "ok", ""},
		{`docker ps -aq | xargs -r docker inspect --format '{{.Id}}'`, "0123456789ab\tweb", ""},
		{"docker inspect '0123456789ab' | jq .State", "running", ""},
		{"mkdir -p /var/lib/mysql && docker run -p 80:80 nginx", "password: ********", ""},
		{"printf %s 'aGFsbG8=' | base64 -d", "hallo", ""},
	}
	sess := &domain.SSHSession{Purpose: "sync"}
	if err := db.Create(sess).Error; err != nil {
		t.Fatal(err)
	}
	for i, c := range commands {
		row := &domain.SSHCommand{SSHSessionID: sess.ID, Seq: i + 1, Command: c.command, Output: c.output}
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	jobs := []struct{ output, secret string }{
		{"Einrichtung\nLCM-LAPI-PW: cafe5678\nFEHLER: abgebrochen", "cafe5678"},
		{"+ mysqldump -uroot -pGeheim789 app", "Geheim789"},
		{"Reading package lists... http://deb.debian.org/debian bookworm InRelease", ""},
	}
	for i, j := range jobs {
		row := &domain.Job{Type: domain.RuleTypeScript, Name: "job", Status: domain.JobStatusSuccess, Output: j.output, TriggeredBy: strings.Repeat("x", i+1)}
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	alerts := []struct{ notifyError, secret string }{
		{`webhook-versand: Post "https://hooks.example.com/T0/s3cr3t?key=abc": dial tcp: timeout`, "s3cr3t"},
		{`webhook-url ungültig: parse "https://hooks.example.com/%zz/t0ken": invalid URL escape`, "t0ken"},
		{"e-mail-versand: dial tcp 10.0.0.1:587: connect: connection refused", ""},
	}
	for i, a := range alerts {
		row := &domain.AlertEvent{RuleName: strings.Repeat("r", i+1), NotifyError: a.notifyError}
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	rawBefore := rawRows(t, db)

	migration := findMigration(t, "2.5.3-redact-stored-secrets")
	for range 2 { // zweiter Lauf: idempotent
		if err := migration.Run(db); err != nil {
			t.Fatal(err)
		}
	}

	var gotCommands []domain.SSHCommand
	if err := db.Order("seq").Find(&gotCommands).Error; err != nil {
		t.Fatal(err)
	}
	for i, c := range commands {
		got := gotCommands[i]
		checkRedacted(t, c.command, got.Command+"\n"+got.Output, c.command+"\n"+c.output, c.secret)
	}
	var gotJobs []domain.Job
	if err := db.Order("length(triggered_by)").Find(&gotJobs).Error; err != nil {
		t.Fatal(err)
	}
	for i, j := range jobs {
		checkRedacted(t, "job", gotJobs[i].Output, j.output, j.secret)
	}
	var gotAlerts []domain.AlertEvent
	if err := db.Order("length(rule_name)").Find(&gotAlerts).Error; err != nil {
		t.Fatal(err)
	}
	for i, a := range alerts {
		checkRedacted(t, "alarm", gotAlerts[i].NotifyError, a.notifyError, a.secret)
	}

	rawAfter := rawRows(t, db)
	untouched := 0
	for key, value := range rawBefore {
		if rawAfter[key] == value {
			untouched++
		}
		if strings.Contains(rawAfter[key], "redacted") && !strings.HasPrefix(key, "alarm") {
			t.Errorf("%s: rohspalte nicht verschlüsselt", key)
		}
	}
	// Je ein Geheimnis: 5 Kommandozeilen (Kommando oder Ausgabe), 2 Jobs, 2 Alarme.
	if changed := len(rawBefore) - untouched; changed != 9 {
		t.Errorf("%d rohspalten geändert, erwartet 9", changed)
	}
}

func checkRedacted(t *testing.T, name, got, before, secret string) {
	t.Helper()
	if secret == "" {
		if got != before {
			t.Errorf("%s: unbeteiligter eintrag verändert: %q", name, got)
		}
		return
	}
	if strings.Contains(got, secret) {
		t.Errorf("%s: geheimnis noch da: %q", name, got)
	}
}

func findMigration(t *testing.T, name string) migrations.Migration {
	t.Helper()
	for _, m := range migrations.Registry {
		if m.Name == name {
			return m
		}
	}
	t.Fatalf("migration %s fehlt", name)
	return migrations.Migration{}
}

// rawRows liefert die gespeicherten Werte ohne Entschlüsselung.
func rawRows(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	queries := map[string]string{
		"kommando": "SELECT seq AS k, command AS v FROM ssh_commands",
		"ausgabe":  "SELECT seq AS k, output AS v FROM ssh_commands",
		"job":      "SELECT length(triggered_by) AS k, output AS v FROM jobs",
		"alarm":    "SELECT length(rule_name) AS k, notify_error AS v FROM alert_events",
	}
	out := map[string]string{}
	for label, query := range queries {
		var rows []struct{ K, V string }
		if err := db.Raw(query).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			out[label+" "+row.K] = row.V
		}
	}
	return out
}

// Mehr Zeilen als ein Block: Jede wird genau einmal erreicht, auch in Tabellen
// mit UUID als Schlüssel.
func TestMigrationSchwaerztUeberMehrereBloecke(t *testing.T) {
	db := newMigrationTestDB(t)
	cipher, _ := crypto.NewCipher(crypto.GenerateKey())
	SetFieldCipher(cipher)
	t.Cleanup(func() { SetFieldCipher(nil) })

	const rows = 450
	sess := &domain.SSHSession{Purpose: "sync"}
	if err := db.Create(sess).Error; err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		command := &domain.SSHCommand{SSHSessionID: sess.ID, Seq: i + 1, Command: "mysql -pGeheim123 app"}
		job := &domain.Job{Type: domain.RuleTypeScript, Name: "job", Status: domain.JobStatusSuccess, Output: "LCM-LAPI-PW: cafe5678"}
		alert := &domain.AlertEvent{NotifyError: `webhook-versand: Post "https://hooks.example.com/s3cr3t": timeout`}
		for _, row := range []any{command, job, alert} {
			if err := db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := findMigration(t, "2.5.3-redact-stored-secrets").Run(db); err != nil {
		t.Fatal(err)
	}

	var commands []domain.SSHCommand
	var jobs []domain.Job
	var alerts []domain.AlertEvent
	for _, dest := range []any{&commands, &jobs, &alerts} {
		if err := db.Find(dest).Error; err != nil {
			t.Fatal(err)
		}
	}
	left := 0
	for i := range rows {
		for _, value := range []string{commands[i].Command, jobs[i].Output, alerts[i].NotifyError} {
			if !strings.Contains(value, "«redacted»") {
				left++
			}
		}
	}
	if len(commands) != rows || left != 0 {
		t.Errorf("%d befehle, %d einträge ungeschwärzt", len(commands), left)
	}
}
