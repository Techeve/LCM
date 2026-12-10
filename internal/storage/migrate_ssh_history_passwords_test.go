package storage

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/storage/migrations"
)

// TestMigrationSchwaerztPasswoerterInDerHistorie: Alte Einträge mit dem
// kodierten Passwort im Helper-Aufruf werden geschwärzt, alles andere bleibt,
// und der Bestand bleibt verschlüsselt.
func TestMigrationSchwaerztPasswoerterInDerHistorie(t *testing.T) {
	db := newMigrationTestDB(t)
	cipher, _ := crypto.NewCipher(crypto.GenerateKey())
	SetFieldCipher(cipher)
	t.Cleanup(func() { SetFieldCipher(nil) })

	const b64 = "c3VwZXJnZWhlaW1lcw=="
	old := "PATH=/x sh -c 'lcm-helper user-ensure '\\''anna'\\'' '\\''/bin/bash'\\'' '\\''S0VZUw=='\\'' '\\''nosudo'\\'' '\\''-'\\'' '\\''" + b64 + "'\\'''"
	harmless := "lcm-helper user-ensure 'anna' '/bin/bash' 'S0VZUw==' 'nosudo' '-' '-'"
	other := "apt-get update"

	sess := &domain.SSHSession{Purpose: "sync"}
	if err := db.Create(sess).Error; err != nil {
		t.Fatal(err)
	}
	for i, cmd := range []string{old, harmless, other} {
		if err := db.Create(&domain.SSHCommand{SSHSessionID: sess.ID, Seq: i + 1, Command: cmd, Output: "ok"}).Error; err != nil {
			t.Fatal(err)
		}
	}

	var m migrations.Migration
	for _, c := range migrations.Registry {
		if c.Name == "2.4.4-ssh-history-redact-helper-passwords" {
			m = c
		}
	}
	for range 2 { // zweiter Lauf: idempotent
		if err := m.Run(db); err != nil {
			t.Fatal(err)
		}
	}

	var got []domain.SSHCommand
	if err := db.Order("seq").Find(&got).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got[0].Command, b64) || !strings.Contains(got[0].Command, "«redacted»") {
		t.Errorf("passwort nicht geschwärzt: %s", got[0].Command)
	}
	if !strings.Contains(got[0].Command, "S0VZUw==") || got[0].Output != "ok" {
		t.Errorf("kontext verloren: %+v", got[0])
	}
	if got[1].Command != harmless || got[2].Command != other {
		t.Errorf("unbeteiligte einträge verändert: %q / %q", got[1].Command, got[2].Command)
	}
	var raw string
	db.Raw("SELECT command FROM ssh_commands WHERE seq = 1").Scan(&raw)
	if raw == "" || strings.Contains(raw, "redacted") || strings.Contains(raw, b64) {
		t.Errorf("rohspalte nicht verschlüsselt: %q", raw)
	}
}
