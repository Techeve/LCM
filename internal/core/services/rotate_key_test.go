package services_test

import (
	"errors"
	"strings"
	"testing"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// replacesAuthorizedKeys erkennt das Kommando, das alle bisherigen Zugänge
// entzieht: authorized_keys wird durch genau einen Schlüssel ersetzt.
func replacesAuthorizedKeys(command string) bool {
	return strings.HasPrefix(command, "printf") && strings.Contains(command, "authorized_keys") &&
		!strings.Contains(command, " >> ")
}

// keyUpdate meldet, ob ein UPDATE den Dienstschlüssel eines Servers speichert.
func keyUpdate(tx *gorm.DB) bool {
	fields, ok := tx.Statement.Dest.(map[string]any)
	return ok && fields["private_key_enc"] != nil
}

func storedServer(t *testing.T, env *testEnv, id uint) *domain.Server {
	t.Helper()
	server, err := env.Servers.Get(repositories.ScopeAll(), id)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

// TestRotationOhneSpeichernLaesstDenAltenZugang: Scheitert das Speichern, darf
// dem gespeicherten (alten) Schlüssel nichts entzogen worden sein.
func TestRotationOhneSpeichernLaesstDenAltenZugang(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "rotate01")
	before := storedServer(t, env, id).PublicKey
	err := env.DB().Callback().Update().Before("gorm:update").Register("test:disk_full", func(tx *gorm.DB) {
		if keyUpdate(tx) {
			_ = tx.AddError(errors.New("platte voll"))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	env.Dialer.Commands = nil

	if err := env.Servers.RotateKey(repositories.ScopeAll(), id, "admin"); err == nil {
		t.Fatal("rotation ohne gespeicherten schlüssel meldet erfolg")
	}
	for _, command := range env.Dialer.Commands {
		if replacesAuthorizedKeys(command) {
			t.Errorf("alter schlüssel entzogen, obwohl nichts gespeichert ist: %s", command)
		}
	}
	if !ranCommand(env, "grep -vF") {
		t.Error("der nicht gespeicherte neue schlüssel blieb in authorized_keys")
	}
	if storedServer(t, env, id).PublicKey != before {
		t.Error("gespeicherter schlüssel verändert")
	}
}

// TestRotationSpeichertVorDemEntziehen: Erst wenn der neue Schlüssel
// gespeichert ist, verliert der alte den Zugang - und authorized_keys wird in
// einem Schritt ausgetauscht.
func TestRotationSpeichertVorDemEntziehen(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "rotate02")
	before := storedServer(t, env, id).PublicKey
	savedAfter := -1
	err := env.DB().Callback().Update().After("gorm:update").Register("test:order", func(tx *gorm.DB) {
		if keyUpdate(tx) {
			savedAfter = len(env.Dialer.Commands)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	env.Dialer.Commands = nil

	if err := env.Servers.RotateKey(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	replaced := -1
	for i, command := range env.Dialer.Commands {
		if replacesAuthorizedKeys(command) {
			replaced = i
			if !strings.Contains(command, " && mv ") {
				t.Errorf("authorized_keys wird nicht in einem schritt ersetzt: %s", command)
			}
		}
	}
	if savedAfter < 0 || replaced < savedAfter {
		t.Errorf("entzogen bei kommando %d, gespeichert nach %d", replaced, savedAfter)
	}
	if storedServer(t, env, id).PublicKey == before {
		t.Error("neuer schlüssel nicht gespeichert")
	}
}

// TestRotationMeldetEinenNichtEntzogenenSchluessel: Gelingt der Austausch
// nicht, ist der neue Schlüssel trotzdem gespeichert und der Fehler sichtbar.
func TestRotationMeldetEinenNichtEntzogenenSchluessel(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "rotate03")
	before := storedServer(t, env, id).PublicKey
	env.Dialer.Responses["lcmtmp"] = sshx.FakeResponse{Output: "No space left on device", ExitCode: 1}

	err := env.Servers.RotateKey(repositories.ScopeAll(), id, "admin")
	if err == nil || !strings.Contains(err.Error(), "No space left") {
		t.Fatalf("fehler %v nennt die ursache nicht", err)
	}
	if storedServer(t, env, id).PublicKey == before {
		t.Error("neuer schlüssel nicht gespeichert")
	}
}
