package services_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
)

// Die Umgebung eines Containers trägt Passwörter und Tokens. Beim Neuerstellen
// gelangt sie weder in eine Befehlszeile noch ins SSH-Protokoll.
func TestContainerUpdateHaeltUmgebungGeheim(t *testing.T) {
	const geheim = "umgebungs-passwort-4711"
	resp := standaloneResponses()
	resp[standaloneID] = sshx.FakeResponse{Output: strings.Replace(standaloneInspect,
		`"Image":"nginx:1.25",`, `"Image":"nginx:1.25","Env":["DB_PASS=`+geheim+`"],`, 1)}
	env := newTestEnv(t)
	id := joinDockerServerWith(t, env, "docker01", resp)
	updateNginx(t, env, id)
	rule := scheduledRule(t, env, id, domain.RuleTypeDockerContainerUpdate, "")
	env.Dialer.Commands, env.Dialer.Stdins = nil, nil

	env.Executor.RunRule(rule, "admin")

	commands := strings.Join(env.Dialer.Commands, "\n")
	if !strings.Contains(commands, "--unix-socket") {
		t.Fatalf("der container wurde nicht neu erstellt:\n%s", commands)
	}
	if strings.Contains(commands, geheim) || strings.Contains(commands, "base64 -d") {
		t.Errorf("umgebung in der befehlszeile:\n%s", commands)
	}
	if !strings.Contains(strings.Join(env.Dialer.Stdins, "\n"), geheim) {
		t.Error("die create-anfrage kommt nicht über stdin")
	}
	var stored []domain.SSHCommand
	if err := env.DB().Find(&stored).Error; err != nil {
		t.Fatal(err)
	}
	for _, c := range stored {
		for _, value := range []string{geheim, base64.StdEncoding.EncodeToString([]byte(geheim))[:20]} {
			if strings.Contains(c.Command, value) || strings.Contains(c.Output, value) {
				t.Errorf("geheimnis im protokoll:\n%s\n%s", c.Command, c.Output)
			}
		}
	}
}
