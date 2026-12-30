package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// TestRootSperreMitOffenemMatchBlockGiltNicht: Global "no" genügt nicht, wenn
// root über einen Match-Block weiter hineinkommt - weder im Voll-Modus noch
// über den Helper.
func TestRootSperreMitOffenemMatchBlockGiltNicht(t *testing.T) {
	const fromRoot = "LCMEFFECTIVE=no\nLCMROOT=no\nLCMROOT=yes\nLCMSOURCES\n"
	const fromMatch = "LCMEFFECTIVE=no\nLCMROOT=no\nLCMROOT=no\nLCMMATCH=/etc/ssh/sshd_config.d/99.conf:2: PermitRootLogin yes\n"
	for _, tc := range []struct {
		name, key, output, want string
		restricted              bool
	}{
		{"voll, Wert fuer root", "LCMEFFECTIVE", fromRoot, "PermitRootLogin yes", false},
		{"voll, Fundstelle", "LCMEFFECTIVE", fromMatch, "99.conf:2", false},
		{"helper", "lcm-helper ssh-options", fromMatch, "99.conf:2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			env.DB().Model(&domain.Server{}).Where("id = ?", id).Update("restricted_sudo", tc.restricted)
			env.Dialer.Responses[tc.key] = sshx.FakeResponse{Output: tc.output}
			env.Dialer.Commands = nil
			_, err := env.Servers.SetSSHRootLogin(repositories.ScopeAll(), id, true, "admin")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("fehler %v, erwartet %q", err, tc.want)
			}
			if srv, _ := env.Servers.Get(repositories.ScopeAll(), id); srv.SSHRootLoginDisabled {
				t.Error("als gesperrt gespeichert")
			}
			if strings.Contains(strings.Join(env.Dialer.Commands, "\n"), "LCM-STILLGELEGT") {
				t.Error("Match-Block angefasst")
			}
		})
	}
}

// TestHaertungMitOffenemMatchBlockGiltNicht: dasselbe für die Passwort-Anmeldung.
func TestHaertungMitOffenemMatchBlockGiltNicht(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	env.Dialer.Responses["lcm_sshd_match_lines passwordauthentication"] = sshx.FakeResponse{
		Output: "passwordauthentication no\nLCMROOT=no\nLCMMATCH=/etc/ssh/sshd_config:40: PasswordAuthentication yes\n"}
	_, err := env.Servers.HardenSSH(repositories.ScopeAll(), id, "admin")
	if err == nil || !strings.Contains(err.Error(), "sshd_config:40") {
		t.Fatalf("fehler %v", err)
	}
	if srv, _ := env.Servers.Get(repositories.ScopeAll(), id); srv.SSHHardened {
		t.Error("als gehärtet gespeichert")
	}
}
