package services_test

import (
	"strings"
	"testing"

	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// freePort lässt den Server melden, dass auf dem Port nichts lauscht.
func freePort(env *testEnv, port string) {
	env.Dialer.Responses["[:.]"+port+"[[:space:]]"] = sshx.FakeResponse{ExitCode: 1}
}

// portChangeServer hat eine aktive Firewall mit einer eigenen Freigabe.
func portChangeServer(t *testing.T, tool string) (*testEnv, uint) {
	t.Helper()
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	setServerFields(t, env, id, map[string]any{
		"firewall_active": true, "firewall_tool": tool,
		"firewall_rules": `[{"port":443,"proto":"tcp","ip_version":"any"}]`,
	})
	freePort(env, "2222")
	env.Dialer.Commands = nil
	return env, id
}

// Womit jedes Werkzeug die Freigabe des neuen Ports zurücknimmt.
var closesNewPort = map[string]string{
	"ufw":       "ufw delete allow 2222/tcp",
	"firewalld": `firewall-cmd --remove-port="$PORT"/tcp`,
	"nftables":  "nft -f /etc/nftables.d/lcm.nft",
}

// Skripte des Wechsels, erkennbar an den Port-Zeilen für sshd.
const (
	sshdBothPorts = "Port 22\nPort 2222\n"
	sshdNewPort   = "ändern).\nPort 2222\n"
	sshdOldPort   = "rm -f /etc/ssh/sshd_config.d/10-lcm-ssh.conf && {"
)

// Scheitert ein Schritt, nimmt LCM alles zurück: sshd lauscht nur auf dem alten
// Port, und die Firewall gibt den neuen nicht mehr frei.
func TestSSHPortwechselNimmtAllesZurueck(t *testing.T) {
	steps := map[string]func(env *testEnv){
		"Übergang scheitert":           func(env *testEnv) { env.Dialer.Responses[sshdBothPorts] = sshx.FakeResponse{ExitCode: 1} },
		"neuer Port nicht erreichbar":  func(env *testEnv) { env.Dialer.FailKeyPort = 2222 },
		"Umstellung scheitert":         func(env *testEnv) { env.Dialer.Responses[sshdNewPort] = sshx.FakeResponse{ExitCode: 1} },
		"Verbindung reißt im Übergang": func(env *testEnv) { env.Dialer.DropAt = sshdBothPorts },
		"Verbindung reißt am Ende":     func(env *testEnv) { env.Dialer.DropAt = sshdNewPort },
	}
	for tool, closes := range closesNewPort {
		for name, fail := range steps {
			t.Run(tool+"/"+name, func(t *testing.T) {
				env, id := portChangeServer(t, tool)
				fail(env)

				_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
				if err == nil || !strings.Contains(err.Error(), "Port 22 bleibt aktiv") {
					t.Fatalf("fehler = %v", err)
				}
				if server := serverByID(t, env, id); server.SSHPort != 22 {
					t.Errorf("gespeichert ist Port %d", server.SSHPort)
				}
				all := strings.Join(env.Dialer.Commands, "\n")
				if !strings.Contains(all, sshdOldPort) {
					t.Errorf("sshd nicht zurückgestellt:\n%s", all)
				}
				if !strings.Contains(all, closes) {
					t.Errorf("neuer Port bleibt offen:\n%s", all)
				}
			})
		}
	}
}

// Lässt sich der neue Port nicht wieder schließen, sagt es die Meldung.
func TestSSHPortwechselMeldetOffenGebliebenenPort(t *testing.T) {
	for tool, closes := range closesNewPort {
		t.Run(tool, func(t *testing.T) {
			env, id := portChangeServer(t, tool)
			env.Dialer.FailKeyPort = 2222
			env.Dialer.Responses[closes] = sshx.FakeResponse{ExitCode: 1}

			_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
			if err == nil || !strings.Contains(err.Error(), "Port 2222 ist womöglich noch für alle offen") {
				t.Errorf("fehler = %v", err)
			}
		})
	}
}

// Wirkt der Wechsel, die Firewall lässt sich aber nicht verengen, ist das kein
// Erfolg. Der neue Port ist gespeichert, sonst käme LCM nicht mehr hinein.
func TestSSHPortwechselMeldetGescheiterteFirewall(t *testing.T) {
	env, id := portChangeServer(t, "ufw")
	env.Dialer.Responses["ufw --force reset"] = sshx.FakeResponse{ExitCode: 1}

	_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
	if err == nil || !strings.Contains(err.Error(), "SSH läuft jetzt auf Port 2222") {
		t.Errorf("fehler = %v", err)
	}
	if server := serverByID(t, env, id); server.SSHPort != 2222 {
		t.Errorf("gespeichert ist Port %d", server.SSHPort)
	}
}

// Hat der Betreiber den neuen Port schon für alle freigegeben, bleibt seine
// Freigabe nach einem Abbruch stehen.
func TestSSHPortwechselLaesstVorhandeneFreigabeStehen(t *testing.T) {
	env, id := portChangeServer(t, "ufw")
	setServerFields(t, env, id, map[string]any{"firewall_rules": `[{"port":2222,"proto":"tcp","ip_version":"any"}]`})
	env.Dialer.FailKeyPort = 2222

	if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err == nil {
		t.Fatal("erwartete Fehler")
	}
	if all := strings.Join(env.Dialer.Commands, "\n"); strings.Contains(all, "ufw delete allow") {
		t.Errorf("Freigabe des Betreibers entfernt:\n%s", all)
	}
}

// Lässt sich sshd nicht zurückstellen, bleibt der neue Port in der Firewall
// offen: sshd lauscht womöglich nur noch dort, Schließen sperrte aus.
func TestSSHPortwechselSperrtBeiGescheitertemRueckbauNichtAus(t *testing.T) {
	for tool, closes := range closesNewPort {
		t.Run(tool, func(t *testing.T) {
			env, id := portChangeServer(t, tool)
			delete(env.Dialer.Responses, "[:.]2222[[:space:]]") // sshd lauscht dort
			env.Dialer.Responses[sshdNewPort] = sshx.FakeResponse{ExitCode: 1}
			env.Dialer.Responses[sshdOldPort] = sshx.FakeResponse{ExitCode: 1}

			_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
			if err == nil || !strings.Contains(err.Error(), "nicht auf Port 22 zurückstellen") || !strings.Contains(err.Error(), "Port 2222 ist womöglich noch für alle offen") {
				t.Errorf("fehler = %v", err)
			}
			if all := strings.Join(env.Dialer.Commands, "\n"); strings.Contains(all, closes) {
				t.Errorf("neuer Port geschlossen:\n%s", all)
			}
		})
	}
}

// Hat der Übergang nichts geändert, scheitert auch der Rückbau. sshd lauscht
// dann wie vorher, und die Freigabe des neuen Ports verschwindet.
func TestSSHPortwechselSchliesstPortOhneAenderungAnSSH(t *testing.T) {
	env, id := portChangeServer(t, "ufw")
	env.Dialer.Responses[sshdBothPorts] = sshx.FakeResponse{ExitCode: 1}
	env.Dialer.Responses[sshdOldPort] = sshx.FakeResponse{ExitCode: 1}

	_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
	if err == nil || !strings.Contains(err.Error(), "Port 22 bleibt aktiv") {
		t.Errorf("fehler = %v", err)
	}
	if all := strings.Join(env.Dialer.Commands, "\n"); !strings.Contains(all, closesNewPort["ufw"]) {
		t.Errorf("neuer Port bleibt offen:\n%s", all)
	}
}

// Vor der ersten Änderung abgewiesen: ein belegter Port und ein Server hinter
// einer Weiterleitung, dessen echten SSH-Port LCM nicht kennt.
func TestSSHPortwechselPrueftVorDerErstenAenderung(t *testing.T) {
	cases := map[string]struct {
		prepare func(env *testEnv)
		want    string
	}{
		"Port belegt": {func(env *testEnv) {
			delete(env.Dialer.Responses, "[:.]2222[[:space:]]")
			env.Dialer.FailKeyPort = 2222
		}, "bereits ein anderer Dienst"},
		"Weiterleitung": {func(env *testEnv) { freePort(env, "22") }, "Portweiterleitung"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env, id := portChangeServer(t, "ufw")
			tc.prepare(env)
			_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("fehler = %v", err)
			}
			if all := strings.Join(env.Dialer.Commands, "\n"); strings.Contains(all, "sshd_config.d") || strings.Contains(all, "ufw allow") {
				t.Errorf("trotzdem geändert:\n%s", all)
			}
		})
	}
}

// Hat der neue Port schon eine Regel, nähme das gezielte Schließen sie mit. Ein
// Abbruch setzt dann den ganzen Satz neu.
func TestSSHPortwechselBehaeltRegelDesNeuenPorts(t *testing.T) {
	env, id := portChangeServer(t, "ufw")
	setServerFields(t, env, id, map[string]any{"firewall_rules": `[{"port":2222,"proto":"tcp","ip_version":"v4"}]`})
	env.Dialer.FailKeyPort = 2222

	if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err == nil {
		t.Fatal("erwartete Fehler")
	}
	all := strings.Join(env.Dialer.Commands, "\n")
	if strings.Contains(all, "ufw delete allow") || !strings.Contains(all, "to 0.0.0.0/0 port 2222") {
		t.Errorf("Regel des Betreibers nicht wiederhergestellt:\n%s", all)
	}
}
