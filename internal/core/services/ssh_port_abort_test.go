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

// Endet LCM mitten im Wechsel, muss der gespeicherte Port antworten: Bevor sshd
// den alten Port aufgibt, steht der neue schon in der Datenbank.
func TestSSHPortwechselSpeichertVorDemUmschalten(t *testing.T) {
	env, id := portChangeServer(t, "ufw")
	saved := map[string]int{}
	env.Dialer.Handler = func(_, cmd string) (sshx.FakeResponse, bool) {
		for _, step := range []string{sshdBothPorts, sshdNewPort} {
			if strings.Contains(cmd, step) {
				saved[step] = serverByID(t, env, id).SSHPort
			}
		}
		return sshx.FakeResponse{}, false
	}

	if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err != nil {
		t.Fatal(err)
	}
	if saved[sshdBothPorts] != 22 || saved[sshdNewPort] != 2222 {
		t.Errorf("gespeichert im Übergang %d, beim Umschalten %d", saved[sshdBothPorts], saved[sshdNewPort])
	}
}

// Scheitert das Umschalten am LCM-Host, steht der Eintrag wieder wie vorher da.
func TestSSHPortwechselStelltEintragDesLcmHostsZurueck(t *testing.T) {
	env := newTestEnv(t)
	id := lcmHostTest(t, env)
	freePort(env, "2222")
	env.Dialer.Responses[sshdNewPort] = sshx.FakeResponse{ExitCode: 1}
	before := serverByID(t, env, id)

	if _, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin"); err == nil {
		t.Fatal("erwartete Fehler")
	}
	after := serverByID(t, env, id)
	if after.SSHPort != 22 || after.OwnHost != before.OwnHost || !after.IsLcmHost() {
		t.Errorf("Port %d, eigener Host %v (vorher %v)", after.SSHPort, after.OwnHost, before.OwnHost)
	}
}

// Verwehrt SELinux sshd den neuen Port, nennt die Meldung den Grund und den
// Befehl zum Freigeben.
func TestSSHPortwechselNenntSELinux(t *testing.T) {
	const command = "semanage port -a -t ssh_port_t -p tcp 2222"
	cases := map[string]struct {
		ports     string // Ausgabe der SELinux-Abfrage
		listening bool
		want      string // leer: kein Hinweis
	}{
		"nicht freigegeben":       {"enforcing\nhttp_port_t tcp 80, 443\nssh_port_t                     tcp      22\n", false, "SELinux gibt sshd diesen Port nicht frei"},
		"Freigaben nicht lesbar":  {"enforcing\n", false, "Wahrscheinlich gibt SELinux"},
		"freigegeben":             {"enforcing\nssh_port_t tcp 2222, 22\n", false, ""},
		"als Bereich freigegeben": {"enforcing\nssh_port_t tcp 2200-2300, 22\n", false, ""},
		"SELinux greift nicht":    {"", false, ""},
		"sshd lauscht":            {"enforcing\nssh_port_t tcp 22\n", true, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env, id := portChangeServer(t, "firewalld")
			env.Dialer.FailKeyPort = 2222
			env.Dialer.Responses["semanage port -l"] = sshx.FakeResponse{Output: tc.ports}
			if tc.listening {
				env.Dialer.Handler = func(_, cmd string) (sshx.FakeResponse, bool) {
					moved := strings.Contains(strings.Join(env.Dialer.Commands, "\n"), sshdBothPorts)
					return sshx.FakeResponse{}, moved && strings.Contains(cmd, "[:.]2222[[:space:]]")
				}
			}

			_, err := env.Servers.ChangeSSHPort(repositories.ScopeAll(), id, 2222, "admin")
			if err == nil || !strings.Contains(err.Error(), "Port 22 bleibt aktiv") {
				t.Fatalf("fehler = %v", err)
			}
			hinted := strings.Contains(err.Error(), command)
			if hinted != (tc.want != "") || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("fehler = %v", err)
			}
		})
	}
}
