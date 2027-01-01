package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// TestRestrictSudoPersistsAndWritesWhitelist: das nachträgliche Einschränken
// ersetzt die sudoers durch die Whitelist (visudo-geprüft, atomar), legt die
// Shim-Wrapper an und persistiert restricted_sudo=true. Das Umschalt-Skript
// läuft noch im Voll-Modus (sudo sh -c), damit visudo/mv durchgehen.
func TestRestrictSudoPersistsAndWritesWhitelist(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01") // joint als root → Voll-Modus
	repo := repositories.NewServerRepository(env.DB())

	env.Dialer.Commands = nil
	out, err := env.Servers.RestrictSudo(repositories.ScopeAll(), id, "admin")
	if err != nil {
		t.Fatalf("einschränken fehlgeschlagen: %v\n%s", err, out)
	}

	srv, _ := repo.FindByID(repositories.ScopeAll(), id)
	if !srv.RestrictedSudo {
		t.Error("restricted_sudo sollte nach dem Einschränken true sein")
	}

	all := strings.Join(env.Dialer.Commands, "\n")
	// Strukturelle Marker der eingeschränkten Provisionierung (die Datei-Inhalte
	// selbst sind base64-kodiert; diese Literale sind eindeutig genug):
	// sudoers per visudo geprüft + atomar getauscht, Shim-Verzeichnis angelegt.
	for _, marker := range []string{"visudo -cf /etc/sudoers.d/", "mv /etc/sudoers.d/", ".lcm/sudo-bin", "base64 -d"} {
		if !strings.Contains(all, marker) {
			t.Errorf("Marker %q fehlt im Umschalt-Skript:\n%s", marker, all)
		}
	}
	// Das Skript lief NOCH im Voll-Modus (sudo sh -c), sonst würde visudo/mv
	// scheitern (nicht auf der Whitelist).
	if !strings.Contains(all, "sudo sh -c") {
		t.Errorf("Umschalt-Skript sollte im Voll-Modus (sudo sh -c) laufen:\n%s", all)
	}
	// Der LCM-Helper wird mitinstalliert (atomar nach /usr/local/sbin).
	if !strings.Contains(all, "mv /usr/local/sbin/lcm-helper.tmp /usr/local/sbin/lcm-helper") {
		t.Errorf("LCM-Helper-Installation fehlt im Umschalt-Skript:\n%s", all)
	}
}

// TestRestrictedActionsUseHelper: die im eingeschränkten Modus wieder
// erlaubten Kernfunktionen laufen über den validierenden LCM-Helper statt
// über Root-Shell-Skripte - Repository einrichten, apt-Cache-Anbindung,
// SSH-Härtung und Benutzer-Sync.
func TestRestrictedActionsUseHelper(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	env.DB().Model(&domain.Server{}).Where("id = ?", id).Update("restricted_sudo", true)

	env.Dialer.Commands = nil
	if _, err := env.Servers.AddKnownRepository(repositories.ScopeAll(), id, "docker", "admin"); err != nil {
		t.Fatalf("AddKnownRepository (restricted): %v", err)
	}
	all := strings.Join(env.Dialer.Commands, "\n")
	if !strings.Contains(all, "lcm-helper repo-add") {
		t.Errorf("repo-add sollte über den helper laufen:\n%s", all)
	}
	// Restricted-Ausführung: PATH-Shim statt sudo-Root-Shell.
	if !strings.Contains(all, ".lcm/sudo-bin") {
		t.Errorf("helper-aufruf sollte über den PATH-Shim laufen:\n%s", all)
	}

	env.Dialer.Commands = nil
	if _, err := env.Servers.HardenSSH(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatalf("HardenSSH (restricted): %v", err)
	}
	if all := strings.Join(env.Dialer.Commands, "\n"); !strings.Contains(all, "lcm-helper ssh-harden") {
		t.Errorf("ssh-härtung sollte über den helper laufen:\n%s", all)
	}
}

// TestRestrictSudoAlreadyRestrictedBlocked: ein bereits eingeschränkter Server
// liefert ErrRestrictedSudo (nichts zu tun / nicht erlaubt).
func TestRestrictSudoAlreadyRestrictedBlocked(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	env.DB().Model(&domain.Server{}).Where("id = ?", id).Update("restricted_sudo", true)

	if _, err := env.Servers.RestrictSudo(repositories.ScopeAll(), id, "admin"); !errors.Is(err, services.ErrRestrictedSudo) {
		t.Errorf("erwartet ErrRestrictedSudo, bekam %v", err)
	}
}

// Direkt nach dem Einrichten ist der Helper aktuell, nicht „veraltet“ - bei
// jedem Weg in den eingeschränkten Modus.
func TestFrischEingeschraenktIstDerHelperAktuell(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	check := func(way string) {
		t.Helper()
		srv, err := env.Servers.Get(repositories.ScopeAll(), id)
		if err != nil {
			t.Fatal(err)
		}
		if !srv.RestrictedSudo || srv.HelperOutdated() {
			t.Errorf("%s: eingeschränkt %v, Helper-Stand %q", way, srv.RestrictedSudo, srv.HelperVersion)
		}
	}
	if _, err := env.Servers.RestrictSudo(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	check("einschränken")
	setServerFields(t, env, id, map[string]any{"helper_version": "alt"})
	if _, err := env.Servers.Reconnect(repositories.ScopeAll(), services.ReconnectRequest{
		ID: id, LoginUser: "root", LoginPassword: "x", ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "admin", RestrictedAccess: true,
	}); err != nil {
		t.Fatal(err)
	}
	check("neu verbinden")
}

// Scheitert „Neu verbinden“ an einem laufenden Server, bleibt sein bisheriges
// Konto bestehen: Es zu löschen nähme LCM den Zugang, der eben noch ging.
func TestReconnectFehlschlagBehaeltDenZugang(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	if _, err := env.Servers.RestrictSudo(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	env.Dialer.Responses["echo LCM-KONTO-VORHANDEN"] = sshx.FakeResponse{Output: "LCM-KONTO-VORHANDEN\n"}
	env.Dialer.Responses["sudo -n id -u"] = sshx.FakeResponse{Output: "a password is required\n", ExitCode: 1}
	env.Dialer.Commands = nil

	_, err := env.Servers.Reconnect(repositories.ScopeAll(), services.ReconnectRequest{
		ID: id, LoginUser: "root", LoginPassword: "x", ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "admin",
	})
	if err == nil {
		t.Fatal("erwartete einen Fehler - der Service-User erreicht keine Root-Rechte")
	}
	all := strings.Join(env.Dialer.Commands, "\n")
	if strings.Contains(all, "userdel") {
		t.Errorf("das bestehende Konto wurde gelöscht:\n%s", all)
	}
	if !strings.Contains(all, "authorized_keys' < /var/lib/lcm-zugang-vorher") && !strings.Contains(all, "/var/lib/lcm-zugang-vorher/authorized_keys") {
		t.Error("der bisherige Zugang wurde nicht zurückgeholt")
	}
	if srv, _ := env.Servers.Get(repositories.ScopeAll(), id); !srv.RestrictedSudo {
		t.Error("der Server gilt nach dem Fehlschlag als voll berechtigt")
	}
}

// Verzeichnisse abschotten geht nur mit Root-Shell. Ohne sie änderte der
// Befehl nichts, und LCM meldete trotzdem Erfolg.
func TestEingeschraenktSchottetLCMKeineVerzeichnisseAb(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	scope := repositories.ScopeAll()
	hardened, err := env.Servers.HardenPath(scope, id, "/srv/daten", "", "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Servers.RestrictSudo(scope, id, "admin"); err != nil {
		t.Fatal(err)
	}
	_, single := env.Servers.HardenPath(scope, id, "/srv/mehr", "", "", "admin")
	_, bulk := env.Servers.HardenPathsBulk(scope, id, []services.HardenTarget{{Path: "/srv/mehr"}}, "admin")
	restore := env.Servers.RestorePath(scope, id, hardened.ID, "admin")
	_, preview := env.Servers.PreviewAction(scope, id, services.PreviewPathRestore, services.PreviewArgs{PathID: hardened.ID})
	for name, got := range map[string]error{"einzeln": single, "gesammelt": bulk, "zurücknehmen": restore, "vorschau": preview} {
		if !errors.Is(got, services.ErrRestrictedSudo) {
			t.Errorf("%s: %v, erwartet %v", name, got, services.ErrRestrictedSudo)
		}
	}
}

// Scheitert auch der Rückweg, nennt die Meldung nach dem Grund den Ordner, in
// dem der bisherige Zugang auf dem Server liegt.
func TestReconnectMeldetGescheitertenRueckweg(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	if _, err := env.Servers.RestrictSudo(repositories.ScopeAll(), id, "admin"); err != nil {
		t.Fatal(err)
	}
	env.Dialer.Responses["echo LCM-KONTO-VORHANDEN"] = sshx.FakeResponse{Output: "LCM-KONTO-VORHANDEN\n"}
	env.Dialer.Responses["sudo -n id -u"] = sshx.FakeResponse{Output: "a password is required\n", ExitCode: 1}
	env.Dialer.Responses["LCM: nicht zurückgestellt"] = sshx.FakeResponse{Output: "LCM: nicht zurückgestellt: /usr/local/sbin/lcm-helper\n", ExitCode: 1}

	_, err := env.Servers.Reconnect(repositories.ScopeAll(), services.ReconnectRequest{
		ID: id, LoginUser: "root", LoginPassword: "x", ConfirmedFingerprint: env.Dialer.Fingerprint, Actor: "admin",
	})
	if err == nil {
		t.Fatal("erwartete einen Fehler")
	}
	reason := strings.Index(err.Error(), "erreicht auf")
	folder := strings.Index(err.Error(), "unter /var/lib/lcm-zugang-vorher")
	if reason < 0 || folder < reason {
		t.Errorf("erst der Grund, dann der Ordner: %v", err)
	}
}
