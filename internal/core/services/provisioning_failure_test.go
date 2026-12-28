package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

func assignUsers(t *testing.T, env *testEnv, server *domain.Server, names ...string) []uint {
	t.Helper()
	var ids []uint
	for _, name := range names {
		user, err := env.LinuxUsers.Create(services.LinuxUserCreateInput{Username: name, Shell: "/bin/bash"}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if err := env.Prov.AssignLinuxUserToServer(repositories.ScopeAll(), server, user.ID, "admin"); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, user.ID)
	}
	return ids
}

// TestAbgleichFehlerEinesBenutzersHaeltAndereNichtAuf: Ein Benutzer kann sein
// ~/.ssh unbrauchbar machen. Das darf weder das Anlegen noch das Sperren der
// übrigen aufhalten, der Abgleich scheitert trotzdem sichtbar.
func TestAbgleichFehlerEinesBenutzersHaeltAndereNichtAuf(t *testing.T) {
	env := newTestEnv(t)
	server := joinPlainServer(t, env, "web01")
	assignUsers(t, env, server, "anna", "berta")
	env.Dialer.Responses["lcm_authorized_keys anna"] = sshx.FakeResponse{Output: "LCM: authorized_keys nicht aktualisiert", ExitCode: 1}

	out, err := env.Prov.SyncUsers(server, "admin")
	if err == nil || !strings.Contains(err.Error(), "anna") {
		t.Errorf("fehler nicht gemeldet: %v", err)
	}
	if !strings.Contains(out, "provisioniert: berta") {
		t.Errorf("zweiter benutzer nicht angelegt:\n%s", out)
	}
}

// TestAbgleichMeldetStehengebliebeneSchluessel: Die Sperre gelingt auch ohne
// den Schlüsselblock zu entfernen - das steht dann im Protokoll.
func TestAbgleichMeldetStehengebliebeneSchluessel(t *testing.T) {
	const warning = "LCM-WARNUNG: Der LCM-Schlüsselblock von anna ließ sich nicht entfernen."
	env := newTestEnv(t)
	server := joinPlainServer(t, env, "web01")
	ids := assignUsers(t, env, server, "anna")
	if err := env.DB().Model(&domain.LinuxUser{}).Where("id = ?", ids[0]).Update("active", false).Error; err != nil {
		t.Fatal(err)
	}
	env.Dialer.Responses["lcm_lock_account anna"] = sshx.FakeResponse{Output: "rauschen\n" + warning + "\n"}

	out, err := env.Prov.SyncUsers(server, "admin")
	if err != nil || !strings.Contains(out, warning) || strings.Contains(out, "rauschen") {
		t.Errorf("err=%v protokoll=%q", err, out)
	}
}

// deactivate schaltet die genannten Konten ab.
func deactivate(t *testing.T, env *testEnv, ids ...uint) {
	t.Helper()
	if err := env.DB().Model(&domain.LinuxUser{}).Where("id IN ?", ids).Update("active", false).Error; err != nil {
		t.Fatal(err)
	}
}

// TestSperrenTrotzFehlern: Scheitern das Einrichten der Profile und die Sperre
// eines Kontos, werden die übrigen trotzdem gesperrt und angelegt. Der Lauf
// meldet alle Fehler.
func TestSperrenTrotzFehlern(t *testing.T) {
	env := newTestEnv(t)
	server := joinPlainServer(t, env, "web01")
	ids := assignUsers(t, env, server, "anna", "berta", "clara")
	deactivate(t, env, ids[0], ids[1])
	env.settle()
	env.Dialer.Reset()
	env.Dialer.Responses["LCM-PAUSCHALREGEL"] = sshx.FakeResponse{Output: "setfacl kaputt", ExitCode: 1}
	env.Dialer.Responses["lcm_lock_account anna"] = sshx.FakeResponse{Output: "LCM: anna ist noch da", ExitCode: 1}

	out, err := env.Prov.SyncUsers(server, "admin")
	if err == nil || !strings.Contains(err.Error(), "anna") || !strings.Contains(err.Error(), "setfacl kaputt") {
		t.Errorf("fehler unvollständig: %v", err)
	}
	for _, want := range []string{"gesperrt (deaktiviert): berta", "provisioniert: clara"} {
		if !strings.Contains(out, want) {
			t.Errorf("es fehlt %q:\n%s", want, out)
		}
	}
	all := strings.Join(env.recordedCommands(), "\n")
	if lock, profiles := strings.Index(all, "lcm_lock_account berta"), strings.Index(all, "LCM-PAUSCHALREGEL"); lock < 0 || lock > profiles {
		t.Errorf("gesperrt wird nicht vor den profilen: %d %d", lock, profiles)
	}
}
