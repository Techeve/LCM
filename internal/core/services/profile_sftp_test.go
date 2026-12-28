package services

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

func sftpProfile() *domain.PrivilegeProfile {
	return &domain.PrivilegeProfile{
		ID: 4, Slug: "datenpflege", Name: "Datenpflege",
		AccountType: domain.AccountTypeSFTP,
	}
}

// TestSFTPDropinSchliesstMitMatchAll: Die Include-Zeile steht in sshd_config
// GANZ OBEN, und ein Match-Block gilt bis zum nächsten Match. Ohne den
// Abschluss rutschte die gesamte restliche Konfiguration ungewollt in den
// Block - ein Fehler, der erst auffällt, wenn sich jemand nicht mehr anmelden
// kann.
func TestSFTPDropinSchliesstMitMatchAll(t *testing.T) {
	content := profileSSHDContent([]*domain.PrivilegeProfile{sftpProfile()})
	if !strings.Contains(content, "Match Group lcm-prof-datenpflege") {
		t.Errorf("match-block fehlt:\n%s", content)
	}
	if !strings.Contains(content, "ForceCommand internal-sftp") {
		t.Errorf("internal-sftp fehlt:\n%s", content)
	}
	if !strings.HasSuffix(strings.TrimSpace(content), "Match all") {
		t.Errorf("das drop-in muss mit „Match all\" enden:\n%s", content)
	}
}

// TestSFTPDropinSperrtJedeWeiterleitung: Ohne eigene Schalter bliebe über
// Unix-Sockets ein Tunnel offen.
func TestSFTPDropinSperrtJedeWeiterleitung(t *testing.T) {
	content := profileSSHDContent([]*domain.PrivilegeProfile{sftpProfile()})
	for _, line := range []string{"AllowTcpForwarding no", "AllowStreamLocalForwarding no",
		"AllowAgentForwarding no", "PermitTunnel no", "X11Forwarding no", "PermitTTY no"} {
		if !strings.Contains(content, "    "+line+"\n") {
			t.Errorf("%q fehlt:\n%s", line, content)
		}
	}
}

// TestSFTPDropinNurFuerDenKontotyp: Profile mit Shell-Zugang erzeugen keinen
// Block - sonst verlöre ein normaler Benutzer seine Shell.
func TestSFTPDropinNurFuerDenKontotyp(t *testing.T) {
	shell := &domain.PrivilegeProfile{ID: 1, Slug: "web", AccountType: domain.AccountTypeShell}
	if got := profileSSHDContent([]*domain.PrivilegeProfile{shell}); got != "" {
		t.Errorf("shell-profil darf kein drop-in erzeugen:\n%s", got)
	}
	// Ohne sftp-Profil wird die Datei entfernt, nicht leer geschrieben.
	script := profileSSHDScript([]*domain.PrivilegeProfile{shell})
	if !strings.Contains(script, "rm -f "+profileSSHDPath) {
		t.Errorf("drop-in wird nicht entfernt: %s", script)
	}
}

// TestSFTPDropinWirdGeprueftUndZurueckgerollt: Ein Fehler in der
// sshd-Konfiguration sperrt nicht nur die Benutzer aus, sondern auch LCMs
// eigenen Zugang.
func TestSFTPDropinWirdGeprueftUndZurueckgerollt(t *testing.T) {
	script := profileSSHDScript([]*domain.PrivilegeProfile{sftpProfile()})
	for _, marker := range []string{".lcmbak", "sshd -t", "mv " + profileSSHDPath + ".lcmbak"} {
		if !strings.Contains(script, marker) {
			t.Errorf("schritt fehlt (%s): %s", marker, script)
		}
	}
	// Die Prüfung muss VOR dem Neuladen stehen.
	if strings.Index(script, "sshd -t") > strings.Index(script, "systemctl reload sshd") {
		t.Errorf("sshd -t läuft erst nach dem reload: %s", script)
	}
}

// TestProfilAbgleichPruefteSocketAktivierung: Der Abgleich läuft bei jedem
// Provisioning, auch ohne SFTP-Profil. Ein nacktes `systemctl reload ssh`
// zerlegt bei ssh.socket (Debian 13) den Dienst („Cannot bind any address“,
// /run/sshd weg) - der Reload muss deshalb über sshdReloadScript laufen, die
// Socket-Prüfung VOR der Reload-Kaskade stehen und /run/sshd vor `sshd -t`
// angelegt werden.
func TestProfilAbgleichPruefteSocketAktivierung(t *testing.T) {
	shell := &domain.PrivilegeProfile{ID: 1, Slug: "web", AccountType: domain.AccountTypeShell}
	for name, profiles := range map[string][]*domain.PrivilegeProfile{
		"mit sftp-profil": {sftpProfile()},
		"ohne sftp":       {shell},
		"ohne profile":    nil,
	} {
		script := profileSSHDScript(profiles)
		if !strings.Contains(script, sshdReloadScript) {
			t.Errorf("%s: der Reload läuft nicht über sshdReloadScript: %s", name, script)
		}
		socket := strings.Index(script, "is-active --quiet ssh.socket")
		reload := strings.Index(script, "systemctl reload sshd")
		if socket < 0 || reload < 0 || socket > reload {
			t.Errorf("%s: die Socket-Prüfung muss VOR dem Reload stehen (socket=%d reload=%d)", name, socket, reload)
		}
		if !strings.Contains(script, "systemctl restart ssh;") {
			t.Errorf("%s: der Socket-Zweig startet den aktiven Dienst nicht neu", name)
		}
		if strings.Index(script, "mkdir -p /run/sshd") > strings.Index(script, "sshd -t") {
			t.Errorf("%s: /run/sshd wird nicht vor sshd -t angelegt: %s", name, script)
		}
	}
}

// TestSFTPKontoVerliertDieShell: Der sshd erzwingt internal-sftp - die Shell
// wegzunehmen ist der zweite Riegel, damit auch ein Zugang an sshd vorbei
// (su, cron) keine bekommt.
func TestSFTPKontoVerliertDieShell(t *testing.T) {
	effect := effectFor(&domain.LinuxUser{Username: "anna"}, sftpProfile())
	if !effect.NoShell {
		t.Fatalf("sftp-profil muss die shell entziehen: %+v", effect)
	}
	step := nologinShellStep("anna")
	// Der Pfad weicht je Distribution ab, auf BusyBox fehlt nologin ganz.
	for _, marker := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "usermod -s"} {
		if !strings.Contains(step, marker) {
			t.Errorf("rückfall %s fehlt: %s", marker, step)
		}
	}
	// Ein Shell-Profil lässt die Shell in Ruhe.
	if effectFor(&domain.LinuxUser{Username: "bert"}, &domain.PrivilegeProfile{Slug: "web"}).NoShell {
		t.Error("ein shell-profil darf die shell nicht entziehen")
	}
}
