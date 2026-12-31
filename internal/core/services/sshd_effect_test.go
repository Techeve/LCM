package services

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// sshdBox ist ein Server, dessen sshd_config keine Include-Zeile trägt und
// dessen `sshd -T` effective meldet.
func sshdBox(t *testing.T, effective string) *scriptBox {
	t.Helper()
	box := newScriptBox(t, "runuser")
	box.write("etc/ssh/sshd_config", "Port 22\n", 0o644)
	box.write("sshd-T", effective, 0o644)
	box.fake("sshd", "case \"$1\" in -T) cat "+box.path("sshd-T")+" ;; esac\n")
	box.fake("systemctl", "exit 1\n")
	box.fake("service", "exit 0\n")
	box.fake("cp", "exec /bin/cp \"$@\"\n")
	box.fake("install", "exec /usr/bin/install \"$@\"\n")
	return box
}

const sftpEffective = "forcecommand internal-sftp\nallowtcpforwarding no\n"

// TestSFTPBeschraenkungMussBelegtSein: Belegt sshd die Beschränkung nicht,
// darf sich das Konto nicht anmelden.
func TestSFTPBeschraenkungMussBelegtSein(t *testing.T) {
	member := map[string]string{
		"voll":   accountScript("lcm_require_sftp_only max"),
		"helper": helperCall("profile_member max datenpflege"),
	}
	for mode, script := range member {
		for effective, allowed := range map[string]bool{
			sftpEffective: true,
			"forcecommand none\nallowtcpforwarding yes\n":          false,
			"forcecommand internal-sftp\nallowtcpforwarding yes\n": false,
			"": false,
		} {
			box := sshdBox(t, effective)
			box.write("etc/ssh/sshd_config.d/70-lcm-profiles.conf", "Match Group lcm-prof-datenpflege\n", 0o644)
			code, out := box.run(script, "")
			expired := strings.Contains(box.read("log"), "usermod -e 1 max")
			if (code == 0) != allowed || expired == allowed {
				t.Errorf("%s %q: exit %d, gesperrt %v, ausgabe %q", mode, effective, code, expired, out)
			}
		}
	}
}

// TestSFTPBenutzerWirdGeprueft: Nur Konten mit dem Kontotyp „nur
// Dateizugriff" werden geprüft.
func TestSFTPBenutzerWirdGeprueft(t *testing.T) {
	check := "lcm_require_sftp_only " + scriptUser.Username + " ||"
	sftp, _ := provisionScript(scriptUser, "", profileEffect{GroupSlug: "datenpflege", NoShell: true})
	shell, _ := provisionScript(scriptUser, "", profileEffect{GroupSlug: "web"})
	if !strings.Contains(sftp, check) || strings.Contains(shell, check) {
		t.Errorf("prüfung falsch gesetzt:\n%s\n---\n%s", sftp, shell)
	}
}

// TestSFTPDropinWirdEingelesen: Ohne Include-Zeile wirkte das Drop-in nicht
// (openSUSE) - auch dann nicht, wenn es schon unverändert liegt.
func TestSFTPDropinWirdEingelesen(t *testing.T) {
	profile := []*domain.PrivilegeProfile{sftpProfile()}
	for mode, script := range map[string]string{
		"voll":   profileSSHDScript(profile),
		"helper": helperCall("profile_sftp datenpflege"),
	} {
		t.Run(mode, func(t *testing.T) {
			box := sshdBox(t, "")
			box.write("etc/ssh/sshd_config.d/70-lcm-profiles.conf", profileSSHDContent(profile), 0o644)
			if code, out := box.run(script, ""); code != 0 {
				t.Fatalf("exit %d: %s", code, out)
			}
			config := box.read("etc/ssh/sshd_config")
			if !strings.HasPrefix(strings.SplitN(config, "\n", 3)[1], "Include ") {
				t.Errorf("include fehlt:\n%s", config)
			}
		})
	}
}

// TestHelperRootLoginMeldetWirkung: Nur root kann messen, ob die Sperre
// greift - der Helper gibt den Wert aus.
func TestHelperRootLoginMeldetWirkung(t *testing.T) {
	box := sshdBox(t, "permitrootlogin yes\n")
	code, out := box.run(helperCall("ssh_options - no"), "")
	if code != 0 || !strings.Contains(out, "LCMEFFECTIVE=yes") {
		t.Errorf("exit %d: %s", code, out)
	}
	if !strings.Contains(box.read("etc/ssh/sshd_config"), "Include ") {
		t.Errorf("include fehlt:\n%s", box.read("etc/ssh/sshd_config"))
	}
}

// TestHelperPasswortNurEineZeile: chpasswd liest je Zeile ein Konto.
func TestHelperPasswortNurEineZeile(t *testing.T) {
	for password, accepted := range map[string]bool{
		"g3heim: mit leerzeichen": true,
		"a\nroot:fremd":           false,
		"a\rb":                    false,
	} {
		box := newScriptBox(t, "runuser")
		code, out := box.run(helperCall("user_ensure max /bin/bash '' nosudo - "+helperB64(password)), "")
		pw := box.read("pw")
		if (code == 0) != accepted || (accepted && pw != "max:"+password) || (!accepted && pw != "") {
			t.Errorf("%q: exit %d, chpasswd bekam %q, ausgabe %q", password, code, pw, out)
		}
	}
}

// Ohne sshd und ohne Drop-in gibt es nichts zu entfernen, etwa auf einem
// Arbeitsplatzrechner mit Agent.
func TestSFTPAufraeumenOhneSSHD(t *testing.T) {
	box := newScriptBox(t, "runuser")
	if code, out := box.run(profileSSHDScript(nil), ""); code != 0 {
		t.Errorf("exit %d: %s", code, out)
	}
}
