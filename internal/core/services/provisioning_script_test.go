package services

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// scriptBox ist ein Wegwerf-Server für die Skripte des Benutzer-Syncs.
//
// home sieht nur, wer vorher die Rechte wechselt (runuser/su setzen HOME). Was
// ohne den Wechsel auf /home/max zugreift - direkt oder über getent -, landet in
// der Falle: einem ~/.ssh, das per Link auf das von root zeigt. Jeder solche
// Zugriff ändert rootKeys oder verfehlt home.
type scriptBox struct {
	t   *testing.T
	dir string
}

// boxTools sind die echten Programme, die die Skripte brauchen. Mehr liegt
// nicht im PATH - sonst liefe der Test mit dem runuser des Testrechners.
var boxTools = []string{"sh", "awk", "base64", "basename", "cat", "chmod", "cut",
	"grep", "head", "mkdir", "mktemp", "mv", "rm", "sed", "tail", "touch"}

// Der Kontostand des Servers: max mit UID 1000 in einer Profilgruppe.
const (
	boxUID    = "etc/uid-max"
	boxGroups = "etc/groups-max"
)

// newScriptBox legt den Server an; switcher ist das Programm zum
// Benutzerwechsel ("runuser" oder "su").
func newScriptBox(t *testing.T, switcher string) *scriptBox {
	t.Helper()
	box := &scriptBox{t: t, dir: t.TempDir()}
	box.write("etc/passwd", "max:x:1000:1000::/home/max:/bin/sh\n", 0o644)
	box.write("etc/shadow", "max:$y$hash:1::::::\n", 0o644)
	box.write("etc/sudoers.d/.keep", "", 0o644)
	box.write("etc/login.defs", "UID_MIN 1000\n", 0o644)
	box.write(boxUID, "1000\n", 0o644)
	box.write(boxGroups, "max lcm-prof-web users\n", 0o644)
	box.write("proc/.keep", "", 0o644)
	box.write("home/max/.keep", "", 0o644)
	box.write("root-ssh/authorized_keys", rootKeys, 0o600)
	box.write("falle/max/.keep", "", 0o644)
	if err := os.Symlink(box.path("root-ssh"), box.path("falle/max/.ssh")); err != nil {
		t.Fatal(err)
	}
	box.write("bin/.keep", "", 0o644)
	for _, tool := range boxTools {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("kein %s", tool)
		}
		if err := os.Symlink(real, box.path("bin/"+tool)); err != nil {
			t.Fatal(err)
		}
	}
	box.writeFakes(switcher)
	return box
}

func (b *scriptBox) writeFakes(switcher string) {
	note := "echo \"$(basename \"$0\") $*\" >> " + b.path("log") + "\n"
	for _, tool := range []string{"usermod", "useradd", "chfn", "chown", "loginctl"} {
		b.fake(tool, note)
	}
	b.fake("sleep", "")
	b.fake("userdel", note+"rm -f "+b.path(boxUID)+"\n")
	b.fake("gpasswd", note+"[ \"$1\" = -d ] || exit 0\nsed \"s/ $3 / /\" "+b.path(boxGroups)+" > "+
		b.path("tmp")+" && mv "+b.path("tmp")+" "+b.path(boxGroups)+"\n")
	b.fake("install", note+"for a; do :; done; mkdir -p \"$a\"\n")
	b.fake("chpasswd", note+"cat > "+b.path("pw")+"\n! grep -q abgelehnt "+b.path("pw")+"\n")
	b.fake("id", "case \"$1 $2\" in\n'-u max') cat "+b.path(boxUID)+" 2>/dev/null ;;\n'-u root') echo 0 ;;\n"+
		"'-u lcm-svc') echo 1001 ;;\n'-u '*) exit 1 ;;\n'-nG '*) cat "+b.path(boxGroups)+" ;;\nesac\n")
	b.fake("getent", "echo 'max:x:1000:1000::"+b.path("falle/max")+":/bin/sh'\n")
	b.fake("timeout", "echo \"timeout $1 $2 $3\" >> "+b.path("log")+"\nshift 3\nexec \"$@\"\n")
	// Der Wechsel protokolliert, was er auf stdin bekommt: nichts.
	enter := "cat >> " + b.path("switch-stdin") + "\nHOME=" + b.path("home/max") + "; export HOME\n"
	if switcher == "su" {
		b.fake("su", "[ \"$1 $2 $4\" = '-s /bin/sh -c' ] || exit 90\necho \"su $3\" >> "+b.path("log")+"\n"+
			enter+"exec sh -c \"$5\"\n")
		return
	}
	b.fake("runuser", "[ \"$1 $3\" = '-u --' ] || exit 90\necho \"runuser $2\" >> "+b.path("log")+"\nshift 3\n"+
		enter+"exec \"$@\"\n")
}

func (b *scriptBox) path(name string) string { return filepath.Join(b.dir, name) }

func (b *scriptBox) write(name, body string, mode os.FileMode) {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Dir(b.path(name)), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(b.path(name), []byte(body), mode); err != nil {
		b.t.Fatal(err)
	}
}

func (b *scriptBox) fake(name, body string) { b.write("bin/"+name, "#!/bin/sh\n"+body, 0o755) }

func (b *scriptBox) remove(name string) {
	b.t.Helper()
	if err := os.Remove(b.path(name)); err != nil {
		b.t.Fatal(err)
	}
}

func (b *scriptBox) read(name string) string {
	content, _ := os.ReadFile(b.path(name))
	return string(content)
}

// killFake ersetzt das eingebaute kill: Ein Skript im Test erreicht nie einen
// Prozess des Testrechners. Beendet heißt: Der Eintrag unter proc verschwindet -
// außer die Prozesse sind als unbeendbar angelegt.
func (b *scriptBox) killFake() string {
	return "kill() { echo \"kill $*\" >> " + b.path("log") + "; [ -e " + b.path("unkillable") + " ] && return 0\n" +
		"for p; do case \"$p\" in -*) ;; *) rm -rf " + b.path("proc") + "/\"$p\" ;; esac; done; }\n"
}

// process legt einen Prozess unter proc an.
func (b *scriptBox) process(pid, parent, uid int) {
	b.t.Helper()
	b.write(fmt.Sprintf("proc/%d/status", pid), fmt.Sprintf(
		"Name:\tprozess\nState:\tS (sleeping)\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%[3]d\t%[3]d\t%[3]d\t%[3]d\n",
		pid, parent, uid), 0o644)
}

// run führt script aus; Pfade unter /home zeigen dabei in die Falle.
func (b *scriptBox) run(script, stdin string, env ...string) (int, string) {
	b.t.Helper()
	script = strings.NewReplacer("/home/", b.path("falle")+"/", "/etc/shadow", b.path("etc/shadow"),
		"/etc/passwd", b.path("etc/passwd"),
		"/etc/sudoers.d", b.path("etc/sudoers.d"), "/etc/login.defs", b.path("etc/login.defs"),
		"/usr/etc/ssh", b.path("usr/etc/ssh"), "/etc/ssh", b.path("etc/ssh"), "/run/sshd", b.path("run/sshd"),
		"/proc/[0-9]", b.path("proc")+"/[0-9]", boundPath, b.path("fd9"),
		"/proc/self/mountinfo", b.path("mountinfo")).Replace(script)
	cmd := exec.Command(b.path("bin/sh"), helperFile(b.t, b.killFake()+script))
	cmd.Dir = b.dir
	cmd.Env = append([]string{"PATH=" + b.path("bin")}, env...)
	cmd.Stdin = strings.NewReader(stdin)
	out, _ := cmd.CombinedOutput()
	b.t.Logf("ausgabe: %s", out)
	return cmd.ProcessState.ExitCode(), string(out)
}

// assertRootUntouched: Kein Zugriff lief ohne Benutzerwechsel.
func (b *scriptBox) assertRootUntouched() {
	b.t.Helper()
	if got := b.read("root-ssh/authorized_keys"); got != rootKeys {
		b.t.Errorf("authorized_keys von root verändert: %q", got)
	}
}

const (
	rootKeys  = "ssh-ed25519 AAAAroot root@server\n" + managedBegin + "\nssh-ed25519 AAAAalt\n" + managedEnd + "\n"
	ownKey    = "ssh-ed25519 AAAAown max@laptop\n"
	tailKey   = "ssh-rsa AAAAtail max@pc"
	staleKeys = managedBegin + "\nssh-ed25519 AAAAstale\n" + managedEnd + "\n"
	userKeys  = "home/max/.ssh/authorized_keys"
)

var scriptUser = &domain.LinuxUser{Username: "max", FullName: "Max Muster", SSHKeys: []domain.LinuxUserSSHKey{
	{PublicKey: "ssh-ed25519 AAAAone max@lcm"}, {PublicKey: "ssh-ed25519 AAAAtwo max@lcm"},
}}

const wantBlock = managedBegin + "\nssh-ed25519 AAAAone max@lcm\nssh-ed25519 AAAAtwo max@lcm\n" + managedEnd + "\n"

// userScript sind Anlegen, Sperren und Entfernen eines Modus.
type userScript struct{ ensure, lock, remove string }

// helperCall ruft eine Funktion des Helpers auf, ohne dessen Dispatcher.
func helperCall(call string) string {
	return lcmHelperScript[:strings.Index(lcmHelperScript, "\ncmd=\"${1:-}\"")] + "\n" + call + "\n"
}

// userScripts sind die Skripte beider Modi für das Konto max.
func userScripts() map[string]userScript {
	full, _ := provisionScript(scriptUser, "", profileEffect{})
	return map[string]userScript{
		"voll": {full, lockUserScript("max", "lcm-svc"), removeUserScript("max", "lcm-svc")},
		"helper": {helperCall("user_ensure max /bin/sh " + helperB64(wantBlock) + " nosudo - -"),
			helperCall("SUDO_USER=lcm-svc; user_lock max"), helperCall("SUDO_USER=lcm-svc; user_remove max")},
	}
}

// forEachUserScript läuft je Modus und Werkzeug zum Benutzerwechsel.
func forEachUserScript(t *testing.T, check func(t *testing.T, box *scriptBox, switcher string, script userScript)) {
	for mode, script := range userScripts() {
		for _, switcher := range []string{"runuser", "su"} {
			t.Run(mode+"/"+switcher, func(t *testing.T) {
				check(t, newScriptBox(t, switcher), switcher, script)
			})
		}
	}
}

// TestSchluesselNurAlsBenutzer: Das Home gehört dem Benutzer; er kann ~/.ssh
// durch einen Link ersetzen. Alle Dateiarbeit läuft deshalb mit seinen Rechten,
// der LCM-Block wird ersetzt, eigene Schlüssel bleiben.
func TestSchluesselNurAlsBenutzer(t *testing.T) {
	forEachUserScript(t, func(t *testing.T, box *scriptBox, _ string, script userScript) {
		// Eigene Schlüssel stehen vor und hinter dem Block, der letzte ohne
		// Zeilenende - daran darf der neue Block nicht kleben.
		box.write(userKeys, ownKey+staleKeys+tailKey, 0o644)
		want := ownKey + tailKey + "\n" + wantBlock
		for range 2 {
			if code, _ := box.run(script.ensure, "nicht für den benutzer\n"); code != 0 {
				t.Fatalf("anlegen: exit %d", code)
			}
			if got := box.read(userKeys); got != want {
				t.Errorf("authorized_keys = %q, erwartet %q", got, want)
			}
		}
		assertMode(t, box.path("home/max/.ssh"), 0o700)
		assertMode(t, box.path(userKeys), 0o600)
		if got := box.read("switch-stdin"); got != "" {
			t.Errorf("benutzerwechsel bekam stdin: %q", got)
		}
		if log := box.read("log"); strings.Contains(log, "chown") || strings.Contains(log, "install ") {
			t.Errorf("root ändert besitz im home:\n%s", log)
		}
		box.assertRootUntouched()
	})
}

// TestSchluesselSperreAlsBenutzer: Die Sperre entzieht erst, was der Benutzer
// nicht beeinflussen kann, und entfernt dann den Block als Benutzer, unter
// Zeitlimit.
func TestSchluesselSperreAlsBenutzer(t *testing.T) {
	forEachUserScript(t, func(t *testing.T, box *scriptBox, switcher string, script userScript) {
		box.write(userKeys, ownKey+wantBlock, 0o600)
		for range 2 {
			if code, _ := box.run(script.lock, ""); code != 0 {
				t.Fatalf("sperren: exit %d", code)
			}
			if got := box.read(userKeys); got != ownKey {
				t.Errorf("nach der sperre = %q, erwartet %q", got, ownKey)
			}
		}
		log := box.read("log")
		_, lockLog, _ := strings.Cut(log, "usermod -L max")
		removed, expired := strings.Index(lockLog, switcher+" max"), strings.Index(lockLog, "usermod -e 1 max")
		if expired < 0 || removed < expired {
			t.Errorf("schlüssel nicht nach dem ablaufdatum als benutzer entfernt:\n%s", log)
		}
		if !strings.Contains(log, "timeout -k 5 60") {
			t.Errorf("benutzerwechsel ohne zeitlimit:\n%s", log)
		}
		box.assertRootUntouched()
	})
}

// TestSchluesselNeuesKonto: Ohne ~/.ssh entsteht es; die Sperre legt dagegen
// nichts an.
func TestSchluesselNeuesKonto(t *testing.T) {
	forEachUserScript(t, func(t *testing.T, box *scriptBox, _ string, script userScript) {
		if code, _ := box.run(script.lock, ""); code != 0 {
			t.Fatalf("sperren: exit %d", code)
		}
		if _, err := os.Stat(box.path("home/max/.ssh")); !os.IsNotExist(err) {
			t.Errorf("sperre legt ~/.ssh an: %v", err)
		}
		if code, _ := box.run(script.ensure, ""); code != 0 {
			t.Fatalf("anlegen: exit %d", code)
		}
		if got := box.read(userKeys); got != wantBlock {
			t.Errorf("authorized_keys = %q", got)
		}
		assertMode(t, box.path("home/max/.ssh"), 0o700)
		box.assertRootUntouched()
	})
}

// TestSchluesselFehlerHaeltRechteUndSperre: Der Benutzer bestimmt über sein
// ~/.ssh. Lässt es sich nicht schreiben, scheitert der Abgleich sichtbar - die
// Rechte und die Sperre gelten trotzdem.
func TestSchluesselFehlerHaeltRechteUndSperre(t *testing.T) {
	const grant = "etc/sudoers.d/lcm-max"
	// Beides kann keine Schlüssel tragen; die Sperre warnt, wo die alte Datei
	// noch da sein könnte.
	for _, broken := range []struct {
		path, lockWarning string
	}{{"home/max/.ssh", ""}, {userKeys + "/x", "LCM-WARNUNG: "}} {
		forEachUserScript(t, func(t *testing.T, box *scriptBox, _ string, script userScript) {
			box.write(broken.path, "x", 0o600)
			box.write(boxGroups, "max lcm-prof-web users\n", 0o644)
			box.write(grant, "max ALL=(ALL) NOPASSWD:ALL\n", 0o600)
			code, out := box.run(script.ensure, "")
			if code == 0 || !strings.Contains(out, "LCM: authorized_keys nicht aktualisiert") {
				t.Errorf("anlegen: exit %d, ausgabe %q", code, out)
			}
			if box.read(grant) != "" {
				t.Error("sudo-recht nicht entzogen")
			}
			box.write(grant, "max ALL=(ALL) NOPASSWD:ALL\n", 0o600)
			if code, out := box.run(script.lock, ""); code != 0 || !strings.Contains(out, broken.lockWarning) {
				t.Errorf("sperren: exit %d, ausgabe %q", code, out)
			}
			for _, want := range []string{"usermod -L max", "usermod -e 1 max", "gpasswd -d max lcm-prof-web"} {
				if !strings.Contains(box.read("log"), want) {
					t.Errorf("sperre ohne %q:\n%s", want, box.read("log"))
				}
			}
			if box.read(grant) != "" {
				t.Error("sperre lässt sudo-recht stehen")
			}
			box.assertRootUntouched()
		})
	}
}

// TestSelfRemoveEntferntSchluesselAlsBenutzer: Auch der Management-Benutzer
// bestimmt über sein ~/.ssh - im eingeschränkten Modus ist er kein root.
func TestSelfRemoveEntferntSchluesselAlsBenutzer(t *testing.T) {
	box := newScriptBox(t, "runuser")
	box.fake("userdel", ": > "+box.path("geloescht")+"\n")
	box.fake("id", "[ ! -e "+box.path("geloescht")+" ]\n")
	box.write(userKeys, ownKey, 0o600)
	if code, _ := box.run(helperCall("self_remove"), "", "SUDO_USER=max"); code != 0 {
		t.Fatalf("self-remove: exit %d", code)
	}
	if _, err := os.Stat(box.path(userKeys)); !os.IsNotExist(err) {
		t.Errorf("schlüssel nicht entfernt: %v", err)
	}
	box.assertRootUntouched()
}

// TestHelperBenutzerSyncProfilTrotzFehler: Scheitert user-ensure am ~/.ssh,
// setzt LCM die Profilgruppe trotzdem - sonst hielte ein Benutzer damit eine
// Rücknahme seiner Rechte auf.
func TestHelperBenutzerSyncProfilTrotzFehler(t *testing.T) {
	for failing, password := range map[string]string{"user-ensure": "", "user-ensure-stdin": "geheim", "profile-member": ""} {
		box := newScriptBox(t, "runuser")
		box.fake("lcm-helper", "echo \"$1\" >> "+box.path("log")+"\n[ \"$1\" = version ] && echo '"+lcmHelperVersion+
			"'\n[ \"$1\" != "+failing+" ]\n")
		cmd, stdin := helperUserSyncCmd(scriptUser, password, profileEffect{})
		if code, _ := box.run(cmd, stdin); code == 0 {
			t.Errorf("%s: fehler verschluckt", failing)
		}
		if !strings.Contains(box.read("log"), "profile-member") {
			t.Errorf("%s: profilgruppe nicht gesetzt:\n%s", failing, box.read("log"))
		}
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s: rechte %o, erwartet %o", path, got, want)
	}
}

// TestAbgleichSkriptSetztPasswort führt das Skript für zentrale Benutzer aus:
// Das Passwort erreicht chpasswd unverändert und steht in keinem Aufruf. Lehnt
// der Server es ab, scheitert der Lauf; die alten Rechte sind trotzdem
// entzogen, und ein gesperrtes Passwort bleibt gesperrt.
func TestAbgleichSkriptSetztPasswort(t *testing.T) {
	for password, wantCode := range map[string]int{` a'b"c$d\e:f `: 0, "abgelehnt": 1} {
		for _, effect := range []profileEffect{{}, {FullRoot: true}, {NoShell: true, GroupSlug: "sftp"}} {
			box := newScriptBox(t, "runuser")
			script, stdin := provisionScript(scriptUser, password, effect)
			code, _ := box.run(script, stdin)
			log, pw := box.read("log"), box.read("pw")
			if code != wantCode || pw != "max:"+password+"\n" {
				t.Errorf("%q %+v: exit %d, chpasswd bekam %q", password, effect, code, pw)
			}
			if strings.Contains(log+script, password) || box.read("switch-stdin") != "" {
				t.Errorf("%q %+v: passwort im aufruf:\n%s", password, effect, log)
			}
			if unlocked := strings.Contains(log, "usermod -U max"); unlocked != (wantCode == 0) {
				t.Errorf("%q %+v: entsperrt=%v", password, effect, unlocked)
			}
			if effect.GroupSlug != "" && !strings.Contains(log, "usermod -aG lcm-prof-sftp max") {
				t.Errorf("%q %+v: profil nicht gesetzt:\n%s", password, effect, log)
			}
		}
	}
}

// TestAbgleichStdinJeModus: privRun schlösse stdin, das Passwort käme nie an.
func TestAbgleichStdinJeModus(t *testing.T) {
	for _, server := range []*domain.Server{{ServiceUser: "root"}, {ServiceUser: "lcm-svc"}, {ServiceUser: "lcm-svc", RestrictedSudo: true}} {
		if cmd := rootStdinCmd(server, "cat", "pw\n"); strings.Contains(cmd, "/dev/null") {
			t.Errorf("stdin geschlossen: %s", cmd)
		}
	}
}
