package services

import (
	"os/exec"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

const testPassword = "supergeheimes-passwort-123"

func testUserEnsure(t *testing.T, password string) (cmd, stdin string) {
	t.Helper()
	u := &domain.LinuxUser{Username: "anna", Shell: "/bin/bash", FullName: "Anna"}
	return helperUserEnsureCmd(u, password, profileEffect{})
}

// TestHelperUserEnsureCmdOhnePasswortImArgument: Das Passwort steht weder
// im Klartext noch base64-kodiert in der Kommandozeile, sondern nur im stdin.
func TestHelperUserEnsureCmdOhnePasswortImArgument(t *testing.T) {
	cmd, stdin := testUserEnsure(t, testPassword)
	for _, leak := range []string{testPassword, helperB64(testPassword)} {
		if strings.Contains(cmd, leak) {
			t.Errorf("passwort in der kommandozeile: %s", cmd)
		}
	}
	if !strings.Contains(cmd, "lcm-helper user-ensure-stdin 'anna' '/bin/bash'") {
		t.Errorf("kein user-ensure-stdin: %s", cmd)
	}
	if stdin != helperB64(testPassword)+"\n" {
		t.Errorf("stdin = %q", stdin)
	}
	// Ein veralteter Helper kennt user-ensure-stdin nicht - der Vorlauf nennt
	// den Grund und bricht vor jeder Änderung ab.
	if !strings.Contains(cmd, "veraltet") {
		t.Errorf("kein prüfschritt für den helper-stand: %s", cmd)
	}
}

// TestHelperUserEnsureCmdOhnePasswort: Ohne Passwort bleibt das Kommando, wie
// es war - auch ein älterer Helper versteht es, und es gibt keinen stdin.
func TestHelperUserEnsureCmdOhnePasswort(t *testing.T) {
	cmd, stdin := testUserEnsure(t, "")
	if stdin != "" || strings.Contains(cmd, "user-ensure-stdin") || !strings.HasSuffix(cmd, " '-'") {
		t.Errorf("cmd=%q stdin=%q", cmd, stdin)
	}
}

// TestPrivRunStdinBehaeltStdin: Der Ausgabe-Wrapper schließt stdin
// (</dev/null) - ein Kommando mit Passwort läuft deshalb ohne ihn.
func TestPrivRunStdinBehaeltStdin(t *testing.T) {
	server := &domain.Server{ServiceUser: "lcm-svc", RestrictedSudo: true}
	if got := privRunStdin(server, "lcm-helper x", "pw\n"); strings.Contains(got, "/dev/null") {
		t.Errorf("stdin wird geschlossen: %s", got)
	}
	if got := privRunStdin(server, "lcm-helper x", ""); got != privRun(server, "lcm-helper x") {
		t.Errorf("ohne stdin gilt der übliche wrapper: %s", got)
	}
}

// TestRedactHelperUserPassword: Zweite Verteidigungslinie. Ein Passwort im
// sechsten Argument von user-ensure wird geschwärzt - auch in der Verpackung
// von sudo -, die übrigen Argumente bleiben lesbar.
func TestRedactHelperUserPassword(t *testing.T) {
	b64 := helperB64(testPassword)
	plain := "lcm-helper user-ensure 'anna' '/bin/bash' 'S0VZUw==' 'nosudo' 'QW5uYQ==' '" + b64 + "'"
	for name, cmd := range map[string]string{
		"direkt":    plain,
		"verpackt":  wrapSudo("lcm-svc", true, plain),
		"vollmodus": "sh -c '" + strings.ReplaceAll(plain, "'", `'\''`) + "'",
	} {
		t.Run(name, func(t *testing.T) {
			got := redactSecrets(cmd)
			if strings.Contains(got, b64) {
				t.Errorf("passwort nicht geschwärzt: %s", got)
			}
			for _, kept := range []string{"«redacted»", "S0VZUw==", "QW5uYQ=="} {
				if !strings.Contains(got, kept) {
					t.Errorf("%s verloren: %s", kept, got)
				}
			}
			if redactSecrets(got) != got {
				t.Errorf("nicht idempotent: %s", got)
			}
		})
	}
}

// TestRedactHelperUserOhnePasswort: Das "-" (kein Passwort) und das neue
// Kommando mit stdin bleiben unverändert.
func TestRedactHelperUserOhnePasswort(t *testing.T) {
	for _, cmd := range []string{
		"lcm-helper user-ensure 'anna' '/bin/bash' 'S0VZUw==' 'nosudo' '-' '-'",
		"lcm-helper user-ensure-stdin 'anna' '/bin/bash' 'S0VZUw==' 'nosudo' 'QW5uYQ=='",
	} {
		if got := redactSecrets(cmd); got != cmd {
			t.Errorf("verändert: %s", got)
		}
	}
}

// helperDispatch führt den Dispatcher des echten Helpers aus, mit user_ensure
// als Attrappe, die ihre Argumente ausgibt.
func helperDispatch(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("kein sh")
	}
	tail := lcmHelperScript[strings.Index(lcmHelperScript, "\ncmd=\"${1:-}\""):]
	script := helperDefinitionen(t) + "\nuser_ensure() { printf '%s|' \"$@\"; }\n" + tail
	cmd := exec.Command(sh, append([]string{helperFile(t, script)}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestHelperLiestPasswortVonStdin: user-ensure-stdin reicht die erste Zeile
// von stdin als Passwort an user_ensure; ohne Zeile bricht er ab.
func TestHelperLiestPasswortVonStdin(t *testing.T) {
	args := []string{"user-ensure-stdin", "anna", "/bin/bash", "S0VZUw==", "nosudo", "-"}
	out, err := helperDispatch(t, "c2VjcmV0\n", args...)
	if err != nil || out != "anna|/bin/bash|S0VZUw==|nosudo|-|c2VjcmV0|" {
		t.Errorf("err=%v out=%q", err, out)
	}
	for _, stdin := range []string{"", "\n"} {
		if out, err := helperDispatch(t, stdin, args...); err == nil || !strings.Contains(out, "passwort") {
			t.Errorf("stdin %q angenommen: err=%v out=%q", stdin, err, out)
		}
	}
	if _, err := helperDispatch(t, "c2VjcmV0\n", append(args, "c2VjcmV0")...); err == nil {
		t.Error("passwort als argument angenommen")
	}
}
