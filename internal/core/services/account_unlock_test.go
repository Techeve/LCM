package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeUsermod ahmt usermod -U (nimmt genau ein "!" weg) und -p nach.
const fakeUsermod = `usermod() {
  case "$1" in
    -U) sed 's/^svc:!/svc:/' "$SHADOW" > "$SHADOW.neu" ;;
    -p) sed "s/^svc:[^:]*/svc:$2/" "$SHADOW" > "$SHADOW.neu" ;;
    *) return 0 ;;
  esac
  cat "$SHADOW.neu" > "$SHADOW"
}
`

// Ein Passwort übersteht das Entsperren, egal womit das Konto gesperrt wurde:
// usermod -L setzt ein "!" davor, passwd -l unter RHEL zwei.
func TestEntsperrenBehaeltDasPasswort(t *testing.T) {
	for before, want := range map[string]string{
		"$6$salz$hash":   "$6$salz$hash",
		"!$6$salz$hash":  "$6$salz$hash",
		"!!$6$salz$hash": "$6$salz$hash",
		"!!":             "*",
		"!":              "*",
	} {
		if got := passwordAfter(t, before, accountUnlockFragment("svc")); got != want {
			t.Errorf("Abgleich: %q wird %q, erwartet %q", before, got, want)
		}
		if !strings.Contains(before, "$") {
			continue
		}
		enable := strings.ReplaceAll(accountFunctionsScript, "/etc/passwd", `"$SHADOW"`) + "\nlcm_enable_account svc"
		if got := passwordAfter(t, before, enable); got != want {
			t.Errorf("Freigeben: %q wird %q, erwartet %q", before, got, want)
		}
	}
}

func passwordAfter(t *testing.T, before, script string) string {
	t.Helper()
	shadow := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(shadow, []byte("svc:"+before+":1::::::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", fakeUsermod+strings.ReplaceAll(script, "/etc/shadow", `"$SHADOW"`))
	cmd.Env = append(os.Environ(), "SHADOW="+shadow)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	line, err := os.ReadFile(shadow)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(line), ":")[1]
}
