package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Kommt die Socket-Unit beim Wechsel nicht hoch, lauscht sie danach nur noch auf
// dem bisherigen Port, und auch sshd nennt den neuen nicht mehr.
func TestSocketUnitFaelltAufDenAltenPortZurueck(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sed -i wie auf den Zielsystemen")
	}
	dir := t.TempDir()
	unit, sshd := filepath.Join(dir, "unit"), filepath.Join(dir, "sshd")
	files := map[string]string{
		unit:                            "[Socket]\nListenStream=\nListenStream=22\nListenStream=2222\n",
		sshd:                            "# LCM\nPort 22\nPort 2222\nPermitRootLogin no\n",
		filepath.Join(dir, "systemctl"): "#!/bin/sh\necho \"$@\" >> " + dir + "/aufrufe\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command("sh", "-c", "u=ssh.socket; f="+unit+"; "+strings.ReplaceAll(sshSocketFirstPortScript, sshOptionsDropinPath, sshd))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}

	want := map[string]string{
		unit:                          "[Socket]\nListenStream=\nListenStream=22\n",
		sshd:                          "# LCM\nPort 22\nPermitRootLogin no\n",
		filepath.Join(dir, "aufrufe"): "daemon-reload\nreset-failed ssh.socket\nrestart ssh.socket\n",
	}
	for path, content := range want {
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Errorf("%s = %q (%v)", filepath.Base(path), got, err)
		}
	}
	if !strings.Contains(lcmHelperScript, sshSocketFirstPortScript) {
		t.Error("der Helper kennt den Rückweg nicht")
	}
}
