package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// Verzeichnisdienste vergeben UIDs weit über 65535. Ausgeblendet wird oberhalb
// der Systemkonten nur nobody (65534) und die ungültige UID 65535.
func TestKontenlisteZeigtHoheUIDs(t *testing.T) {
	bin := t.TempDir()
	passwd := `anna:x:1000:1000::/nonexistent/anna:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/bin/bash
ungueltig:x:65535:65535::/nonexistent:/bin/bash
berta:x:65536:65536::/nonexistent/berta:/bin/bash
carla:x:200001:200001::/nonexistent/carla:/bin/bash`
	for name, body := range map[string]string{
		"getent":   "cat <<'EOF'\n" + passwd + "\nEOF",
		"last":     "exit 0",
		"lastlog2": "exit 0",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", usersScanScript())
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, user := range parseServerUsers(string(out)) {
		names = append(names, user.Username)
	}
	if want := []string{"anna", "berta", "carla"}; !slices.Equal(names, want) {
		t.Errorf("konten = %v, erwartet %v", names, want)
	}
}
