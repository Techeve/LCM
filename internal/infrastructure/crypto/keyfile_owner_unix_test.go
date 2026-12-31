//go:build unix

package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Dreht root den Schlüssel, gehört die Datei danach weiter dem Dienst; eine
// neue Datei bekommt den Eigentümer des Verzeichnisses.
func TestWriteKeyFileBehaeltDenEigentuemerAlsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("braucht root")
	}
	const service = 12345
	dir := t.TempDir()
	if err := os.Chown(dir, service, service); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lcm.key")
	for round, key := range [][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)} {
		if err := WriteKeyFile(path, key); err != nil {
			t.Fatalf("Runde %d: %v", round, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != service || st.Gid != service || info.Mode().Perm() != 0o600 {
			t.Fatalf("Runde %d: Eigentümer %d:%d, Rechte %v", round, st.Uid, st.Gid, info.Mode().Perm())
		}
	}
}

// Der neue Schlüssel eines Wechsels gehört wie lcm.key, auch wenn das
// Verzeichnis einem anderen gehört.
func TestWritePendingKeyTakesOwnerOfKeyFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("braucht root")
	}
	const service = 12345
	dir := t.TempDir()
	keyPath := filepath.Join(dir, KeyFileName)
	if err := os.WriteFile(keyPath, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(keyPath, service, service); err != nil {
		t.Fatal(err)
	}

	if err := WritePendingKey(dir, bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(filepath.Join(dir, PendingKeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != service || st.Gid != service || info.Mode().Perm() != 0o600 {
		t.Errorf("Eigentümer %d:%d, Rechte %v", st.Uid, st.Gid, info.Mode().Perm())
	}
}
