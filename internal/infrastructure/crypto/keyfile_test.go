package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Die Schlüsseldatei wird ersetzt statt überschrieben: Wer die alte noch offen
// hat (oder ein Absturz mittendrin), sieht nie eine halbe Datei.
func TestWriteKeyFileReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	path, old := filepath.Join(dir, KeyFileName), filepath.Join(dir, "old")
	if err := os.WriteFile(path, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, old); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, KeySize)

	if err := WriteKeyFile(path, key); err != nil {
		t.Fatal(err)
	}

	if content, _ := os.ReadFile(old); string(content) != "previous" {
		t.Errorf("die alte datei wurde überschrieben: %q", content)
	}
	content, _ := os.ReadFile(path)
	if !bytes.Equal(content, KeyFileContent(key)) {
		t.Errorf("inhalt: %q", content)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("rechte: %v %v", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("zwischendatei übrig: %v", entries)
	}
}
