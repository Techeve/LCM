package trivy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ein Bericht über der Grenze ist ein Fehler, statt den Speicher zu füllen.
func TestAusgabeDesLokalenLaufsIstBegrenzt(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "trivy")
	script := "#!/bin/sh\nyes | head -c \"$1\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	l := newLocal(fake, "")
	l.maxOutput = 1000

	out, err := l.run(context.Background(), false, nil, "1000")
	if err != nil || len(out) != 1000 {
		t.Errorf("an der Grenze: %d Byte, %v", len(out), err)
	}
	if _, err := l.run(context.Background(), false, nil, "200000"); err == nil || !strings.Contains(err.Error(), "größer") {
		t.Errorf("über der Grenze: %v", err)
	}
}
