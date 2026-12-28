package trivy

import (
	"os"
	"testing"

	"LCM/internal/infrastructure/sandbox"
)

// TestMain behandelt den Selbstaufruf der Sandbox wie main: Ohne Bubblewrap
// startet der Lauf das eigene Programm neu, im Test also das Testprogramm. Ohne
// diesen Zweig führte jeder Aufruf alle Tests noch einmal aus, ohne Ende.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandbox.ExecArg {
		os.Exit(sandbox.RunExec(os.Args[2:]))
	}
	os.Exit(m.Run())
}
