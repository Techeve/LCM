package advisories

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestCompareRPMVectors prüft den Vergleich gegen rpm selbst: Die
// Erwartungen in testdata/rpm-vercmp.txt hat rpm.vercmp geliefert (Herkunft
// im Kopf der Datei), auch für ~, ^, Epoche und Release.
func TestCompareRPMVectors(t *testing.T) {
	f, err := os.Open("testdata/rpm-vercmp.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		want, err := strconv.Atoi(fields[len(fields)-1])
		if len(fields) != 3 || err != nil {
			t.Fatalf("Zeile in fremder Form: %q", line)
		}
		n++
		if got := CompareVersions("rpm", fields[0], fields[1]); got != want {
			t.Errorf("%s gegen %s: %d, rpm sagt %d", fields[0], fields[1], got, want)
		}
		if got := CompareVersions("rpm", fields[1], fields[0]); got != -want {
			t.Errorf("%s gegen %s (umgekehrt): %d, rpm sagt %d", fields[1], fields[0], got, -want)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 2000 {
		t.Fatalf("nur %d Vektoren gelesen", n)
	}
}
