package sshx

import (
	"strconv"
	"strings"
	"sync"
	"testing"
)

// TestSyncBufferConcurrentWrites bildet den Bug ab, der die SSH-Outputs
// sporadisch leerte: x/crypto/ssh kopiert Stdout und Stderr in zwei
// parallelen Goroutinen. Mit einem ungeschützten bytes.Buffer gingen
// Schreibvorgänge durch den Data Race verloren; der syncBuffer verhindert
// das. Mit `go test -race` schlägt eine ungeschützte Variante hier fehl.
func TestSyncBufferConcurrentWrites(t *testing.T) {
	var b syncBuffer
	const goroutines = 8
	const writes = 200
	const chunk = "0123456789"

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < writes; i++ {
				if _, err := b.Write([]byte(chunk)); err != nil {
					t.Errorf("write: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	got := b.String()
	want := goroutines * writes * len(chunk)
	if len(got) != want {
		t.Fatalf("verlorene daten durch race: %d bytes, erwartet %d", len(got), want)
	}
	// Die Ziffern müssen unversehrt bleiben (keine korrupten Schreibvorgänge).
	if strings.Count(got, "0123456789") != goroutines*writes {
		t.Error("puffer-inhalt korrumpiert")
	}
}

// TestPartialOutputFollowsRunningCommand: Die bisherige Ausgabe gibt es nur,
// solange ein Kommando läuft.
func TestPartialOutputFollowsRunningCommand(t *testing.T) {
	c := &clientConn{}
	if got := c.PartialOutput(); got != "" {
		t.Fatalf("ohne Kommando: %q", got)
	}
	var buf syncBuffer
	c.setRunning(&buf)
	_, _ = buf.Write([]byte("erste Zeile\n"))
	if got := c.PartialOutput(); got != "erste Zeile\n" {
		t.Fatalf("während des Kommandos: %q", got)
	}
	c.setRunning(nil)
	if got := c.PartialOutput(); got != "" {
		t.Fatalf("nach dem Kommando: %q", got)
	}
}

// Die Ausgabe eines Kommandos bestimmt der verwaltete Server: Behalten werden
// Anfang und Ende, der Rest wird gezählt, und weit darüber wird abgebrochen.
func TestSyncBufferBegrenztDieAusgabe(t *testing.T) {
	overflows := 0
	b := syncBuffer{onOverflow: func() { overflows++ }}
	line := strings.Repeat("x", 1023) + "\n"
	block := []byte(strings.Repeat(line, 1024)) // 1 MiB
	_, _ = b.Write([]byte("erste Zeile\n"))
	for range 40 {
		_, _ = b.Write(block)
	}
	_, _ = b.Write([]byte("letzte Zeile\n"))

	got := b.String()
	if len(got) > maxOutputBytes+200 {
		t.Fatalf("ausgabe nicht begrenzt: %d bytes", len(got))
	}
	if !strings.HasPrefix(got, "erste Zeile\n") || !strings.HasSuffix(got, "letzte Zeile\n") {
		t.Errorf("anfang oder ende fehlen: %.40q … %q", got, got[len(got)-40:])
	}
	if !strings.Contains(got, "Bytes der Ausgabe ausgelassen]\n") {
		t.Error("die kürzung ist nicht gekennzeichnet")
	}
	for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if len(l) != 1023 && !strings.HasPrefix(l, "[LCM:") && !strings.HasSuffix(l, " Zeile") {
			t.Fatalf("halbe zeile im ergebnis: %d bytes", len(l))
		}
	}
	if overflows != 0 {
		t.Fatalf("abbruch schon nach 40 MiB")
	}
	for range maxTotalOutputBytes >> 20 {
		_, _ = b.Write(block)
	}
	if overflows != 1 {
		t.Errorf("abbruch erwartet genau einmal, bekam %d", overflows)
	}
}

// Unter der Grenze bleibt die Ausgabe Byte für Byte erhalten.
func TestSyncBufferLaesstGrosseListenGanz(t *testing.T) {
	var b syncBuffer
	var want strings.Builder
	for i := range 100_000 {
		line := strconv.Itoa(i) + " paket-" + strings.Repeat("y", 100) + "\n"
		want.WriteString(line)
		_, _ = b.Write([]byte(line))
	}
	if b.String() != want.String() {
		t.Error("große paketliste verändert")
	}
}

// Erwartet ist die Ausgabe von ssh-keygen -l zu diesem Schlüssel.
func TestPublicKeyFingerprint(t *testing.T) {
	line := "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG2kgnhNx7qmt6fS7W8ZbhOmjHZ0nHHfbCNmXzCdRsbl/bo+cH1N/D8cSoFGH8iO1b4Fa0LJVCjeQb7As9pn4gk= root@lcm\n"
	got, err := PublicKeyFingerprint([]byte(line))
	if want := "SHA256:pM57lg2RRPzPXjdkOjNm76p2Jgb67GXBFqHu98iHIbY"; err != nil || got != want {
		t.Errorf("fingerabdruck %q, fehler %v, erwartet %q", got, err, want)
	}
	if _, err := PublicKeyFingerprint([]byte("kein schlüssel")); err == nil {
		t.Error("unlesbare Zeile angenommen")
	}
}
