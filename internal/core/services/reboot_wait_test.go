package services

import (
	"errors"
	"strings"
	"testing"
	"time"

	"LCM/internal/infrastructure/sshx"
)

// Die Warteschleife nach einem Neustart, direkt geprüft - ohne Job, Datenbank
// und ohne einen Server tatsächlich neu zu starten.

// TestPollRebootReturnWartetBisDerServerAntwortet: Solange der Server stumm
// bleibt, wird weiter angeklopft; meldet er sich, endet die Schleife mit der
// Wartedauer statt mit einem Fehler.
func TestPollRebootReturnWartetBisDerServerAntwortet(t *testing.T) {
	attempts := 0
	dial := func() error {
		attempts++
		if attempts < 4 {
			return errors.New("connection refused")
		}
		return nil
	}

	waited, err := pollRebootReturn(dial, time.Millisecond, time.Millisecond, 2*time.Second)
	if err != nil {
		t.Fatalf("der server hat geantwortet, das darf kein fehler sein: %v", err)
	}
	if attempts != 4 {
		t.Errorf("erwartet 4 versuche bis zur antwort, bekam %d", attempts)
	}
	if waited < 0 {
		t.Errorf("die wartedauer sollte messbar sein, bekam %v", waited)
	}
}

// TestPollRebootReturnMeldetZeitueberschreitung: Kommt der Server nicht
// zurück, endet die Schleife mit einem Fehler, der das Zeitfenster UND den
// letzten Verbindungsfehler nennt - ein bloßes „fehlgeschlagen" ließe offen,
// ob überhaupt jemand nachgesehen hat.
func TestPollRebootReturnMeldetZeitueberschreitung(t *testing.T) {
	dial := func() error { return errors.New("no route to host") }

	_, err := pollRebootReturn(dial, time.Millisecond, time.Millisecond, 30*time.Millisecond)
	if err == nil {
		t.Fatal("ein server, der nicht zurückkommt, muss einen fehler ergeben")
	}
	if !strings.Contains(err.Error(), "nicht wieder erreichbar") {
		t.Errorf("die meldung nennt den vorfall nicht: %v", err)
	}
	if !strings.Contains(err.Error(), "no route to host") {
		t.Errorf("der letzte verbindungsfehler fehlt: %v", err)
	}
}

// TestPollRebootReturnHaeltDieAnlaufsperreEin: Die Anlaufsperre ist der
// Grund, warum die Schleife überhaupt verlässlich ist - ohne sie träfe der
// erste Versuch den noch laufenden Server und meldete einen Neustart als
// abgeschlossen, der noch gar nicht begonnen hat.
func TestPollRebootReturnHaeltDieAnlaufsperreEin(t *testing.T) {
	var firstAttempt time.Time
	dial := func() error {
		if firstAttempt.IsZero() {
			firstAttempt = time.Now()
		}
		return nil
	}

	settle := 40 * time.Millisecond
	start := time.Now()
	if _, err := pollRebootReturn(dial, settle, time.Millisecond, time.Second); err != nil {
		t.Fatalf("unerwarteter fehler: %v", err)
	}
	if waited := firstAttempt.Sub(start); waited < settle {
		t.Errorf("der erste versuch kam nach %v - die anlaufsperre von %v wurde nicht eingehalten", waited, settle)
	}
}

// TestPollRebootReturnVersuchtMindestensEinmal: Auch bei einem Zeitfenster
// von null wird angeklopft, bevor aufgegeben wird. Sonst hinge das Ergebnis
// an der Reihenfolge zweier Zeitvergleiche statt am Server.
func TestPollRebootReturnVersuchtMindestensEinmal(t *testing.T) {
	attempts := 0
	dial := func() error {
		attempts++
		return nil
	}
	if _, err := pollRebootReturn(dial, 0, time.Millisecond, 0); err != nil {
		t.Fatalf("unerwarteter fehler: %v", err)
	}
	if attempts == 0 {
		t.Error("es wurde kein einziger verbindungsversuch unternommen")
	}
}

// bootConn beantwortet das Lesen der Start-Kennung mit fester Ausgabe.
type bootConn struct {
	sshx.Conn
	out string
	err error
}

func (c bootConn) Run(string) (string, int, error) { return c.out, 0, c.err }
func (c bootConn) Close() error                    { return nil }

// TestRebootCheckComparesBootMarker: Nur eine geänderte Kennung belegt den
// Neustart. Im Container bleibt die boot_id die des Wirts, dort zählt die
// Startzeit von PID 1, auch wenn dessen Name Leerzeichen und Klammern trägt.
func TestRebootCheckComparesBootMarker(t *testing.T) {
	const bootA = "0f9d3c1a-5b1e-4f43-9c2e-2a7f1d9e8b10"
	const bootB = "7c1e0b52-93aa-4d0f-8b3e-5d6f2a1c4e99"
	marker := func(bootID, name, start string) string {
		return bootID + "\n1 (" + name + ") S 0 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 " + start + " 168000000 3000\n"
	}
	before := parseBootMarker("sh: warning\n" + marker(bootA, "init (x) y", "42"))
	cases := map[string]struct {
		now    string
		runErr error
		back   bool
		proven bool
	}{
		"unverändert":                   {now: marker(bootA, "init (x) y", "42")},
		"neue boot_id":                  {now: marker(bootB, "systemd", "42"), back: true, proven: true},
		"container: nur neue startzeit": {now: marker(bootA, "systemd", "9001"), back: true, proven: true},
		"nicht mehr lesbar":             {now: bootA + "\n", back: true},
		"verbindung reißt ab":           {runErr: errors.New("eof")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			check := &rebootCheck{before: before, connect: func() (sshx.Conn, error) {
				return bootConn{out: tc.now, err: tc.runErr}, nil
			}}
			if err := check.attempt(); (err == nil) != tc.back {
				t.Errorf("zurück = %v, fehler %v", tc.back, err)
			}
			if check.proven != tc.proven {
				t.Errorf("belegt = %v, erwartet %v", check.proven, tc.proven)
			}
		})
	}
}

// Ein Server, der nie neu startet, soll nicht im schnellen Takt angemeldet
// werden.
func TestPollRebootReturnSlowsDownWhenUnchanged(t *testing.T) {
	tries := 0
	_, err := pollRebootReturn(func() error { tries++; return errNotRebooted }, 0, 20*time.Millisecond, 200*time.Millisecond)
	if !errors.Is(err, errNotRebooted) {
		t.Fatalf("fehler %v", err)
	}
	if tries > 200/(20*rebootUnchangedPauses)+1 {
		t.Errorf("%d versuche", tries)
	}
}
