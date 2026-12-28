package router_test

import (
	"strings"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
)

// Eine Nachricht an die Konsole ist begrenzt: Größeres Einfügen beendet die
// Verbindung, statt den Speicher zu füllen.
func TestKonsoleBegrenztDieNachricht(t *testing.T) {
	s := startConsoleStage(t)
	console := s.open(t, bySession(s.addOperator(t, "bediener")))

	// Ein großer Einfügeblock geht noch durch.
	if err := console.ws.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("a", 512<<10))); err != nil {
		t.Fatal(err)
	}
	console.wantOpen(t)

	_ = console.ws.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("a", 2<<20)))
	select {
	case <-console.shell.end:
	case <-time.After(3 * time.Second):
		t.Fatal("die Konsole nimmt eine Nachricht über 1 MiB an")
	}
}
