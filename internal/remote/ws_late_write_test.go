package remote

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gorilla/websocket"

	"LCM/internal/netfilter"
	"LCM/internal/remote/wire"
)

// Der Broker sendet in einer eigenen Goroutine, die das Ende einer Verbindung
// überleben kann. fasthttp vergibt sein Verbindungsobjekt dann schon neu: Ein
// später Schreibversuch brachte den Dienst zum Absturz oder landete auf der
// Verbindung eines anderen Agents.

// dialHub verbindet einen Client über den echten WebSocket-Handler und liefert
// dazu die Verbindung, die der Hub hält.
func dialHub(t *testing.T, hub *Hub) (*websocket.Conn, net.Conn) {
	t.Helper()
	app := fiber.New()
	app.Get(wire.WSPath, WSHandler(hub, netfilter.NewProxyTrustHolder(netfilter.ProxyTrust{})))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = app.ShutdownWithTimeout(time.Second) })

	client, _, err := websocket.DefaultDialer.Dial("ws://"+ln.Addr().String()+wire.WSPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	waitFor(t, func() bool { return openSockets(hub) == 1 })
	hub.mu.Lock()
	defer hub.mu.Unlock()
	for conn := range hub.sockets {
		return client, conn
	}
	t.Fatal("keine Verbindung im Hub")
	return nil, nil
}

func openSockets(hub *Hub) int {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.sockets)
}

func TestSchreibenNachVerbindungsendeWirdAbgewiesen(t *testing.T) {
	hub, _, _ := newTestHubWith(t, setPreAuth(30*time.Second, preAuthMaxPacket, preAuthMaxConns))
	client, conn := dialHub(t, hub)
	_ = client.Close()
	waitFor(t, func() bool { return openSockets(hub) == 0 })
	time.Sleep(200 * time.Millisecond) // fasthttp hat das Verbindungsobjekt freigegeben

	if _, err := conn.Write([]byte("zu spät")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Fehler %v, erwartet net.ErrClosed", err)
	}
	// Auch Fristen und Schließen dürfen das freigegebene Objekt nicht berühren.
	_ = conn.SetDeadline(time.Now())
	_ = conn.Close()
}

// TestHaengenderSchreiberHaeltDasEndeNichtAuf: Nimmt die Gegenseite nichts mehr
// ab, endet die Verbindung trotzdem, sobald sie geschlossen wird.
func TestHaengenderSchreiberHaeltDasEndeNichtAuf(t *testing.T) {
	hub, _, _ := newTestHubWith(t, setPreAuth(30*time.Second, preAuthMaxPacket, preAuthMaxConns))
	_, conn := dialHub(t, hub)
	writing := make(chan error, 1)
	go func() {
		chunk := make([]byte, 1<<20)
		for {
			if _, err := conn.Write(chunk); err != nil {
				writing <- err
				return
			}
		}
	}()
	select {
	case err := <-writing:
		t.Fatalf("Schreiber endete vor dem Schließen: %v", err)
	case <-time.After(300 * time.Millisecond): // die Puffer sind voll, Write steht
	}

	_ = conn.Close()
	expectEnd(t, writing, 3*time.Second, "hängender Schreiber")
	waitFor(t, func() bool { return openSockets(hub) == 0 })
}
