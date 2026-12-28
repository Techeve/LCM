package remote

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/mochi-mqtt/server/v2/packets"

	"LCM/internal/core/domain"
	"LCM/internal/remote/wire"
)

// Der Agent meldet sein Inventar einmal je Verbindung. Wiederholt er es, gibt
// es nur einen Erst-Scan, und LCM verarbeitet nur die ersten wenigen.
func TestInventarJeVerbindungBegrenzt(t *testing.T) {
	online := make(chan struct{}, 100)
	hub, server, _ := newTestHubWith(t, func(h *Hub) {
		h.WithOnAgentOnline(func(*domain.Server) { online <- struct{}{} })
	})
	send := func(i int) string {
		t.Helper()
		payload, _ := json.Marshal(wire.Inventory{AgentVersion: fmt.Sprintf("v%d", i)})
		hub.handleInventory(nil, packets.Packet{
			TopicName: wire.TopicInv(server.AgentID), Payload: payload,
		})
		got, err := hub.servers.FindByAgentID(server.AgentID)
		if err != nil {
			t.Fatal(err)
		}
		return got.AgentVersion
	}

	for connection := range 2 {
		hub.agentConnected(hub.broker.NewClient(nil, "test", server.AgentID, false))
		var stored string
		for i := range 20 {
			stored = send(i + 1)
		}
		if want := fmt.Sprintf("v%d", maxInventoriesPerConn); stored != want {
			t.Errorf("Verbindung %d: gespeichert %s, erwartet %s", connection+1, stored, want)
		}
		time.Sleep(200 * time.Millisecond)
		if got := len(online); got != 1 {
			t.Errorf("Verbindung %d: %d Erst-Scans angestoßen, erwartet 1", connection+1, got)
		}
		for len(online) > 0 {
			<-online
		}
	}
}
