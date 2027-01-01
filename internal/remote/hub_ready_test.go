package remote

import (
	"errors"
	"testing"
	"time"

	mqtt "github.com/mochi-mqtt/server/v2"

	"LCM/internal/core/domain"
	"LCM/internal/remote/wire"
)

// Tests für die Bereitschaft: Ein Agent ist schon beim Aufbau der Sitzung
// online, Kommandos nimmt er erst an, wenn sein Inventar da ist (dann steht das
// Abonnement). Der Agent ist ein simulierter Client des Brokers.

// connectReady verbindet den Client und vermerkt sein Inventar als eingetroffen.
func connectReady(hub *Hub, cl *mqtt.Client) {
	hub.agentConnected(cl)
	hub.markReady(cl.ID, cl)
}

// connectSilently verbindet den Agent, ohne dass sein Inventar schon da ist.
func (a *jobsAgent) connectSilently() {
	a.cl = a.hub.broker.NewClient(nil, "test", a.id, false)
	a.cl.State.Inflight.ResetReceiveQuota(1024)
	a.hub.agentConnected(a.cl)
}

func (a *jobsAgent) received() []wire.Command {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]wire.Command(nil), a.cmds...)
}

// reconnectingAgent ist ein Agent mit Jobs, der getrennt und neu verbunden ist,
// sein Inventar aber noch nicht geschickt hat. Die Conn stammt von vorher.
func reconnectingAgent(t *testing.T) (*Hub, *jobsAgent, *agentConn) {
	t.Helper()
	hub, server, _ := newTestHub(t)
	a := newJobsAgent(t, hub, server.AgentID, true)
	conn, err := hub.Conn(server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	a.disconnect()
	a.connectSilently()
	return hub, a, conn.(*agentConn)
}

func TestKommandoWartetBisDasInventarDaIst(t *testing.T) {
	_, a, conn := reconnectingAgent(t)

	done := runAsync(conn, "apt-get upgrade")
	requirePending(t, done, 200*time.Millisecond)
	if got := a.received(); len(got) != 0 {
		t.Fatalf("vor dem inventar gesendet: %+v", got)
	}

	a.sendInventory(inventoryJSON(nil))
	cmd := a.command(t, 0)
	a.send(t, wire.Result{ID: cmd.ID, Output: "fertig"})
	if r := <-done; r.err != nil || r.out != "fertig" {
		t.Fatalf("ergebnis: %+v (%v)", r, r.err)
	}
}

func TestKommandoAnNieBereitenAgentScheitertUngesendet(t *testing.T) {
	hub, a, conn := reconnectingAgent(t)
	hub.readyWait = 200 * time.Millisecond

	done := runAsync(conn, "apt-get upgrade")
	requireFails(t, done, errAgentNotReady)
	if outcomeUnknown(errAgentNotReady) || errors.Is(errAgentNotReady, ErrCommandUnknown) {
		t.Fatal("„nicht gesendet“ darf nicht als unbekannter ausgang gelten")
	}
	if got := a.received(); len(got) != 0 {
		t.Fatalf("gesendet: %+v", got)
	}
}

func TestWartenAufBereitschaftEndetMitDerVerbindung(t *testing.T) {
	_, a, conn := reconnectingAgent(t)
	done := runAsync(conn, "apt-get upgrade")
	requirePending(t, done, 100*time.Millisecond)
	a.disconnect()
	requireFails(t, done, ErrAgentOffline)
}

func TestCloseBeendetDasWartenAufBereitschaft(t *testing.T) {
	_, a, conn := reconnectingAgent(t)
	done := runAsync(conn, "apt-get upgrade")
	requirePending(t, done, 100*time.Millisecond)
	_ = conn.Close()
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatal("close muss den aufruf mit fehler beenden")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("close hat das warten nicht beendet")
	}
	a.sendInventory(inventoryJSON(nil))
	if got := a.received(); len(got) != 0 {
		t.Fatalf("an den agent gesendet: %+v", got)
	}
}

// TestNurDasInventarDerAktuellenVerbindungZaehlt: Weder das Inventar einer
// überholten Verbindung noch ein unlesbares macht den Agent bereit.
func TestNurDasInventarDerAktuellenVerbindungZaehlt(t *testing.T) {
	_, a, conn := reconnectingAgent(t)
	done := runAsync(conn, "apt-get upgrade")

	old := a.cl
	a.connectSilently() // Übernahme
	current := a.cl
	a.cl = old
	a.sendInventory(inventoryJSON(nil))
	a.cl = current
	a.sendInventory([]byte("kein json"))
	requirePending(t, done, 200*time.Millisecond)
	if got := a.received(); len(got) != 0 {
		t.Fatalf("gesendet: %+v", got)
	}

	a.sendInventory(inventoryJSON(nil))
	a.command(t, 0)
}

// TestAbbruchWartetAufDieBereitschaft: Ein Abbruch an einen gerade neu
// verbundenen Agent ginge vor dem Abonnement verloren, und das Kommando liefe
// weiter.
func TestAbbruchWartetAufDieBereitschaft(t *testing.T) {
	hub, server, _ := newTestHub(t)
	a := newJobsAgent(t, hub, server.AgentID, true)
	conn, err := hub.Conn(server)
	if err != nil {
		t.Fatal(err)
	}
	done := runAsync(conn, "apt-get upgrade")
	cmd := a.command(t, 0)
	a.disconnect()
	a.connectSilently()

	_ = conn.Close()
	<-done
	if got := a.received(); len(got) != 1 {
		t.Fatalf("abbruch vor dem inventar gesendet: %+v", got)
	}
	a.sendInventory(inventoryJSON(nil))
	if cancel := a.command(t, 1); !cancel.Cancel || cancel.ID != cmd.ID {
		t.Fatalf("abbruch erwartet, bekommen %+v", cancel)
	}
}

// TestErstScanSiehtDenAgentBereit: Der Online-Callback startet erst, wenn
// Kommandos ankommen.
func TestErstScanSiehtDenAgentBereit(t *testing.T) {
	ready := make(chan bool, 1)
	var running *Hub
	hub, server, _ := newTestHubWith(t, func(h *Hub) {
		running = h
		h.WithOnAgentOnline(func(s *domain.Server) {
			_, isReady, _ := running.readiness(s.AgentID)
			ready <- isReady
		})
	})
	newJobsAgent(t, hub, server.AgentID, true)
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("erst-scan vor der bereitschaft angestoßen")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("kein erst-scan")
	}
}
