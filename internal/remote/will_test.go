package remote

import (
	"net"
	"testing"
	"time"

	"github.com/eclipse/paho.mqtt.golang/packets"

	"LCM/internal/core/domain"
	"LCM/internal/remote/wire"
)

// Das Testament (Last Will) veröffentlicht der Broker selbst, ohne die ACL zu
// fragen. Deshalb darf es bei der Anmeldung nur auf das eigene Status-Topic
// zeigen. Die Tests laufen gegen den echten Broker.

const victimAgentID = "0e0a6cbb-dddd-eeee-ffff-000000000002"

// addAgent legt neben dem Server aus newTestHub einen zweiten Agent-Server an.
func addAgent(t *testing.T, hub *Hub, agentID, secret string) {
	t.Helper()
	server := &domain.Server{
		Name: "agent02", Transport: domain.TransportAgent, ServiceUser: "root",
		AgentID: agentID, AgentTokenHash: wire.HashSecret(secret),
	}
	if err := hub.servers.Create(server); err != nil {
		t.Fatalf("zweiten server anlegen: %v", err)
	}
}

// send schreibt ein Paket auf die Pipe.
func send(t *testing.T, peer net.Conn, pk packets.ControlPacket) {
	t.Helper()
	_ = peer.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := pk.Write(peer); err != nil {
		t.Fatalf("senden: %v", err)
	}
}

// connectAndDrop meldet den Agent mit dem CONNECT an und reißt die Verbindung
// danach ohne DISCONNECT ab, sodass der Broker sein Testament zustellt.
func connectAndDrop(t *testing.T, hub *Hub, pk *packets.ConnectPacket) {
	t.Helper()
	peer, ended := serve(t, hub)
	send(t, peer, pk)
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := packets.ReadPacket(peer); err != nil { // CONNACK
		t.Fatalf("CONNACK nicht gelesen: %v", err)
	}
	_ = peer.Close()
	expectEnd(t, ended, 3*time.Second, "abgerissene Verbindung")
}

// victim ist ein angemeldeter Agent, der wie der echte sein cmd-Topic abonniert.
type victim struct {
	peer net.Conn
	// packets füllt eine eigene Leseschleife: Pipes sind synchron, und der
	// Broker hält beim Schreiben eine Sperre, die auch Publish braucht.
	packets chan packets.ControlPacket
	// got sind alle Nachrichten, die der Broker ihm zugestellt hat.
	got []string
}

func connectVictim(t *testing.T, hub *Hub, secret string) *victim {
	t.Helper()
	peer, _ := serve(t, hub)
	v := &victim{peer: peer, packets: make(chan packets.ControlPacket, 16)}
	go func() {
		defer close(v.packets)
		for {
			pk, err := packets.ReadPacket(peer)
			if err != nil {
				return
			}
			v.packets <- pk
		}
	}()
	send(t, peer, agentConnect(victimAgentID, secret))
	v.readUntil(t, isType[*packets.ConnackPacket])
	sub := packets.NewControlPacket(packets.Subscribe).(*packets.SubscribePacket)
	sub.MessageID, sub.Topics, sub.Qoss = 1, []string{wire.TopicCmd(victimAgentID)}, []byte{1}
	send(t, peer, sub)
	v.readUntil(t, isType[*packets.SubackPacket])
	// Erst wenn der PINGRESP da ist, hat der Broker das Abonnement samt
	// gemerkter (retained) Nachrichten abgearbeitet.
	send(t, peer, packets.NewControlPacket(packets.Pingreq))
	v.readUntil(t, isType[*packets.PingrespPacket])
	return v
}

func isType[T packets.ControlPacket](pk packets.ControlPacket) bool {
	_, ok := pk.(T)
	return ok
}

func (v *victim) readUntil(t *testing.T, done func(packets.ControlPacket) bool) {
	t.Helper()
	for {
		select {
		case pk, open := <-v.packets:
			if !open {
				t.Fatal("Verbindung des Empfängers ist zu")
			}
			if publish, ok := pk.(*packets.PublishPacket); ok {
				v.got = append(v.got, string(publish.Payload))
			}
			if done(pk) {
				return
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("Paket kam nicht an, zugestellt bisher %q", v.got)
		}
	}
}

// expectOnlyMarker schickt dem Agent eine Marke und erwartet, dass sie die
// einzige Nachricht ist: Alles vorher Zugestellte stünde davor.
func (v *victim) expectOnlyMarker(t *testing.T, hub *Hub) {
	t.Helper()
	const marker = "marker"
	if err := hub.broker.Publish(wire.TopicCmd(victimAgentID), []byte(marker), false, 1); err != nil {
		t.Fatal(err)
	}
	v.readUntil(t, func(pk packets.ControlPacket) bool {
		publish, ok := pk.(*packets.PublishPacket)
		return ok && string(publish.Payload) == marker
	})
	if len(v.got) != 1 {
		t.Errorf("zugestellt wurde %q, erwartet nur die Marke", v.got)
	}
}

// TestWillErreichtKeinenFremdenAgent: Ein Agent meldet sich mit einem Testament
// auf das cmd-Topic eines anderen an und bricht die Verbindung ab. Der andere
// darf nichts empfangen - weder sofort noch als gemerkte Nachricht später.
func TestWillErreichtKeinenFremdenAgent(t *testing.T) {
	const command = `{"id":"1","cmd":"id"}`
	cases := []struct {
		name         string
		retain       bool
		victimIsLate bool
	}{
		{"Empfänger verbunden", false, false},
		{"Empfänger kommt später", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub, attacker, secret := newTestHub(t)
			addAgent(t, hub, victimAgentID, "victim-secret")
			pk := agentConnect(attacker.AgentID, secret)
			pk.WillTopic, pk.WillMessage, pk.WillRetain = wire.TopicCmd(victimAgentID), []byte(command), tc.retain

			var v *victim
			if !tc.victimIsLate {
				v = connectVictim(t, hub, "victim-secret")
			}
			connectAndDrop(t, hub, pk)
			if tc.victimIsLate {
				v = connectVictim(t, hub, "victim-secret")
			}
			v.expectOnlyMarker(t, hub)
		})
	}
}

// TestWillNurAufEigenesStatusTopic: Erlaubt ist allein das eigene Status-Topic
// (oder gar kein Testament, wie vorher).
func TestWillNurAufEigenesStatusTopic(t *testing.T) {
	hub, server, secret := newTestHub(t)
	hook := &agentHook{hub: hub}
	own := server.AgentID

	cases := []struct {
		name  string
		topic string
		want  bool
	}{
		{"eigenes status", wire.TopicStatus(own), true},
		{"eigenes cmd", wire.TopicCmd(own), false},
		{"eigenes tty", wire.TopicTTY(own), false},
		{"eigenes res", wire.TopicRes(own), false},
		{"fremdes status", wire.TopicStatus(victimAgentID), false},
		{"fremdes cmd", wire.TopicCmd(victimAgentID), false},
		{"fremdes res", wire.TopicRes(victimAgentID), false},
		{"wildcard +", "lcm/a/+/status", false},
		{"wildcard #", "lcm/#", false},
		{"$SYS", "$SYS/broker/status", false},
		{"geteiltes Abo", "$share/g/" + wire.TopicStatus(own), false},
		{"angehängte Ebene", wire.TopicStatus(own) + "/x", false},
		{"leer", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := hub.broker.NewClient(nil, "test", own, false)
			pk := connectPacket(own, secret)
			pk.Connect.WillFlag, pk.Connect.WillTopic = true, tc.topic
			if got := hook.OnConnectAuthenticate(cl, pk); got != tc.want {
				t.Errorf("Testament auf %q: angenommen=%v, erwartet %v", tc.topic, got, tc.want)
			}
		})
	}

	t.Run("ohne Testament", func(t *testing.T) {
		cl := hub.broker.NewClient(nil, "test", own, false)
		if !hook.OnConnectAuthenticate(cl, connectPacket(own, secret)) {
			t.Error("Anmeldung ohne Testament abgelehnt")
		}
	})
}
