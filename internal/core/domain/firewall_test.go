package domain

import (
	"testing"
	"time"
)

func TestFirewallOpeningsSSHFolgtDemPort(t *testing.T) {
	cases := []struct {
		name string
		o    FirewallOpening
		port int
		want bool
	}{
		{"einzelner Port", FirewallOpening{Kind: FirewallForwardPort, Entry: "port=22:proto=tcp:toport=2222:toaddr="}, 22, true},
		{"Bereich", FirewallOpening{Kind: FirewallForwardPort, Entry: "port=20-25:proto=tcp:toport=:toaddr=10.0.0.5"}, 22, true},
		{"anderer Port", FirewallOpening{Kind: FirewallForwardPort, Entry: "port=80:proto=tcp:toport=22:toaddr="}, 22, false},
		{"UDP", FirewallOpening{Kind: FirewallForwardPort, Entry: "port=22:proto=udp:toport=53:toaddr="}, 22, false},
		{"Quell-Port", FirewallOpening{Kind: FirewallSourcePort, Entry: "22/tcp"}, 22, false},
	}
	for _, c := range cases {
		if got := c.o.CoversSSH(c.port); got != c.want {
			t.Errorf("%s: %v, erwartet %v", c.name, got, c.want)
		}
	}
}

// TestFirewallOpeningsAmpel: Entfernbare fremde Freigaben färben den Server
// gelb. Die Weiterleitung des SSH-Ports und eine inaktive Firewall nicht.
func TestFirewallOpeningsAmpel(t *testing.T) {
	const foreign = `[{"kind":"forward-port","entry":"port=80:proto=tcp:toport=8080:toaddr="}]`
	const ssh = `[{"kind":"forward-port","entry":"port=22:proto=tcp:toport=2222:toaddr="}]`
	cases := []struct {
		name    string
		active  bool
		foreign string
		want    bool
	}{
		{"fremde Weiterleitung", true, foreign, true},
		{"nur SSH", true, ssh, false},
		{"Firewall aus", false, foreign, false},
		{"nichts", true, "", false},
	}
	for _, c := range cases {
		server := &Server{Reachable: true, FirewallActive: c.active, FirewallForeign: c.foreign}
		status, insights := server.TrafficLight(TrafficLightInput{Now: time.Now()})
		found := false
		for _, in := range insights {
			found = found || in.Key == "firewallOpenings"
		}
		if found != c.want || (c.want && status != ServerStatusYellow) {
			t.Errorf("%s: befund %v, status %s", c.name, found, status)
		}
	}
}
