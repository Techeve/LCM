package sshx

import (
	"errors"
	"net"
	"testing"

	"LCM/internal/infrastructure/netguard"
)

// Der geprüfte Dialer baut zum LCM-Rechner gar keine Verbindung auf, auch nicht
// über einen Namen; der einfache schon (LCM-Host, Administratoren).
func TestGuardedVerbindetNieMitDemEigenenRechner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	guarded := NewClient().Guarded()
	for _, host := range []string{"127.0.0.1", "localhost"} {
		_, _, probeErr := guarded.Probe(host, port)
		_, loginErr := guarded.DialPassword(host, port, "root", "x", "SHA256:x")
		for _, err := range []error{probeErr, loginErr} {
			if !errors.Is(err, netguard.ErrBlocked) {
				t.Errorf("%s: erwartet ErrBlocked, bekam %v", host, err)
			}
		}
	}
	if len(accepted) != 0 {
		t.Error("es wurde verbunden")
	}
	if _, _, err := NewClient().Probe("127.0.0.1", port); err == nil || errors.Is(err, netguard.ErrBlocked) {
		t.Errorf("einfacher dialer: %v", err)
	}
	<-accepted
}
