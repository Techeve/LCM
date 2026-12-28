package sshx

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Ein Kommando, dessen Ausgabe kein Ende nimmt, bricht LCM ab, statt ihm
// ewig zuzuhören.
func TestEndloseAusgabeBrichtDasKommandoAb(t *testing.T) {
	config := &ssh.ServerConfig{NoClientAuth: true}
	host, port := splitHostPort(t, startEndlessSSHServer(t, config))
	client, err := ssh.Dial("tcp", addr(host, port), &ssh.ClientConfig{
		User: "root", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := &clientConn{client: client}
	defer conn.Close()

	done := make(chan error, 1)
	var output string
	go func() {
		out, _, err := conn.Run("yes")
		output = out
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOutputTooLarge) {
			t.Fatalf("erwartet ErrOutputTooLarge, bekam %v", err)
		}
		if len(output) > maxOutputBytes+200 {
			t.Errorf("ausgabe nicht begrenzt: %d bytes", len(output))
		}
	case <-time.After(time.Minute):
		t.Fatal("das kommando läuft weiter")
	}
}

// startEndlessSSHServer beantwortet jedes exec mit Zeilen ohne Ende.
func startEndlessSSHServer(t *testing.T, config *ssh.ServerConfig) string {
	t.Helper()
	config.AddHostKey(testSigner(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		_, chans, reqs, err := ssh.NewServerConn(nc, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for ch := range chans {
			channel, requests, err := ch.Accept()
			if err != nil {
				return
			}
			go func() {
				for req := range requests {
					_ = req.Reply(req.Type == "exec", nil)
					if req.Type == "exec" {
						go writeEndlessly(channel)
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func writeEndlessly(channel ssh.Channel) {
	block := []byte(strings.Repeat("y\n", 16<<10))
	for {
		if _, err := channel.Write(block); err != nil {
			_ = channel.Close()
			return
		}
	}
}
