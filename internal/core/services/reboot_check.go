package services

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
)

// Ob ein Server nach dem Neustart-Kommando wirklich neu gestartet hat, zeigt
// seine Start-Kennung: boot_id und Startzeit von PID 1. Die boot_id allein
// reicht nicht (im Container ist es die des Wirts), die Startzeit auch nicht
// (auf Blech und VM ist sie bei jedem Start fast gleich).

// bootMarkerCmd braucht kein root. Das „true" hält eine nicht lesbare Datei
// (hidepid, kein Linux) von einem gescheiterten Kommando auseinander.
const bootMarkerCmd = "cat /proc/sys/kernel/random/boot_id /proc/1/stat 2>/dev/null; true"

// bootMarkerTimeout begrenzt das Lesen: Ein herunterfahrender Server
// beantwortet das Kommando womöglich nie.
const bootMarkerTimeout = 30 * time.Second

var errNotRebooted = errors.New("der server antwortet, hat aber nicht neu gestartet")

// bootMarker liefert die Start-Kennung, leer, wenn das System sie nicht
// hergibt. Ein Fehler heißt, dass sich der Server nicht fragen ließ.
func bootMarker(conn sshx.Conn) (string, error) {
	watchdog := time.AfterFunc(bootMarkerTimeout, func() { _ = conn.Close() })
	defer watchdog.Stop()
	out, code, err := conn.Run(bootMarkerCmd)
	if err == nil && code != 0 {
		err = fmt.Errorf("start-kennung lesen endete mit exit-code %d", code)
	}
	if err != nil {
		return "", err
	}
	return parseBootMarker(out), nil
}

func parseBootMarker(out string) string {
	lines := strings.Split(out, "\n")
	for i := 1; i < len(lines); i++ {
		bootID := strings.TrimSpace(lines[i-1])
		if len(bootID) != 36 || !strings.HasPrefix(lines[i], "1 (") {
			continue
		}
		// Der Prozessname in Klammern darf Leerzeichen und Klammern enthalten;
		// dahinter beginnt Feld 3, die Startzeit ist Feld 22.
		fields := strings.Fields(lines[i][strings.LastIndex(lines[i], ")")+1:])
		if len(fields) > 19 {
			return bootID + " " + fields[19]
		}
	}
	return ""
}

// sendReboot liest die Start-Kennung und schickt den Neustart ab. Scheitert das
// Lesen, hat der Wächter die Verbindung womöglich gekappt: Dann geht der
// Neustart über eine neue hinaus und bleibt unbelegt.
//
// Die Verbindung ist danach geschlossen, und zwar vor der Warteschleife: Sie
// zeigt auf den herunterfahrenden Server und belegt den ausführenden
// Verbindungs-Slot (ConnLimiter), auf den die Überwachung sonst ewig wartete.
func sendReboot(server *domain.Server, conn sshx.Conn, open func() (sshx.Conn, error), check *rebootCheck) (string, int, error) {
	before, err := bootMarker(conn)
	if err != nil {
		_ = conn.Close()
		if conn, err = open(); err != nil {
			return "", -1, fmt.Errorf("verbindung: %w", err)
		}
	}
	defer func() { _ = conn.Close() }()
	check.before = before
	return conn.Run(privRun(server, rebootStep(server)))
}

// rebootCheck prüft nach dem Neustart, ob der Server zurück ist.
type rebootCheck struct {
	connect func() (sshx.Conn, error)
	before  string // Start-Kennung vor dem Neustart, leer = nicht lesbar
	proven  bool   // die Kennung hat sich geändert
}

// attempt ist ein Versuch. Ohne Kennung zählt, dass der Server antwortet.
func (c *rebootCheck) attempt() error {
	conn, err := c.connect()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if c.before == "" {
		return nil
	}
	now, err := bootMarker(conn)
	if err != nil {
		return err
	}
	if now == c.before {
		return errNotRebooted
	}
	c.proven = now != ""
	return nil
}
