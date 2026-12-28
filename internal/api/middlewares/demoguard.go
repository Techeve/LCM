package middlewares

import (
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"
)

// DemoGuard sperrt im öffentlichen Demo-Modus (--demo-public) alles, was LCM
// selbst als Dienst betrifft. Dort meldet sich jeder Besucher mit demselben
// Administratorkonto an; er soll die Server-Verwaltung an den Demo-Daten
// ausprobieren, aber nichts an der Instanz verstellen. Drei Gruppen:
//
//  1. Zugänge (blocksAccess): sonst sperrt der erste Scherzkeks alle
//     Nachfolgenden aus oder legt sich einen eigenen Zugang an.
//  2. Die Instanz (blocksInstance): Adressen, Ports, Schalter, Netzbereiche,
//     Zertifikate, Einstellungen, Sicherungen, Update, Lizenz.
//  3. Ausgehende Verbindungen zu Besucher-Zielen (blocksOutbound): die
//     Demo-Instanz wäre sonst ein anonymer Portscanner bzw. Spam-Relay.
//
// Alles andere - insbesondere Aktionen auf den Demo-Servern - bleibt
// erlaubt: Es läuft ohnehin nur gegen die Simulation (demo_sim.go). Welche
// schreibenden Routen das sind, steht ausdrücklich in demoOpenRoutes.
func DemoGuard() fiber.Handler {
	return func(c fiber.Ctx) error {
		if DemoBlocked(c.Method(), c.Path()) {
			return errDemoDisabled
		}
		return c.Next()
	}
}

// DemoBlocked vergleicht mit dem Pfad, wie Fiber ihn routet: ohne Rücksicht
// auf Groß- und Kleinschreibung und ohne abschließende Schrägstriche (beides
// Fiber-Vorgaben, CaseSensitive und StrictRouting sind aus). c.Path() behält
// beides, sonst kämen /API/v1/... und /api/v1/.../ an der Sperre vorbei.
// Doppelte Schrägstriche und Punkt-Segmente hat Fiber in c.Path() bereits
// bereinigt.
func DemoBlocked(method, path string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimRight(path, "/")), "/api/v1")
	if !ok {
		return false
	}
	return blocksAccess(method, rest) || blocksInstance(method, rest) || blocksOutbound(method, rest)
}

// blocksAccess: Konten, Passwörter, zweite Faktoren und API-Schlüssel.
func blocksAccess(method, rest string) bool {
	if hasAnyPrefix(rest, "/auth/2fa/", "/auth/password-reset") {
		return true
	}
	return isMutating(method) && hasAnyPrefix(rest, "/users", "/apikeys")
}

// blocksInstance: LCM selbst. Unter /system liegt nur die Instanz (Netzbereiche,
// Zertifikate, Let's Encrypt, Sicherungen, Selbst-Update, Protokollstufe,
// System-Zeitpläne), unter /settings ihre Einstellungen (Adressen, Ports,
// Schalter für Agent und MCP, Mail, erlaubte Adressen). Dazu Lizenz,
// Benachrichtigungskanäle (ausgehende Ziele der Instanz), Scanner-Datenbank
// und Feed-Kopie der Instanz sowie der Host, auf dem LCM läuft.
func blocksInstance(method, rest string) bool {
	// Sicherungen enthalten den Master-Key: auch der Download nicht.
	if strings.HasPrefix(rest, "/system/backups/") && strings.HasSuffix(rest, "/download") {
		return true
	}
	switch {
	case !isMutating(method):
		return false
	case strings.HasPrefix(rest, "/system/"):
		return !slices.Contains(demoOpenSystemWrites, rest)
	case strings.HasPrefix(rest, "/servers/") && strings.Contains(rest, "/lcm-host/"):
		return true
	}
	return hasAnyPrefix(rest, "/settings", "/subscription", "/notification-channels", "/security/scanner",
		"/security/advisories/mirror")
}

// demoOpenSystemWrites sind die schreibenden Routen unter /system, die nur den
// angemeldeten Benutzer betreffen.
var demoOpenSystemWrites = []string{
	"/system/release-notes/seen", // Hinweise zum Update gelesen
}

// blocksOutbound: Verbindungen zu Zielen, die der Besucher angibt (Probe,
// Aufnahme, DSM, RouterOS, die Versionsquelle einer Anwendung).
func blocksOutbound(method, rest string) bool {
	switch rest {
	case "/servers/probe", "/servers/join", "/servers/dsm/probe":
		return true
	case "/servers/dsm", "/servers/routeros":
		return isMutating(method)
	}
	// latest_source einer Anwendung ist eine Adresse, die LCM selbst abruft.
	// Löschen bleibt frei.
	if rest == "/apps" || strings.HasPrefix(rest, "/apps/") {
		return method == fiber.MethodPost || method == fiber.MethodPut
	}
	if !strings.HasPrefix(rest, "/servers/") {
		return false
	}
	// Portscan von LCM aus: zielt zwar nur auf gespeicherte Server, aber die
	// öffentliche Demo baut grundsätzlich keine Verbindungen auf.
	return strings.HasSuffix(rest, "/reconnect") || strings.HasSuffix(rest, "/dns-test") ||
		(isMutating(method) && strings.HasSuffix(rest, "/port-scan"))
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(s, prefix) })
}
