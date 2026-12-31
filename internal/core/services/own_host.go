package services

import (
	"log/slog"
	"os"
	"path/filepath"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// ownHostKeyGlob sind die öffentlichen SSH-Host-Schlüssel des Rechners, auf dem
// LCM läuft (für alle lesbar); Tests ersetzen ihn.
var ownHostKeyGlob = "/etc/ssh/ssh_host_*_key.pub"

// isOwnHost weist nach, dass ein Eintrag den Rechner meint, auf dem LCM läuft:
// Er zeigt auf Loopback, und sein Host-Key ist einer der eigenen. Die Adresse
// allein reicht nicht, hinter 127.0.0.1:<hoher Port> steht oft eine andere
// Maschine. Im Container meint localhost den Container.
func isOwnHost(server *domain.Server, inContainer bool) bool {
	if inContainer || server.IsAgent() || server.IsAPIDevice() || server.IsDemo || !domain.IsLoopbackHost(server.Host) {
		return false
	}
	files, _ := filepath.Glob(ownHostKeyGlob) // Fehler nur bei ungültigem Muster
	for _, file := range files {
		line, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if fp, err := sshx.PublicKeyFingerprint(line); err == nil && fp == server.HostKeyFingerprint {
			return true
		}
	}
	return false
}

// RecognizeOwnHost holt den Nachweis beim Start für Einträge nach, deren
// SSH-Port schon früher umgestellt wurde. Ein erkannter Eintrag bleibt es, auch
// wenn die Schlüssel gerade nicht lesbar sind - außer im Container.
func RecognizeOwnHost(servers *repositories.ServerRepository, inContainer bool) {
	all, err := servers.FindAllUnscoped()
	if err != nil {
		slog.Warn("lcm host could not be recognized", "error", err)
		return
	}
	for i := range all {
		server := &all[i]
		own := isOwnHost(server, inContainer) || (server.OwnHost && !inContainer)
		if own == server.OwnHost {
			continue
		}
		if err := servers.UpdateFields(server.ID, map[string]any{"own_host": own}); err != nil {
			slog.Warn("lcm host could not be recognized", "server", server.Name, "error", err)
		}
	}
}

// setAddress trägt Adresse, Port und Host-Key ein. Ändert sich etwas davon,
// zählt neu, ob der Eintrag den eigenen Rechner meint.
func (s *ServerService) setAddress(server *domain.Server, host string, port int, fingerprint string) {
	if host == server.Host && port == server.SSHPort && fingerprint == server.HostKeyFingerprint {
		return
	}
	server.Host, server.SSHPort, server.HostKeyFingerprint = host, port, fingerprint
	server.OwnHost = isOwnHost(server, s.inContainer())
}
