package services

import (
	"log/slog"
	"slices"

	"LCM/internal/storage/repositories"
)

// ReconcileProfiles gleicht nach einer Änderung an Profilen alle Server ab,
// auf denen eines davon wirkt. Ohne das gälten entzogene Rechte bis zum
// nächsten planmäßigen Benutzer-Sync weiter.
func (s *ProvisioningService) ReconcileProfiles(profileIDs []uint, actor string) {
	if len(profileIDs) == 0 {
		return
	}
	servers, err := s.servers.FindAll(repositories.ScopeAll())
	if err != nil {
		slog.Error("user sync: profile change not applied, servers not readable", "error", err)
		return
	}
	for i := range servers {
		effective, err := s.linux.EffectiveProfilesForServer(servers[i].ID)
		if err != nil {
			slog.Error("user sync: profile change not applied", "server", servers[i].Name, "error", err)
			continue
		}
		for _, id := range effective {
			if slices.Contains(profileIDs, id) {
				s.ReconcileServer(&servers[i], nil, actor)
				break
			}
		}
	}
}
