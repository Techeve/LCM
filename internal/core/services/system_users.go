package services

import (
	"errors"
	"slices"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// ErrSystemUsersAdminOnly: Die Linux-Benutzer der System-Gruppe auf einen
// Server zu lassen, entscheidet allein ein Admin.
var ErrSystemUsersAdminOnly = errors.New("die freigabe der system-benutzer ist administratoren vorbehalten")

// ErrAgentTokenAdminOnly: Ein neues Token würde die Maschine hinter Konten der
// System-Gruppe wechseln lassen.
var ErrAgentTokenAdminOnly = errors.New("auf diesem server liegen benutzer der system-gruppe, ein neues agent-token stellt deshalb ein administrator aus")

// WaitingSystemUsers meldet, ob die Linux-Benutzer der System-Gruppe auf diesem
// Server auf die Freigabe warten, und nennt die Konten, die erst mit ihr auf
// den Server kommen.
func (s *ProvisioningService) WaitingSystemUsers(server *domain.Server) (pending bool, usernames []string, err error) {
	usernames = []string{}
	if !server.SystemUsersPending || !hasLinuxUsers(server) {
		return false, usernames, nil
	}
	members, err := s.linux.InSystemGroup()
	if err != nil || len(members) == 0 {
		return false, usernames, err
	}
	// Wer direkt oder über eine andere Gruppe zugeordnet ist, ist schon da.
	entitled, err := s.linux.AssignedForServer(server.ID)
	if err != nil {
		return false, usernames, err
	}
	for _, member := range members {
		present := slices.ContainsFunc(entitled, func(u domain.LinuxUser) bool { return u.ID == member.ID })
		if member.Active && !present {
			usernames = append(usernames, member.Username)
		}
	}
	slices.Sort(usernames)
	return true, usernames, nil
}

// ApproveSystemUsers gibt die Linux-Benutzer der System-Gruppe für den Server
// frei und verteilt sie wie bei einer neuen Zuordnung.
func (s *ProvisioningService) ApproveSystemUsers(scope repositories.AccessScope, server *domain.Server, actor string) error {
	if !scope.All {
		return ErrSystemUsersAdminOnly
	}
	if !server.SystemUsersPending {
		return nil
	}
	_, usernames, err := s.WaitingSystemUsers(server)
	if err != nil {
		return err
	}
	if err := s.servers.UpdateFields(server.ID, map[string]any{"system_users_pending": false}); err != nil {
		return err
	}
	server.SystemUsersPending = false
	s.logAudit(actor, "server.approve-system-users", "server", server.ID, strings.Join(usernames, ", "))
	s.ReconcileServer(server, nil, actor)
	return nil
}
