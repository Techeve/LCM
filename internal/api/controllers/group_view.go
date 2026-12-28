package controllers

import "LCM/internal/core/domain"

// Wer eine Gruppe sieht, erfährt von ihren Betreuern und Linux-Benutzern die
// Namen. Adressen und Anmeldedaten gibt es nur mit dem Recht, das sie auch an
// ihrem eigentlichen Ort zeigt.
type (
	groupView struct {
		*domain.ServerGroup
		Managers   any `json:"managers,omitempty"`
		LinuxUsers any `json:"linux_users,omitempty"`
	}
	managerName struct {
		ID        uint   `json:"id"`
		Username  string `json:"username"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	linuxUserName struct {
		ID       uint   `json:"id"`
		Username string `json:"username"`
	}
)

func viewGroup(viewer *domain.User, group *domain.ServerGroup) groupView {
	view := groupView{ServerGroup: group, Managers: group.Managers, LinuxUsers: group.LinuxUsers}
	if !viewer.HasPermission(domain.PermUsersRead) {
		names := make([]managerName, len(group.Managers))
		for i, m := range group.Managers {
			names[i] = managerName{ID: m.ID, Username: m.Username, FirstName: m.FirstName, LastName: m.LastName}
		}
		view.Managers = names
	}
	if !viewer.HasPermission(domain.PermLinuxUsersRead) {
		names := make([]linuxUserName, len(group.LinuxUsers))
		for i, u := range group.LinuxUsers {
			names[i] = linuxUserName{ID: u.ID, Username: u.Username}
		}
		view.LinuxUsers = names
	}
	return view
}
