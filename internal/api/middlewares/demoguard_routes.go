package middlewares

import "strings"

// demoOpenRoutes sind die schreibenden Routen, die die öffentliche Demo
// bewusst durchlässt: Arbeit an den Demo-Daten. Die Liste gibt es, damit
// keine neue Route ohne Einstufung dazukommt: Der Test
// TestOeffentlicheDemoStuftJedeSchreibendeRouteEin verlangt jede schreibende
// Route, die DemoGuard nicht sperrt, hier, und keine gesperrte.
var demoOpenRoutes = []string{
	// Anmeldung und die eigene Sitzung.
	"POST /auth/login",
	"POST /auth/login/2fa",
	"POST /auth/logout",
	"PATCH /auth/me/preferences",
	"POST /events/ticket",
	"POST /system/release-notes/seen",

	// Die Demo-Server: Sie laufen gegen die Simulation (demo_sim.go), LCM
	// verbindet sich mit keinem von ihnen.
	"POST /servers/agent",
	"POST /servers/:id/acl/install",
	"POST /servers/:id/agent-token",
	"POST /servers/:id/agent-update",
	"POST /servers/:id/apps/:slug/:action",
	"POST /servers/:id/apt-cache/permanent-cache",
	"POST /servers/:id/apt-cache/restart",
	"POST /servers/:id/apt-proxy",
	"POST /servers/:id/assign-user",
	"POST /servers/:id/system-users/approve",
	"POST /servers/:id/capabilities/:category/retry",
	"PUT /servers/:id/console",
	"POST /servers/:id/decommission",
	"POST /servers/:id/deep-scan",
	"POST /servers/:id/deep-scan/install-tools",
	"POST /servers/:id/dns",
	"POST /servers/:id/docker/compose-update",
	"POST /servers/:id/docker/cve-relevance",
	"POST /servers/:id/docker/prune",
	"POST /servers/:id/docker/pull",
	"POST /servers/:id/docker/pull-all",
	"POST /servers/:id/docker/refresh",
	"POST /servers/:id/docker/remove-image",
	"POST /servers/:id/dsm/apply",
	"POST /servers/:id/firewall",
	"POST /servers/:id/firewall/openings/remove",
	"POST /servers/:id/harden-ssh",
	"POST /servers/:id/hardened-paths",
	"POST /servers/:id/hardened-paths/bulk",
	"DELETE /servers/:id/hardened-paths/:pathId",
	"POST /servers/:id/kernels/cleanup",
	"POST /servers/:id/listening-ports/scan",
	"POST /servers/:id/ntp",
	"POST /servers/:id/packages/autoremove",
	"POST /servers/:id/packages/pins",
	"POST /servers/:id/packages/pins/apply",
	"POST /servers/:id/packages/pins/kernel",
	"DELETE /servers/:id/packages/pins/:pinId",
	"POST /servers/:id/packages/refresh",
	"POST /servers/:id/packages/remove",
	"POST /servers/:id/packages/repair",
	"POST /servers/:id/packages/update",
	"POST /servers/:id/packages/upgrade-all",
	"POST /servers/:id/packages/upgrade-security",
	"POST /servers/:id/reboot",
	"POST /servers/:id/refresh-all",
	"POST /servers/:id/refresh-hardware",
	"POST /servers/:id/remove-user",
	"POST /servers/:id/repositories/add",
	"POST /servers/:id/repositories/https-check",
	"POST /servers/:id/repositories/revert-https",
	"POST /servers/:id/repositories/secure",
	"POST /servers/:id/restrict-sudo",
	"POST /servers/:id/rotate-key",
	"POST /servers/:id/security-tool",
	"POST /servers/:id/security-tool/manage",
	"PATCH /servers/:id/settings",
	"POST /servers/:id/snaps/refresh",
	"POST /servers/:id/snaps/refresh-all",
	"POST /servers/:id/snaps/remove",
	"POST /servers/:id/ssh-2fa",
	"POST /servers/:id/ssh-port",
	"POST /servers/:id/ssh-root-login",
	"POST /servers/:id/sync-users",
	"POST /servers/:id/terminal/ticket",
	"POST /servers/:id/time-check",
	"POST /servers/:id/timezone",
	"POST /servers/:id/unharden-ssh",
	"POST /servers/:id/users/disable",
	"POST /servers/:id/users/enable",
	"POST /servers/:id/users/refresh",
	"POST /servers/:id/users/remove",
	"PUT /servers/:id/volumes/monitor",
	"POST /servers/:id/vulnerabilities/scan",

	// Gruppen, Regeln, Zeitpläne, Alarme und Jobs der Demo-Flotte.
	"POST /alert-rules",
	"DELETE /alert-rules/:id",
	"PATCH /alert-rules/:id",
	"POST /alerts/evaluate",
	"POST /jobs/:id/abort",
	"POST /rules/:id/disable",
	"POST /rules/:id/enable",
	"DELETE /rules/:id/remove",
	"POST /rules/:id/trigger-now",
	"PATCH /rules/:id/update",
	"POST /schedules/:id/disable",
	"POST /schedules/:id/enable",
	"DELETE /schedules/:id/remove",
	"POST /schedules/:id/trigger-now",
	"PATCH /schedules/:id/update",
	"POST /server-groups/create",
	"PUT /server-groups/:id/agent-updates",
	"POST /server-groups/:id/agent-updates/resume",
	"POST /server-groups/:id/agent-updates/run",
	"POST /server-groups/:id/assign-manager",
	"POST /server-groups/:id/assign-server",
	"POST /server-groups/:id/disband",
	"POST /server-groups/:id/remove-manager",
	"POST /server-groups/:id/remove-server",
	"POST /server-groups/:id/rules/define",
	"PUT /server-groups/:id/rules/order",
	"POST /server-groups/:id/schedules/define",
	"PATCH /server-groups/:id/settings",

	// Linux-Benutzer, Berechtigungsprofile und Regelbausteine.
	"POST /linux-users",
	"POST /linux-users/activation-links/consume",
	"DELETE /linux-users/keys/:keyId",
	"DELETE /linux-users/:id",
	"PATCH /linux-users/:id",
	"POST /linux-users/:id/activation-links/generate",
	"POST /linux-users/:id/assign-group",
	"POST /linux-users/:id/group-profile",
	"POST /linux-users/:id/keys",
	"POST /linux-users/:id/keys/generate",
	"POST /linux-users/:id/remove-from-servers",
	"POST /linux-users/:id/remove-group",
	"POST /privilege-profiles",
	"DELETE /privilege-profiles/:id",
	"PATCH /privilege-profiles/:id",
	"POST /privilege-profiles/:id/clone",
	"POST /profile-blocks",
	"DELETE /profile-blocks/:id",
	"PATCH /profile-blocks/:id",
	"POST /profile-blocks/:id/clone",
	"POST /profile-blocks/:id/preview",

	// Eigene Aktionen: Kommandos für die Demo-Server. Aus dem
	// Anwendungskatalog nur das Löschen.
	"DELETE /apps/:id",
	"POST /custom-actions",
	"DELETE /custom-actions/:id",
	"PATCH /custom-actions/:id",

	// Sicherheit der Flotte. Advisories holt LCM von festen Quellen, nicht von
	// Besucher-Zielen.
	"POST /security/advisories/poll",
	"POST /security/advisories/:id/acknowledge",
	"POST /security/update-all",
}

// DemoOpenRoutes nennt die Liste als "METHODE /api/v1/pfad".
func DemoOpenRoutes() []string {
	out := make([]string, 0, len(demoOpenRoutes))
	for _, route := range demoOpenRoutes {
		method, path, _ := strings.Cut(route, " ")
		out = append(out, method+" /api/v1"+path)
	}
	return out
}
