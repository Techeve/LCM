package router_test

// Öffentliche Demo: Jeder kennt dort die Zugangsdaten. Für jede ändernde Route
// steht deshalb fest, ob die Demo sie sperrt oder erlaubt - eine neue Route
// zwingt zu dieser Entscheidung.

import (
	"strings"
	"testing"

	"LCM/internal/api/router"
)

// demoGesperrt: Ein Stern am Ende gilt für alles darunter. Neue Routen dort
// sind damit von selbst als „gesperrt" eingeordnet und müssen es auch sein.
var demoGesperrt = []string{
	"* /users*",
	"* /auth/2fa/*",
	"* /auth/password-reset*",
	"* /apikeys*",
	"* /notification-channels*",
	"* /settings*",
	"* /subscription*",
	"* /system/backups*",
	"GET /system/backups/{name}/download",
	"* /system/self-update",
	"POST /servers/probe",
	"POST /servers/join",
	"POST /servers/dsm/probe",
	"POST /servers/{id}/reconnect",
	"POST /servers/{id}/dns-test",
	"POST /servers/{id}/port-scan",
	// Ausgehende Verbindungen zu Zielen, die der Besucher wählt.
	"POST /servers/dsm",
	"POST /servers/routeros",
	"PUT /system/acme",
	"POST /system/acme/issue",
	"POST /system/acme/dns-test",
	// Wer das ändert, sperrt alle anderen Besucher aus.
	"PUT /system/network/{endpoint}",
	"POST /system/tls/certificates",
	"DELETE /system/tls/certificates/{id}",
	// Die Instanz selbst.
	"POST /system/acme/names-notice/ack",
	"POST /system/logs/level",
	"POST /system/schedules/kind/{kind}/trigger-now",
	"POST /system/schedules/{id}/trigger-now",
	"POST /system/tls/reload",
	"POST /system/update-check",
	"POST /security/advisories/mirror",
	"POST /security/scanner/update-db",
	"* /servers/{id}/lcm-host/*",
	// latest_source: Diese Adresse ruft LCM selbst ab.
	"POST /apps",
	"PUT /apps/{id}",
}

// demoErlaubt: alles andere Ändernde, eine Route je Zeile.
const demoErlaubt = `
	DELETE /alert-rules/{id}
	DELETE /apps/{id}
	DELETE /custom-actions/{id}
	DELETE /linux-users/keys/{keyId}
	DELETE /linux-users/{id}
	DELETE /privilege-profiles/{id}
	DELETE /profile-blocks/{id}
	DELETE /rules/{id}/remove
	DELETE /schedules/{id}/remove
	DELETE /servers/{id}/hardened-paths/{pathId}
	DELETE /servers/{id}/packages/pins/{pinId}
	PATCH /alert-rules/{id}
	PATCH /auth/me/preferences
	PATCH /custom-actions/{id}
	PATCH /linux-users/{id}
	PATCH /privilege-profiles/{id}
	PATCH /profile-blocks/{id}
	PATCH /rules/{id}/update
	PATCH /schedules/{id}/update
	PATCH /server-groups/{id}/settings
	PATCH /servers/{id}/settings
	POST /alert-rules
	POST /alerts/evaluate
	POST /auth/login
	POST /auth/login/2fa
	POST /auth/logout
	POST /custom-actions
	POST /events/ticket
	POST /jobs/{id}/abort
	POST /linux-users
	POST /linux-users/activation-links/consume
	POST /linux-users/{id}/activation-links/generate
	POST /linux-users/{id}/assign-group
	POST /linux-users/{id}/group-profile
	POST /linux-users/{id}/keys
	POST /linux-users/{id}/keys/generate
	POST /linux-users/{id}/remove-from-servers
	POST /linux-users/{id}/remove-group
	POST /privilege-profiles
	POST /privilege-profiles/{id}/clone
	POST /profile-blocks
	POST /profile-blocks/{id}/clone
	POST /profile-blocks/{id}/preview
	POST /rules/{id}/disable
	POST /rules/{id}/enable
	POST /rules/{id}/trigger-now
	POST /schedules/{id}/disable
	POST /schedules/{id}/enable
	POST /schedules/{id}/trigger-now
	POST /security/advisories/poll
	POST /security/advisories/{id}/acknowledge
	POST /security/update-all
	POST /server-groups/create
	POST /server-groups/{id}/agent-updates/resume
	POST /server-groups/{id}/agent-updates/run
	POST /server-groups/{id}/assign-manager
	POST /server-groups/{id}/assign-server
	POST /server-groups/{id}/disband
	POST /server-groups/{id}/remove-manager
	POST /server-groups/{id}/remove-server
	POST /server-groups/{id}/rules/define
	POST /server-groups/{id}/schedules/define
	POST /servers/agent
	POST /servers/{id}/acl/install
	POST /servers/{id}/agent-token
	POST /servers/{id}/agent-update
	POST /servers/{id}/apps/{slug}/{action}
	POST /servers/{id}/apt-cache/permanent-cache
	POST /servers/{id}/apt-cache/restart
	POST /servers/{id}/apt-proxy
	POST /servers/{id}/assign-user
	POST /servers/{id}/capabilities/{category}/retry
	POST /servers/{id}/decommission
	POST /servers/{id}/deep-scan
	POST /servers/{id}/deep-scan/install-tools
	POST /servers/{id}/dns
	POST /servers/{id}/docker/compose-update
	POST /servers/{id}/docker/cve-relevance
	POST /servers/{id}/docker/prune
	POST /servers/{id}/docker/pull
	POST /servers/{id}/docker/pull-all
	POST /servers/{id}/docker/refresh
	POST /servers/{id}/docker/remove-image
	POST /servers/{id}/dsm/apply
	POST /servers/{id}/firewall
	POST /servers/{id}/firewall/openings/remove
	POST /servers/{id}/harden-ssh
	POST /servers/{id}/hardened-paths
	POST /servers/{id}/hardened-paths/bulk
	POST /servers/{id}/kernels/cleanup
	POST /servers/{id}/listening-ports/scan
	POST /servers/{id}/ntp
	POST /servers/{id}/packages/autoremove
	POST /servers/{id}/packages/pins
	POST /servers/{id}/packages/pins/apply
	POST /servers/{id}/packages/pins/kernel
	POST /servers/{id}/packages/refresh
	POST /servers/{id}/packages/remove
	POST /servers/{id}/packages/repair
	POST /servers/{id}/packages/update
	POST /servers/{id}/packages/upgrade-all
	POST /servers/{id}/packages/upgrade-security
	POST /servers/{id}/reboot
	POST /servers/{id}/refresh-all
	POST /servers/{id}/refresh-hardware
	POST /servers/{id}/remove-user
	POST /servers/{id}/repositories/add
	POST /servers/{id}/repositories/https-check
	POST /servers/{id}/repositories/revert-https
	POST /servers/{id}/repositories/secure
	POST /servers/{id}/restrict-sudo
	POST /servers/{id}/rotate-key
	POST /servers/{id}/security-tool
	POST /servers/{id}/security-tool/manage
	POST /servers/{id}/snaps/refresh
	POST /servers/{id}/snaps/refresh-all
	POST /servers/{id}/snaps/remove
	POST /servers/{id}/ssh-2fa
	POST /servers/{id}/ssh-port
	POST /servers/{id}/ssh-root-login
	POST /servers/{id}/sync-users
	POST /servers/{id}/system-users/approve
	POST /servers/{id}/terminal/ticket
	POST /servers/{id}/time-check
	POST /servers/{id}/timezone
	POST /servers/{id}/unharden-ssh
	POST /servers/{id}/users/disable
	POST /servers/{id}/users/enable
	POST /servers/{id}/users/refresh
	POST /servers/{id}/users/remove
	POST /servers/{id}/vulnerabilities/scan
	POST /system/release-notes/seen
	PUT /server-groups/{id}/agent-updates
	PUT /server-groups/{id}/rules/order
	PUT /servers/{id}/console
	PUT /servers/{id}/volumes/monitor
`

// demoSperrt sagt, ob die Route unter eine Sperre der Tabelle fällt. Lesende
// Routen fallen nur unter einen ausdrücklichen Eintrag.
func demoSperrt(r route) bool {
	for _, eintrag := range demoGesperrt {
		method, path, _ := strings.Cut(eintrag, " ")
		if method != r.method && (method != "*" || !r.aendert()) {
			continue
		}
		prefix, offen := strings.CutSuffix(path, "*")
		if r.path == path || (offen && strings.HasPrefix(r.path, prefix)) {
			return true
		}
	}
	return false
}

func pruefeDemo(t *testing.T) {
	t.Parallel()
	m := baueMatrixApp(t, func(d *router.Deps) { d.DemoPublic = true })
	admin := m.adminKonto(t)
	erlaubt := map[string]bool{}
	for _, zeile := range strings.Split(demoErlaubt, "\n") {
		if zeile = strings.TrimSpace(zeile); zeile != "" {
			erlaubt[zeile] = true
		}
	}
	for _, r := range matrixRouten(t, m.app) {
		gesperrt := demoSperrt(r)
		if !gesperrt && !r.aendert() {
			continue
		}
		if gesperrt == erlaubt[r.String()] {
			t.Errorf("%s: in matrix_demo_test.go genau einmal einordnen (demoGesperrt oder demoErlaubt)", r)
		}
		delete(erlaubt, r.String())
		pruefeDemoAntwort(t, m, admin, r, gesperrt)
	}
	for zeile := range erlaubt {
		t.Errorf("demoErlaubt nennt %q, die Route gibt es nicht", zeile)
	}
}

// pruefeDemoAntwort schickt einen unbrauchbaren Rumpf an unbekannte IDs: Die
// Sperre greift davor, sonst passiert nichts.
func pruefeDemoAntwort(t *testing.T, m *matrixApp, admin konto, r route, gesperrt bool) {
	t.Helper()
	body := ""
	if r.aendert() {
		body = "{"
	}
	got := m.rufe(t, admin.key, r.method, r.url(parameter.ReplaceAllString(r.path, "999999")), body)
	switch {
	case gesperrt && got.code != "demo.disabled":
		t.Errorf("%s: die öffentliche Demo sperrt das nicht (%s)", r, got)
	case !gesperrt && got.code == "demo.disabled":
		t.Errorf("%s ist als erlaubt eingeordnet, die Demo sperrt es aber", r)
	}
}
