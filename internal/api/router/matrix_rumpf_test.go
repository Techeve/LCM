package router_test

// Gültige Rümpfe: Ohne sie bräche eine Route schon an der Eingabeprüfung ab,
// bevor sie nach dem Objekt sucht.

// ruempfe nennt je Route den Rumpf; Kennungen und Namen darin gehören zu md.
var ruempfe = map[string]func(md mandant) string{
	"POST /server-groups/{id}/assign-server":      func(md mandant) string { return `{"server_id":` + id(md.server) + `}` },
	"POST /server-groups/{id}/remove-server":      func(md mandant) string { return `{"server_id":` + id(md.server) + `}` },
	"POST /server-groups/{id}/assign-manager":     func(md mandant) string { return `{"user_id":` + id(md.user) + `}` },
	"POST /server-groups/{id}/remove-manager":     func(md mandant) string { return `{"user_id":` + id(md.user) + `}` },
	"POST /server-groups/{id}/schedules/define":   fest(`{"name":"plan","cron_expr":"0 1 * * *"}`),
	"POST /servers/{id}/assign-user":              func(md mandant) string { return `{"linux_user_id":` + id(md.linuxUser) + `}` },
	"POST /servers/{id}/remove-user":              func(md mandant) string { return `{"linux_user_id":` + id(md.linuxUser) + `}` },
	"POST /servers/{id}/docker/compose-update":    func(md mandant) string { return `{"project":"projekt-` + md.marke + `"}` },
	"POST /servers/{id}/docker/cve-relevance":     func(md mandant) string { return `{"name":"container-` + md.marke + `","relevant":true}` },
	"POST /servers/{id}/docker/pull":              func(md mandant) string { return `{"image":"image-` + md.marke + `:1"}` },
	"POST /servers/{id}/docker/remove-image":      func(md mandant) string { return `{"image":"image-` + md.marke + `:1"}` },
	"POST /servers/{id}/dsm/apply":                fest(`{"keys":["csp"]}`),
	"POST /servers/{id}/firewall":                 fest(`{"enable":true}`),
	"POST /servers/{id}/firewall/openings/remove": fest(`{"openings":[{"kind":"protocol","entry":"gre"}]}`),
	"POST /servers/{id}/hardened-paths/bulk":      fest(`{"targets":[{"path":"/srv/daten","group":"root"}]}`),
	"POST /servers/{id}/repositories/add":         fest(`{"key":"docker"}`),
	"POST /servers/{id}/ssh-root-login":           fest(`{"disabled":true}`),
}

func fest(body string) func(mandant) string { return func(mandant) string { return body } }

// ohneGegenprobe sind Routen, bei denen auch das eigene Objekt wie ein
// unbekanntes antwortet, mit Grund.
var ohneGegenprobe = map[string]string{}

func rumpfFuer(r route, md mandant) string {
	if f, ok := ruempfe[r.String()]; ok {
		return f(md)
	}
	if r.aendert() {
		return "{}"
	}
	return ""
}
