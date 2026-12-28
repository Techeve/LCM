package router_test

// Die Einordnung aller Routen. Sie ist die Erwartung, gegen die die Matrix
// prüft - bewusst nicht aus router.go abgeleitet, sonst bestätigte sie nur,
// was dort steht.

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/core/domain"
)

const (
	oeffentlich = "öffentlich"
	angemeldet  = "nur angemeldet"
	eigenerWeg  = "eigener Nachweis (Fahrkarte)"
)

// bereich ordnet alle Routen unter einem Pfad ein: welches Recht zum Lesen und
// welches zum Ändern nötig ist, und ob die Daten dort einem Mandanten gehören.
type bereich struct {
	lesen, schreiben string
	mandant          bool
}

var bereiche = map[string]bereich{
	"/alert-events":          {lesen: domain.PermAlertsManage, mandant: true},
	"/alert-rules":           {lesen: domain.PermAlertsManage, schreiben: domain.PermAlertsManage},
	"/alerts":                {schreiben: domain.PermAlertsManage},
	"/apikeys":               {lesen: domain.PermAPIKeysManage, schreiben: domain.PermAPIKeysManage},
	"/apps":                  {lesen: domain.PermSettingsManage, schreiben: domain.PermSettingsManage},
	"/apt-caches":            {lesen: domain.PermServersRead},
	"/audit":                 {lesen: domain.PermAuditRead},
	"/crowdsec-lapis":        {lesen: domain.PermServersRead},
	"/custom-actions":        {lesen: domain.PermRulesManage, schreiben: domain.PermSettingsManage},
	"/dashboard":             {lesen: domain.PermServersRead, mandant: true},
	"/docker":                {lesen: domain.PermPackagesRead, mandant: true},
	"/ip-allowlists":         {lesen: domain.PermServersRead},
	"/jobs":                  {lesen: domain.PermJobsRead, schreiben: domain.PermServersWrite, mandant: true},
	"/linux-users":           {lesen: domain.PermLinuxUsersRead, schreiben: domain.PermLinuxUsersWrite},
	"/metrics":               {lesen: domain.PermSettingsManage},
	"/notification-channels": {lesen: domain.PermNotificationsManage, schreiben: domain.PermNotificationsManage},
	"/packages":              {lesen: domain.PermPackagesRead, mandant: true},
	"/privilege-profiles":    {lesen: domain.PermProfilesRead, schreiben: domain.PermProfilesWrite},
	"/profile-blocks":        {lesen: domain.PermProfilesRead, schreiben: domain.PermProfilesWrite},
	"/roles":                 {lesen: domain.PermRolesRead},
	"/rules":                 {lesen: domain.PermRulesManage, schreiben: domain.PermRulesManage, mandant: true},
	"/schedules":             {schreiben: domain.PermRulesManage, mandant: true},
	"/security":              {lesen: domain.PermPackagesRead, schreiben: domain.PermServersWrite, mandant: true},
	"/server-groups":         {lesen: domain.PermGroupsRead, schreiben: domain.PermGroupsWrite, mandant: true},
	"/servers":               {lesen: domain.PermServersRead, schreiben: domain.PermServersWrite, mandant: true},
	"/settings":              {lesen: domain.PermSettingsManage, schreiben: domain.PermSettingsManage},
	"/ssh-sessions":          {lesen: domain.PermJobsRead, mandant: true},
	"/subscription":          {lesen: domain.PermSettingsManage, schreiben: domain.PermSettingsManage},
	"/system":                {lesen: domain.PermSettingsManage, schreiben: domain.PermSettingsManage},
	"/system/acme":           {lesen: domain.PermSystemEndpoints, schreiben: domain.PermSystemEndpoints},
	"/system/backups":        {lesen: domain.PermBackupsManage, schreiben: domain.PermBackupsManage},
	"/system/network":        {lesen: domain.PermSystemEndpoints, schreiben: domain.PermSystemEndpoints},
	"/system/tls":            {lesen: domain.PermSystemEndpoints, schreiben: domain.PermSystemEndpoints},
	"/users":                 {lesen: domain.PermUsersRead, schreiben: domain.PermUsersWrite},
}

// ausnahmen sind die Routen, die von ihrem Bereich abweichen.
var ausnahmen = map[string]string{
	"GET /agent/download/{arch}":                    oeffentlich,
	"GET /docs":                                     oeffentlich,
	"GET /docs/{slug}":                              oeffentlich,
	"GET /health":                                   oeffentlich,
	"GET /system/info":                              oeffentlich,
	"POST /auth/login":                              oeffentlich,
	"POST /auth/login/2fa":                          oeffentlich,
	"POST /auth/password-reset":                     oeffentlich,
	"POST /users/activation-links/consume":          oeffentlich,
	"POST /linux-users/activation-links/consume":    oeffentlich,
	"GET /events":                                   eigenerWeg,
	"GET /servers/{id}/terminal":                    eigenerWeg,
	"POST /events/ticket":                           angemeldet,
	"GET /auth/me":                                  angemeldet,
	"PATCH /auth/me/preferences":                    angemeldet,
	"POST /auth/logout":                             angemeldet,
	"POST /auth/2fa/setup":                          angemeldet,
	"POST /auth/2fa/enable":                         angemeldet,
	"POST /auth/2fa/disable":                        angemeldet,
	"PATCH /users/{id}/profile":                     angemeldet,
	"POST /users/{id}/reset-password":               angemeldet,
	"GET /system/maintenance":                       angemeldet,
	"GET /system/update-info":                       angemeldet,
	"GET /system/tls/ca.pem":                        domain.PermSettingsManage,
	"PUT /users/{id}/roles":                         domain.PermRolesWrite,
	"GET /servers/{id}/ssh-sessions":                domain.PermJobsRead,
	"POST /servers/{id}/time-check":                 domain.PermServersRead,
	"POST /servers/{id}/terminal/ticket":            domain.PermServersConsole,
	"PUT /servers/{id}/console":                     domain.PermServersConsole,
	"GET /server-groups/{id}/rules":                 domain.PermRulesManage,
	"GET /server-groups/{id}/schedules":             domain.PermRulesManage,
	"POST /server-groups/{id}/rules/define":         domain.PermRulesManage,
	"PUT /server-groups/{id}/rules/order":           domain.PermRulesManage,
	"POST /server-groups/{id}/schedules/define":     domain.PermRulesManage,
	"PUT /server-groups/{id}/agent-updates":         domain.PermRulesManage,
	"POST /server-groups/{id}/agent-updates/run":    domain.PermRulesManage,
	"POST /server-groups/{id}/agent-updates/resume": domain.PermRulesManage,
	"POST /profile-blocks/{id}/preview":             domain.PermProfilesRead,
	"POST /security/advisories/mirror":              domain.PermSettingsManage,
	"POST /security/scanner/update-db":              domain.PermSettingsManage,
}

type route struct {
	method, path string // Pfad ohne /api/v1, Parameter als {name}
	klasse       string // oeffentlich, angemeldet, eigenerWeg oder ein Recht
	mandant      bool
}

func (r route) String() string { return r.method + " " + r.path }

// url ist der Pfad für die Anfrage; /metrics liegt außerhalb der API.
func (r route) url(path string) string {
	if strings.HasPrefix(r.path, "/metrics") {
		return path
	}
	return "/api/v1" + path
}

func (r route) aendert() bool { return r.method != fiber.MethodGet }

var pfadParameter = regexp.MustCompile(`:([A-Za-z]+)`)

// laufzeitRouten liest die registrierten Routen aus Fiber (ohne die
// automatisch erzeugten HEAD-Routen).
func laufzeitRouten(app *fiber.App) []string {
	var out []string
	for _, r := range app.GetRoutes(true) {
		if r.Method == fiber.MethodHead {
			continue
		}
		path := strings.TrimRight(pfadParameter.ReplaceAllString(r.Path, "{$1}"), "/")
		out = append(out, r.Method+" "+strings.TrimPrefix(path, "/api/v1"))
	}
	sort.Strings(out)
	return out
}

// einordnen bestimmt die Klasse einer Route; ok=false heißt unbekannt.
func einordnen(key string) (route, bool) {
	method, path, _ := strings.Cut(key, " ")
	r := route{method: method, path: path}
	var b bereich
	for prefix := path; prefix != ""; prefix = prefix[:strings.LastIndex(prefix, "/")] {
		if found, ok := bereiche[prefix]; ok {
			b = found
			break
		}
	}
	r.mandant = b.mandant
	if klasse, ok := ausnahmen[key]; ok {
		r.klasse = klasse
		return r, true
	}
	r.klasse = b.schreiben
	if method == fiber.MethodGet {
		r.klasse = b.lesen
	}
	return r, r.klasse != ""
}

// matrixRouten sind alle eingeordneten Routen der App.
func matrixRouten(t *testing.T, app *fiber.App) []route {
	t.Helper()
	var out []route
	for _, key := range laufzeitRouten(app) {
		if r, ok := einordnen(key); ok {
			out = append(out, r)
		}
	}
	return out
}

func pruefeVollstaendigkeit(t *testing.T, m *matrixApp) {
	laufzeit := map[string]bool{}
	for _, key := range laufzeitRouten(m.app) {
		laufzeit[key] = true
		if _, ok := einordnen(key); !ok {
			t.Errorf("%s ist nicht eingeordnet: in matrix_routes_test.go unter bereiche (Pfad und Recht) "+
				"oder ausnahmen (öffentlich, nur angemeldet, abweichendes Recht) eintragen", key)
		}
	}
	for key := range ausnahmen {
		if !laufzeit[key] {
			t.Errorf("ausnahmen nennt %s, die Route gibt es nicht", key)
		}
	}
	// Was router.go registriert, aber der Aufbau nicht kennt, bliebe ungeprüft.
	for key := range routerRouten(t) {
		method, path, _ := strings.Cut(key, " ")
		if !laufzeit[method+" "+strings.TrimPrefix(path, "/api/v1")] {
			t.Errorf("%s steht in router.go, fehlt aber im Aufbau der Matrix: Abhängigkeit in "+
				"matrix_fixture_test.go setzen", key)
		}
	}
}
