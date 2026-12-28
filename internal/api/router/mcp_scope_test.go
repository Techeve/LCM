package router_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/router"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/mcp"
)

// mcpTenants sind die zwei Mandanten samt der MCP-Schnittstelle, verdrahtet wie
// in cmd/app/main.go.
type mcpTenants struct {
	tenants
	mcp  *fiber.App
	keys *services.APIKeyService
}

func newMCPTenants(t *testing.T) mcpTenants {
	t.Helper()
	var deps router.Deps
	tn := newTenants(t, func(d *router.Deps) { deps = *d })
	app := fiber.New()
	app.Post("/mcp", mcp.NewHandler(services.MCPAuth(deps.APIKeys, deps.Servers, deps.Settings), "LCM", "test").Fiber())
	return mcpTenants{tenants: tn, mcp: app, keys: deps.APIKeys}
}

func (m mcpTenants) user(t *testing.T, name string) domain.User {
	t.Helper()
	var user domain.User
	if err := m.db.Preload("Roles").Where("username = ?", name).First(&user).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func (m mcpTenants) key(t *testing.T, username, scope string) string {
	t.Helper()
	key, _, err := m.keys.Create("mcp "+username, m.user(t, username).ID, scope, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// call ruft ein Werkzeug und liefert HTTP-Status und Text des Ergebnisses.
func (m mcpTenants) call(t *testing.T, key, tool, server string) (int, string) {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"server":%q}}}`,
		tool, server)
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := m.mcp.Test(req, testRequestConfig())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var rpc struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if resp.StatusCode != 200 {
		return resp.StatusCode, string(raw)
	}
	if err := json.Unmarshal(raw, &rpc); err != nil || len(rpc.Result.Content) != 1 {
		t.Fatalf("%s: unerwartete Antwort %s", tool, raw)
	}
	return resp.StatusCode, rpc.Result.Content[0].Text
}

// Jedes Werkzeug und jeder Weg zu einem Server endet am Sichtbereich des
// Besitzers; ein fremder Server verhält sich wie ein unbekannter.
func TestMCPSchluesselSiehtNurDenSichtbereichDesBesitzers(t *testing.T) {
	m := newMCPTenants(t)
	a, admin := m.key(t, "mandant-a", domain.APIKeyScopeMCP), m.key(t, "admin", domain.APIKeyScopeMCP)
	id := func(server uint) string { return fmt.Sprint(server) }

	cases := []struct {
		name, key, tool, server string
		contains, missing       string
	}{
		{"Verwalter listet nur eigene", a, "list_servers", "", `"web-a"`, "web-b"},
		{"Verwalter zählt nur eigene", a, "fleet_summary", "", `"total": 1`, "web-b"},
		{"eigener Server per Name", a, "get_server", "web-a", `"name": "web-a"`, "Kein Server"},
		{"eigener Server per Nummer", a, "get_server", id(m.serverA), `"name": "web-a"`, "Kein Server"},
		{"fremder Server per Name", a, "get_server", "web-b", `Kein Server mit ID/Name "web-b" gefunden`, "os_name"},
		{"fremder Server per Nummer", a, "get_server", id(m.serverB), "Kein Server mit ID/Name", "web-b"},
		{"Admin listet alle", admin, "list_servers", "", `"web-b"`, "Kein Server"},
		{"Admin zählt alle", admin, "fleet_summary", "", `"total": 2`, "Kein Server"},
		{"Admin liest per Name", admin, "get_server", "web-b", `"name": "web-b"`, "Kein Server"},
	}
	for _, tc := range cases {
		status, text := m.call(t, tc.key, tc.tool, tc.server)
		if status != 200 || !strings.Contains(text, tc.contains) || strings.Contains(text, tc.missing) {
			t.Errorf("%s: %d %s", tc.name, status, text)
		}
	}
}

// Die Rechte des Besitzers gelten je Anfrage: Wer sie nach dem Erzeugen des
// Schlüssels verliert oder eine Pflicht offen hat, kommt mit ihm nicht weiter.
func TestMCPSchluesselFolgtDemBesitzer(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, m mcpTenants, user domain.User) error
		status int
	}{
		{"unverändert", nil, 200},
		{"ohne servers:read", func(_ *testing.T, m mcpTenants, user domain.User) error {
			return m.db.Model(&user).Association("Roles").Clear()
		}, 403},
		{"Passwortwechsel offen", func(_ *testing.T, m mcpTenants, user domain.User) error {
			return m.db.Model(&user).Update("must_change_password", true).Error
		}, 403},
		{"2FA-Einrichtung offen", func(_ *testing.T, m mcpTenants, _ domain.User) error {
			return m.db.Model(&domain.GlobalSettings{}).Where("id = ?", 1).
				Updates(domain.GlobalSettings{Require2FARoles: domain.RoleManager}).Error
		}, 403},
		{"Konto deaktiviert", func(_ *testing.T, m mcpTenants, user domain.User) error {
			return m.db.Model(&user).Update("active", false).Error
		}, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMCPTenants(t)
			key := m.key(t, "mandant-a", domain.APIKeyScopeMCP)
			if tc.change != nil {
				if err := tc.change(t, m, m.user(t, "mandant-a")); err != nil {
					t.Fatal(err)
				}
			}
			if status, text := m.call(t, key, "list_servers", ""); status != tc.status {
				t.Errorf("%d %s, erwartet %d", status, text, tc.status)
			}
		})
	}
}

// Nur Schlüssel mit Scope mcp öffnen die Schnittstelle.
func TestMCPNimmtNurMCPSchluessel(t *testing.T) {
	m := newMCPTenants(t)
	for _, scope := range []string{domain.APIKeyScopeRead, domain.APIKeyScopeReadWrite} {
		if status, _ := m.call(t, m.key(t, "admin", scope), "list_servers", ""); status != 401 {
			t.Errorf("Scope %s: %d, erwartet 401", scope, status)
		}
	}
}

// Ein zurückgestufter Administrator liest mit seinem alten Schlüssel nur noch
// die Server seiner Gruppen.
func TestMCPSchluesselNachRueckstufung(t *testing.T) {
	m := newMCPTenants(t)
	a := m.user(t, "mandant-a")
	var adminRole domain.Role
	if err := m.db.Where("name = ?", domain.RoleAdmin).First(&adminRole).Error; err != nil {
		t.Fatal(err)
	}
	managerRoles := a.Roles
	if err := m.db.Model(&a).Association("Roles").Replace(&adminRole); err != nil {
		t.Fatal(err)
	}
	key := m.key(t, "mandant-a", domain.APIKeyScopeMCP)
	if _, text := m.call(t, key, "list_servers", ""); !strings.Contains(text, "web-b") {
		t.Fatalf("als Administrator: %s", text)
	}
	if err := m.db.Model(&a).Association("Roles").Replace(managerRoles); err != nil {
		t.Fatal(err)
	}
	if _, text := m.call(t, key, "list_servers", ""); strings.Contains(text, "web-b") || !strings.Contains(text, "web-a") {
		t.Errorf("nach der Rückstufung: %s", text)
	}
}
