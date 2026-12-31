package router_test

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Ein Server, den ein Gruppenverwalter anbindet, bekommt die Regeln der
// System-Gruppe sofort, ihre Linux-Benutzer erst nach Freigabe durch einen
// Admin: Der Verwalter hat dort root und könnte Passwort und Schlüssel lesen.

// attachAgent legt über die API einen Agent-Server an; das Konto von token
// bindet ihn damit an.
func attachAgent(t *testing.T, tn tenants, token, body string) (id uint, pending bool) {
	t.Helper()
	resp := doRequest(t, tn.app, "POST", "/api/v1/servers/agent", token, body)
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 201 && resp.StatusCode != 200 {
		t.Fatalf("agent anlegen: %d %s", resp.StatusCode, raw)
	}
	var out struct {
		Server struct {
			ID      uint `json:"id"`
			Pending bool `json:"system_users_pending"`
		} `json:"server"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out.Server.ID, out.Server.Pending
}

// entitled sind die Linux-Benutzer, die LCM auf den Server verteilt.
func entitled(t *testing.T, tn tenants, serverID uint) []string {
	t.Helper()
	users, err := repositories.NewLinuxUserRepository(tn.db).AssignedForServer(serverID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, u := range users {
		names = append(names, u.Username)
	}
	return names
}

func isPending(t *testing.T, tn tenants, serverID uint) bool {
	t.Helper()
	var server domain.Server
	if err := tn.db.First(&server, serverID).Error; err != nil {
		t.Fatal(err)
	}
	return server.SystemUsersPending
}

// systemUserState ist die Antwort von GET /servers/:id/system-users.
func systemUserState(t *testing.T, tn tenants, token string, serverID uint) string {
	t.Helper()
	resp := doRequest(t, tn.app, "GET", fmt.Sprintf("/api/v1/servers/%d/system-users", serverID), token, "")
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("stand lesen: %d %s", resp.StatusCode, raw)
	}
	return string(raw)
}

func approve(t *testing.T, tn tenants, token string, serverID uint) int {
	t.Helper()
	return doRequest(t, tn.app, "POST", fmt.Sprintf("/api/v1/servers/%d/system-users/approve", serverID), token, "").StatusCode
}

// managerServer: Verwalter A bindet einen Server an, der Admin ordnet ihn
// seiner Gruppe zu. Ein Benutzer ist der System-Gruppe zugeordnet.
func managerServer(t *testing.T) (tenants, uint) {
	t.Helper()
	tn := newTenants(t)
	releaseToGroup(t, tn, createLinuxUser(t, tn, "sysops"), domain.SystemGroupName)
	serverID, _ := attachAgent(t, tn, tn.a, `{"name":"neu-von-a"}`)
	var group domain.ServerGroup
	if err := tn.db.Where("name = ?", "Gruppe A").First(&group).Error; err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/server-groups/%d/assign-server", group.ID)
	if resp := doRequest(t, tn.app, "POST", path, tn.admin, fmt.Sprintf(`{"server_id":%d}`, serverID)); resp.StatusCode != 200 {
		t.Fatalf("server der gruppe zuordnen: %d", resp.StatusCode)
	}
	return tn, serverID
}

func TestSystemBenutzerWartenAufFreigabe(t *testing.T) {
	tn, serverID := managerServer(t)

	if !isPending(t, tn, serverID) {
		t.Error("der angebundene Server wartet nicht auf die Freigabe")
	}
	if names := entitled(t, tn, serverID); len(names) != 0 {
		t.Errorf("vor der Freigabe verteilt: %v", names)
	}
	// Der Verwalter erfährt, dass etwas wartet, aber keine Namen.
	if got := systemUserState(t, tn, tn.a, serverID); !strings.Contains(got, `"pending":true`) || strings.Contains(got, "sysops") {
		t.Errorf("Stand für den Verwalter: %s", got)
	}
	if got := systemUserState(t, tn, tn.admin, serverID); !strings.Contains(got, `"pending":true`) || !strings.Contains(got, "sysops") {
		t.Errorf("Stand für den Admin: %s", got)
	}

	if status := approve(t, tn, tn.a, serverID); status != 403 {
		t.Errorf("Verwalter gibt frei: %d statt 403", status)
	}
	if !isPending(t, tn, serverID) {
		t.Fatal("die abgelehnte Freigabe wirkt")
	}
	if status := approve(t, tn, tn.admin, serverID); status != 200 {
		t.Fatalf("Admin gibt frei: %d", status)
	}
	if isPending(t, tn, serverID) || !slices.Contains(entitled(t, tn, serverID), "sysops") {
		t.Error("nach der Freigabe kommt der Benutzer nicht auf den Server")
	}
	if got := systemUserState(t, tn, tn.admin, serverID); !strings.Contains(got, `"pending":false`) {
		t.Errorf("Stand nach der Freigabe: %s", got)
	}
	var entries int64
	tn.db.Table("audit_logs").Where("action = ? AND entity_id = ?", "server.approve-system-users", serverID).Count(&entries)
	if entries != 1 {
		t.Errorf("%d Audit-Einträge zur Freigabe, erwartet 1", entries)
	}
}

func TestOhneSystemBenutzerWartetNichts(t *testing.T) {
	tn := newTenants(t)
	serverID, _ := attachAgent(t, tn, tn.a, `{"name":"neu-von-a"}`)
	if got := systemUserState(t, tn, tn.admin, serverID); !strings.Contains(got, `"pending":false`) {
		t.Errorf("System-Gruppe ohne Linux-Benutzer: %s", got)
	}
}

func TestVomAdminAngebundenBrauchtKeineFreigabe(t *testing.T) {
	tn := newTenants(t)
	releaseToGroup(t, tn, createLinuxUser(t, tn, "sysops"), domain.SystemGroupName)
	serverID, pending := attachAgent(t, tn, tn.admin, `{"name":"neu-vom-admin"}`)
	if pending || !slices.Contains(entitled(t, tn, serverID), "sysops") {
		t.Errorf("wartet=%v, verteilt=%v", pending, entitled(t, tn, serverID))
	}
}

// Holt ein Verwalter für einen nie verbundenen Agent-Server ein neues Token,
// bindet er die Maschine an.
func TestNeuesTokenDurchVerwalterVerlangtFreigabe(t *testing.T) {
	tests := []struct {
		name  string
		renew func(t *testing.T, tn tenants, serverID uint)
	}{
		{"über das Anlegen", func(t *testing.T, tn tenants, _ uint) {
			attachAgent(t, tn, tn.a, `{"name":"wartet","renew":true}`)
		}},
		{"am Server", func(t *testing.T, tn tenants, serverID uint) {
			path := fmt.Sprintf("/api/v1/servers/%d/agent-token", serverID)
			if resp := doRequest(t, tn.app, "POST", path, tn.a, ""); resp.StatusCode != 200 {
				t.Fatalf("token erneuern: %d", resp.StatusCode)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tn := newTenants(t)
			serverID, _ := attachAgent(t, tn, tn.admin, `{"name":"wartet"}`)
			var user domain.User
			tn.db.Where("username = ?", "mandant-a").First(&user)
			addServerToGroup(t, tn.db, "Gruppe C", serverID, &user)

			tc.renew(t, tn, serverID)
			if !isPending(t, tn, serverID) {
				t.Error("der Server wartet nicht auf die Freigabe")
			}
		})
	}
}

// Liegen Konten der System-Gruppe auf einem verbundenen Agent-Server, stellt
// das neue Token nur ein Admin aus.
func TestNeuesTokenMitSystemBenutzernNurFuerAdmins(t *testing.T) {
	tn := newTenants(t)
	serverID, _ := attachAgent(t, tn, tn.admin, `{"name":"laeuft"}`)
	var user domain.User
	tn.db.Where("username = ?", "mandant-a").First(&user)
	addServerToGroup(t, tn.db, "Gruppe C", serverID, &user)
	releaseToGroup(t, tn, createLinuxUser(t, tn, "sysops"), domain.SystemGroupName)
	if err := tn.db.Model(&domain.Server{}).Where("id = ?", serverID).Update("agent_last_seen_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}

	resp := doRequest(t, tn.app, "POST", fmt.Sprintf("/api/v1/servers/%d/agent-token", serverID), tn.a, "")

	if resp.StatusCode != 403 {
		t.Errorf("Status %d, erwartet 403", resp.StatusCode)
	}
	assertErrorCode(t, resp, "server.agent_token_admin_only")
}

// Die Freigabe ist der einzige Weg: Weder die Einstellungen noch die Gruppen
// noch ein neues Token ändern das Kennzeichen.
func TestVerwalterAendertDasKennzeichenNichtAufUmwegen(t *testing.T) {
	tn, serverID := managerServer(t)
	var system domain.ServerGroup
	tn.db.Where("is_system = ?", true).First(&system)

	requests := []struct{ method, path, body string }{
		{"PATCH", fmt.Sprintf("/api/v1/servers/%d/settings", serverID), `{"system_users_pending":false,"user_sync_disabled":false}`},
		{"POST", fmt.Sprintf("/api/v1/server-groups/%d/remove-server", system.ID), fmt.Sprintf(`{"server_id":%d}`, serverID)},
		{"POST", fmt.Sprintf("/api/v1/server-groups/%d/assign-server", system.ID), fmt.Sprintf(`{"server_id":%d}`, serverID)},
		{"POST", "/api/v1/servers/agent", `{"name":"neu-von-a","renew":true,"system_users_pending":false}`},
		{"POST", fmt.Sprintf("/api/v1/servers/%d/agent-token", serverID), `{"system_users_pending":false}`},
	}
	for _, req := range requests {
		doRequest(t, tn.app, req.method, req.path, tn.a, req.body)
		if !isPending(t, tn, serverID) {
			t.Fatalf("%s %s hebt das Kennzeichen auf", req.method, req.path)
		}
	}
	if names := entitled(t, tn, serverID); len(names) != 0 {
		t.Errorf("trotz fehlender Freigabe verteilt: %v", names)
	}
}
