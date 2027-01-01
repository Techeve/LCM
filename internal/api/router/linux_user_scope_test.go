package router_test

import (
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"LCM/internal/core/domain"
)

// TestLinuxBenutzerNurMitFreigabeZuweisen: Der Katalog der Linux-Benutzer ist
// mandantenübergreifend, und mit der Zuweisung landen Schlüssel und Passwort
// auf dem Server. Ein Gruppenverwalter holt deshalb nur Benutzer auf seine
// Server, die ein Admin einer seiner Gruppen zugeordnet hat.
func TestLinuxBenutzerNurMitFreigabeZuweisen(t *testing.T) {
	tn := newTenants(t)
	assign := func(token string, serverID, userID uint) (int, string) {
		t.Helper()
		resp := doRequest(t, tn.app, "POST", fmt.Sprintf("/api/v1/servers/%d/assign-user", serverID), token,
			fmt.Sprintf(`{"linux_user_id":%d}`, userID))
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	released := createLinuxUser(t, tn, "frei")
	releaseToGroup(t, tn, released, "Gruppe A")
	foreign := createLinuxUser(t, tn, "fremd")
	releaseToGroup(t, tn, foreign, "Gruppe B")
	// Eine direkte Zuordnung ist keine Freigabe, auch nicht auf dem eigenen Server.
	direct := createLinuxUser(t, tn, "direkt")
	if status, body := assign(tn.admin, tn.serverA, direct); status != 200 {
		t.Fatalf("admin weist zu: %d %s", status, body)
	}

	if status, body := assign(tn.a, tn.serverA, released); status != 200 {
		t.Errorf("freigegebener Benutzer: %d %s", status, body)
	}
	unknownStatus, unknownBody := assign(tn.a, tn.serverA, 9999)
	if unknownStatus != 404 {
		t.Errorf("unbekannte ID: %d %s", unknownStatus, unknownBody)
	}
	for name, id := range map[string]uint{"fremde Gruppe": foreign, "nur direkt zugeordnet": direct} {
		if status, body := assign(tn.a, tn.serverA, id); status != unknownStatus || body != unknownBody {
			t.Errorf("%s: %d %s, erwartet wie unbekannt", name, status, body)
		}
	}
	var rows int64
	tn.db.Table("server_linux_users").Where("server_id = ? AND linux_user_id = ?", tn.serverA, foreign).Count(&rows)
	if rows != 0 {
		t.Error("abgelehnte Zuweisung gespeichert")
	}
	if status, body := assign(tn.admin, tn.serverA, foreign); status != 200 {
		t.Errorf("admin ohne Einschränkung: %d %s", status, body)
	}
}

func createLinuxUser(t *testing.T, tn tenants, name string) uint {
	t.Helper()
	resp := doRequest(t, tn.app, "POST", "/api/v1/linux-users", tn.admin, `{"username":"`+name+`","shell":"/bin/bash"}`)
	if resp.StatusCode != 201 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("linux-user %s anlegen: %d %s", name, resp.StatusCode, body)
	}
	var user struct {
		ID uint `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		t.Fatal(err)
	}
	return user.ID
}

func releaseToGroup(t *testing.T, tn tenants, userID uint, group string) {
	t.Helper()
	var g domain.ServerGroup
	if err := tn.db.Where("name = ?", group).First(&g).Error; err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/linux-users/%d/assign-group", userID)
	resp := doRequest(t, tn.app, "POST", path, tn.admin, fmt.Sprintf(`{"group_id":%d}`, g.ID))
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("gruppe zuordnen: %d %s", resp.StatusCode, body)
	}
}

// TestVomServerNehmenNurZugeordneteBenutzer: Offene Aktivierungslinks verfallen
// nur, wenn der Benutzer wirklich zum Server gehört. Sonst könnte ein
// Gruppenverwalter mit geratenen Nummern die Links fremder Konten entwerten.
func TestVomServerNehmenNurZugeordneteBenutzer(t *testing.T) {
	tn := newTenants(t)
	foreign := createLinuxUser(t, tn, "fremd")
	releaseToGroup(t, tn, foreign, "Gruppe B")
	link := doRequest(t, tn.app, "POST", fmt.Sprintf("/api/v1/linux-users/%d/activation-links/generate", foreign), tn.admin, `{}`)
	if link.StatusCode >= 300 {
		body, _ := io.ReadAll(link.Body)
		t.Fatalf("link ausstellen: %d %s", link.StatusCode, body)
	}
	remove := func(token string, userID uint) (int, string) {
		t.Helper()
		resp := doRequest(t, tn.app, "POST", fmt.Sprintf("/api/v1/servers/%d/remove-user", tn.serverA), token,
			fmt.Sprintf(`{"linux_user_id":%d}`, userID))
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	unknownStatus, unknownBody := remove(tn.a, 9999)
	if unknownStatus != 404 {
		t.Errorf("unbekannte ID: %d %s", unknownStatus, unknownBody)
	}
	for name, token := range map[string]string{"Gruppenverwalter": tn.a, "Admin": tn.admin} {
		if status, body := remove(token, foreign); status != unknownStatus || body != unknownBody {
			t.Errorf("%s, nicht zugeordnet: %d %s, erwartet wie unbekannt", name, status, body)
		}
	}
	var links int64
	tn.db.Model(&domain.LinuxUserActivation{}).Where("linux_user_id = ?", foreign).Count(&links)
	if links != 1 {
		t.Errorf("offene Links = %d, erwartet 1", links)
	}
}
