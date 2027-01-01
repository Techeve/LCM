package router_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// lies ruft einen Endpunkt ab und liefert den Rumpf.
func (tn tenants) lies(t *testing.T, token, path string) string {
	t.Helper()
	resp := doRequest(t, tn.app, "GET", path, token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Die Befehle einer eigenen Aktion können Zugangsdaten in jeder Schreibweise
// enthalten. Wer sie nur auswählen darf, bekommt Name und Beschreibung.
func TestEigeneAktionZeigtBefehleNurMitSchreibrecht(t *testing.T) {
	tn := newTenants(t)
	body := `{"name":"deploy","description":"Neue Fassung","commands":"./deploy eigenes-format:streng-geheim\nsystemctl restart app"}`
	if r := doRequest(t, tn.app, "POST", "/api/v1/custom-actions", tn.admin, body); r.StatusCode != http.StatusCreated {
		t.Fatalf("anlegen: %d", r.StatusCode)
	}

	manager := tn.lies(t, tn.a, "/api/v1/custom-actions")
	if strings.Contains(manager, "streng-geheim") || strings.Contains(manager, "systemctl restart app") {
		t.Errorf("manager sieht die befehle: %s", manager)
	}
	if !strings.Contains(manager, "deploy") || !strings.Contains(manager, "Neue Fassung") {
		t.Errorf("name oder beschreibung fehlt: %s", manager)
	}
	if admin := tn.lies(t, tn.admin, "/api/v1/custom-actions"); !strings.Contains(admin, "streng-geheim") {
		t.Errorf("admin sieht die befehle nicht mehr: %s", admin)
	}
}

// Die Gruppenansicht nennt Betreuer und Linux-Benutzer beim Namen. Adressen und
// Anmeldedaten gehören der Benutzerverwaltung.
func TestGruppeZeigtPersonenNurMitRecht(t *testing.T) {
	tn := newTenants(t)
	var group domain.ServerGroup
	if err := tn.db.Where("name = ?", "Gruppe A").First(&group).Error; err != nil {
		t.Fatal(err)
	}
	if err := tn.db.Model(&domain.User{}).Where("username_bidx <> ''").Update("first_name", "Vorname").Error; err != nil {
		t.Fatal(err)
	}
	linux := &domain.LinuxUser{Username: "betrieb", FullName: "Voller Name", Email: "betrieb@example.org", Active: true}
	if err := tn.db.Create(linux).Error; err != nil {
		t.Fatal(err)
	}
	if err := tn.db.Model(&group).Association("LinuxUsers").Append(linux); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server-groups/" + strconv.FormatUint(uint64(group.ID), 10)

	var view struct {
		Managers   []map[string]any `json:"managers"`
		LinuxUsers []map[string]any `json:"linux_users"`
		Servers    []map[string]any `json:"servers"`
	}
	if err := json.Unmarshal([]byte(tn.lies(t, tn.a, path)), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Managers) != 1 || view.Managers[0]["username"] != "mandant-a" || len(view.Servers) != 1 ||
		len(view.LinuxUsers) != 1 || view.LinuxUsers[0]["username"] != "betrieb" {
		t.Fatalf("ansicht: %+v", view)
	}
	for _, field := range []string{"email", "totp_enabled", "last_login_at", "active"} {
		if _, ok := view.Managers[0][field]; ok {
			t.Errorf("betreuer mit feld %s", field)
		}
	}
	if len(view.LinuxUsers[0]) != 2 {
		t.Errorf("linux-benutzer mit mehr als name und kennung: %v", view.LinuxUsers[0])
	}

	admin := tn.lies(t, tn.admin, path)
	for _, want := range []string{`"totp_enabled"`, `"betrieb@example.org"`} {
		if !strings.Contains(admin, want) {
			t.Errorf("admin ohne %s", want)
		}
	}
}

// Welche Systeme sich spiegeln ließen, ergibt sich aus allen Servern. Das
// erfährt nur, wer alle sehen darf.
func TestSpiegelbareSystemeNurFuerAlleSichtbar(t *testing.T) {
	m := baueMatrixApp(t)
	manager := m.neuesKonto(t, "betreuer", m.rolle(t, domain.RoleManager))
	admin := m.adminKonto(t)
	for _, path := range []string{"/api/v1/security/advisories/status", "/api/v1/security/advisories"} {
		for key, want := range map[string]bool{manager.key: false, admin.key: true} {
			got := m.rufe(t, key, "GET", path, "")
			if got.status != http.StatusOK || strings.Contains(got.rumpf, `"mirrorable"`) != want {
				t.Errorf("%s: %d, mirrorable erwartet %v: %s", path, got.status, want, got.rumpf)
			}
		}
	}
}

// Ein Server kann in Gruppen mehrerer Betreuer stehen. Jeder sieht an ihm nur
// die Gruppen, die er selbst betreut, und kann nach fremden nicht filtern.
func TestServerNenntKeineFremdenGruppen(t *testing.T) {
	tn := newTenants(t)
	var other domain.User
	if err := tn.db.Joins("JOIN server_group_managers m ON m.user_id = users.id").
		Joins("JOIN server_groups g ON g.id = m.server_group_id AND g.name = ?", "Gruppe B").First(&other).Error; err != nil {
		t.Fatal(err)
	}
	addServerToGroup(t, tn.db, "Gemeinsam", tn.serverA, &other)
	addServerToGroup(t, tn.db, "Intern", tn.serverA, nil)
	var foreign domain.ServerGroup
	if err := tn.db.Where("name = ?", "Intern").First(&foreign).Error; err != nil {
		t.Fatal(err)
	}
	server := "/api/v1/servers/" + strconv.FormatUint(uint64(tn.serverA), 10)

	for _, path := range []string{"/api/v1/servers", server} {
		body := tn.lies(t, tn.a, path)
		if !strings.Contains(body, "Gruppe A") || strings.Contains(body, "Gemeinsam") || strings.Contains(body, "Intern") {
			t.Errorf("manager, %s: %s", path, body)
		}
		if body := tn.lies(t, tn.admin, path); !strings.Contains(body, "Gemeinsam") || !strings.Contains(body, "Intern") {
			t.Errorf("admin, %s: %s", path, body)
		}
	}
	filtered := "/api/v1/servers?group_id=" + strconv.FormatUint(uint64(foreign.ID), 10)
	if body := tn.lies(t, tn.a, filtered); strings.Contains(body, "web-a") {
		t.Errorf("filter nach fremder gruppe verrät die zugehörigkeit: %s", body)
	}
	if body := tn.lies(t, tn.admin, filtered); !strings.Contains(body, "web-a") {
		t.Errorf("admin, filter: %s", body)
	}
}
