package router_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/totp"
	"LCM/internal/storage/repositories"
)

// consoleUser legt eine Rolle an, die NUR die Konsole und das Lesen von Servern
// erlaubt, und einen Benutzer damit - ohne Gruppenzuordnung, also mit leerem
// Sichtbereich.
func consoleUser(t *testing.T, app *fiber.App, db *gorm.DB) string {
	t.Helper()
	roles := repositories.NewRoleRepository(db)
	role := &domain.Role{Name: "konsole", Description: "nur Konsole"}
	if err := roles.Create(role); err != nil {
		t.Fatal(err)
	}
	var perms []domain.Permission
	for _, code := range []string{domain.PermServersRead, domain.PermServersConsole} {
		p, err := roles.EnsurePermission(code, code)
		if err != nil {
			t.Fatal(err)
		}
		perms = append(perms, *p)
	}
	if err := roles.SetPermissions(role, perms); err != nil {
		t.Fatal(err)
	}
	users := services.NewUserService(repositories.NewUserRepository(db), roles)
	if _, err := users.CreateUser("konsole", "", "Regen9-Amsel!Turmfalk", "", "", []string{"konsole"}, "test"); err != nil {
		t.Fatal(err)
	}
	return loginToken(t, app, "konsole", "Regen9-Amsel!Turmfalk")
}

// TestTerminalFahrkarteNurImSichtbereich: Das Konsolen-Recht allein reicht
// nicht - die Fahrkarte gibt es nur für Server, die der Benutzer sehen darf.
// Connect öffnet mit ScopeAll und verlässt sich auf genau diese Prüfung.
func TestTerminalFahrkarteNurImSichtbereich(t *testing.T) {
	app, db := buildTestApp(t, 0, nil)
	if err := repositories.NewServerRepository(db).Create(&domain.Server{Name: "fremd", Host: "fremd.test", SSHPort: 22}); err != nil {
		t.Fatal(err)
	}
	var server domain.Server
	if err := db.Where("name_bidx = ?", repositories.BlindIndex("fremd")).First(&server).Error; err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/servers/%d/terminal/ticket", server.ID)

	konsole := consoleUser(t, app, db)
	if r := doRequest(t, app, "POST", path, konsole, ""); r.StatusCode != 404 {
		t.Errorf("Server außerhalb des Sichtbereichs: erwartet 404, bekam %d", r.StatusCode)
	}
	admin := loginToken(t, app, "admin", "test-admin-passwort")
	if r := doRequest(t, app, "POST", path, admin, ""); r.StatusCode != 200 {
		t.Errorf("Admin sieht alles: erwartet 200, bekam %d", r.StatusCode)
	}
}

// TestEigeneEmailNurMitPasswort: Die E-Mail-Adresse empfängt den Passwort-
// Reset - eine erbeutete Sitzung darf sie nicht umbiegen. Der Name bleibt frei.
func TestEigeneEmailNurMitPasswort(t *testing.T) {
	app, db := buildTestApp(t, 0, nil)
	admin, err := repositories.NewUserRepository(db).FindByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	token := loginToken(t, app, "admin", "test-admin-passwort")
	path := fmt.Sprintf("/api/v1/users/%d/profile", admin.ID)

	if r := doRequest(t, app, "PATCH", path, token, `{"email":"neu@example.com","first_name":"A","last_name":"B"}`); r.StatusCode != 401 {
		t.Errorf("E-Mail ohne Passwort: erwartet 401, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "PATCH", path, token, `{"email":"neu@example.com","current_password":"falsch"}`); r.StatusCode != 401 {
		t.Errorf("E-Mail mit falschem Passwort: erwartet 401, bekam %d", r.StatusCode)
	}
	// Der Name ist ohne Hürde änderbar - die Adresse bleibt dabei, wie sie ist.
	if r := doRequest(t, app, "PATCH", path, token, `{"email":"`+admin.Email+`","first_name":"Ada","last_name":"Lovelace"}`); r.StatusCode != 200 {
		t.Errorf("nur der Name ohne Passwort: erwartet 200, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "PATCH", path, token, `{"email":"neu@example.com","first_name":"Ada","current_password":"test-admin-passwort"}`); r.StatusCode != 200 {
		t.Errorf("E-Mail mit Passwort: erwartet 200, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "PATCH", path, token, `{"email":"NEU@example.com","first_name":"Ada"}`); r.StatusCode != 200 {
		t.Errorf("dieselbe Adresse anders geschrieben ist keine Änderung: erwartet 200, bekam %d", r.StatusCode)
	}
}

// TestRumpfBudgetVorDemLesen: Das große Body-Limit gilt nur dem Backup-Upload.
// Auf allen anderen Routen wird ein überlanger oder längenloser Rumpf an der
// Kopfzeile abgewiesen - bevor er gelesen wird.
func TestRumpfBudgetVorDemLesen(t *testing.T) {
	app := newTestApp(t)

	big := strings.NewReader(`{"username":"admin","password":"` + strings.Repeat("x", 1<<20) + `"}`)
	req := httptest.NewRequest("POST", "/api/v1/auth/login", big)
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, testRequestConfig())
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 413 {
		t.Errorf("1 MiB auf /auth/login: erwartet 413, bekam %d", resp.StatusCode)
	}

	chunked := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"x"}`))
	chunked.Header.Set("Content-Type", "application/json")
	chunked.TransferEncoding = []string{"chunked"}
	chunked.ContentLength = 0 // unbekannt - Go schreibt dann chunked, ohne Content-Length
	resp, err = app.Test(chunked, testRequestConfig())
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 411 {
		t.Errorf("chunked auf /auth/login: erwartet 411, bekam %d", resp.StatusCode)
	}

	// Das große Limit gilt dem Formular des Backup-Uploads: Ein großes
	// Formular scheitert dort nicht am Budget (sondern erst im Handler),
	// derselbe Rumpf als JSON schon.
	admin := loginToken(t, app, "admin", "test-admin-passwort")
	const upload = "/api/v1/system/backups/restore-upload"
	contentType, form := archiveForm(t, 2<<20)
	resp = doRequestWithHeaders(t, app, "POST", upload, admin, form, map[string]string{"Content-Type": contentType})
	if resp.StatusCode == 413 || resp.StatusCode == 411 {
		t.Errorf("Formular des Backup-Uploads darf nicht am Budget scheitern, bekam %d", resp.StatusCode)
	}
	big.Seek(0, 0)
	req = httptest.NewRequest("POST", upload, big)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LCM-Session", admin)
	resp, err = app.Test(req, testRequestConfig())
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 413 {
		t.Errorf("JSON über 1 MiB am Backup-Upload: erwartet 413, bekam %d", resp.StatusCode)
	}
}

// archiveForm baut ein Formular mit einer Datei der angegebenen Größe.
func archiveForm(t *testing.T, size int) (contentType, body string) {
	t.Helper()
	var buf bytes.Buffer
	form := multipart.NewWriter(&buf)
	file, err := form.CreateFormFile("archive", "sicherung.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(bytes.Repeat([]byte("A"), size)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return form.FormDataContentType(), buf.String()
}

// TestKomprimierterRumpfWirdAbgewiesen: Die Budgets zählen übertragene Bytes,
// Fiber entpackt danach bis zum BodyLimit. Ein gepackter Rumpf wird deshalb
// gar nicht angenommen.
func TestKomprimierterRumpfWirdAbgewiesen(t *testing.T) {
	app := newTestApp(t)
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	zw.Write([]byte(`{"username":"admin","password":"` + strings.Repeat("x", 32<<20) + `"}`))
	zw.Close()

	cases := []struct {
		encoding, body string
		status         int
	}{
		{"gzip", packed.String(), 415},
		{"identity, GZip", packed.String(), 415},
		{"br", "x", 415},
		{"identity", `{"username":"admin","password":"falsch"}`, 401},
	}
	for _, tc := range cases {
		headers := map[string]string{"Content-Type": "application/json", "Content-Encoding": tc.encoding}
		resp := doRequestWithHeaders(t, app, "POST", "/api/v1/auth/login", "", tc.body, headers)
		if resp.StatusCode != tc.status {
			t.Errorf("Content-Encoding %q: erwartet %d, bekam %d", tc.encoding, tc.status, resp.StatusCode)
		}
	}
}

// TestLoginDeckeltPasswortlaenge: Ein kilobytelanges „Passwort" wird nicht
// gehasht - anonymes Rechenzeit-Verbrennen.
func TestLoginDeckeltPasswortlaenge(t *testing.T) {
	app := newTestApp(t)
	body := `{"username":"admin","password":"` + strings.Repeat("a", services.MaxLoginPasswordBytes+1) + `"}`
	if r := doRequest(t, app, "POST", "/api/v1/auth/login", "", body); r.StatusCode != 401 {
		t.Errorf("überlanges Passwort: erwartet 401, bekam %d", r.StatusCode)
	}
}

// TestAnmeldungLeertAdresszaehlerNicht: Wer ein gültiges Konto hat, setzt mit
// einer Anmeldung nicht den Zähler seiner Adresse zurück - sonst könnte er
// zwischen zwei Rateversuchen an fremden Konten beliebig oft neu anfangen.
// Viele Anmeldungen ohne Fehlversuch sperren dagegen nie.
func TestAnmeldungLeertAdresszaehlerNicht(t *testing.T) {
	app := newTestApp(t)
	for range 8 {
		loginToken(t, app, "admin", "test-admin-passwort")
	}
	wrong := `{"username":"fremd","password":"falsch-geraten"}`
	for i := range 4 {
		if r := doRequest(t, app, "POST", "/api/v1/auth/login", "", wrong); r.StatusCode != 401 {
			t.Fatalf("Fehlversuch %d: erwartet 401, bekam %d", i+1, r.StatusCode)
		}
	}
	loginToken(t, app, "admin", "test-admin-passwort")
	if r := doRequest(t, app, "POST", "/api/v1/auth/login", "", wrong); r.StatusCode != 401 {
		t.Fatalf("fünfter Fehlversuch: erwartet 401, bekam %d", r.StatusCode)
	}
	r := doRequest(t, app, "POST", "/api/v1/auth/login", "", `{"username":"admin","password":"test-admin-passwort"}`)
	if r.StatusCode != 429 {
		t.Errorf("nach fünf Fehlversuchen von derselben Adresse: erwartet 429, bekam %d", r.StatusCode)
	}
}

// TestZweitfaktorChallengeGiltEinmal: Nach dem zweiten Anmeldeschritt ist die
// Challenge verbraucht - auch mit einem weiteren gültigen Code entsteht keine
// zweite Sitzung.
func TestZweitfaktorChallengeGiltEinmal(t *testing.T) {
	app := newTestApp(t)
	token := loginToken(t, app, "admin", "test-admin-passwort")

	secret := startTOTP(t, app, token)
	now := time.Now()
	codeAt := func(d time.Duration) string {
		code, err := totp.Code(secret, now.Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	if r := doRequest(t, app, "POST", "/api/v1/auth/2fa/enable", token, `{"code":"`+codeAt(0)+`"}`); r.StatusCode != 200 {
		t.Fatalf("2fa enable: %d", r.StatusCode)
	}

	r := doRequest(t, app, "POST", "/api/v1/auth/login", "", `{"username":"admin","password":"test-admin-passwort"}`)
	var step struct {
		Challenge string `json:"challenge"`
	}
	if err := json.NewDecoder(r.Body).Decode(&step); err != nil || step.Challenge == "" {
		t.Fatalf("login liefert keine challenge (status %d): %v", r.StatusCode, err)
	}
	// Der Code der Aktivierung ist verbraucht; der der nächsten Periode liegt
	// im Prüffenster und ist neuer.
	if r := doRequest(t, app, "POST", "/api/v1/auth/login/2fa", "", `{"challenge":"`+step.Challenge+`","code":"`+codeAt(30*time.Second)+`"}`); r.StatusCode != 200 {
		t.Fatalf("2. Schritt mit gültigem Code: erwartet 200, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "POST", "/api/v1/auth/login/2fa", "", `{"challenge":"`+step.Challenge+`","code":"`+codeAt(-30*time.Second)+`"}`); r.StatusCode != 401 {
		t.Errorf("verbrauchte Challenge: erwartet 401, bekam %d", r.StatusCode)
	}
}

// TestEingabegrenzenAnDerAPI: UUID-Parameter, Längen und Steuerzeichen werden
// an der Tür abgewiesen - bevor ein Service oder die Datenbank sie sieht.
func TestEingabegrenzenAnDerAPI(t *testing.T) {
	app := newTestApp(t)
	admin := loginToken(t, app, "admin", "test-admin-passwort")

	if r := doRequest(t, app, "GET", "/api/v1/jobs/nicht-eine-uuid/ssh-output", admin, ""); r.StatusCode != 400 {
		t.Errorf("Job-ID ohne UUID-Form: erwartet 400, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "GET", "/api/v1/ssh-sessions/nicht-eine-uuid", admin, ""); r.StatusCode != 400 {
		t.Errorf("Session-ID ohne UUID-Form: erwartet 400, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "GET", "/api/v1/ssh-sessions/1%20OR%201=1", admin, ""); r.StatusCode != 422 {
		t.Errorf("SQL im Pfad: erwartet 422, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "GET", "/api/v1/jobs/00000000-0000-4000-8000-000000000000/ssh-output", admin, ""); r.StatusCode != 404 {
		t.Errorf("unbekannte, aber wohlgeformte UUID: erwartet 404, bekam %d", r.StatusCode)
	}

	long := strings.Repeat("a", 65)
	if r := doRequest(t, app, "POST", "/api/v1/server-groups/create", admin, `{"name":"`+long+`"}`); r.StatusCode != 422 {
		t.Errorf("65 Zeichen Gruppenname: erwartet 422, bekam %d", r.StatusCode)
	}
	// Die JSON-Escape-Folge wird vom Decoder zu einem Steuerzeichen (BEL).
	if r := doRequest(t, app, "POST", "/api/v1/server-groups/create", admin, `{"name":"ab\u0007"}`); r.StatusCode != 422 {
		t.Errorf("Steuerzeichen im Gruppennamen: erwartet 422, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "POST", "/api/v1/servers/probe", admin, `{"host":"a b; rm -rf /","port":22}`); r.StatusCode != 422 {
		t.Errorf("Host mit Leerzeichen und Semikolon: erwartet 422, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "POST", "/api/v1/servers/probe", admin, `{"host":"10.0.0.1","port":70000}`); r.StatusCode != 422 {
		t.Errorf("Port 70000: erwartet 422, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "POST", "/api/v1/users", admin, `{"username":"neu","email":"kein-at","password":"Regen9-Amsel!Turmfalk","roles":["manager"]}`); r.StatusCode != 422 {
		t.Errorf("E-Mail ohne @: erwartet 422, bekam %d", r.StatusCode)
	}
	if r := doRequest(t, app, "POST", "/api/v1/apikeys", admin, `{"name":"zeile\nzwei"}`); r.StatusCode != 422 {
		t.Errorf("Zeilenumbruch im Schlüsselnamen: erwartet 422, bekam %d", r.StatusCode)
	}
	// Gegenprobe: gewöhnliche Eingaben kommen durch.
	if r := doRequest(t, app, "POST", "/api/v1/server-groups/create", admin, `{"name":"Büro Süd","description":"Zeile 1\nZeile 2"}`); r.StatusCode != 201 {
		t.Errorf("normaler Gruppenname mit Umlaut: erwartet 201, bekam %d", r.StatusCode)
	}
}

// TestEindeutigeFehlerFuerUnsinn: Unsinnige Eingaben bekommen einen Code, der
// den Grund nennt - nicht „ungültiger Rumpf“, und nie ein 500.
func TestEindeutigeFehlerFuerUnsinn(t *testing.T) {
	app := newTestApp(t)
	admin := loginToken(t, app, "admin", "test-admin-passwort")

	tests := []struct{ name, path, body, code string }{
		{"Buchstabe in IP", "/api/v1/servers/probe", `{"host":"192.168.1.x","port":22}`, "validation.ip_letter"},
		{"Zahl über 255", "/api/v1/servers/probe", `{"host":"300.1.1.1","port":22}`, "validation.ip_octet"},
		{"Führende Null", "/api/v1/servers/probe", `{"host":"010.0.0.1","port":22}`, "validation.ip_leading_zero"},
		{"Kaputtes IPv6", "/api/v1/servers/probe", `{"host":"2001:db8::g","port":22}`, "validation.ipv6"},
		{"Buchstaben im Port", "/api/v1/servers/probe", `{"host":"10.0.0.1","port":"abc"}`, "validation.not_a_number"},
		{"Port zu groß", "/api/v1/servers/probe", `{"host":"10.0.0.1","port":70000}`, "validation.invalid_port"},
		{"SQL im Namen", "/api/v1/server-groups", `{"name":"x'; DROP TABLE servers; --"}`, "validation.sql_suspicious"},
		{"Riesige ID", "/api/v1/server-groups/1/servers", `{"server_id":99999999999999999999}`, "validation.out_of_range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := doRequest(t, app, "POST", tt.path, admin, tt.body)
			defer r.Body.Close()
			var got struct {
				Code string `json:"code"`
			}
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if r.StatusCode != 422 || got.Code != tt.code {
				t.Errorf("bekam %d %q, erwartet 422 %q", r.StatusCode, got.Code, tt.code)
			}
		})
	}
}
