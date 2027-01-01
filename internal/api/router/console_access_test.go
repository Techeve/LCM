package router_test

// Die Web-Konsole ist eine Root-Shell: Sie darf nur so lange offen sein, wie
// ihr Inhaber sie noch öffnen dürfte.

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"
	"gorm.io/gorm"

	"LCM/internal/api/router"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// quietShell gibt nichts aus, bis sie geschlossen wird, und zählt die Aufrufe
// von Close.
type quietShell struct {
	end    chan struct{}
	once   sync.Once
	closes atomic.Int32
}

func (s *quietShell) Read([]byte) (int, error)    { <-s.end; return 0, io.EOF }
func (s *quietShell) Write(p []byte) (int, error) { return len(p), nil }
func (s *quietShell) Resize(int, int) error       { return nil }
func (s *quietShell) Close() error {
	s.closes.Add(1)
	s.once.Do(func() { close(s.end) })
	return nil
}

// shellDialer ist ein SSH, dessen Verbindungen eine Shell im Speicher öffnen.
type shellDialer struct {
	*sshx.FakeDialer
	mu     sync.Mutex
	shells []*quietShell
}

func (d *shellDialer) Guarded() sshx.Dialer { return d }

func (d *shellDialer) DialKey(host string, port int, user, pem, fp string) (sshx.Conn, error) {
	conn, err := d.FakeDialer.DialKey(host, port, user, pem, fp)
	if err != nil {
		return nil, err
	}
	return shellConn{Conn: conn, dialer: d}, nil
}

type shellConn struct {
	sshx.Conn
	dialer *shellDialer
}

func (c shellConn) Terminal(string, int, int) (sshx.Terminal, error) {
	shell := &quietShell{end: make(chan struct{})}
	c.dialer.mu.Lock()
	defer c.dialer.mu.Unlock()
	c.dialer.shells = append(c.dialer.shells, shell)
	return shell, nil
}

// consoleStage ist die App hinter einem echten Listener (WebSockets laufen nicht
// über app.Test) mit einem Server, auf dem sich eine Konsole öffnen lässt.
type consoleStage struct {
	app      *fiber.App
	db       *gorm.DB
	host     string
	admin    string // Sitzungswert des Administrators
	dialer   *shellDialer
	servers  *services.ServerService
	serverID uint
}

// setRecheckInterval stellt den Takt der Nachprüfung für diesen Test ein. Ein
// langer Takt beweist, dass eine Konsole sofort endet und nicht erst mit ihm.
func setRecheckInterval(t *testing.T, d time.Duration) {
	t.Helper()
	before := services.TerminalRecheckInterval
	services.TerminalRecheckInterval = d
	t.Cleanup(func() { services.TerminalRecheckInterval = before })
}

func startConsoleStage(t *testing.T, opts ...func(*router.Deps)) *consoleStage {
	t.Helper()
	s := &consoleStage{dialer: &shellDialer{FakeDialer: sshx.NewFakeDialer()}}
	cipher, err := crypto.NewCipher(crypto.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	s.app, s.db = buildTestAppDB(t, 0, nil, func(d *router.Deps, db *gorm.DB) {
		s.servers = services.NewServerService(repositories.NewServerRepository(db), d.Jobs, d.Audit, cipher, s.dialer).
			WithSettings(repositories.NewSettingsRepository(db)).
			WithGroups(repositories.NewGroupRepository(db)).WithEvents(d.Events)
		d.Servers = s.servers
		d.Groups = services.NewGroupService(repositories.NewGroupRepository(db), repositories.NewServerRepository(db),
			d.Audit, d.Scheduler.Reload).WithUsers(repositories.NewUserRepository(db))
		for _, opt := range opts {
			opt(d)
		}
	})
	s.serverID = s.addServer(t, cipher)
	s.admin = loginToken(t, s.app, "admin", "test-admin-passwort")
	s.listen(t)
	return s
}

func (s *consoleStage) addServer(t *testing.T, cipher *crypto.Cipher) uint {
	t.Helper()
	id := addCapabilityServer(t, s.db, "konsole-web", "apt")
	key, err := cipher.EncryptString("pem")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Model(&domain.Server{}).Where("id = ?", id).Updates(map[string]any{
		"host": "konsole-web.test", "ssh_port": 22, "private_key_enc": key,
		"host_key_fingerprint": s.dialer.Fingerprint,
	}).Error; err != nil {
		t.Fatal(err)
	}
	return id
}

func (s *consoleStage) listen(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.host = ln.Addr().String()
	go func() { _ = s.app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = s.app.ShutdownWithTimeout(time.Second) })
}

// operator ist ein Gruppenverwalter mit Konsolen-Recht.
type operator struct {
	id      uint
	name    string
	session string
	keyID   uint
	key     string
}

func (s *consoleStage) addOperator(t *testing.T, name string) operator {
	t.Helper()
	grantManagerRole(t, s.db, domain.PermServersConsole, domain.PermAPIKeysManage)
	body := `{"username":"` + name + `","password":"` + tenantPassword + `","roles":["manager"]}`
	s.call(t, "POST", "/api/v1/users", body, 201)
	user, err := repositories.NewUserRepository(s.db).FindByUsername(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Model(user).Update("must_change_password", false).Error; err != nil {
		t.Fatal(err)
	}
	addServerToGroup(t, s.db, "Gruppe "+name, s.serverID, user)
	op := operator{id: user.ID, name: name, session: loginToken(t, s.app, name, tenantPassword)}
	op.key = createAPIKey(t, s.app, op.session, `{"name":"konsole","current_password":"`+tenantPassword+`"}`)
	if err := s.db.Table("api_keys").Where("user_id = ?", user.ID).Select("id").Scan(&op.keyID).Error; err != nil {
		t.Fatal(err)
	}
	return op
}

func grantManagerRole(t *testing.T, db *gorm.DB, codes ...string) {
	t.Helper()
	var role domain.Role
	var permissions []domain.Permission
	if err := db.Where("name = ?", domain.RoleManager).First(&role).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Where("code IN ?", codes).Find(&permissions).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&role).Association("Permissions").Append(permissions); err != nil {
		t.Fatal(err)
	}
}

// call ruft die API als Administrator.
func (s *consoleStage) call(t *testing.T, method, path, body string, want int) {
	t.Helper()
	resp := doRequest(t, s.app, method, path, s.admin, body)
	if resp.StatusCode != want {
		text, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s %s: erwartet %d, bekam %d: %s", method, path, want, resp.StatusCode, text)
	}
}

// authHeader weist die Anfrage mit Sitzung oder API-Schlüssel aus.
type authHeader struct{ name, value string }

func bySession(op operator) authHeader { return authHeader{"X-LCM-Session", op.session} }
func byAPIKey(op operator) authHeader  { return authHeader{"X-API-Key", op.key} }

func (s *consoleStage) serverPath() string {
	return "/api/v1/servers/" + strconv.FormatUint(uint64(s.serverID), 10)
}

func (s *consoleStage) ticket(t *testing.T, auth authHeader) string {
	t.Helper()
	header := http.Header{}
	header.Set(auth.name, auth.value)
	return s.ticketWith(t, header)
}

// ticketWith holt die Fahrkarte mit diesen Kopfzeilen über den Listener.
func (s *consoleStage) ticketWith(t *testing.T, header http.Header) string {
	t.Helper()
	req, err := http.NewRequest("POST", "http://"+s.host+s.serverPath()+"/terminal/ticket", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("Fahrkarte holen: %d", resp.StatusCode)
	}
	ticket, _ := decodeMap(t, resp)["ticket"].(string)
	return ticket
}

func (s *consoleStage) dial(ticket string) (*websocket.Conn, *http.Response, error) {
	return s.dialWith(ticket, nil)
}

func (s *consoleStage) dialWith(ticket string, header http.Header) (*websocket.Conn, *http.Response, error) {
	return websocket.DefaultDialer.Dial("ws://"+s.host+s.serverPath()+"/terminal?ticket="+ticket, header)
}

// openConsole ist eine offene Konsole aus Sicht des Browsers.
type openConsole struct {
	ws    *websocket.Conn
	ended chan error // der Fehler, mit dem das Lesen endete
	shell *quietShell
}

func (s *consoleStage) open(t *testing.T, auth authHeader) openConsole {
	t.Helper()
	ws, _, err := s.dial(s.ticket(t, auth))
	if err != nil {
		t.Fatalf("Konsole öffnen: %v", err)
	}
	s.dialer.mu.Lock()
	c := openConsole{ws: ws, ended: make(chan error, 1), shell: s.dialer.shells[len(s.dialer.shells)-1]}
	s.dialer.mu.Unlock()
	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				c.ended <- err
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = ws.Close()
		<-c.shell.end
	})
	return c
}

// wantRevoked erwartet das Ende mit Schließcode und Grund; die Shell ist zu.
func (c openConsole) wantRevoked(t *testing.T, reason string) {
	t.Helper()
	select {
	case err := <-c.ended:
		var closed *websocket.CloseError
		if !errors.As(err, &closed) || closed.Code != 4403 || closed.Text != reason {
			t.Errorf("Ende der Konsole: %v, erwartet 4403 %s", err, reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("die Konsole bleibt offen")
	}
	select {
	case <-c.shell.end:
	case <-time.After(time.Second):
		t.Fatal("die Shell auf dem Server bleibt offen")
	}
}

func (c openConsole) wantOpen(t *testing.T) {
	t.Helper()
	select {
	case err := <-c.ended:
		t.Errorf("die Konsole ist geendet: %v", err)
	case <-c.shell.end:
		t.Error("die Shell ist geschlossen")
	case <-time.After(300 * time.Millisecond):
	}
}

// wantUnregistered: Die beendete Konsole steht nicht mehr unter den offenen, und
// ihre Shell wurde genau einmal geschlossen.
func (s *consoleStage) wantUnregistered(t *testing.T, c openConsole, left int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		open, err := s.servers.OpenConsoles(repositories.ScopeAll())
		if err != nil {
			t.Fatal(err)
		}
		if len(open) == left {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("offene Konsolen: %d, erwartet %d", len(open), left)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := c.shell.closes.Load(); n != 1 {
		t.Errorf("Shell %d-mal geschlossen, erwartet genau einmal", n)
	}
}

// revocation nimmt dem Inhaber etwas weg, über die API wie im Betrieb.
type revocation struct {
	name   string
	auth   func(operator) authHeader
	revoke func(t *testing.T, s *consoleStage, op operator)
	reason string
}

func userPath(op operator) string { return "/api/v1/users/" + strconv.FormatUint(uint64(op.id), 10) }

const (
	accessRevoked = "terminal.access_revoked"
	newPassword   = "Neu-" + tenantPassword
)

var revocations = []revocation{
	{"Konto gesperrt", bySession, func(t *testing.T, s *consoleStage, op operator) {
		s.call(t, "PATCH", userPath(op)+"/active", `{"active":false}`, 200)
	}, accessRevoked},
	{"Konto gelöscht", bySession, func(t *testing.T, s *consoleStage, op operator) {
		s.call(t, "DELETE", userPath(op), "", 204)
	}, accessRevoked},
	{"abgemeldet", bySession, func(t *testing.T, s *consoleStage, op operator) {
		if r := doRequest(t, s.app, "POST", "/api/v1/auth/logout", op.session, ""); r.StatusCode != 200 {
			t.Fatalf("abmelden: %d", r.StatusCode)
		}
	}, accessRevoked},
	{"Passwort selbst geändert", bySession, func(t *testing.T, s *consoleStage, op operator) {
		body := `{"current_password":"` + tenantPassword + `","password":"` + newPassword + `"}`
		if r := doRequest(t, s.app, "POST", userPath(op)+"/reset-password", op.session, body); r.StatusCode != 200 {
			t.Fatalf("Passwort ändern: %d", r.StatusCode)
		}
	}, accessRevoked},
	{"Passwort zurückgesetzt", byAPIKey, func(t *testing.T, s *consoleStage, op operator) {
		s.call(t, "POST", userPath(op)+"/reset-password", `{"password":"`+newPassword+`"}`, 200)
	}, accessRevoked},
	{"Rolle ohne Konsolen-Recht", byAPIKey, func(t *testing.T, s *consoleStage, op operator) {
		if err := s.db.Create(&domain.Role{Name: "ohne-konsole"}).Error; err != nil {
			t.Fatal(err)
		}
		s.call(t, "PUT", userPath(op)+"/roles", `{"roles":["ohne-konsole"]}`, 200)
	}, accessRevoked},
	{"Gruppe entzogen", bySession, func(t *testing.T, s *consoleStage, op operator) {
		var group domain.ServerGroup
		if err := s.db.Where("name = ?", "Gruppe "+op.name).First(&group).Error; err != nil {
			t.Fatal(err)
		}
		s.call(t, "POST", "/api/v1/server-groups/"+strconv.FormatUint(uint64(group.ID), 10)+"/remove-manager",
			`{"user_id":`+strconv.FormatUint(uint64(op.id), 10)+`}`, 200)
	}, accessRevoked},
	{"API-Schlüssel widerrufen", byAPIKey, func(t *testing.T, s *consoleStage, op operator) {
		s.call(t, "DELETE", "/api/v1/apikeys/"+strconv.FormatUint(uint64(op.keyID), 10), "", 204)
	}, accessRevoked},
	{"2FA-Pflicht eingeschaltet", bySession, require2FAForManagers, accessRevoked},
	{"2FA-Pflicht eingeschaltet, mit Schlüssel", byAPIKey, require2FAForManagers, accessRevoked},
	{"Konsole des Servers abgeschaltet", bySession, func(t *testing.T, s *consoleStage, _ operator) {
		s.call(t, "PUT", s.serverPath()+"/console", `{"disabled":true}`, 204)
	}, "terminal.unsupported"},
}

// require2FAForManagers schiebt das Konto in den Pflichtschritt: Es hat noch
// keinen zweiten Faktor.
func require2FAForManagers(t *testing.T, s *consoleStage, _ operator) {
	s.call(t, "PATCH", "/api/v1/settings/global", `{"require_2fa_roles":"manager"}`, 200)
}

// TestKonsoleEndetSofortMitDemEntzug: Der Takt der Nachprüfung steht hier auf
// einer Stunde - was die Konsole beendet, ist das Ereignis selbst.
func TestKonsoleEndetSofortMitDemEntzug(t *testing.T) {
	setRecheckInterval(t, time.Hour)
	for _, r := range revocations {
		t.Run(r.name, func(t *testing.T) {
			s := startConsoleStage(t)
			op := s.addOperator(t, "bediener")
			console := s.open(t, r.auth(op))
			r.revoke(t, s, op)
			console.wantRevoked(t, r.reason)
			s.wantUnregistered(t, console, 0)
		})
	}
}

// TestFahrkarteVerfaelltMitDemEntzug: Zwischen Fahrkarte und Verbindung liegen
// bis zu 30 Sekunden. Die Absage verrät nicht, woran es liegt.
func TestFahrkarteVerfaelltMitDemEntzug(t *testing.T) {
	for _, r := range revocations {
		if r.reason != accessRevoked {
			continue
		}
		t.Run(r.name, func(t *testing.T) {
			s := startConsoleStage(t)
			op := s.addOperator(t, "bediener")
			ticket := s.ticket(t, r.auth(op))
			r.revoke(t, s, op)
			ws, resp, err := s.dial(ticket)
			if err == nil {
				_ = ws.Close()
				t.Fatal("die Fahrkarte öffnet noch eine Konsole")
			}
			if resp.StatusCode != 401 {
				t.Errorf("Status %d, erwartet 401", resp.StatusCode)
			}
			assertErrorCode(t, resp, "terminal.ticket_invalid")
		})
	}
}

// TestKonsoleEndetBeiDerNachpruefung: Nicht jede Änderung läuft über die API
// (Kommandozeile, Datenbank, Ablauf). Die Nachprüfung im Takt fängt sie.
func TestKonsoleEndetBeiDerNachpruefung(t *testing.T) {
	setRecheckInterval(t, 20*time.Millisecond)
	cases := []struct {
		name   string
		change func(s *consoleStage, op operator) error
		reason string
	}{
		{"Konto gesperrt", func(s *consoleStage, op operator) error {
			return s.db.Model(&domain.User{}).Where("id = ?", op.id).Update("active", false).Error
		}, accessRevoked},
		{"Gruppe entzogen", func(s *consoleStage, op operator) error {
			return s.db.Exec("DELETE FROM server_group_managers WHERE user_id = ?", op.id).Error
		}, accessRevoked},
		{"Passwortwechsel erzwungen", func(s *consoleStage, op operator) error {
			return s.db.Model(&domain.User{}).Where("id = ?", op.id).Update("must_change_password", true).Error
		}, accessRevoked},
		{"Konsole global abgeschaltet", func(s *consoleStage, _ operator) error {
			return s.db.Model(&domain.GlobalSettings{}).Where("id = 1").Update("terminal_enabled", false).Error
		}, "terminal.disabled"},
		{"Server in Wartung", func(s *consoleStage, _ operator) error {
			return s.db.Model(&domain.Server{}).Where("id = ?", s.serverID).Update("maintenance", true).Error
		}, "terminal.unsupported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startConsoleStage(t)
			op := s.addOperator(t, "bediener")
			console := s.open(t, bySession(op))
			console.wantOpen(t)
			if err := c.change(s, op); err != nil {
				t.Fatal(err)
			}
			console.wantRevoked(t, c.reason)
			s.wantUnregistered(t, console, 0)
		})
	}
}

// TestAndereKonsolenBleibenOffen: Ein Entzug trifft nur den, dem er gilt - und
// eine Änderung, die niemandem etwas nimmt, trifft keinen.
func TestAndereKonsolenBleibenOffen(t *testing.T) {
	setRecheckInterval(t, 20*time.Millisecond)
	s := startConsoleStage(t)
	gone, stays := s.addOperator(t, "geht"), s.addOperator(t, "bleibt")
	lost := s.open(t, bySession(gone))
	kept := s.open(t, byAPIKey(stays))

	s.call(t, "PATCH", userPath(gone)+"/active", `{"active":false}`, 200)

	lost.wantRevoked(t, accessRevoked)
	kept.wantOpen(t)
	s.wantUnregistered(t, lost, 1)
}
