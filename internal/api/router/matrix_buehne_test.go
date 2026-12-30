package router_test

// Die Bühne für den Entzug: die App hinter einem echten Listener (WebSockets
// laufen nicht über app.Test) und ein Opfer, das jeden Zugang schon offen hat.

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/router"
	"LCM/internal/core/domain"
	"LCM/internal/core/events"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/mcp"
)

type konsolenVerbindung struct{ sshx.Conn }

func (konsolenVerbindung) Terminal(string, int, int) (sshx.Terminal, error) {
	return &stilleShell{ende: make(chan struct{})}, nil
}

// stilleShell gibt nichts aus, bis sie geschlossen wird.
type stilleShell struct {
	ende chan struct{}
	einm sync.Once
}

func (s *stilleShell) Read([]byte) (int, error)    { <-s.ende; return 0, io.EOF }
func (s *stilleShell) Write(p []byte) (int, error) { return len(p), nil }
func (s *stilleShell) Resize(int, int) error       { return nil }
func (s *stilleShell) Close() error                { s.einm.Do(func() { close(s.ende) }); return nil }

type buehne struct {
	*welt
	bus  *events.Bus
	host string
	// mcp ist der MCP-Listener, verdrahtet wie in cmd/app/main.go.
	mcp *fiber.App
	// hash ist das eine gehashte Passwort aller Opfer (argon2id ist teuer).
	hash string
}

func baueBuehne(t *testing.T) *buehne {
	t.Helper()
	b := &buehne{}
	var servers *services.ServerService
	var settings *services.SettingsService
	b.welt = baueWelt(t, func(d *router.Deps) { b.bus, servers, settings = d.Events, d.Servers, d.Settings })
	b.netz.konsole = true
	b.mcp = mcpListener(servers, b.keys, settings)
	hash, err := services.HashPassword(tenantPassword)
	if err != nil {
		t.Fatal(err)
	}
	b.hash = hash
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b.host = ln.Addr().String()
	go func() { _ = b.app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = b.app.ShutdownWithTimeout(time.Second) })
	return b
}

func mcpListener(servers *services.ServerService, keys *services.APIKeyService, settings *services.SettingsService) *fiber.App {
	app := fiber.New()
	app.Post("/mcp", mcp.NewHandler(services.MCPAuth(keys, servers, settings), "LCM", "test").Fiber())
	return app
}

// mcpGeht listet mit dem Schlüssel die Server: Der Zugang geht, solange der
// Server der Gruppe A darunter ist.
func (b *buehne) mcpGeht(t *testing.T, key string) bool {
	t.Helper()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_servers"}}`))
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := b.mcp.Test(req, testRequestConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == 200 && strings.Contains(string(raw), "server-"+b.a.marke)
}

// direkt spricht den eigenen Listener an: http.DefaultTransport ist im Test
// gesperrt.
var direkt = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

// sende schickt eine Anfrage ohne Anmeldung an den Listener; anders als
// app.Test ohne *testing.T, also auch aus mehreren Goroutinen.
func (b *buehne) sende(path, body string) int {
	resp, err := direkt.Post("http://"+b.host+"/api/v1"+path, "application/json", strings.NewReader(body))
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// sitzung ruft die App mit dem Sitzungswert auf.
func (m *matrixApp) sitzung(t *testing.T, token, method, path, body string) antwort {
	t.Helper()
	resp := doRequest(t, m.app, method, "/api/v1"+path, token, body)
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return antwort{status: resp.StatusCode, code: errorCode(raw), rumpf: string(raw)}
}

// feld liest ein Textfeld aus einer erfolgreichen Antwort.
func feld(t *testing.T, got antwort, name string) string {
	t.Helper()
	var body map[string]any
	_ = json.Unmarshal([]byte(got.rumpf), &body)
	value, _ := body[name].(string)
	if value == "" {
		t.Fatalf("Antwort ohne %s: %d %s", name, got.status, kurz(got.rumpf))
	}
	return value
}

// opferKonto legt ein Konto mit allen Rechten an, das Gruppe A verwaltet.
func (b *buehne) opferKonto(t *testing.T, name string) konto {
	t.Helper()
	k := b.neuesKonto(t, name, b.rolle(t, "alle-rechte"))
	if err := b.db.Model(&domain.User{}).Where("id = ?", k.id).Update("password_hash", b.hash).Error; err != nil {
		t.Fatal(err)
	}
	if err := b.db.Exec("INSERT INTO server_group_managers (server_group_id, user_id) VALUES (?, ?)",
		b.a.group, k.id).Error; err != nil {
		t.Fatal(err)
	}
	return k
}

// opfer hält jeden Zugang eines Kontos offen.
type opfer struct {
	konto
	sitzungsWert   string
	schluesselID   uint
	mcpKey         string
	mcpID          uint
	link           string // Aktivierungslink, noch nicht eingelöst
	ticket         string // Fahrkarte für den Ereigniskanal, unbenutzt
	konsolenTicket string // Fahrkarte für die Konsole, unbenutzt
	strom          *strom // Ereigniskanal der Sitzung
	schluesselWeg  *strom // Ereigniskanal per API-Schlüssel
	konsole        *strom // offene Konsole
}

func (b *buehne) neuesOpfer(t *testing.T, name string) *opfer {
	t.Helper()
	o := &opfer{konto: b.opferKonto(t, name)}
	o.sitzungsWert = loginToken(t, b.app, name, tenantPassword)
	if err := b.db.Table("api_keys").Where("user_id = ?", o.id).Select("id").Scan(&o.schluesselID).Error; err != nil {
		t.Fatal(err)
	}
	o.neuerMCPSchluessel(t, b)
	o.link = feld(t, b.rufe(t, b.admin.key, "POST", "/api/v1/users/activation-links/generate",
		`{"user_id":`+id(o.id)+`}`), "token")
	o.ticket = feld(t, b.sitzung(t, o.sitzungsWert, "POST", "/events/ticket", ""), "ticket")
	o.konsolenTicket = b.konsolenFahrkarte(t, o)
	o.strom = b.oeffneStrom(t, "?ticket="+feld(t, b.sitzung(t, o.sitzungsWert, "POST", "/events/ticket", ""), "ticket"), nil)
	o.schluesselWeg = b.oeffneStrom(t, "", http.Header{"X-API-Key": {o.key}})
	o.konsole = b.oeffne(t, b.konsolenPfad(b.konsolenFahrkarte(t, o)), nil)
	if o.konsole == nil {
		t.Fatal("die Konsole lässt sich nicht öffnen")
	}
	return o
}

func (o *opfer) neuerMCPSchluessel(t *testing.T, b *buehne) {
	t.Helper()
	o.mcpKey = feld(t, b.sitzung(t, o.sitzungsWert, "POST", "/apikeys", `{"name":"mcp","scope":"mcp","current_password":"`+tenantPassword+`"}`), "key")
	if err := b.db.Table("api_keys").Where("user_id = ? AND scope = ?", o.id, domain.APIKeyScopeMCP).
		Select("id").Scan(&o.mcpID).Error; err != nil {
		t.Fatal(err)
	}
}

// konsolenFahrkarte holt die Fahrkarte über den Listener: Sie ist an die
// Client-Adresse gebunden.
func (b *buehne) konsolenFahrkarte(t *testing.T, o *opfer) string {
	t.Helper()
	req, err := http.NewRequest("POST", "http://"+b.host+"/api/v1/servers/"+id(b.a.server)+"/terminal/ticket", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-LCM-Session", o.sitzungsWert)
	resp, err := direkt.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return feld(t, antwort{status: resp.StatusCode, rumpf: string(raw)}, "ticket")
}

func (b *buehne) konsolenPfad(ticket string) string {
	return "/api/v1/servers/" + id(b.a.server) + "/terminal?ticket=" + ticket
}

// strom ist eine offene WebSocket-Verbindung; ein Leser sammelt die Rahmen.
type strom struct {
	conn    *websocket.Conn
	rahmen  chan string
	beendet chan struct{}
}

// oeffne verbindet; nil heißt abgewiesen.
func (b *buehne) oeffne(t *testing.T, path string, header http.Header) *strom {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+b.host+path, header)
	if err != nil {
		return nil
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := &strom{conn: conn, rahmen: make(chan string, 64), beendet: make(chan struct{})}
	go func() {
		defer close(s.beendet)
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			select {
			case s.rahmen <- string(raw):
			default:
			}
		}
	}()
	return s
}

// oeffneStrom verbindet den Ereigniskanal und abonniert die Server.
func (b *buehne) oeffneStrom(t *testing.T, query string, header http.Header) *strom {
	t.Helper()
	if header == nil {
		header = http.Header{"Origin": {"http://" + b.host}}
	}
	s := b.oeffne(t, "/api/v1/events"+query, header)
	if s == nil {
		t.Fatal("der Ereigniskanal lässt sich nicht öffnen")
	}
	if err := s.conn.WriteJSON(map[string]any{"type": "subscribe", "topics": []string{"servers"}}); err != nil {
		t.Fatal(err)
	}
	s.warteAuf(t, `"type":"subscribed"`)
	return s
}

func (s *strom) warteAuf(t *testing.T, teil string) {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case f := <-s.rahmen:
			if strings.Contains(f, teil) {
				return
			}
		case <-timeout:
			t.Fatalf("kein Rahmen mit %s angekommen", teil)
		}
	}
}

// endet meldet, ob die Verbindung innerhalb der Frist geschlossen wird.
func (s *strom) endet() bool {
	select {
	case <-s.beendet:
		return true
	case <-time.After(500 * time.Millisecond):
		return false
	}
}

// liefert meldet, ob ein Ereignis zum Server den Kanal erreicht. Das Ereignis
// wird frisch veröffentlicht; die Marke unterscheidet es von früheren.
func (b *buehne) liefert(s *strom, server uint, marke string) bool {
	b.bus.Publish(events.ServerBusy(events.ServerBusyData{ServerID: server, Busy: true, JobID: marke}))
	timeout := time.After(150 * time.Millisecond)
	for {
		select {
		case f := <-s.rahmen:
			if strings.Contains(f, marke) {
				return true
			}
		case <-timeout:
			return false
		}
	}
}
