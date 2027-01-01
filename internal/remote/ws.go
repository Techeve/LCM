package remote

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/netfilter"
	"LCM/internal/remote/wire"
	"LCM/internal/safego"
)

// errUpgradeFailed meldet einen gescheiterten WebSocket-Upgrade eines Agents.
var errUpgradeFailed = apierr.Define(400, "agent.upgrade_failed", "websocket upgrade failed")

// WSHandler liefert den Fiber-Handler für GET /mqtt: Upgrade auf WebSocket
// und Übergabe der Verbindung an den eingebetteten Broker. Die eigentliche
// Authentifizierung (AgentID + Token) macht der Broker im CONNECT-Paket -
// hier gibt es nur ein kleines per-IP-Ratelimit gegen Upgrade-Fluten. trust
// sagt, wessen X-Forwarded-For dabei zählt (siehe netfilter.ProxyTrust; der
// Halter wird bei jedem Upgrade neu gelesen).
//
// fasthttp/websocket hijackt die Verbindung: der Fiber-Handler kehrt sofort
// zurück, der Callback läuft anschließend auf der gekaperten Verbindung und
// blockiert dort bis zum Disconnect des Agents.
func WSHandler(hub *Hub, trust *netfilter.ProxyTrustHolder) fiber.Handler {
	upgrader := websocket.FastHTTPUpgrader{
		Subprotocols: []string{"mqtt"}, // [MQTT-6.0.0-3]
		// Kein CheckOrigin-Override: Agents senden keinen Origin-Header
		// (kein Browser), der sichere Default lässt sie durch und blockt
		// Cross-Origin-Versuche aus Browsern.
	}
	limiter := newUpgradeLimiter(hub.knownIPs)

	return func(c fiber.Ctx) error {
		// Hinter einem TLS-terminierenden Proxy wäre die Peer-Adresse für
		// ALLE Agents dieselbe - nach einem LCM-Neustart kämen dann nur zehn
		// pro Minute wieder herein, der Rest liefe in die Sperre. Deshalb
		// dieselbe Adressermittlung wie auf dem UI-Port (trusted_proxies).
		ip := c.IP()
		xff := netfilter.JoinForwardedFor(c.Request().Header.PeekAll(fiber.HeaderXForwardedFor))
		if addr, ok := netfilter.ClientIP(c.IP(), xff, trust.Load()); ok {
			ip = addr.String()
		}
		if !limiter.allow(ip) {
			return apierr.TooManyRequests
		}
		// Ausdrücklich abweisen statt den Socket nach dem Upgrade zu kappen: Der
		// Agent erkennt an der HTTP-Antwort, dass LCM ihn abweist (und nicht das
		// Netz oder sein eigenes Binary versagt).
		if !hub.accepting() {
			return c.Status(fiber.StatusServiceUnavailable).SendString("agent access is switched off")
		}
		if hub.PreAuthFull() {
			return c.Status(fiber.StatusServiceUnavailable).SendString("too many connections waiting for login")
		}
		remote := clientAddr(c.RequestCtx().RemoteAddr(), ip)
		err := upgrader.Upgrade(c.RequestCtx(), func(ws *websocket.Conn) {
			// Ab hier ist die Verbindung „hijacked": fasthttp führt diesen
			// Rumpf in einer EIGENEN Goroutine aus, außerhalb der
			// recover-Middleware des Routers. Ohne diesen Schutz würde ein
			// Panic im MQTT-Lesepfad den gesamten Dienst beenden.
			defer safego.Recover("agent-ws-conn", nil)
			defer ws.Close()
			ws.SetReadLimit(wire.MaxPacketSize)
			// Blockiert bis zum Disconnect; Fehler loggt der Broker selbst.
			conn := newWSNetConn(ws, remote)
			defer conn.release()
			_ = hub.HandleConn(conn)
		})
		if err != nil {
			return errUpgradeFailed
		}
		return nil
	}
}

// Limits des Upgrade-Ratelimits (Upgrades je Minute und Client-IP).
//
// Unbekannte Quellen bleiben knapp gehalten: Das Upgrade läuft VOR der
// Authentifizierung (AgentID + Token im MQTT-CONNECT), also schützt nur dieses
// Limit vor Upgrade-Fluten. Wer sich schon einmal erfolgreich angemeldet hat
// (bekannte Agent-IP), darf deutlich öfter kommen: ein flatternder Agent oder
// viele Agents hinter einem NAT bzw. Proxy sperren sich sonst selbst aus. Direkt
// nach dem Start ist die Menge der bekannten IPs leer (nur im Speicher), und
// alle Agents melden sich gleichzeitig zurück - deshalb gilt in der Karenzzeit
// auch für unbekannte IPs ein höheres Limit.
const (
	upgradeWindow        = time.Minute
	upgradeLimitUnknown  = 10
	upgradeLimitGrace    = 120 // unbekannte IPs in den ersten upgradeGracePeriod nach dem Start
	upgradeLimitKnown    = 600
	upgradeGracePeriod   = 10 * time.Minute
	knownAgentIPLifetime = 24 * time.Hour
	knownAgentIPMax      = 50_000

	// upgradeBucketMax begrenzt die Zählertabelle (Muster
	// middlewares.maxAPIKeyBuckets). Ist sie voll, teilen sich weitere
	// unbekannte Quellen einen Zähler; bekannte Agenten behalten ihren.
	upgradeBucketMax  = 10_000
	upgradeOverflow   = "overflow"
	upgradeSweepEvery = time.Second
)

// knownAgentIPs merkt sich die Client-IPs, von denen sich ein Agent erfolgreich
// authentifiziert hat (Hook OnConnectAuthenticate), für knownAgentIPLifetime.
// Nur im Speicher und in der Größe begrenzt.
type knownAgentIPs struct {
	now func() time.Time

	mu      sync.Mutex
	expires map[netip.Addr]time.Time
}

func newKnownAgentIPs() *knownAgentIPs {
	return &knownAgentIPs{now: time.Now, expires: map[netip.Addr]time.Time{}}
}

// markRemote trägt die IP einer Gegenadresse ("ip:port") ein. Nicht lesbare
// Adressen werden ignoriert.
func (k *knownAgentIPs) markRemote(remote string) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return
	}
	k.mark(ap.Addr())
}

func (k *knownAgentIPs) mark(addr netip.Addr) {
	addr = addr.Unmap()
	now := k.now()
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, known := k.expires[addr]; !known && len(k.expires) >= knownAgentIPMax {
		k.pruneLocked(now)
		if len(k.expires) >= knownAgentIPMax {
			return // voll: diese IP bleibt beim normalen Limit
		}
	}
	k.expires[addr] = now.Add(knownAgentIPLifetime)
}

func (k *knownAgentIPs) has(addr netip.Addr) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.now().Before(k.expires[addr.Unmap()])
}

func (k *knownAgentIPs) pruneLocked(now time.Time) {
	for addr, exp := range k.expires {
		if !now.Before(exp) {
			delete(k.expires, addr)
		}
	}
}

// upgradeLimiter ist ein kleines Fixed-Window-Ratelimit pro Client-IP
// (Muster middlewares.APIKeyRateLimit, hier lokal, da paketübergreifend
// kein generischer Limiter existiert). Das Limit hängt davon ab, ob die IP
// als Agent-IP bekannt ist und ob die Karenzzeit nach dem Start noch läuft.
type upgradeLimiter struct {
	known      *knownAgentIPs
	graceUntil time.Time
	capacity   int

	mu        sync.Mutex
	buckets   map[string]*limiterWindow
	lastSweep time.Time
}

type limiterWindow struct {
	start time.Time
	count int
}

// newUpgradeLimiter startet die Karenzzeit mit der Uhr von known.
func newUpgradeLimiter(known *knownAgentIPs) *upgradeLimiter {
	return &upgradeLimiter{
		known:      known,
		graceUntil: known.now().Add(upgradeGracePeriod),
		capacity:   upgradeBucketMax,
		buckets:    map[string]*limiterWindow{},
	}
}

// classify liefert den Zähler-Schlüssel dieser IP, ihr Limit je Fenster und
// ob sie als Agent bekannt ist. Unbekannte IPv6-Quellen zählen je /64.
func (l *upgradeLimiter) classify(ip string, now time.Time) (key string, limit int, known bool) {
	addr, err := netip.ParseAddr(ip)
	if err == nil && l.known.has(addr) {
		return ip, upgradeLimitKnown, true
	}
	limit = upgradeLimitUnknown
	if now.Before(l.graceUntil) {
		limit = upgradeLimitGrace
	}
	if err == nil && addr.Is6() && !addr.Is4In6() {
		if network, err := addr.WithZone("").Prefix(64); err == nil {
			return network.String(), limit, false
		}
	}
	return ip, limit, false
}

func (l *upgradeLimiter) allow(ip string) bool {
	now := l.known.now()
	key, limit, known := l.classify(ip, now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, counted := l.buckets[key]; !counted && !known && len(l.buckets) >= l.capacity {
		l.sweep(now)
		if len(l.buckets) >= l.capacity {
			key = upgradeOverflow
		}
	}
	w := l.buckets[key]
	if w == nil || now.Sub(w.start) >= upgradeWindow {
		w = &limiterWindow{start: now}
		l.buckets[key] = w
	}
	w.count++
	return w.count <= limit
}

// sweep entfernt abgelaufene Fenster, höchstens einmal je upgradeSweepEvery -
// eine volle Tabelle soll nicht bei jeder Anfrage ganz durchsucht werden.
func (l *upgradeLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < upgradeSweepEvery {
		return
	}
	l.lastSweep = now
	for key, w := range l.buckets {
		if now.Sub(w.start) >= upgradeWindow {
			delete(l.buckets, key)
		}
	}
}

// wsNetConn adaptiert die WebSocket-Verbindung auf net.Conn für den Broker
// (MQTT-Pakete als Binary-Messages) - 1:1 nach dem Muster von mochis
// eigenem websocket-Listener. Deadlines, Adressen und Close laufen über die
// eingebettete rohe Verbindung, nicht über ws.NetConn(): Das ist ein Objekt,
// das fasthttp nach dem Ende des Handlers an die nächste Verbindung vergibt.
type wsNetConn struct {
	net.Conn
	ws *websocket.Conn

	// writeMu schützt ws beim Schreiben; released: fasthttp bekommt sein
	// Objekt zurück, ab jetzt darf niemand mehr über ws schreiben.
	writeMu  sync.Mutex
	released bool

	// remote ist die Adresse, die der Hub als Gegenstelle kennt.
	remote net.Addr

	// r ist der Reader der aktuell angebrochenen Message (nil = keine).
	r io.Reader
}

func newWSNetConn(ws *websocket.Conn, remote net.Addr) *wsNetConn {
	raw := ws.NetConn()
	if u, ok := raw.(interface{ UnsafeConn() net.Conn }); ok {
		raw = u.UnsafeConn()
	}
	return &wsNetConn{Conn: raw, ws: ws, remote: remote}
}

// release beendet das Schreiben, bevor der Hijack-Handler zurückkehrt. Der
// Broker sendet in einer eigenen Goroutine, die ihn überleben kann. Ohne diese
// Sperre griffe sie auf ein freigegebenes Objekt zu (Absturz) oder auf eines,
// das schon zu einem anderen Agent gehört. Das Close vorweg löst einen
// Schreiber, der an einer vollen Leitung hängt.
func (c *wsNetConn) release() {
	_ = c.Close()
	c.writeMu.Lock()
	c.released = true
	c.writeMu.Unlock()
}

// clientAddr ist die Gegenadresse, die der Hub für die Verbindung festhält:
// die ermittelte Client-Adresse (hinter einem vertrauten Proxy die
// weitergeleitete) mit dem Port der Verbindung. Lässt sie sich nicht lesen,
// bleibt es bei der Adresse der Verbindung.
func clientAddr(peer net.Addr, clientIP string) net.Addr {
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return peer
	}
	port := 0
	if tcp, ok := peer.(*net.TCPAddr); ok {
		port = tcp.Port
	}
	return &net.TCPAddr{IP: addr.Unmap().AsSlice(), Port: port}
}

func (c *wsNetConn) RemoteAddr() net.Addr { return c.remote }

// errNotBinary: MQTT über WebSocket MUSS Binary-Messages verwenden.
var errNotBinary = errors.New("websocket: message ist nicht binär")

func (c *wsNetConn) Read(p []byte) (int, error) {
	if c.r == nil {
		op, r, err := c.ws.NextReader()
		if err != nil {
			return 0, err
		}
		if op != websocket.BinaryMessage {
			return 0, errNotBinary
		}
		c.r = r
	}
	var n int
	for {
		if n == len(p) {
			return n, nil // Puffer voll - Rest der Message beim nächsten Read
		}
		br, err := c.r.Read(p[n:])
		n += br
		if err != nil {
			// Jedes Fehlerende beendet die aktuelle Message (io.EOF regulär).
			c.r = nil
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return n, err
		}
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.released {
		return 0, net.ErrClosed
	}
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close schließt die rohe Verbindung. Das Close von fasthttp wäre ein No-op
// (aufgeräumt wird erst, wenn der Hijack-Handler zurückkehrt), ein blockierter
// Broker-Read bliebe damit bis zum nächsten Client-Paket hängen und
// DisconnectClient (Token-Revocation, Shutdown) griffe erst beim Keepalive.
// Die abgelaufene Lesefrist weckt ihn sofort.
func (c *wsNetConn) Close() error {
	_ = c.Conn.SetReadDeadline(time.Now())
	return c.Conn.Close()
}
