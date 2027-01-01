// Package netguard begrenzt Verbindungen vom LCM-Rechner zu Zielen, die nicht
// der Code vorgibt: Registries aus dem Inventar verwalteter Server, Adressen
// aus fremden Antworten (Token-Endpunkt, Weiterleitung) und Adressen, die ein
// Verwalter einträgt.
//
// Eine Regel für alle:
//   - Nie der LCM-Rechner selbst (Loopback und seine eigenen Adressen), nie
//     Link-Local (damit auch die Metadaten-Dienste der Cloud-Anbieter),
//     unbestimmte oder Multicast-Adressen.
//   - Private Netze nur für den Host, den Betreiber oder Bestand selbst
//     genannt haben (Named), und seine Nachbarn derselben Domain. Was erst eine
//     fremde Antwort nennt, muss sonst öffentlich sein.
//   - Geprüft wird die aufgelöste Adresse beim Verbindungsaufbau, und
//     verbunden wird genau mit ihr (kein zweites Auflösen).
package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked: Das Ziel verstößt gegen die Netzregel.
var ErrBlocked = errors.New("ziel nicht erlaubt")

const (
	// dialTimeout gilt je Adresse.
	dialTimeout = 10 * time.Second
	// maxHeaderBytes begrenzt den Antwortkopf fremder Ziele (Standard: 10 MiB).
	maxHeaderBytes = 64 << 10
)

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8") // erreicht oft den lokalen Rechner
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	broadcast   = netip.MustParseAddr("255.255.255.255")
	// Metadaten-Dienste außerhalb der Link-Local-Netze.
	metadata = []netip.Addr{netip.MustParseAddr("fd00:ec2::254")}
)

// privateSuffixes sind Domains, die es nur in eigenen Netzen gibt: Darin sind
// registry.lan und git.lan Nachbarn.
var privateSuffixes = []string{"lan", "local", "internal", "intranet", "corp", "home"}

// Guard setzt die Regel durch. Der Nullwert nutzt Resolver, Schnittstellen,
// Dialer und Vertrauensanker des Systems; Tests ersetzen sie.
type Guard struct {
	Lookup     func(ctx context.Context, network, host string) ([]netip.Addr, error)
	LocalAddrs func() ([]netip.Addr, error)
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	RootCAs    *x509.CertPool
}

type namedKey struct{}

// Named hält am Kontext fest, welchen Host Betreiber oder Bestand genannt
// haben. Nur für ihn (und seine Nachbarn) öffnet der Client private Netze.
func Named(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, namedKey{}, host)
}

func internalAllowed(ctx context.Context, host string) bool {
	named, _ := ctx.Value(namedKey{}).(string)
	return named != "" && sameSite(named, host)
}

// sameSite: derselbe Host, oder zwei Namen derselben Domain (registry und git
// unter firma.example). Bei IP-Adressen zählt nur Gleichheit.
func sameSite(named, host string) bool {
	a, b := normalize(named), normalize(host)
	if a == b {
		return true
	}
	if isIP(a) || isIP(b) {
		return false
	}
	pa, pb := parent(a), parent(b)
	return pa == b && isDomain(pa) || pb == a && isDomain(pb) || pa == pb && isDomain(pa)
}

func normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func isIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func parent(host string) string {
	_, rest, _ := strings.Cut(host, ".")
	return rest
}

// isDomain: Eine gemeinsame Endung wie "com" verbindet niemanden.
func isDomain(suffix string) bool {
	return strings.Contains(suffix, ".") || slices.Contains(privateSuffixes, suffix)
}

// plain nimmt einer IPv4-Adresse die IPv6-Verkleidung.
func plain(addr netip.Addr) netip.Addr {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() && nat64.Contains(addr) {
		b := addr.As16()
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return addr
}

// reachesHost: die Adresse zeigt auf den LCM-Rechner oder in ein Netz, in dem
// kein Ziel liegt, das jemand meinen darf.
func (g Guard) reachesHost(addr netip.Addr) bool {
	addr = plain(addr)
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		thisNetwork.Contains(addr) || addr == broadcast || slices.Contains(metadata, addr) {
		return true
	}
	local, err := g.localAddrs()
	return err != nil || slices.ContainsFunc(local, func(a netip.Addr) bool { return plain(a) == addr })
}

func (g Guard) localAddrs() ([]netip.Addr, error) {
	if g.LocalAddrs != nil {
		return g.LocalAddrs()
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range ifaces {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, prefix.Addr())
		}
	}
	return out, nil
}

func (g Guard) permits(addr netip.Addr, internalOK bool) bool {
	p := plain(addr)
	return !g.reachesHost(addr) && (internalOK || !p.IsPrivate() && !cgnat.Contains(p))
}

func (g Guard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	name := normalize(host)
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if g.Lookup != nil {
		return g.Lookup(ctx, "ip", host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Check prüft, wohin ein Name zeigt, für Verbindungen, die LCM nicht selbst
// aufbaut (Proxy, Trivy) oder deren Ziel gespeichert wird. Schon eine gesperrte
// Adresse sperrt den Namen. Ein Fehler beim Auflösen kommt unverändert zurück;
// ob er sperrt, entscheidet der Aufrufer.
func (g Guard) Check(ctx context.Context, host string, internalOK bool) error {
	addrs, err := g.resolve(ctx, host)
	if err != nil {
		return err
	}
	for _, addr := range addrs {
		if !g.permits(addr, internalOK) {
			return blocked(host)
		}
	}
	return nil
}

func blocked(host string) error {
	return fmt.Errorf("%w: %s zeigt auf den LCM-Rechner, ein lokales oder ein hier nicht erlaubtes internes Netz", ErrBlocked, host)
}

// Control ist die Prüfung für net.Dialer.Control: Der Dialer ruft sie mit jeder
// Adresse auf, mit der er sich wirklich verbindet. So nützt ein Name nichts, der
// bei Check woandershin zeigte. Private Netze bleiben offen.
func (g Guard) Control(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !g.permits(target.Addr(), true) {
		return blocked(target.Addr().String())
	}
	return nil
}

func (g Guard) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := g.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	dial := g.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: dialTimeout}).DialContext
	}
	internalOK := internalAllowed(ctx, host)
	lastErr := blocked(host)
	for _, addr := range addrs {
		if !g.permits(addr, internalOK) {
			continue
		}
		conn, err := dial(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Client ist ein HTTP-Client nach dieser Regel: nur HTTPS, auch bei
// Weiterleitungen. Verbindungen werden nicht wiederverwendet, damit jede
// Anfrage nach ihrem eigenen Named geprüft wird.
func (g Guard) Client(timeout time.Duration) *http.Client {
	var tlsConfig *tls.Config
	if g.RootCAs != nil {
		tlsConfig = &tls.Config{RootCAs: g.RootCAs, MinVersion: tls.VersionTLS12}
	}
	direct := &http.Transport{
		DialContext:            g.dialContext,
		TLSClientConfig:        tlsConfig,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxHeaderBytes,
		TLSHandshakeTimeout:    dialTimeout,
	}
	proxied := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		TLSClientConfig:        tlsConfig,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxHeaderBytes,
		TLSHandshakeTimeout:    dialTimeout,
	}
	return &http.Client{Timeout: timeout, Transport: &transport{guard: g, direct: direct, proxied: proxied}}
}

type transport struct {
	guard           Guard
	direct, proxied *http.Transport
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("%w: nur https", ErrBlocked)
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil || proxy == nil {
		return t.direct.RoundTrip(req)
	}
	// Über einen Proxy löst dieser den Namen auf: Prüfen lässt sich nur, was
	// LCM selbst sieht.
	host := req.URL.Hostname()
	if err := t.guard.Check(req.Context(), host, internalAllowed(req.Context(), host)); errors.Is(err, ErrBlocked) {
		return nil, err
	}
	return t.proxied.RoundTrip(req)
}
