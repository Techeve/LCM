package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// testGuard kennt feste Namen, eine eigene Adresse des LCM-Rechners und
// verbindet jede erlaubte Adresse mit dem Testserver.
func testGuard(srv *httptest.Server, names map[string]string) Guard {
	return Guard{
		Lookup: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if ip, ok := names[host]; ok {
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}
			return nil, errors.New("unbekannter name")
		},
		LocalAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.5")}, nil
		},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
}

func TestCheckSperrtEigenenRechnerUndLinkLocal(t *testing.T) {
	g := testGuard(nil, map[string]string{
		"oeffentlich.example": "203.0.113.10",
		"intern.example":      "10.1.2.3",
		"tailnet.example":     "100.64.0.7",
		"selbst.example":      "192.168.1.5",
		"rebind.example":      "127.0.0.1",
	})
	cases := []struct {
		host       string
		internalOK bool
		blocked    bool
	}{
		{"oeffentlich.example", false, false},
		{"intern.example", true, false},
		{"intern.example", false, true},
		{"tailnet.example", true, false},
		{"tailnet.example", false, true},
		{"selbst.example", true, true},
		{"rebind.example", true, true},
		{"localhost", true, true},
		{"127.0.0.2", true, true},
		{"::1", true, true},
		{"::ffff:127.0.0.1", true, true},
		{"64:ff9b::7f00:1", true, true},
		{"0.0.0.0", true, true},
		{"169.254.169.254", true, true},
		{"fe80::1%eth0", true, true},
		{"fd00:ec2::254", true, true},
		{"224.0.0.1", true, true},
		{"192.168.1.5", true, true},
		{"192.168.1.6", true, false},
	}
	for _, tc := range cases {
		err := g.Check(context.Background(), tc.host, tc.internalOK)
		if errors.Is(err, ErrBlocked) != tc.blocked {
			t.Errorf("%s (intern erlaubt: %v): gesperrt erwartet %v, bekam %v", tc.host, tc.internalOK, tc.blocked, err)
		}
	}
}

// Control sieht die Adresse, mit der sich der Dialer wirklich verbindet.
func TestControlPrueftDieVerbindung(t *testing.T) {
	g := testGuard(nil, nil)
	for address, blocked := range map[string]bool{
		"127.0.0.1:22":          true,
		"[::1]:22":              true,
		"[::ffff:127.0.0.1]:22": true,
		"[fe80::1%eth0]:22":     true,
		"169.254.169.254:80":    true,
		"192.168.1.5:22":        true,
		"192.168.1.6:22":        false,
		"203.0.113.10:22":       false,
		"[2001:db8::7]:22":      false,
	} {
		if err := g.Control("tcp", address, nil); errors.Is(err, ErrBlocked) != blocked {
			t.Errorf("%s: gesperrt erwartet %v, bekam %v", address, blocked, err)
		}
	}
}

func TestSameSite(t *testing.T) {
	cases := []struct {
		named, host string
		want        bool
	}{
		{"registry.firma.example", "registry.firma.example", true},
		{"Registry.Firma.example.", "registry.firma.example", true},
		{"registry.firma.example", "git.firma.example", true},
		{"registry.git.firma.example", "git.firma.example", true},
		{"firma.example", "auth.firma.example", true},
		{"registry.lan", "gitlab.lan", true},
		{"10.0.0.5", "10.0.0.5", true},
		{"10.0.0.5", "10.0.0.6", false},
		{"boese.example", "intern.firma.example", false},
		{"boese.example", "firma.example", false},
		{"registry", "gitlab", false},
	}
	for _, tc := range cases {
		if got := sameSite(tc.named, tc.host); got != tc.want {
			t.Errorf("sameSite(%s, %s) = %v, erwartet %v", tc.named, tc.host, got, tc.want)
		}
	}
}

// Private Netze erreicht nur, wen Betreiber oder Bestand selbst genannt
// haben - auch nach einer Weiterleitung.
func TestClientLaesstWeiterleitungNichtInsInnere(t *testing.T) {
	var target string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, target, http.StatusFound)
		}
	}))
	defer srv.Close()
	// Das Zertifikat des Testservers gilt für example.com.
	names := map[string]string{"example.com": "10.0.0.1", "fremd.example": "10.0.0.2", "web.example": "203.0.113.9"}

	cases := []struct {
		name, named, url, target string
		blocked                  bool
	}{
		{"selbst genannt", "example.com", "https://example.com/seite", "", false},
		{"Weiterleitung auf anderes internes Ziel", "example.com", "https://example.com/start", "https://fremd.example/x", true},
		{"Weiterleitung auf Loopback", "example.com", "https://example.com/start", "https://127.0.0.1/x", true},
		{"Weiterleitung auf http", "example.com", "https://example.com/start", "http://example.com/x", true},
		{"nicht genannt", "web.example", "https://example.com/seite", "", true},
		{"ohne Angabe", "", "https://example.com/seite", "", true},
		{"ohne https", "example.com", "http://example.com/seite", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target = tc.target
			g := testGuard(srv, names)
			g.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			client := g.Client(0)
			req, err := http.NewRequestWithContext(Named(context.Background(), tc.named), http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if errors.Is(err, ErrBlocked) != tc.blocked {
				t.Errorf("gesperrt erwartet %v, bekam %v", tc.blocked, err)
			}
		})
	}
}
