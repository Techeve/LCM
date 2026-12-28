package middlewares

import (
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/netfilter"
)

// Wie bei X-Forwarded-For zählt nur, was der vertraute Proxy selbst
// geschrieben hat: der letzte Wert. Davor steht, was der Client mitschickt.
func TestForwardedProtoZaehltDerLetzteWert(t *testing.T) {
	all, err := netfilter.Parse([]string{"0.0.0.0/0", "::/0"})
	if err != nil {
		t.Fatal(err)
	}
	trust := netfilter.ProxyTrust{Enabled: true, Proxies: all}
	app := fiber.New()
	app.Get("/", func(c fiber.Ctx) error { return c.SendString(strconv.FormatBool(requestIsHTTPS(c, trust))) })

	cases := []struct {
		name  string
		lines []string
		want  bool
	}{
		{"nur der Proxy", []string{"https"}, true},
		{"nichts", nil, false},
		{"Client behauptet https, Proxy hängt http an", []string{"https, http"}, false},
		{"eigene Zeile des Proxys", []string{"https", "http"}, false},
		{"Proxy hängt https an", []string{"http", "HTTPS"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			for _, line := range tc.lines {
				req.Header.Add("X-Forwarded-Proto", line)
			}
			resp, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 5)
			n, _ := resp.Body.Read(buf)
			if got := string(buf[:n]) == "true"; got != tc.want {
				t.Errorf("HTTPS = %v, erwartet %v", got, tc.want)
			}
		})
	}
}
