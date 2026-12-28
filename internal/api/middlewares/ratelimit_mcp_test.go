package middlewares

import (
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// MCP meldet sich mit Bearer an; gezählt wird je Schlüssel wie in der API.
func TestMCPKeyRateLimitZaehltJeSchluessel(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error { return c.SendStatus(429) }})
	app.Use(MCPKeyRateLimit(2))
	app.Post("/mcp", func(c fiber.Ctx) error { return c.SendStatus(200) })
	call := func(auth string) int {
		req := httptest.NewRequest("POST", "/mcp", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	got := []int{call("Bearer a"), call("Bearer a"), call("Bearer a"), call("Bearer b"), call("")}
	for i, want := range []int{200, 200, 429, 200, 200} {
		if got[i] != want {
			t.Errorf("Aufruf %d: %d, erwartet %d", i+1, got[i], want)
		}
	}
}
