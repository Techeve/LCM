package middlewares

import (
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/core/domain"
)

// TestAfterServerChange: Nur angemeldete, nicht abgewiesene Änderungen
// verschieben eine Ampel; unter einem Server nur dessen eigene.
func TestAfterServerChange(t *testing.T) {
	cases := []struct {
		name, method, route, path string
		anonymous                 bool
		result                    error
		want                      []string
	}{
		{name: "lesen", method: "GET", route: "/api/v1/users", path: "/api/v1/users"},
		{name: "ändern", method: "POST", route: "/api/v1/users", path: "/api/v1/users", want: []string{"alle"}},
		{name: "gescheitert", method: "POST", route: "/api/v1/users", path: "/api/v1/users", result: apierr.InvalidBody, want: []string{"alle"}},
		{name: "unangemeldet", method: "POST", route: "/api/v1/users", path: "/api/v1/users", anonymous: true, result: apierr.Unauthorized},
		{name: "ohne recht", method: "DELETE", route: "/api/v1/users", path: "/api/v1/users", result: apierr.Forbidden},
		{name: "anmeldung", method: "POST", route: "/api/v1/auth/logout", path: "/api/v1/auth/logout"},
		{name: "ein server", method: "PATCH", route: "/api/v1/servers/:id/update", path: "/api/v1/servers/7/update", want: []string{"7"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			app := fiber.New()
			app.Use(func(c fiber.Ctx) error {
				if !tc.anonymous {
					c.Locals(userContextKey, &domain.User{})
				}
				return c.Next()
			})
			app.Use(AfterServerChange(func(id *uint) {
				if id == nil {
					got = append(got, "alle")
					return
				}
				got = append(got, strconv.Itoa(int(*id)))
			}))
			app.All(tc.route, func(c fiber.Ctx) error {
				if tc.result != nil {
					return tc.result
				}
				return c.SendStatus(fiber.StatusNoContent)
			})
			if _, err := app.Test(httptest.NewRequest(tc.method, tc.path, nil)); err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) || (len(got) == 1 && got[0] != tc.want[0]) {
				t.Errorf("aufrufe %v, erwartet %v", got, tc.want)
			}
		})
	}
}
