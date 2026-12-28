package middlewares

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
)

// Routen, an denen sich ablesen lässt, wen eine ändernde Anfrage betrifft.
const (
	// serverRoute: alles unter einem einzelnen Server.
	serverRoute = "/api/v1/servers/:id"
	// authRoutes: Anmelden, Abmelden, Token erneuern. Das verschiebt keine
	// Ampel, kommt aber ständig vor.
	authRoutes = "/api/v1/auth/"
)

// AfterChange ruft fn nach jeder ändernden Anfrage (POST, PUT, PATCH,
// DELETE) auf - auch nach einer gescheiterten: Ob sie etwas angefasst hat,
// bevor sie scheiterte, lässt sich von hier aus nicht sagen.
func AfterChange(fn func()) fiber.Handler {
	return func(c fiber.Ctx) error {
		err := c.Next()
		if isMutating(c.Method()) {
			fn()
		}
		return err
	}
}

// AfterServerChange ruft fn nach Anfragen auf, die eine Ampel verschieben
// können. fn bekommt den betroffenen Server, oder nil, wenn jeder betroffen
// sein kann (Einstellungen, Gruppen, Regeln ...). Unangemeldete und
// abgewiesene Anfragen ändern nichts: Sonst leerte jeder, der die API nur
// erreicht, den Cache und ließe alle Browser neu laden.
func AfterServerChange(fn func(serverID *uint)) fiber.Handler {
	return func(c fiber.Ctx) error {
		err := c.Next()
		if !isMutating(c.Method()) || CurrentUser(c) == nil || rejected(c, err) {
			return err
		}
		if serverID, touched := changedServer(c); touched {
			fn(serverID)
		}
		return err
	}
}

// rejected meldet, ob die Anfrage an Anmeldung oder Berechtigung gescheitert
// ist. Der Status eines zurückgegebenen Fehlers steht erst im ErrorHandler.
func rejected(c fiber.Ctx, err error) bool {
	status := c.Response().StatusCode()
	if err != nil {
		status = apierr.StatusOf(err)
	}
	return status == fiber.StatusUnauthorized || status == fiber.StatusForbidden
}

// changedServer liest an der Route ab, wen die Anfrage betrifft: touched ist
// falsch, wenn sie keinen Server berührt; serverID ist nil, wenn sie jeden
// berühren kann. Im Zweifel gilt jeder.
func changedServer(c fiber.Ctx) (serverID *uint, touched bool) {
	route := c.Route().Path
	if strings.HasPrefix(route, authRoutes) {
		return nil, false
	}
	if route != serverRoute && !strings.HasPrefix(route, serverRoute+"/") {
		return nil, true
	}
	id, err := strconv.ParseUint(c.Params("id"), 10, 64)
	if err != nil || id == 0 {
		return nil, true
	}
	one := uint(id)
	return &one, true
}
