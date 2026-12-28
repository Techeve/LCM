package middlewares

import (
	"strconv"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/core/services"
)

// ErrPasswordBusy: Gerade laufen so viele Passwortprüfungen, wie LCM
// gleichzeitig rechnet (services.ErrPasswordBusy). Der Versuch zählt nicht als
// Fehlversuch; Retry-After nennt, wann er sich wiederholen lässt.
var ErrPasswordBusy = apierr.Define(fiber.StatusServiceUnavailable, "auth.password_busy",
	"too many password checks at the same time, try again shortly")

// PasswordBusy schreibt Retry-After und liefert den API-Fehler.
func PasswordBusy(c fiber.Ctx) *apierr.Error {
	c.Set(fiber.HeaderRetryAfter, strconv.Itoa(services.PasswordBusyRetrySeconds))
	return ErrPasswordBusy
}
