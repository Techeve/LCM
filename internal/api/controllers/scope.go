package controllers

import (
	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/middlewares"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// scopeFor leitet die Daten-Sichtbarkeit aus dem authentifizierten User
// ab (Tenant Isolation, siehe services.ScopeOfUser).
func scopeFor(c fiber.Ctx) repositories.AccessScope {
	return scopeOfUser(middlewares.CurrentUser(c))
}

// scopeOfUser ist scopeFor für einen User ohne Request - etwa für die
// langlebigen Verbindungen des Ereigniskanals, die ihre Rechte regelmäßig
// neu bestimmen.
func scopeOfUser(user *domain.User) repositories.AccessScope {
	return services.ScopeOfUser(user)
}

// actor liefert den Usernamen für Audit-/Job-Protokolle.
func actor(c fiber.Ctx) string {
	if u := middlewares.CurrentUser(c); u != nil {
		return u.Username
	}
	return "unbekannt"
}
