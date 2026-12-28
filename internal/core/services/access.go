package services

import (
	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Was einem angemeldeten Benutzer zusteht - für REST-API, Ereigniskanal und
// MCP dieselbe Quelle.

// ScopeOfUser ist die Daten-Sichtbarkeit eines Benutzers (Tenant Isolation):
// Admins sehen alles, alle anderen nur die Server und Gruppen ihrer
// zugewiesenen Servergruppen.
func ScopeOfUser(user *domain.User) repositories.AccessScope {
	if user == nil {
		return repositories.ScopeManager(0) // sieht nichts
	}
	if user.HasRole(domain.RoleAdmin) {
		return repositories.ScopeAll()
	}
	return repositories.ScopeManager(user.ID)
}

// PendingRemediation meldet, was ein Konto NACHHOLEN muss, bevor es etwas
// anderes darf: das Passwort ändern bzw. die laut Rollen-Policy verlangte
// 2FA einrichten.
func PendingRemediation(settings *SettingsService, user *domain.User) (needPassword, need2FA bool) {
	if !user.TOTPEnabled {
		// settings.Get() nur nötig, wenn 2FA überhaupt fehlen könnte.
		if s, err := settings.Get(); err == nil && s.Requires2FA(user.RoleNames()) {
			need2FA = true
		}
	}
	return user.MustChangePassword, need2FA
}
