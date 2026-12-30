package controllers

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/api/middlewares"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// APIKeyController verwaltet API-Keys (Permission: apikeys:manage).
type APIKeyController struct {
	apiKeys *services.APIKeyService
	users   *services.UserService
	guard   *loginGuard
}

func NewAPIKeyController(apiKeys *services.APIKeyService, users *services.UserService, guard *loginGuard) *APIKeyController {
	return &APIKeyController{apiKeys: apiKeys, users: users, guard: guard}
}

// Schlüssel stellt und widerruft nur eine Browser-Sitzung: Sonst legte ein
// abgegriffener Schlüssel einen zweiten an, der seinen Widerruf überlebt.
var errAPIKeyNeedsSession = apierr.Define(400, "apikey.needs_session", "creating and revoking API keys needs a browser session")

// List - GET /api/v1/apikeys
func (ctrl *APIKeyController) List(c fiber.Ctx) error {
	keys, err := ctrl.apiKeys.List()
	if err != nil {
		return err
	}
	return c.JSON(keys)
}

type createKeyRequest struct {
	Name  string `json:"name"`
	Scope string `json:"scope"` // "read" | "readwrite" | "mcp" (Default readwrite)
	// ExpiresInDays: Feld weglassen = unbefristet; Werte <= 0 werden
	// abgewiesen (R2-050 - negative Werte ergaben früher einen
	// UNBEFRISTETEN Key statt eines Fehlers).
	ExpiresInDays *int `json:"expires_in_days"`
	// CurrentPassword: Ein Schlüssel überlebt die Abmeldung, deshalb reicht
	// die Sitzung allein nicht.
	CurrentPassword string `json:"current_password"`
}

// Create - POST /api/v1/apikeys
// Der Klartext-Key ist NUR in dieser Response enthalten.
//
// STRIKTER Body: unbekannte Felder werden abgewiesen (R2-050 - wer
// "expires_at" aus der API-Antwort abschrieb, bekam 201 und einen
// unbefristeten Admin-Key; das Feld fiel wortlos weg).
func (ctrl *APIKeyController) Create(c fiber.Ctx) error {
	if middlewares.CurrentAPIKeyPrefix(c) != "" {
		return errAPIKeyNeedsSession
	}
	var req createKeyRequest
	dec := json.NewDecoder(bytes.NewReader(c.Body()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return apierr.InvalidBody.With("detail", err.Error())
	}
	if err := checkLines(lineField{"name", req.Name, maxNameLen}, lineField{"scope", req.Scope, maxNameLen},
		lineField{"current_password", req.CurrentPassword, maxPasswordLen}); err != nil {
		return err
	}
	if req.Name == "" {
		return missingFields("name")
	}
	if req.CurrentPassword == "" {
		return missingFields("current_password")
	}

	var expiresAt *time.Time
	if req.ExpiresInDays != nil {
		if *req.ExpiresInDays <= 0 {
			return errInvalidExpiry
		}
		if err := checkRange("expires_in_days", *req.ExpiresInDays, 1, maxAPIKeyDays); err != nil {
			return err
		}
		t := time.Now().AddDate(0, 0, *req.ExpiresInDays)
		expiresAt = &t
	}

	// Der Key läuft im Rechte-Kontext des erstellenden Users.
	user := middlewares.CurrentUser(c)
	if err := ctrl.confirmPassword(c, user, req.CurrentPassword); err != nil {
		return err
	}
	plaintext, key, err := ctrl.apiKeys.Create(req.Name, user.ID, req.Scope, expiresAt, actor(c))
	if err != nil {
		return mapServiceError(err)
	}
	middlewares.SecurityEvent(c, "apikey.created", "by", user.Username, "prefix", key.Prefix, "scope", key.Scope)
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"key":     plaintext, // einmalige Anzeige!
		"api_key": key,
	})
}

// confirmPassword prüft das aktuelle Passwort, mit derselben Sperre wie beim
// Einrichten von 2FA und beim Passwortwechsel.
func (ctrl *APIKeyController) confirmPassword(c fiber.Ctx, user *domain.User, password string) error {
	matches := func() bool {
		ok, err := ctrl.users.CheckPassword(user.ID, password)
		return err == nil && ok
	}
	if err := guardPassword(c, ctrl.guard, user.ID, matches, errPasswordIncorrect); err != nil {
		middlewares.SecurityEvent(c, "apikey.create.denied", "user", user.Username)
		return err
	}
	return nil
}

// Revoke - DELETE /api/v1/apikeys/:id
func (ctrl *APIKeyController) Revoke(c fiber.Ctx) error {
	if middlewares.CurrentAPIKeyPrefix(c) != "" {
		return errAPIKeyNeedsSession
	}
	id, err := paramID(c)
	if err != nil {
		return err
	}
	if err := ctrl.apiKeys.Revoke(id, actor(c)); err != nil {
		return mapServiceError(err)
	}
	middlewares.SecurityEvent(c, "apikey.revoked", "by", actor(c), "key_id", strconv.FormatUint(uint64(id), 10))
	return c.SendStatus(fiber.StatusNoContent)
}
