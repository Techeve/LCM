package controllers

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/api/middlewares"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// UserController verwaltet User und Rollen (Admin-Funktionen).
type UserController struct {
	users *services.UserService
	totp  *services.TOTPService // für die 2FA-Prüfung beim Self-Passwortwechsel
	guard *loginGuard           // geteilt mit dem AuthController (TOTP-Brute-Force)
	// events schließt die Ereignis-Verbindungen eines Benutzers, wenn sich sein
	// Zugang ändert. Optional (nil-sicher).
	events *EventHub
}

// WithEvents verdrahtet den Ereigniskanal (optional).
func (ctrl *UserController) WithEvents(hub *EventHub) *UserController {
	ctrl.events = hub
	return ctrl
}

// NewUserController: guard ist der GETEILTE Brute-Force-Zähler (siehe
// NewLoginGuard). TOTP-Codes werden an mehreren Endpunkten geprüft - sie
// müssen sich denselben Zähler teilen, sonst wechselt ein Angreifer bei
// Sperre einfach den Endpunkt.
func NewUserController(users *services.UserService, totp *services.TOTPService, guard *loginGuard) *UserController {
	if guard == nil {
		guard = newLoginGuard()
	}
	return &UserController{users: users, totp: totp, guard: guard}
}

// List - GET /api/v1/users (users:read)
func (ctrl *UserController) List(c fiber.Ctx) error {
	users, err := ctrl.users.ListUsers()
	if err != nil {
		return err
	}
	return c.JSON(users)
}

// Get - GET /api/v1/users/:id (users:read)
func (ctrl *UserController) Get(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	user, err := ctrl.users.GetUser(id)
	if err != nil {
		return mapServiceError(err)
	}
	return c.JSON(user)
}

type createUserRequest struct {
	Username  string   `json:"username"`
	Email     string   `json:"email"`
	Password  string   `json:"password"`
	FirstName string   `json:"first_name"`
	LastName  string   `json:"last_name"`
	Roles     []string `json:"roles"`
	// Invite legt das Konto ohne Passwort an; der Benutzer setzt es selbst über
	// einen Aktivierungslink (POST /users/activation-links/generate). Ein
	// mitgeschicktes Passwort bleibt dann unbeachtet.
	Invite bool `json:"invite"`
}

// Create - POST /api/v1/users (users:write)
func (ctrl *UserController) Create(c fiber.Ctx) error {
	var req createUserRequest
	// STRIKT: unbekannte Felder abweisen. Vorher wurde z.B. role_ids still
	// verworfen und der Benutzer OHNE jede Rolle angelegt (R2-037).
	if err := strictJSON(c.Body(), &req); err != nil {
		return err
	}
	if err := checkLines(lineField{"username", req.Username, maxNameLen}, lineField{"first_name", req.FirstName, maxPersonNameLen}, lineField{"last_name", req.LastName, maxPersonNameLen}); err != nil {
		return err
	}
	if err := checkEmail("email", req.Email); err != nil {
		return err
	}
	if err := checkLine("password", req.Password, maxPasswordLen); err != nil {
		return err
	}
	if err := checkRoleNames(req.Roles); err != nil {
		return err
	}
	// Dasselbe Recht wie beim nachträglichen Zuweisen.
	if len(req.Roles) > 0 && !middlewares.CurrentUser(c).HasPermission(domain.PermRolesWrite) {
		return apierr.Forbidden.With("permission", domain.PermRolesWrite)
	}
	user, err := ctrl.createUser(req, actor(c))
	if err != nil {
		return mapServiceError(err)
	}
	return c.Status(fiber.StatusCreated).JSON(user)
}

func (ctrl *UserController) createUser(req createUserRequest, by string) (*domain.User, error) {
	if req.Invite {
		return ctrl.users.CreateInvitedUser(req.Username, req.Email, req.FirstName, req.LastName, req.Roles, by)
	}
	return ctrl.users.CreateUser(req.Username, req.Email, req.Password, req.FirstName, req.LastName, req.Roles, by)
}

type updateRolesRequest struct {
	Roles []string `json:"roles"`
}

type updateProfileRequest struct {
	Email     string `json:"email"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	// CurrentPassword ist nur beim EIGENEN Profil und nur dann nötig, wenn
	// sich die E-Mail-Adresse ändert (siehe UpdateProfile).
	CurrentPassword string `json:"current_password"`
}

// UpdateProfile - PATCH /api/v1/users/:id/profile
// Admins (users:write) dürfen jeden bearbeiten; jeder eingeloggte User
// darf sein EIGENES Profil bearbeiten.
//
// Die eigene E-Mail-Adresse zu ändern verlangt das aktuelle Passwort. Die
// Adresse ist der Empfänger des Passwort-Resets: Wer nur eine Sitzung erbeutet
// hat (Token aus dem Browser), könnte sich sonst eine eigene Adresse
// eintragen, danach einen Reset anfordern und das Konto dauerhaft übernehmen -
// auch nachdem der Inhaber sein Passwort geändert und damit alle Sitzungen
// beendet hat. Name und Vorname sind dafür belanglos und bleiben ohne Hürde.
func (ctrl *UserController) UpdateProfile(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	if !canEditUser(c, id) {
		return errProfileForbidden
	}
	var req updateProfileRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLines(lineField{"first_name", req.FirstName, maxPersonNameLen}, lineField{"last_name", req.LastName, maxPersonNameLen}); err != nil {
		return err
	}
	if err := checkEmail("email", req.Email); err != nil {
		return err
	}
	if err := checkLine("current_password", req.CurrentPassword, maxPasswordLen); err != nil {
		return err
	}
	caller := middlewares.CurrentUser(c)
	if caller.ID == id && !strings.EqualFold(strings.TrimSpace(req.Email), strings.TrimSpace(caller.Email)) {
		if err := guardPassword(c, ctrl.guard, id, ctrl.passwordMatches(id, req.CurrentPassword), errPasswordForEmail); err != nil {
			middlewares.SecurityEvent(c, "email.change.denied", "user", caller.Username)
			return err
		}
		middlewares.SecurityEvent(c, "email.changed", "user", caller.Username)
	}
	user, err := ctrl.users.UpdateProfile(id, req.Email, req.FirstName, req.LastName, actor(c))
	if err != nil {
		return mapServiceError(err)
	}
	return c.JSON(user)
}

type resetPasswordRequest struct {
	Password        string `json:"password"`
	CurrentPassword string `json:"current_password"` // nur beim Self-Service nötig
	Code            string `json:"code"`             // 2FA-Code, wenn TOTP aktiv
}

// ResetPassword - POST /api/v1/users/:id/reset-password
// Admins dürfen jedes Passwort zurücksetzen; jeder User sein eigenes. Beim
// eigenen Passwort (Self-Service) ist eine Re-Authentifizierung nötig: das
// AKTUELLE Passwort (und bei aktivem TOTP ein gültiger Code) - so kann ein
// gekapertes Token allein den Account nicht übernehmen.
func (ctrl *UserController) ResetPassword(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	if !canEditUser(c, id) {
		return errPasswordForbidden
	}
	var req resetPasswordRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLines(lineField{"password", req.Password, maxPasswordLen}, lineField{"current_password", req.CurrentPassword, maxPasswordLen}, lineField{"code", req.Code, maxNameLen}); err != nil {
		return err
	}

	caller := middlewares.CurrentUser(c)
	// Setzt der Nutzer sein EIGENES Passwort? Dann ist der Wechselzwang
	// erledigt; setzt ein Admin ein fremdes, bleibt er bestehen (ein Dritter
	// kennt das Passwort - siehe UserService.ResetPassword).
	selfService := caller != nil && caller.ID == id
	if selfService {
		if err := guardPassword(c, ctrl.guard, id, ctrl.passwordMatches(id, req.CurrentPassword), errPasswordIncorrect); err != nil {
			middlewares.SecurityEvent(c, "password.change.denied", "user", caller.Username)
			return err
		}
		if caller.TOTPEnabled {
			// Auch hier gegen Brute-Force gesperrt - derselbe kontobezogene
			// Schlüssel wie Login und 2FA-Deaktivierung, damit ein Angreifer
			// die Sperre nicht durch Wechsel des Endpunkts umgehen kann.
			if locked, retry := ctrl.guard.beginAttempt(totpGuardKey(id), maxLoginFails); locked {
				c.Set("Retry-After", retryAfterSeconds(retry))
				return errTOTPLocked
			}
			if err := ctrl.totp.Verify(id, req.Code); err != nil {
				middlewares.SecurityEvent(c, "password.change.denied", "user", caller.Username, "reason", "2fa")
				return errTOTPInvalid
			}
			ctrl.guard.reset(totpGuardKey(id))
		}
	}

	if err := ctrl.users.ResetPassword(id, req.Password, selfService, actor(c)); err != nil {
		return mapServiceError(err)
	}
	ctrl.events.CloseUser(id) // das Passwort entwertet alle Tokens
	if selfService {
		middlewares.SecurityEvent(c, "password.changed", "user", caller.Username)
	} else {
		middlewares.SecurityEvent(c, "password.reset.by-admin", "by", actor(c), "target_id", strconv.FormatUint(uint64(id), 10))
	}
	return c.JSON(fiber.Map{"status": "password_reset"})
}

// passwordMatches prüft das aktuelle Passwort eines Kontos, erst wenn die
// Fehlversuchs-Sperre den Versuch zulässt.
func (ctrl *UserController) passwordMatches(id uint, password string) func() bool {
	return func() bool {
		ok, err := ctrl.users.CheckPassword(id, password)
		return err == nil && ok
	}
}

// canEditUser erlaubt die Bearbeitung, wenn der Aufrufer users:write hat
// ODER seinen eigenen Datensatz bearbeitet.
func canEditUser(c fiber.Ctx, targetID uint) bool {
	user := middlewares.CurrentUser(c)
	if user == nil {
		return false
	}
	if user.ID == targetID {
		return true
	}
	return user.HasPermission(domain.PermUsersWrite)
}

// UpdateRoles - PUT /api/v1/users/:id/roles (roles:write)
func (ctrl *UserController) UpdateRoles(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	var req updateRolesRequest
	if err := strictJSON(c.Body(), &req); err != nil {
		return err
	}
	if err := checkRoleNames(req.Roles); err != nil {
		return err
	}
	user, err := ctrl.users.UpdateUserRoles(id, req.Roles, actor(c))
	if err != nil {
		return mapServiceError(err)
	}
	ctrl.events.CloseUser(id) // der Tab verbindet mit den neuen Rechten neu
	return c.JSON(user)
}

// SetActive - PATCH /api/v1/users/:id/active (users:write)
// Sperrt/entsperrt ein Konto, ohne es zu löschen (R2-036).
func (ctrl *UserController) SetActive(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	var req struct {
		Active *bool `json:"active"`
	}
	if err := c.Bind().Body(&req); err != nil || req.Active == nil {
		return missingFields("active")
	}
	user, err := ctrl.users.SetActive(id, *req.Active, actor(c))
	if err != nil {
		return mapServiceError(err)
	}
	ctrl.events.CloseUser(id)
	return c.JSON(user)
}

// Delete - DELETE /api/v1/users/:id (users:write)
func (ctrl *UserController) Delete(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	if err := ctrl.users.DeleteUser(id, actor(c)); err != nil {
		return mapServiceError(err)
	}
	ctrl.events.CloseUser(id)
	return c.SendStatus(fiber.StatusNoContent)
}

// ListRoles - GET /api/v1/roles (roles:read)
func (ctrl *UserController) ListRoles(c fiber.Ctx) error {
	roles, err := ctrl.users.ListRoles()
	if err != nil {
		return err
	}
	return c.JSON(roles)
}

// paramID parst den :id-Pfadparameter.
func paramID(c fiber.Ctx) (uint, error) {
	return paramNamedID(c, "id")
}

// bindOptionalBody liest einen Request-Body, dessen Felder alle optional sind.
//
// Ein LEERER Rumpf ist dabei kein Fehler, sondern gleichbedeutend mit "{}" -
// sonst scheitert schon das Parsen, und die eigentliche, oft sehr hilfreiche
// Fachmeldung des Services kommt nie zum Zug. Beim Reconnect etwa unterschied
// nur ein fehlendes "{}" zwischen dem nichtssagenden "ungültiger Request-Body"
// und dem Hinweis, dass der Server keine Passwort-Anmeldung anbietet und man
// den System-SSH-Key nutzen soll (BUG-029).
// strictJSON dekodiert einen JSON-Body und weist unbekannte Felder ab -
// gegen das stille Verwerfen falsch benannter Schlüssel (R2-037/R2-050).
func strictJSON(body []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return apierr.InvalidBody.With("detail", err.Error())
	}
	return nil
}

func bindOptionalBody(c fiber.Ctx, out any) error {
	if len(c.Body()) == 0 {
		return nil
	}
	if err := bindBody(c, out); err != nil {
		return err
	}
	return nil
}

// paramStrID liest den Pfadparameter "id" für Entitäten mit UUID-Primär-
// schlüssel (Jobs, SSH-Sessions, …) und verlangt eine UUID.
func paramStrID(c fiber.Ctx) (string, error) {
	return paramUUID(c, "id")
}

// paramNamedID parst einen benannten Pfadparameter als uint.
func paramNamedID(c fiber.Ctx, name string) (uint, error) {
	id, err := strconv.ParseUint(c.Params(name), 10, 32)
	if err != nil {
		return 0, apierr.InvalidID
	}
	return uint(id), nil
}

// mapServiceError übersetzt Service-/Repository-Fehler in API-Fehler.
func mapServiceError(err error) error {
	if errors.Is(err, repositories.ErrNotFound) {
		return errUserNotFound
	}
	return mapSentinel(err, userErrors)
}

// checkRoleNames begrenzt die Rollenliste eines Rumpfs; ob es die Rollen gibt,
// prüft der Service.
func checkRoleNames(roles []string) error {
	if err := checkCount("roles", len(roles), maxItems); err != nil {
		return err
	}
	for _, role := range roles {
		if err := checkLine("roles", role, maxNameLen); err != nil {
			return err
		}
	}
	return nil
}
