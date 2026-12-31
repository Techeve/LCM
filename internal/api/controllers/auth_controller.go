// Package controllers enthält die Fiber-Handler (HTTP-Transport-Schicht).
// Controller validieren Input, delegieren an Services und formen die
// JSON-Response - Business-Logik gehört NICHT hierher.
package controllers

import (
	"errors"
	"time"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/api/middlewares"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// AuthController bedient Login (inkl. 2FA), Self-Service-Passwort-Reset
// und "Wer bin ich?"-Abfragen.
type AuthController struct {
	auth       *services.AuthService
	totp       *services.TOTPService
	settings   *services.SettingsService
	activation *services.ActivationService
	// guard sperrt Konten nach zu vielen Fehlversuchen (Brute-Force-Schutz,
	// wirkt auch bei über viele IPs verteilten Angriffen). App-weiter
	// Singleton, da der Controller einmal pro App gebaut wird.
	guard *loginGuard
	// events schließt beim Abmelden die Ereignis-Verbindungen. Optional.
	events *EventHub
}

// WithEvents verdrahtet den Ereigniskanal (optional).
func (ctrl *AuthController) WithEvents(hub *EventHub) *AuthController {
	ctrl.events = hub
	return ctrl
}

func NewAuthController(auth *services.AuthService, totp *services.TOTPService, settings *services.SettingsService, activation *services.ActivationService, guard *loginGuard) *AuthController {
	if guard == nil {
		guard = newLoginGuard()
	}
	return &AuthController{auth: auth, totp: totp, settings: settings, activation: activation, guard: guard}
}

// NewLoginGuard erzeugt den app-weiten Brute-Force-Zähler. Der Router baut ihn
// EINMAL und gibt ihn an alle Controller, die Anmelde- oder TOTP-Versuche
// prüfen - nur so greift eine Sperre endpunktübergreifend.
func NewLoginGuard() *loginGuard { return newLoginGuard() }

// clientIP liefert die maßgebliche Client-Adresse für Brute-Force-Sperren -
// dieselbe wie für IP-Allowlist und Protokolle (middlewares.ResolveClientIP).
func (ctrl *AuthController) clientIP(c fiber.Ctx) string {
	return middlewares.ClientIP(c)
}

// RequestPasswordReset - POST /api/v1/auth/password-reset (öffentlich)
// Stößt den Self-Service-Passwort-Reset per E-Mail an. Die Antwort ist
// IMMER dieselbe - ob die Adresse existiert, ist nach außen nicht erkennbar
// (keine User-Enumeration). Pro Client-IP gedrosselt: hier zählt JEDER
// Aufruf als Versuch, nicht nur Fehlversuche - der Endpunkt ist anonym und
// löst Mail-Versand aus.
func (ctrl *AuthController) RequestPasswordReset(c fiber.Ctx) error {
	var req struct {
		Email string `json:"email"`
	}
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkEmail("email", req.Email); err != nil {
		return err
	}
	// Prüfen und Zählen in einem Schritt (kein Race zwischen beidem).
	if locked, retry := ctrl.guard.beginAll(sourceLimits("pwreset:", ctrl.clientIP(c))); locked {
		c.Set("Retry-After", retryAfterSeconds(retry))
		return apierr.TooManyRequests
	}
	if err := ctrl.activation.RequestPasswordReset(req.Email); err != nil {
		return err
	}
	// Bewusst ohne die Adresse: sie gehört einem Dritten, und ob sie
	// existiert, verrät auch das Protokoll nicht.
	middlewares.SecurityEvent(c, "password.reset.requested")
	return c.JSON(fiber.Map{"status": "ok"})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// errLanguageInvalid: die Sprachkennung ist kein BCP-47-Tag (2-10 Zeichen).
var errLanguageInvalid = apierr.Define(fiber.StatusBadRequest, "auth.language_invalid", "invalid language tag")

// loginResponse ist die Antwort des abgeschlossenen Logins. In der Arbeitsspeicher-
// Variante steht der Sitzungswert in session_token (und es gibt kein Cookie),
// in der Cookie-Variante in csrf_token das Token für ändernde Anfragen.
// must_setup_2fa steht auch am Nutzer (profile).
type loginResponse struct {
	SessionToken string       `json:"session_token,omitempty"`
	User         *userProfile `json:"user"`
	MustSetup2FA bool         `json:"must_setup_2fa"`
	CSRFToken    string       `json:"csrf_token,omitempty"`
}

// meResponse ist die Antwort von GET /auth/me: das Profil flach, dazu der Weg
// der Browser-Sitzung (memory/cookie) und bei der Cookie-Sitzung das CSRF-Token.
// Bei API-Key fehlen beide.
type meResponse struct {
	*userProfile
	SessionMode string `json:"session_mode,omitempty"`
	CSRFToken   string `json:"csrf_token,omitempty"`
}

// userProfile ist die API-Sicht auf einen User (ohne interne Felder).
type userProfile struct {
	ID                 uint     `json:"id"`
	Username           string   `json:"username"`
	Email              string   `json:"email"`
	FirstName          string   `json:"first_name"`
	LastName           string   `json:"last_name"`
	DisplayName        string   `json:"display_name"`
	Roles              []string `json:"roles"`
	Permissions        []string `json:"permissions"`
	TOTPEnabled        bool     `json:"totp_enabled"`
	MustChangePassword bool     `json:"must_change_password"`
	// MustSetup2FA: 2FA ist für die Rollen Pflicht, aber noch nicht eingerichtet.
	MustSetup2FA bool `json:"must_setup_2fa"`
	// Language: gewählte Oberflächensprache, "" = noch nicht gewählt.
	Language string `json:"language"`
	// SetupStep: der Schritt des Einrichtungsassistenten, an dem der Server
	// steht (session, addresses, services, access, certificate, onboarding, backup,
	// intro). Nur für Konten, die die Einstellungen ändern dürfen; sonst und
	// wenn erledigt fehlt das Feld.
	SetupStep string `json:"setup_step,omitempty"`
}

// profile bildet die API-Sicht auf einen User, einschließlich des Zustands
// "muss 2FA einrichten", den die Rollen-Policy bestimmt.
func (ctrl *AuthController) profile(u *domain.User) *userProfile {
	p := toProfile(u)
	settings, err := ctrl.settings.Get()
	if err != nil {
		return p
	}
	if !u.TOTPEnabled {
		p.MustSetup2FA = settings.Requires2FA(u.RoleNames())
	}
	if u.HasPermission(domain.PermSettingsManage) {
		p.SetupStep = settings.SetupStep
	}
	return p
}

func toProfile(u *domain.User) *userProfile {
	return &userProfile{
		ID:                 u.ID,
		Username:           u.Username,
		Email:              u.Email,
		FirstName:          u.FirstName,
		LastName:           u.LastName,
		DisplayName:        u.FullName(),
		Roles:              u.RoleNames(),
		Permissions:        append([]string{}, u.PermissionCodes()...),
		TOTPEnabled:        u.TOTPEnabled,
		MustChangePassword: u.MustChangePassword,
		Language:           u.Language,
	}
}

// Login - POST /api/v1/auth/login
// Erster Schritt: Prüft Credentials. Hat der User 2FA aktiviert, wird
// KEINE Sitzung eröffnet, sondern eine Challenge ausgegeben - der zweite
// Schritt (/auth/login/2fa) verifiziert den TOTP-Code.
func (ctrl *AuthController) Login(c fiber.Ctx) error {
	var req loginRequest
	if err := bindLoginBody(c, &req); err != nil {
		return err
	}
	if req.Username == "" || req.Password == "" {
		return missingFields("username", "password")
	}
	// Vor dem Sperrzähler: der Benutzername wird dort als Schlüssel gemerkt,
	// ein beliebig langer Wert bliebe sonst im Speicher liegen. Das Passwort
	// deckelt der Service (MaxLoginPasswordBytes) und antwortet wie bei jeder
	// falschen Anmeldung mit 401.
	if err := checkLine("username", req.Username, maxNameLen); err != nil {
		return err
	}

	// Brute-Force-Schutz auf ZWEI Schlüsseln gleichzeitig:
	//   - pro Client-IP, bei IPv6 auch pro /64: stoppt schnelles
	//     Durchprobieren von einer Quelle (siehe sourceLimits).
	//   - pro KONTO: stoppt Password-Spraying, das über viele IPs verteilt
	//     wird und die IP-Sperre damit gezielt unterläuft.
	// Die Kontoschwelle liegt höher (maxAccountFails) und die Sperre ist
	// gedeckelt, damit ein Angreifer ein fremdes Konto nicht billig aussperren
	// kann (Account-Lockout-DoS).
	//
	// Die Client-IP kommt aus middlewares.ClientIP - hinter einem Reverse-Proxy
	// wäre die rohe Peer-Adresse für ALLE Clients dieselbe, fünf Fehlversuche
	// hätten dann die Anmeldung der gesamten Installation gesperrt.
	source := sourceLimits("ip:", ctrl.clientIP(c))
	userKey := "user:" + req.Username
	if locked, retry := ctrl.guard.beginAll(source); locked {
		return ctrl.loginLocked(c, retry, req.Username)
	}
	if locked, retry := ctrl.guard.beginAttempt(userKey, maxAccountFails); locked {
		return ctrl.loginLocked(c, retry, req.Username)
	}

	var user *domain.User
	var err error
	if services.WithPasswordSlot(c.Context(), func() {
		user, err = ctrl.auth.VerifyPassword(req.Username, req.Password)
	}) != nil {
		// Abgewiesen, bevor etwas berechnet wurde: kein Fehlversuch.
		ctrl.guard.uncountAll(source)
		ctrl.guard.uncount(userKey, maxAccountFails)
		return middlewares.PasswordBusy(c)
	}
	if err != nil {
		// Der Versuch ist durch beginAttempt bereits verbucht.
		if errors.Is(err, services.ErrInvalidCredentials) || errors.Is(err, services.ErrUserInactive) {
			middlewares.SecurityEvent(c, "login.failed", "user", req.Username)
			return errInvalidCredentials
		}
		return err
	}
	// Den Adress-Zähler NICHT leeren: Mit einem gültigen Konto ließe er sich
	// sonst nach jedem Rateversuch an einem fremden Konto zurücksetzen.
	ctrl.guard.uncountAll(source)
	ctrl.guard.reset(userKey)

	if user.TOTPEnabled {
		challenge, err := ctrl.auth.IssueChallenge(user)
		if err != nil {
			return err
		}
		middlewares.SecurityEvent(c, "login.password.ok", "user", user.Username)
		return c.JSON(fiber.Map{"twofa_required": true, "challenge": challenge})
	}

	return ctrl.finishLogin(c, user)
}

// finishLogin schließt den Login nach Passwort (und ggf. zweitem Faktor) ab und
// eröffnet die Browser-Sitzung. Welchen Weg sie nimmt, bestimmt die Einstellung
// browser_session_mode (siehe sessionTransport). Eine noch gültige frühere
// Sitzung dieses Browsers wird dabei beendet.
//
// 2FA-Enforcement: Wird für die Rollen des Users 2FA erzwungen, hat er es aber
// noch nicht eingerichtet, bekommt er trotzdem eine Sitzung, muss aber sofort
// die Einrichtung durchlaufen (must_setup_2fa signalisiert das dem Frontend).
func (ctrl *AuthController) finishLogin(c fiber.Ctx, user *domain.User, eventAttrs ...any) error {
	if err := ctrl.auth.CompleteLogin(user); err != nil {
		return err
	}
	out, err := ctrl.openSession(c, user)
	if err != nil {
		return err
	}
	middlewares.SecurityEvent(c, "login.ok", append([]any{"user", user.Username}, eventAttrs...)...)
	out.User = ctrl.profile(user)
	out.MustSetup2FA = out.User.MustSetup2FA
	return c.JSON(out)
}

// sessionTransport bestimmt, wie diese Anmeldung getragen wird. Die Cookie-Variante
// gilt nur, wenn sie eingestellt ist UND die Anfrage über HTTPS kam: Wurde HTTPS
// nachträglich abgebaut, läuft der Login als Arbeitsspeicher-Sitzung weiter, statt
// den Betreiber auszusperren.
func (ctrl *AuthController) sessionTransport(c fiber.Ctx) (services.Transport, error) {
	settings, err := ctrl.settings.Get()
	if err != nil {
		return "", err
	}
	if settings.SessionMode() == domain.BrowserSessionCookie && middlewares.RequestIsHTTPS(c) {
		return services.TransportCookie, nil
	}
	return services.TransportHeader, nil
}

// openSession legt die Sitzung an. Cookie-Weg: Sitzungs- und CSRF-Cookie; die
// Antwort trägt csrf_token. Kopfzeilen-Weg: kein Cookie, die Antwort trägt
// session_token - nur Rest-Cookies früherer Cookie-Sitzungen werden dabei
// gelöscht, und nur wenn welche mitkamen.
func (ctrl *AuthController) openSession(c fiber.Ctx, user *domain.User) (loginResponse, error) {
	transport, err := ctrl.sessionTransport(c)
	if err != nil {
		return loginResponse{}, err
	}
	ctrl.revokePreviousSession(c)
	token, sessionID, lifetime, err := ctrl.auth.StartSession(user, transport)
	if err != nil {
		return loginResponse{}, err
	}
	if transport == services.TransportCookie {
		csrf := ctrl.auth.CSRFToken(sessionID)
		middlewares.SetSessionCookies(c, token, csrf, lifetime)
		return loginResponse{CSRFToken: csrf}, nil
	}
	if middlewares.HasSessionCookies(c) {
		middlewares.ClearSessionCookies(c)
	}
	return loginResponse{SessionToken: token}, nil
}

// revokePreviousSession beendet eine noch gültige Sitzung, mit der dieser
// Browser den Login schickt.
func (ctrl *AuthController) revokePreviousSession(c fiber.Ctx) {
	for _, old := range []string{c.Get(middlewares.SessionHeader), c.Cookies(middlewares.SessionCookieName)} {
		if old != "" {
			ctrl.auth.RevokeSession(old)
		}
	}
}

// bindLoginBody nimmt für die Anmeldung nur JSON an: Diesen Typ kann ein
// Formular auf einer fremden Seite nicht senden, ohne dass der Browser vorher
// nachfragt - sonst meldete sie den Besucher in einem fremden Konto an.
func bindLoginBody(c fiber.Ctx, out any) error {
	if !c.Is("json") {
		return apierr.InvalidBody
	}
	return bindBody(c, out)
}

// loginLocked beantwortet einen Anmeldeversuch in laufender Sperre.
func (ctrl *AuthController) loginLocked(c fiber.Ctx, retry time.Duration, username string) error {
	c.Set("Retry-After", retryAfterSeconds(retry))
	middlewares.SecurityEvent(c, "login.locked", "user", username)
	return errLoginLocked
}

type verify2FARequest struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

// LoginTOTP - POST /api/v1/auth/login/2fa
// Zweiter Schritt: Verifiziert den TOTP-Code gegen die Challenge und
// eröffnet die Sitzung.
func (ctrl *AuthController) LoginTOTP(c fiber.Ctx) error {
	var req verify2FARequest
	if err := bindLoginBody(c, &req); err != nil {
		return err
	}
	if err := checkLines(lineField{"challenge", req.Challenge, maxPathLen}, lineField{"code", req.Code, maxNameLen}); err != nil {
		return err
	}
	user, err := ctrl.auth.ValidateChallenge(req.Challenge)
	if err != nil {
		return errChallengeInvalid
	}
	if locked, retry := ctrl.guard.beginAttempt(totpGuardKey(user.ID), maxLoginFails); locked {
		c.Set("Retry-After", retryAfterSeconds(retry))
		middlewares.SecurityEvent(c, "login.2fa.locked", "user", user.Username)
		return errTOTPLocked
	}
	if err := ctrl.totp.Verify(user.ID, req.Code); err != nil {
		middlewares.SecurityEvent(c, "login.2fa.failed", "user", user.Username)
		if errors.Is(err, services.ErrTOTPReused) {
			return errTOTPReused
		}
		return errTOTPInvalid
	}
	ctrl.guard.reset(totpGuardKey(user.ID))
	// Die Challenge ist mit diesem Schritt verbraucht. Ohne Widerruf bliebe
	// sie bis zu ihrem Ablauf gültig - wer sie mitgelesen hat, könnte mit dem
	// nächsten Code eine zweite Sitzung eröffnen.
	ctrl.auth.RevokeToken(req.Challenge)
	return ctrl.finishLogin(c, user, "second_factor", "totp")
}

type setupTOTPRequest struct {
	// CurrentPassword: Eine Sitzung allein darf keinen zweiten Faktor setzen,
	// sonst sperrte sie den Kontoinhaber aus.
	CurrentPassword string `json:"current_password"`
}

// SetupTOTP - POST /api/v1/auth/2fa/setup (RequireAuth)
func (ctrl *AuthController) SetupTOTP(c fiber.Ctx) error {
	user := middlewares.CurrentUser(c)
	var req setupTOTPRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLine("current_password", req.CurrentPassword, maxPasswordLen); err != nil {
		return err
	}
	matches := func() bool {
		_, err := ctrl.auth.VerifyPassword(user.Username, req.CurrentPassword)
		return err == nil
	}
	if err := guardPassword(c, ctrl.guard, user.ID, matches, errPasswordIncorrect); err != nil {
		middlewares.SecurityEvent(c, "2fa.setup.denied", "user", user.Username)
		return err
	}
	res, err := ctrl.totp.Setup(user.ID)
	if err != nil {
		if errors.Is(err, services.ErrTOTPAlreadyOn) {
			return errTOTPAlreadyOn
		}
		return err
	}
	return c.JSON(res)
}

type totpCodeRequest struct {
	Code string `json:"code"`
}

// EnableTOTP - POST /api/v1/auth/2fa/enable (RequireAuth)
//
// Gegen Brute-Force gesperrt wie DisableTOTP: Wer ein Token besitzt, könnte den
// Code sonst ungebremst durchprobieren und die laufende Einrichtung an sich
// ziehen.
func (ctrl *AuthController) EnableTOTP(c fiber.Ctx) error {
	user := middlewares.CurrentUser(c)
	var req totpCodeRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLine("code", req.Code, maxNameLen); err != nil {
		return err
	}
	if locked, retry := ctrl.guard.beginAttempt(totpGuardKey(user.ID), maxLoginFails); locked {
		c.Set("Retry-After", retryAfterSeconds(retry))
		return errTOTPLocked
	}
	if err := ctrl.totp.Enable(user.ID, req.Code); err != nil {
		if errors.Is(err, services.ErrTOTPInvalid) {
			middlewares.SecurityEvent(c, "2fa.enable.failed", "user", user.Username)
		}
		return map2FAError(err)
	}
	ctrl.guard.reset(totpGuardKey(user.ID))
	// Die übrigen Sitzungen entstanden ohne den zweiten Faktor.
	current := middlewares.CurrentSessionID(c)
	ctrl.auth.RevokeOtherSessions(user.ID, current)
	ctrl.events.CloseOtherSessions(user.ID, current)
	middlewares.SecurityEvent(c, "2fa.enabled.ok", "user", user.Username)
	return c.JSON(fiber.Map{"status": "enabled"})
}

// DisableTOTP - POST /api/v1/auth/2fa/disable (RequireAuth)
//
// Ebenfalls gegen Brute-Force gesperrt: Wer ein Token besitzt (aber nicht den
// zweiten Faktor), könnte den 6-stelligen Code sonst ungebremst durchprobieren
// und 2FA damit abschalten - der Endpunkt wäre die schwächste Stelle der
// gesamten 2FA-Kette gewesen.
func (ctrl *AuthController) DisableTOTP(c fiber.Ctx) error {
	user := middlewares.CurrentUser(c)
	var req totpCodeRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLine("code", req.Code, maxNameLen); err != nil {
		return err
	}
	if locked, retry := ctrl.guard.beginAttempt(totpGuardKey(user.ID), maxLoginFails); locked {
		c.Set("Retry-After", retryAfterSeconds(retry))
		return errTOTPLocked
	}
	if err := ctrl.totp.Disable(user.ID, req.Code); err != nil {
		if errors.Is(err, services.ErrTOTPInvalid) {
			middlewares.SecurityEvent(c, "2fa.disable.failed", "user", user.Username)
		}
		return map2FAError(err)
	}
	ctrl.guard.reset(totpGuardKey(user.ID))
	middlewares.SecurityEvent(c, "2fa.disabled", "user", user.Username)
	return c.JSON(fiber.Map{"status": "disabled"})
}

// Logout - POST /api/v1/auth/logout (RequireAuth)
// Beendet die Browser-Sitzung serverseitig und schließt ihre Ereignis-
// Verbindungen. Ein Cookie wird nur gelöscht, wenn der Browser eins mitschickt.
func (ctrl *AuthController) Logout(c fiber.Ctx) error {
	if id := middlewares.CurrentSessionID(c); id != "" {
		ctrl.auth.RevokeSessionID(id)
		ctrl.events.CloseSession(id)
	}
	if middlewares.HasSessionCookies(c) {
		middlewares.ClearSessionCookies(c)
	}
	return c.JSON(fiber.Map{"status": "logged_out"})
}

// Me - GET /api/v1/auth/me (RequireAuth)
// Alles, was die Oberfläche für Menüs und Pflichtschritte braucht: Profil,
// Rollen, Rechte, 2FA- und Remediation-Zustand, Sprache, Sitzungsweg, CSRF-Token.
func (ctrl *AuthController) Me(c fiber.Ctx) error {
	out := meResponse{userProfile: ctrl.profile(middlewares.CurrentUser(c))}
	switch middlewares.CurrentSessionTransport(c) {
	case services.TransportCookie:
		out.SessionMode = domain.BrowserSessionCookie
		out.CSRFToken = ctrl.auth.CSRFToken(middlewares.CurrentSessionID(c))
	case services.TransportHeader:
		out.SessionMode = domain.BrowserSessionMemory
	}
	return c.JSON(out)
}

// UpdatePreferences - PATCH /api/v1/auth/me/preferences (RequireAuth)
// Speichert Einstellungen am Konto, derzeit die Sprache; gilt auf allen Geräten.
func (ctrl *AuthController) UpdatePreferences(c fiber.Ctx) error {
	var req struct {
		Language string `json:"language"`
	}
	if err := bindBody(c, &req); err != nil {
		return err
	}
	user := middlewares.CurrentUser(c)
	if err := ctrl.auth.SetLanguage(user.ID, req.Language); err != nil {
		if errors.Is(err, services.ErrInvalidLanguage) {
			return errLanguageInvalid
		}
		return err
	}
	return c.JSON(fiber.Map{"language": req.Language})
}

func map2FAError(err error) error {
	return mapSentinel(err, twoFactorErrors)
}
