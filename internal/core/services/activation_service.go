package services

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"LCM/internal/config"
	"LCM/internal/core/domain"
	"LCM/internal/safego"
	"LCM/internal/storage/repositories"
)

var (
	ErrActivationInvalid = errors.New("aktivierungslink ist ungültig")
	ErrActivationExpired = errors.New("aktivierungslink ist abgelaufen oder bereits verwendet")
	// ErrUserNoEmail: für den Mail-Versand fehlt die E-Mail-Adresse am User.
	ErrUserNoEmail = errors.New("der benutzer hat keine e-mail-adresse hinterlegt")
	// ErrActivationAccountBlocked: Gesperrte und Systemkonten könnten den Link
	// nicht einlösen.
	ErrActivationAccountBlocked = errors.New("für gesperrte konten und systemkonten gibt es keinen aktivierungslink")
)

// ActivationService erstellt und löst zeitlich begrenzte Aktivierungslinks
// ein, über die neue User ihre Credentials selbst setzen. Gespeichert wird
// nur der SHA-256-Hash des Tokens; der Klartext ist einmalig sichtbar.
type ActivationService struct {
	links *repositories.ActivationRepository
	users *repositories.UserRepository
	audit *AuditService
	// mailer versendet transaktionale Mails über den Standard-E-Mail-Versand
	// (SettingsService.SendSystemMail); nil, solange nicht verdrahtet.
	mailer func(subject, body string, to []string) error
	// linkBase liefert die Basis-Adresse für Links in Mails. BEWUSST eine
	// Closure auf die Konfiguration und NICHT der Host-Header des Requests:
	// sonst könnte ein Angreifer per gefälschtem Host einen echten
	// Reset-Link mit gültigem Token auf seine eigene Domain ausstellen
	// lassen (Kontoübernahme). Siehe domain.GlobalSettings.PublicBaseURL.
	linkBase func() string
	// sendSync schaltet den Hintergrundversand ab (Tests).
	sendSync bool
}

func NewActivationService(links *repositories.ActivationRepository, users *repositories.UserRepository, audit *AuditService) *ActivationService {
	return &ActivationService{links: links, users: users, audit: audit}
}

// WithMailer verdrahtet den Standard-E-Mail-Versand für Einladungs- und
// Passwort-Reset-Mails.
func (s *ActivationService) WithMailer(fn func(subject, body string, to []string) error) *ActivationService {
	s.mailer = fn
	return s
}

// WithLinkBase verdrahtet die Basis-Adresse für Mail-Links (siehe linkBase).
func (s *ActivationService) WithLinkBase(fn func() string) *ActivationService {
	s.linkBase = fn
	return s
}

// base liefert die konfigurierte Basis-Adresse; ohne Verdrahtung bleibt der
// Link relativ (kein Fallback auf Request-Daten - lieber ein unvollständiger
// Link als einer auf eine fremde Domain).
func (s *ActivationService) base() string {
	if s.linkBase == nil {
		return ""
	}
	return s.linkBase()
}

// DefaultActivationTTL: Standard-Gültigkeit eines Aktivierungslinks.
const DefaultActivationTTL = 48 * time.Hour

// MaxActivationTTL: Obergrenze eines Aktivierungslinks (30 Tage). Ein Link
// ist ein temporärer Zugang - er darf nicht faktisch unbefristet sein
// (R2-044: ohne Grenze war Ablauf 2140 möglich).
const MaxActivationTTL = 30 * 24 * time.Hour

// clampActivationTTL: 0/negativ → Standard, über der Grenze → Grenze.
func clampActivationTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return DefaultActivationTTL
	}
	if ttl > MaxActivationTTL {
		return MaxActivationTTL
	}
	return ttl
}

// PasswordResetTTL: Gültigkeit eines Self-Service-Passwort-Reset-Links -
// bewusst kurz, der Link kommt per Mail.
const PasswordResetTTL = time.Hour

// Wer die Adresse kennt, darf das Postfach nicht beliebig füllen: So viele
// offene Links bekommt ein Konto je PasswordResetTTL höchstens.
const maxOpenResetLinks = 3

// Generate erstellt einen Aktivierungslink für einen User und liefert das
// Klartext-Token (einmalig - nur der Hash wird gespeichert).
func (s *ActivationService) Generate(userID uint, ttl time.Duration, actor string) (string, *domain.ActivationLink, error) {
	user, err := s.users.FindByID(userID)
	if err != nil {
		return "", nil, err
	}
	if !user.Active || user.IsSystem {
		return "", nil, ErrActivationAccountBlocked
	}
	// TTL begrenzen: 0/negativ → Standard; über der Obergrenze → Obergrenze.
	// Vorher gab es KEINE Obergrenze - ein Link mit Ablauf im Jahr 2140 war
	// möglich (R2-044).
	ttl = clampActivationTTL(ttl)
	token := config.RandomSecret(32)
	link := &domain.ActivationLink{
		UserID:    userID,
		TokenHash: hashToken(token),
		ExpiresAt: time.Now().Add(ttl),
	}
	// Ein neu ausgestellter Link ersetzt die bisherigen. Der öffentliche
	// Passwort-Reset tut das bewusst NICHT: Sonst könnte jeder, der die
	// Adresse kennt, eine offene Einladung entwerten.
	if err := s.links.Reissue(link); err != nil {
		return "", nil, err
	}
	s.audit.Log(actor, "user.activation-link", "user", userID, "")
	return token, link, nil
}

// Consume löst einen Aktivierungslink ein und setzt das Passwort des Users.
// Öffentlicher Endpunkt (kein Login nötig). Ein Link entsperrt kein Konto.
func (s *ActivationService) Consume(token, newPassword string) (*domain.User, error) {
	link, owner, err := s.redeemable(token)
	if err != nil {
		return nil, err
	}
	// Policy erst NACH der Token-Prüfung: sonst verriete die Fehlermeldung,
	// ob ein Token gültig ist, ohne dass der Aufrufer eines besitzt.
	// Der Kontoinhaber ist über den Link bekannt - damit greifen auch die
	// personenbezogenen Prüfungen (kein eigener Name im Passwort).
	if err := EnforcePasswordPolicy(newPassword, PasswordIdentity{
		Username: owner.Username, Email: owner.Email,
		FirstName: owner.FirstName, LastName: owner.LastName,
	}); err != nil {
		return nil, err
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return nil, err
	}
	err = s.links.Redeem(link, map[string]any{
		"password_hash":        hash,
		"must_change_password": false,
		// KRITISCH: entwertet alle bestehenden Sessions und API-Keys. Fehlte
		// dieser Zeitstempel, überlebte ein gestohlenes Token genau den
		// Vorgang, der die Kompromittierung beenden soll.
		"password_changed_at": time.Now(),
	})
	if errors.Is(err, repositories.ErrLinkSpent) {
		return nil, ErrActivationExpired
	}
	if err != nil {
		return nil, err
	}
	s.audit.Log("self-service", "user.activate", "user", link.UserID, "")
	return s.users.FindByID(link.UserID)
}

// redeemable liefert Link und Konto, wenn der Link jetzt einlösbar ist.
func (s *ActivationService) redeemable(token string) (*domain.ActivationLink, *domain.User, error) {
	link, err := s.links.FindByTokenHash(hashToken(token))
	if errors.Is(err, repositories.ErrNotFound) {
		return nil, nil, ErrActivationInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	owner, err := s.users.FindByID(link.UserID)
	if err != nil {
		return nil, nil, err
	}
	if !link.Usable(time.Now()) || !link.Opens(owner) {
		return nil, nil, ErrActivationExpired
	}
	return link, owner, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// activationURL baut aus Basis-URL und Token den Link auf die öffentliche
// Aktivierungsseite (Hash-Routing des Single-Binary-Frontends).
func activationURL(linkBase, token string) string {
	return strings.TrimRight(linkBase, "/") + "/#/aktivierung?token=" + token
}

// MailInvitation verschickt einen Aktivierungslink als Einladung an die
// E-Mail-Adresse des Users - setzt den verdrahteten Standard-E-Mail-Versand
// voraus.
func (s *ActivationService) MailInvitation(userID uint, token string, expiresAt time.Time) error {
	if s.mailer == nil {
		return ErrMailerDisabled
	}
	user, err := s.users.FindByID(userID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(user.Email) == "" {
		return ErrUserNoEmail
	}
	body := fmt.Sprintf(`Hallo %s,

für Sie wurde ein Zugang zu LCM (Linux Centralized Management) angelegt.

Benutzername: %s

Über den folgenden Link setzen Sie Ihr Passwort und aktivieren den Zugang:

%s

Der Link ist gültig bis %s und kann nur einmal verwendet werden.
`, displayName(user), user.Username, activationURL(s.base(), token),
		expiresAt.Format("02.01.2006 15:04 MST"))
	if err := s.mailer("[LCM] Ihr Zugang - Passwort festlegen", body, []string{user.Email}); err != nil {
		return err
	}
	s.audit.Log("system", "user.activation-mail", "user", userID, "")
	return nil
}

// RequestPasswordReset stößt den Self-Service-Passwort-Reset an: existiert
// ein aktiver User mit dieser E-Mail-Adresse, bekommt er einen kurzlebigen
// Aktivierungslink gemailt. Der Rückgabewert verrät BEWUSST nicht, ob die
// Adresse existiert (keine User-Enumeration) - Fehler gibt es nur bei
// internen Problemen, nicht bei unbekannter Adresse.
func (s *ActivationService) RequestPasswordReset(email string) error {
	email = strings.TrimSpace(email)
	if email == "" || s.mailer == nil {
		return nil
	}
	user, err := s.users.FindByEmail(email)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil // unbekannte Adresse: nach außen identisch zum Erfolgsfall
		}
		return err
	}
	if !user.Active || user.IsSystem {
		return nil
	}
	token := config.RandomSecret(32)
	link := &domain.ActivationLink{
		UserID:    user.ID,
		TokenHash: hashToken(token),
		ExpiresAt: time.Now().Add(PasswordResetTTL),
	}
	// Über der Grenze still wie bei unbekannter Adresse; die schon
	// verschickten Links gelten weiter.
	created, err := s.links.CreateUnlessFlooded(link, time.Now().Add(-PasswordResetTTL), maxOpenResetLinks)
	if err != nil || !created {
		return err
	}
	body := fmt.Sprintf(`Hallo %s,

für Ihren LCM-Zugang (Benutzername: %s) wurde ein Passwort-Reset angefordert.

Über den folgenden Link setzen Sie ein neues Passwort:

%s

Der Link ist gültig bis %s und kann nur einmal verwendet werden.
Falls Sie das nicht angefordert haben, können Sie diese Mail ignorieren -
Ihr Passwort bleibt unverändert.
`, displayName(user), user.Username, activationURL(s.base(), token),
		link.ExpiresAt.Format("02.01.2006 15:04 MST"))
	// Der Versand läuft im Hintergrund: Ein SMTP-Handshake dauert spürbar,
	// und nur bekannte Adressen lösen ihn aus - die Antwortzeit verriete
	// sonst, welche Adressen ein Konto haben (Enumeration über die Uhr).
	// Mailer-Fehler erreichen den anonymen Aufrufer aus demselben Grund nie;
	// sie stehen im Protokoll.
	email = user.Email
	s.sendAsync("password-reset-mail", func() {
		if err := s.mailer("[LCM] Passwort zurücksetzen", body, []string{email}); err != nil {
			slog.Error("password reset mail failed", "error", err)
		}
	})
	s.audit.Log("self-service", "user.password-reset-request", "user", user.ID, "")
	return nil
}

// sendAsync stößt den Versand nebenläufig an. Tests ersetzen die Funktion
// über SendSync, um das Ergebnis sofort prüfen zu können.
func (s *ActivationService) sendAsync(name string, send func()) {
	if s.sendSync {
		send()
		return
	}
	safego.Go(name, send)
}

// SendSync lässt Mails synchron verschicken (nur für Tests).
func (s *ActivationService) SendSync() *ActivationService {
	s.sendSync = true
	return s
}

// displayName liefert den Anzeigenamen für die Mail-Anrede.
func displayName(user *domain.User) string {
	if name := user.FullName(); name != "" {
		return name
	}
	return user.Username
}
