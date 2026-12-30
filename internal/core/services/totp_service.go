package services

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/totp"
	"LCM/internal/storage/repositories"
)

var (
	ErrTOTPInvalid      = errors.New("ungültiger 2fa-code")
	ErrTOTPNotSetup     = errors.New("2fa wurde noch nicht eingerichtet")
	ErrTOTPAlreadyOn    = errors.New("2fa ist bereits aktiviert")
	ErrChallengeInvalid = errors.New("ungültige oder abgelaufene 2fa-anmeldung")
)

// ErrTOTPSetupExpired: Das Geheimnis wurde nicht rechtzeitig bestätigt und
// ist verworfen.
var ErrTOTPSetupExpired = errors.New("die einrichtung ist abgelaufen, bitte neu beginnen")

// ErrTOTPReused ist ein richtiger Code, der gerade schon angenommen wurde. Wer
// sich kurz nach der letzten Anmeldung wieder anmeldet, sieht in der App noch
// denselben Code und soll erfahren, dass er nur auf den nächsten warten muss.
var ErrTOTPReused = fmt.Errorf("%w: wurde bereits verwendet", ErrTOTPInvalid)

// totpIssuer erscheint im Authenticator als Aussteller-Name.
const totpIssuer = "LCM"

// TOTPService verwaltet Einrichtung, Aktivierung und Prüfung der
// Zwei-Faktor-Authentifizierung. Das Secret wird AES-GCM-verschlüsselt
// gespeichert.
type TOTPService struct {
	users  *repositories.UserRepository
	cipher *crypto.Cipher
	audit  *AuditService
	now    func() time.Time
	// used merkt sich je Benutzer das Zeitfenster des zuletzt angenommenen
	// Codes samt Ablauf. Ein TOTP-Code ist im Fenster von ±30 s mehrfach
	// „richtig" - wer ihn mitliest (Schulterblick, Phishing-Proxy), könnte ihn
	// in derselben Minute noch einmal verwenden. RFC 6238 verlangt deshalb, nach
	// einem angenommenen Code nur neuere anzunehmen. In-Memory reicht:
	// LCM läuft als eine Instanz, und ein Neustart dauert länger als das Fenster.
	usedMu sync.Mutex
	used   map[uint]usedStep
}

type usedStep struct {
	step  int64
	until time.Time
}

// usedCodeTTL überspannt das Prüffenster von Validate (±1 Periode) mit Reserve.
const usedCodeTTL = 2 * time.Minute

// totpSetupTTL ist die Frist, in der eine begonnene Einrichtung bestätigt
// werden muss. Sonst bliebe ihr Geheimnis unbegrenzt aktivierbar.
const totpSetupTTL = 15 * time.Minute

func NewTOTPService(users *repositories.UserRepository, cipher *crypto.Cipher, audit *AuditService) *TOTPService {
	return &TOTPService{users: users, cipher: cipher, audit: audit, used: map[uint]usedStep{}, now: time.Now}
}

// WithClock ersetzt die Uhr (Tests: Ablauf einer Einrichtung).
func (s *TOTPService) WithClock(now func() time.Time) *TOTPService {
	s.now = now
	return s
}

// consume nimmt das Zeitfenster eines gültigen Codes an - oder lehnt ab, wenn
// gerade schon ein Code desselben oder eines neueren Fensters angenommen wurde.
func (s *TOTPService) consume(userID uint, step int64) bool {
	now := time.Now()
	s.usedMu.Lock()
	defer s.usedMu.Unlock()
	for id, u := range s.used {
		if now.After(u.until) {
			delete(s.used, id)
		}
	}
	if u, ok := s.used[userID]; ok && step <= u.step {
		return false
	}
	s.used[userID] = usedStep{step: step, until: now.Add(usedCodeTTL)}
	return true
}

// forget vergisst das letzte Fenster: Ein neues Geheimnis beginnt von vorn.
func (s *TOTPService) forget(userID uint) {
	s.usedMu.Lock()
	defer s.usedMu.Unlock()
	delete(s.used, userID)
}

// SetupResult liefert Secret, QR-Provisioning-URI und ein scanbares
// QR-Code-Bild (PNG als data:-URI) für die Authenticator-App.
type SetupResult struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioning_uri"`
	QRCodeDataURI   string `json:"qr_code"`
}

// Setup generiert ein neues TOTP-Secret für den User (noch nicht aktiv)
// und liefert die Daten für die Authenticator-App inkl. QR-Code.
// Wiederholtes Setup überschreibt ein noch nicht aktiviertes Secret.
func (s *TOTPService) Setup(userID uint) (*SetupResult, error) {
	user, err := s.users.FindByID(userID)
	if err != nil {
		return nil, err
	}
	if user.TOTPEnabled {
		return nil, ErrTOTPAlreadyOn
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return nil, err
	}
	enc, err := s.cipher.EncryptString(secret)
	if err != nil {
		return nil, err
	}
	started := s.now()
	if err := s.users.UpdateFields(userID, map[string]any{"totp_secret_enc": enc, "totp_setup_started_at": &started}); err != nil {
		return nil, err
	}
	s.forget(userID)
	s.audit.Log(user.Username, "2fa.setup", "user", userID, "TOTP-Secret erzeugt (noch nicht aktiviert)")
	uri := totp.ProvisioningURI(secret, user.Username, totpIssuer)
	qr, err := totp.QRCodeDataURI(uri)
	if err != nil {
		return nil, err
	}
	return &SetupResult{
		Secret:          secret,
		ProvisioningURI: uri,
		QRCodeDataURI:   qr,
	}, nil
}

// Enable aktiviert 2FA, nachdem der User einen gültigen Code aus seiner
// App bestätigt hat.
func (s *TOTPService) Enable(userID uint, code string) error {
	user, err := s.users.FindByID(userID)
	if err != nil {
		return err
	}
	if user.TOTPEnabled {
		return ErrTOTPAlreadyOn
	}
	secret, err := s.cipher.DecryptString(user.TOTPSecretEnc)
	if err != nil || secret == "" {
		return ErrTOTPNotSetup
	}
	if s.setupExpired(user) {
		if err := s.discardSetup(user, "2fa.setup-expired", "abgelaufenes TOTP-Secret verworfen"); err != nil {
			return err
		}
		return ErrTOTPSetupExpired
	}
	if step, ok := totp.Validate(secret, code); !ok || !s.consume(userID, step) {
		return ErrTOTPInvalid
	}
	if err := s.users.UpdateFields(userID, map[string]any{"totp_enabled": true, "totp_setup_started_at": nil}); err != nil {
		return err
	}
	s.audit.Log(user.Username, "2fa.enable", "user", userID, "")
	return nil
}

// setupExpired gilt nur für noch nicht aktivierte Geheimnisse. Ohne Zeitpunkt
// stammt die Einrichtung aus einer früheren Version und gilt als abgelaufen.
func (s *TOTPService) setupExpired(user *domain.User) bool {
	return user.TOTPSetupStartedAt == nil || s.now().Sub(*user.TOTPSetupStartedAt) > totpSetupTTL
}

// discardSetup verwirft das Geheimnis einer nicht bestätigten Einrichtung.
func (s *TOTPService) discardSetup(user *domain.User, action, detail string) error {
	if err := s.users.UpdateFields(user.ID, map[string]any{"totp_secret_enc": "", "totp_setup_started_at": nil}); err != nil {
		return err
	}
	s.audit.Log(user.Username, action, "user", user.ID, detail)
	return nil
}

// Disable schaltet 2FA wieder ab (nur mit gültigem Code).
func (s *TOTPService) Disable(userID uint, code string) error {
	user, err := s.users.FindByID(userID)
	if err != nil {
		return err
	}
	if !user.TOTPEnabled {
		// Nicht aktiviert, aber ein anstehendes Secret aus einem
		// abgebrochenen setup vorhanden: OHNE Code abräumen - es ist
		// wirkungslos und sollte den Datensatz nicht dauerhaft belasten
		// (R2-061). Ein Code lässt sich hier auch gar nicht verlangen, weil
		// der Nutzer die Einrichtung ja abgebrochen hat.
		if user.TOTPSecretEnc != "" {
			return s.discardSetup(user, "2fa.setup-abort", "anstehendes TOTP-Secret verworfen")
		}
		return ErrTOTPNotSetup
	}
	if err := s.verify(user, code); err != nil {
		return err
	}
	if err := s.users.UpdateFields(userID, map[string]any{"totp_enabled": false, "totp_secret_enc": "", "totp_setup_started_at": nil}); err != nil {
		return err
	}
	s.audit.Log(user.Username, "2fa.disable", "user", userID, "")
	return nil
}

// verify prüft einen Code gegen das gespeicherte Secret des Users. Ein
// angenommener Code gilt genau einmal (siehe consume).
func (s *TOTPService) verify(user *domain.User, code string) error {
	secret, err := s.cipher.DecryptString(user.TOTPSecretEnc)
	if err != nil || secret == "" {
		return ErrTOTPNotSetup
	}
	step, ok := totp.Validate(secret, code)
	if !ok {
		return ErrTOTPInvalid
	}
	if !s.consume(user.ID, step) {
		return ErrTOTPReused
	}
	return nil
}

// Verify prüft einen Code für einen User (öffentliche API für den
// zweiten Login-Schritt).
func (s *TOTPService) Verify(userID uint, code string) error {
	user, err := s.users.FindByID(userID)
	if err != nil {
		return err
	}
	return s.verify(user, code)
}

// challengeTTL begrenzt die Gültigkeit einer 2FA-Anmeldung zwischen den
// beiden Login-Schritten.
const challengeTTL = 5 * time.Minute
