package controllers

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"LCM/internal/api/apierr"

	"github.com/gofiber/fiber/v3"
)

// retryAfterSeconds formatiert eine Restdauer für den Retry-After-Header
// (mindestens 1 Sekunde).
func retryAfterSeconds(d time.Duration) string {
	secs := int(d.Seconds())
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}

// loginGuard sperrt einen Anmelde-Schlüssel (Benutzername bzw. User-ID)
// nach zu vielen Fehlversuchen temporär - Schutz gegen Passwort- und
// TOTP-Brute-Force, das über viele IPs verteilt wird (und daher an der
// IP-Rate-Limit-Middleware vorbeiliefe). Rein in-memory; bei Neustart leer.
type loginGuard struct {
	mu    sync.Mutex
	state map[string]*attemptState
	now   func() time.Time // in Tests überschreibbar
	// lastSweep ist der letzte Lauf von sweepLocked.
	lastSweep time.Time
}

type attemptState struct {
	fails int
	until time.Time // Sperre gilt bis zu diesem Zeitpunkt
	last  time.Time // Zeitpunkt des letzten Fehlversuchs (für den Zerfall)
}

const (
	// Bis maxLoginFails aufeinanderfolgende Fehlversuche sind frei; danach
	// greift eine wachsende Sperre.
	maxLoginFails    = 5
	loginLockoutBase = time.Minute
	loginLockoutMax  = 15 * time.Minute
	// loginDecayWindow: liegt der letzte Fehlversuch länger zurück, beginnt
	// die Zählung von vorn - vereinzelte Vertipper akkumulieren nicht zu einer
	// Sperre.
	loginDecayWindow = 15 * time.Minute
	// maxAccountFails ist die Schwelle der KONTObezogenen Sperre. Bewusst
	// höher als die IP-Schwelle: Sie soll Password-Spraying über viele IPs
	// stoppen, ohne dass ein Angreifer ein fremdes Konto zu billig aussperren
	// kann (Account-Lockout-DoS). Die Sperre ist zudem auf loginLockoutMax
	// gedeckelt und zerfällt.
	maxAccountFails = 15
	// maxNetworkFails ist die Schwelle eines IPv6-/64 (siehe sourceLimits).
	maxNetworkFails = 15
	// loginSweepInterval: so oft räumt der Guard höchstens auf (sweepLocked).
	loginSweepInterval = time.Minute
)

func newLoginGuard() *loginGuard {
	return &loginGuard{state: map[string]*attemptState{}, now: time.Now}
}

func guardKey(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// guardLimit ist ein Sperrschlüssel mit seiner Schwelle.
type guardLimit struct {
	key       string
	threshold int
}

// sourceLimits sind die Zähler einer Client-Adresse. Ein IPv6-Anschluss hat ein
// ganzes /64 und könnte je Versuch die Adresse wechseln, deshalb zählt dort auch
// das Netz. Dessen Schwelle liegt höher: Fünf Vertipper eines Geräts sollen
// nicht alle anderen im selben Netz aussperren.
func sourceLimits(prefix, clientIP string) []guardLimit {
	limits := []guardLimit{{prefix + clientIP, maxLoginFails}}
	addr, err := netip.ParseAddr(clientIP)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return limits
	}
	network, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return limits
	}
	return append(limits, guardLimit{prefix + network.String(), maxNetworkFails})
}

// totpGuardKey ist der kontobezogene Sperrschlüssel für TOTP-Codeprüfungen.
// Bewusst EIN gemeinsamer Schlüssel für alle Stellen, die einen Code prüfen
// (Login-2. Faktor, 2FA-Deaktivierung, Passwortwechsel) - sonst könnte ein
// Angreifer die Sperre umgehen, indem er zwischen den Endpunkten wechselt.
func totpGuardKey(userID uint) string {
	return "totp:" + strconv.FormatUint(uint64(userID), 10)
}

// passwordGuardKey ist der Sperrschlüssel für die erneute Eingabe des eigenen
// Passworts - derselbe an jeder Stelle, die es in einer Sitzung verlangt.
func passwordGuardKey(userID uint) string {
	return "password:" + strconv.FormatUint(uint64(userID), 10)
}

// guardPassword prüft das aktuelle Passwort eines angemeldeten Benutzers mit
// Fehlversuchs-Sperre: Wer nur eine Sitzung hat, darf es nicht beliebig oft
// probieren. wrong ist der Fehler für ein falsches Passwort.
func guardPassword(c fiber.Ctx, guard *loginGuard, userID uint, matches func() bool, wrong *apierr.Error) error {
	key := passwordGuardKey(userID)
	if locked, retry := guard.beginAttempt(key, maxLoginFails); locked {
		c.Set("Retry-After", retryAfterSeconds(retry))
		return errPasswordLocked
	}
	if !matches() {
		return wrong
	}
	guard.reset(key)
	return nil
}

// blocked meldet, ob der Schlüssel aktuell gesperrt ist, und die Restdauer.
func (g *loginGuard) blocked(key string) (bool, time.Duration) {
	key = guardKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.state[key]
	if st == nil {
		return false, 0
	}
	if rem := st.until.Sub(g.now()); rem > 0 {
		return true, rem
	}
	return false, 0
}

// beginAttempt prüft die Sperre UND verbucht den Versuch in EINER Operation
// unter demselben Lock. Nötig gegen ein Zeitfenster-Race: zwischen einem
// getrennten blocked() und fail() liegt der argon2id-Vergleich (~50-100 ms).
// Hunderte parallele Requests kamen dadurch alle an der Prüfung vorbei, bevor
// der erste Fehlversuch verbucht war - die Schwelle ließ sich um Größenordnungen
// überschreiten. Der Aufrufer ruft bei ERFOLG reset(key) oder uncount(key)
// auf; bei Misserfolg ist der Versuch bereits gezählt.
func (g *loginGuard) beginAttempt(key string, threshold int) (bool, time.Duration) {
	key = guardKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	if st := g.state[key]; st != nil {
		if rem := st.until.Sub(g.now()); rem > 0 {
			return true, rem
		}
	}
	g.recordFailLocked(key, threshold)
	return false, 0
}

// beginAll zählt den Versuch auf allen Schlüsseln. Ist einer gesperrt, zählt er
// auf keinem: Eine gesperrte Adresse füllte sonst den Zähler ihres Netzes.
func (g *loginGuard) beginAll(limits []guardLimit) (bool, time.Duration) {
	for i, l := range limits {
		if locked, retry := g.beginAttempt(l.key, l.threshold); locked {
			g.uncountAll(limits[:i])
			return true, retry
		}
	}
	return false, 0
}

// uncountAll nimmt den Versuch auf allen Schlüsseln zurück (siehe uncount).
func (g *loginGuard) uncountAll(limits []guardLimit) {
	for _, l := range limits {
		g.uncount(l.key, l.threshold)
	}
}

// fail verbucht einen Fehlversuch und verhängt ab maxLoginFails eine
// exponentiell wachsende Sperre (base * 2^n, gedeckelt auf loginLockoutMax).
func (g *loginGuard) fail(key string) { g.failWith(key, maxLoginFails) }

// failWith verbucht einen Fehlversuch mit eigener Schwelle (siehe
// maxAccountFails für die kontobezogene Sperre).
func (g *loginGuard) failWith(key string, threshold int) {
	key = guardKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.recordFailLocked(key, threshold)
}

// recordFailLocked ist der gemeinsame Kern; der Aufrufer hält g.mu.
func (g *loginGuard) recordFailLocked(key string, threshold int) {
	st := g.state[key]
	if st == nil {
		st = &attemptState{}
		g.state[key] = st
	}
	// Zerfall: lag der letzte Fehlversuch lange zurück, von vorn beginnen.
	if !st.last.IsZero() && g.now().Sub(st.last) > loginDecayWindow {
		st.fails = 0
	}
	st.last = g.now()
	st.fails++
	if st.fails >= threshold {
		lockout := loginLockoutBase << (st.fails - threshold)
		if lockout > loginLockoutMax || lockout <= 0 {
			lockout = loginLockoutMax
		}
		st.until = g.now().Add(lockout)
	}
	g.sweepLocked()
}

// sweepLocked entfernt höchstens einmal je loginSweepInterval die Einträge,
// die nichts mehr bewirken: Sperre abgelaufen und letzter Fehlversuch älter
// als das Zerfallsfenster - der nächste Fehlversuch begänne ohnehin bei null.
// So hält die Map nur die Schlüssel der letzten Viertelstunde, egal wie viele
// Namen und Adressen ein Angreifer durchprobiert. Aktive Zähler bleiben
// unberührt; früher räumte erst ein Füllstand von 10 000 auf und warf dann
// auch frische Zähler unter der Schwelle weg.
func (g *loginGuard) sweepLocked() {
	now := g.now()
	if now.Sub(g.lastSweep) < loginSweepInterval {
		return
	}
	g.lastSweep = now
	for k, st := range g.state {
		if !now.Before(st.until) && now.Sub(st.last) > loginDecayWindow {
			delete(g.state, k)
		}
	}
}

// reset löscht den Zähler nach einer erfolgreichen Anmeldung. Nur für
// kontobezogene Schlüssel: Wer das Passwort eines Kontos kennt, darf dessen
// Zähler leeren, nicht aber den seiner Adresse (siehe uncount).
func (g *loginGuard) reset(key string) {
	key = guardKey(key)
	g.mu.Lock()
	delete(g.state, key)
	g.mu.Unlock()
}

// uncount nimmt nach einer erfolgreichen Anmeldung den Versuch zurück, den
// beginAttempt schon gezählt hat - und nur diesen. Die Fehlversuche davor
// bleiben stehen. Für den Adress-Schlüssel: Ein Angreifer mit EINEM gültigen
// Konto setzte mit reset nach jeder echten Anmeldung den Zähler seiner
// Adresse zurück und könnte so unbegrenzt fremde Konten raten.
//
// Fällt der Zähler unter die Schwelle, war es dieser Versuch, der die Sperre
// gesetzt hat - sie entfällt. Bleibt er auf oder über der Schwelle, bleibt
// auch die Sperre: Sie kann von parallel gezählten Fehlversuchen stammen.
func (g *loginGuard) uncount(key string, threshold int) {
	key = guardKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.state[key]
	if st == nil {
		return
	}
	st.fails--
	if st.fails <= 0 {
		delete(g.state, key)
		return
	}
	if st.fails < threshold {
		st.until = time.Time{}
	}
}
