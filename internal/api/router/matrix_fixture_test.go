package router_test

// Gemeinsamer Aufbau der Rechte-Matrix: die ganze App mit allen Diensten, ein
// Netz, das jeden Verbindungsversuch zählt und ablehnt, und Konten ohne
// Passwort-Hashing (argon2id wäre je Konto spürbar teuer).

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"gorm.io/gorm"

	"LCM/internal/api/router"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/dbmetrics"
	"LCM/internal/infrastructure/acmex"
	"LCM/internal/infrastructure/advisories"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/portscan"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

var errKeinNetz = errors.New("im test gibt es kein netz")

// netzWache steht an jeder Stelle, über die LCM nach außen wählt. Sie baut nie
// eine Verbindung auf, sondern merkt sich das Ziel.
type netzWache struct {
	mu       sync.Mutex
	versuche []string
	// konsole lässt SSH gelingen, mit einer Shell im Speicher - nur dort, wo
	// sich eine Konsole öffnen muss.
	konsole bool
}

func (n *netzWache) merke(ziel string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.versuche = append(n.versuche, ziel)
}

func (n *netzWache) stand() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.versuche...)
}

func (n *netzWache) Guarded() sshx.Dialer { return n }

func (n *netzWache) Probe(host string, _ int) (string, string, error) {
	n.merke("probe " + host)
	return "", "", errKeinNetz
}

func (n *netzWache) DialPassword(host string, _ int, _, _, _ string) (sshx.Conn, error) {
	n.merke("ssh " + host)
	return nil, errKeinNetz
}

func (n *netzWache) DialKey(host string, port int, user, pem, fp string) (sshx.Conn, error) {
	n.merke("ssh " + host)
	if !n.konsole {
		return nil, errKeinNetz
	}
	fake := sshx.NewFakeDialer()
	fake.Fingerprint = fp
	conn, err := fake.DialKey(host, port, user, pem, fp)
	return konsolenVerbindung{conn}, err
}

func (n *netzWache) RoundTrip(r *http.Request) (*http.Response, error) {
	n.merke("http " + r.URL.Host)
	return nil, errKeinNetz
}

func (n *netzWache) scanner() *portscan.Scanner {
	s := portscan.New()
	s.Dial = func(_ context.Context, _, adresse string) (net.Conn, error) {
		n.merke("portscan " + adresse)
		return nil, errKeinNetz
	}
	s.Gap, s.Timeout = 0, time.Second
	return s
}

// sperreHTTP leitet auch die HTTP-Clients ohne eigenen Transport auf die Wache.
// Nur aus nicht parallelen Tests aufrufen (globaler Zustand).
func sperreHTTP(t *testing.T, n *netzWache) {
	t.Helper()
	vorher := http.DefaultTransport
	http.DefaultTransport = n
	t.Cleanup(func() { http.DefaultTransport = vorher })
}

type matrixApp struct {
	app  *fiber.App
	db   *gorm.DB
	netz *netzWache
	keys *services.APIKeyService
	auth *services.AuthService
	// cipher verschlüsselt die Zugänge der Testserver: Erst mit entschlüsselbarem
	// Schlüssel kommt eine Verbindung bis zur Wache.
	cipher *crypto.Cipher
}

func baueMatrixApp(t *testing.T, opts ...func(*router.Deps)) *matrixApp {
	t.Helper()
	cipher, err := crypto.NewCipher(crypto.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	m := &matrixApp{netz: &netzWache{}, cipher: cipher}
	m.app, m.db = buildTestAppDB(t, 0, nil, func(d *router.Deps, db *gorm.DB) {
		verdrahteServer(d, db, m)
		verdrahteUebrige(t, d, db, m)
		for _, opt := range opts {
			opt(d)
		}
		m.keys, m.auth = d.APIKeys, d.Auth
	})
	return m
}

// verdrahteServer ersetzt alles, was eine SSH-Verbindung aufbauen könnte.
func verdrahteServer(d *router.Deps, db *gorm.DB, m *matrixApp) {
	netz, cipher := m.netz, m.cipher
	serverRepo := repositories.NewServerRepository(db)
	groupRepo := repositories.NewGroupRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	linuxRepo := repositories.NewLinuxUserRepository(db)
	profileRepo := repositories.NewPrivilegeProfileRepository(db)
	customRepo := repositories.NewCustomActionRepository(db)
	sshLogRepo := repositories.NewSSHLogRepository(db)

	servers := services.NewServerService(serverRepo, d.Jobs, d.Audit, cipher, netz).
		WithSettings(settingsRepo).WithGroups(groupRepo).WithLinux(linuxRepo).WithEvents(d.Events).
		WithCapabilities(repositories.NewCapabilityRepository(db)).WithCustomActions(customRepo).
		WithPackagePins(repositories.NewPackagePinRepository(db)).WithApps(repositories.NewAppRepository(db))
	prov := services.NewProvisioningService(linuxRepo, serverRepo, cipher, servers.Connect).
		WithSSHLog(sshLogRepo).WithProfiles(profileRepo).
		WithPendingUserSyncs(repositories.NewPendingUserSyncRepository(db))
	executor := services.NewExecutor(serverRepo, groupRepo, d.Jobs, d.Audit, prov, d.Backups, settingsRepo, servers.Connect)
	scheduler := services.NewScheduler(groupRepo, settingsRepo, executor)
	servers.WithRetryRunner(executor).WithServerUserPlans(prov)

	d.Servers, d.Provisioning, d.Scheduler = servers, prov, scheduler
	d.Groups = services.NewGroupService(groupRepo, serverRepo, d.Audit, scheduler.Reload).
		WithCustomActions(customRepo).WithUsers(repositories.NewUserRepository(db)).WithProvisioning(prov)
	d.LinuxUsers = services.NewLinuxUserService(linuxRepo, groupRepo, d.Audit, cipher, prov).WithProfiles(profileRepo)
	d.Dashboard = services.NewDashboardService(servers, repositories.NewJobRepository(db),
		repositories.NewAlertRepository(db), groupRepo, d.Events)
	d.SSHLogs = services.NewSSHLogService(sshLogRepo, serverRepo, repositories.NewJobRepository(db))
	d.AgentUpdates = services.NewAgentUpdateService(repositories.NewAgentUpdateRepository(db), groupRepo,
		serverRepo, servers, d.Audit, scheduler.Reload)
	d.RunAppAction = func(*domain.Server, string, string, bool, string) (*domain.Job, error) { return nil, errKeinNetz }
}

// verdrahteUebrige füllt die Dienste, ohne die Routen im Test-Aufbau fehlten
// oder ins Leere liefen.
func verdrahteUebrige(t *testing.T, d *router.Deps, db *gorm.DB, m *matrixApp) {
	t.Helper()
	netz, cipher := m.netz, m.cipher
	serverRepo := repositories.NewServerRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	userRepo := repositories.NewUserRepository(db)

	d.TOTP = services.NewTOTPService(userRepo, cipher, d.Audit)
	d.Profiles = services.NewPrivilegeProfileService(repositories.NewPrivilegeProfileRepository(db), d.Audit)
	d.ProfileBlocks = services.NewProfileBlockService(repositories.NewProfileBlockRepository(db), d.Audit)
	d.Activation = services.NewActivationService(repositories.NewActivationRepository(db), userRepo, d.Audit)
	d.Notifications = services.NewNotificationService(repositories.NewNotificationRepository(db),
		repositories.NewAlertRepository(db), cipher, d.Audit)
	d.ReleaseNotes = services.NewReleaseNotesService(settingsRepo, userRepo)
	d.Subscription = services.NewSubscriptionService(settingsRepo, serverRepo, cipher, d.Audit)
	d.Advisories = services.NewAdvisoryService(serverRepo, repositories.NewAdvisoryRepository(db),
		repositories.NewAdvisoryCacheRepository(db), settingsRepo, advisories.NewOSV(""))
	d.PortScans = services.NewPortScanService(serverRepo, repositories.NewPortScanRepository(db), d.Jobs, d.Audit).
		WithScanner(netz.scanner, func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.50")}, nil
		})
	network, err := services.NewNetworkAccessService(settingsRepo, d.Audit)
	if err != nil {
		t.Fatal(err)
	}
	d.Network = network
	d.TLS = &tlsFake{dataDir: t.TempDir()}
	d.ACME = services.NewACMEService(settingsRepo, d.Audit, acmex.NewManager(t.TempDir()),
		acmex.NewChallengeStore(), &noListener{}, ":8080", func() {}, cipher, acmex.DNSEnv{DataDir: t.TempDir()})
	d.TLSCACert = func() ([]byte, error) { return []byte("-----BEGIN CERTIFICATE-----"), nil }
	d.DBMetrics = dbmetrics.NewReporter(dbmetrics.Default, db, "")
}

// --- Anfragen ----------------------------------------------------------------

// antwort ist, was an einer Anfrage zählt: Status, Fehlercode und Rumpf.
type antwort struct {
	status int
	code   string
	rumpf  string
}

// gleich vergleicht, was ein Aufrufer unterscheiden könnte, um IDs abzuzählen.
func (a antwort) gleich(b antwort) bool { return a.status == b.status && a.code == b.code }

func (a antwort) String() string {
	if a.code != "" {
		return http.StatusText(a.status) + " " + a.code
	}
	return http.StatusText(a.status)
}

// rufe schickt eine Anfrage mit API-Schlüssel (leer = ohne Anmeldung).
func (m *matrixApp) rufe(t *testing.T, key, method, path, body string) antwort {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	resp, err := m.app.Test(req, testRequestConfig())
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return antwort{status: resp.StatusCode, code: errorCode(raw), rumpf: string(raw)}
}

// errorCode liest das Feld "code" einer Fehlerantwort.
func errorCode(raw []byte) string {
	_, rest, ok := strings.Cut(string(raw), `"code":"`)
	if !ok || !strings.Contains(string(raw), `"error":`) {
		return ""
	}
	code, _, _ := strings.Cut(rest, `"`)
	return code
}

// --- Konten ------------------------------------------------------------------

// konto ist ein Benutzer mit seinem API-Schlüssel.
type konto struct {
	name string
	id   uint
	key  string
}

// neueRolle legt eine Rolle mit genau diesen Rechten an.
func (m *matrixApp) neueRolle(t *testing.T, name string, rechte []string) domain.Role {
	t.Helper()
	role := domain.Role{Name: name}
	if len(rechte) > 0 {
		if err := m.db.Where("code IN ?", rechte).Find(&role.Permissions).Error; err != nil {
			t.Fatal(err)
		}
	}
	if len(role.Permissions) != len(rechte) {
		t.Fatalf("Rolle %s: %d von %d Rechten gefunden", name, len(role.Permissions), len(rechte))
	}
	if err := m.db.Omit("Permissions.*").Create(&role).Error; err != nil {
		t.Fatal(err)
	}
	return role
}

func (m *matrixApp) rolle(t *testing.T, name string) domain.Role {
	t.Helper()
	var role domain.Role
	if err := m.db.Where("name = ?", name).First(&role).Error; err != nil {
		t.Fatal(err)
	}
	return role
}

// neuesKonto legt den Benutzer unmittelbar in der Datenbank an - ohne
// Passwort, angemeldet wird über den Schlüssel.
func (m *matrixApp) neuesKonto(t *testing.T, name string, role domain.Role) konto {
	t.Helper()
	user := domain.User{Username: name, Email: name + "@example.test", PasswordHash: "-", Active: true,
		Roles: []domain.Role{role}}
	if err := m.db.Omit("Roles.*").Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	return konto{name: name, id: user.ID, key: m.schluessel(t, user.ID, domain.APIKeyScopeReadWrite)}
}

func (m *matrixApp) schluessel(t *testing.T, userID uint, scope string) string {
	t.Helper()
	key, _, err := m.keys.Create("matrix", userID, scope, nil, "matrix")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// adminKonto ist der beim Seeding angelegte Administrator.
func (m *matrixApp) adminKonto(t *testing.T) konto {
	t.Helper()
	var user domain.User
	if err := m.db.Where("username = ?", "admin").First(&user).Error; err != nil {
		t.Fatal(err)
	}
	return konto{name: "admin", id: user.ID, key: m.schluessel(t, user.ID, domain.APIKeyScopeReadWrite)}
}
