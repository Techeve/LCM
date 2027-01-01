package services

import (
	"errors"
	"log/slog"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/runtimeenv"
	"LCM/internal/infrastructure/sandbox"
	"LCM/internal/safego"
	"LCM/internal/storage/repositories"
)

// Der LCM-Host ist der Server, auf dem LCM selbst läuft (Host localhost). Für
// ihn bietet LCM host-spezifische Einrichtungs-Aktionen an: den CVE-Scanner
// Trivy und den Paket-Cache apt-cacher-ng jeweils per Knopfdruck installieren.
// Beides läuft über den normalen SSH-Job-Mechanismus (privRun/sudo) auf dem
// LCM-Host und setzt eine Debian/Ubuntu-Basis (apt) voraus.

var (
	// ErrLcmHostAmbiguous: mehrere Einträge zeigen auf den eigenen Rechner.
	ErrLcmHostAmbiguous = errors.New("mehrere Server-Einträge zeigen auf den LCM-Rechner selbst - bis auf einen entfernen")
	// ErrNotLcmHost: Die Aktion ist nur für den LCM-Host (localhost) erlaubt.
	ErrNotLcmHost = errors.New("aktion nur für den LCM-Host (localhost) verfügbar")
	// ErrLcmHostNotApt: Trivy/apt-cacher-ng werden nur auf Debian/Ubuntu (apt)
	// per Knopfdruck eingerichtet.
	ErrLcmHostNotApt = errors.New("automatische Einrichtung nur auf Debian/Ubuntu (apt) möglich")
	// ErrLcmHostInContainer: LCM läuft in einem Container. Alle Aktionen hier
	// richten etwas auf dem LCM-HOST ein - im Container gäbe es dafür weder
	// apt noch einen Dienst, der den Neustart überlebt.
	//
	// Wie ein LCM-Host-Eintrag dort überhaupt hinkommt: Die Selbstaufnahme
	// unterbleibt im Container (self_register.go), aber ein von Hand
	// angelegter Eintrag auf localhost oder ein in den Container
	// zurückgespieltes Backup einer Host-Installation bringt ihn mit.
	ErrLcmHostInContainer = errors.New("LCM läuft in einem Container - diese Einrichtung gilt dem LCM-Host und ist hier nicht möglich")
)

// trivyInstallScript bindet das offizielle Aqua-Trivy-APT-Repository ein und
// installiert Trivy. Läuft als root (privRun/sudo).
//
// bubblewrap kommt mit: es ist die Sandbox, in der LCM Trivy anschließend
// startet (siehe Paket sandbox). Trivy läuft als Kindprozess von LCM und käme
// sonst an dessen Datenverzeichnis - Master-Key und Datenbank inklusive.
// Genau darauf zielte die Trivy-Lieferkettenkompromittierung im März 2026.
// Anders als Trivy selbst stammt bubblewrap aus Debian/Ubuntu main, nicht aus
// einem Fremd-Repository, und braucht keine Sonderrechte.
const trivyInstallScript = "set -e; " +
	"export DEBIAN_FRONTEND=noninteractive; " +
	"apt-get update; " +
	"apt-get install -y wget gnupg apt-transport-https ca-certificates bubblewrap; " +
	"install -d -m 0755 /etc/apt/keyrings; " +
	"wget -qO- https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --batch --yes --dearmor -o /etc/apt/keyrings/trivy.gpg; " +
	"chmod 0644 /etc/apt/keyrings/trivy.gpg; " +
	"echo 'deb [signed-by=/etc/apt/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main' > /etc/apt/sources.list.d/trivy.list; " +
	"apt-get update; " +
	"apt-get install -y trivy; " +
	"trivy --version; " +
	"bwrap --version"

// sandboxInstallScript rüstet die Sandbox nach: bubblewrap aus Debian/Ubuntu
// main, sonst nichts. Trivy selbst bleibt unangetastet - LCM sperrt den
// Scanner beim Start in die Sandbox ein, das Binary ist dasselbe.
//
// Gebraucht wird das auf Hosts, auf denen Trivy VOR der Sandbox eingerichtet
// wurde: dort fehlt bubblewrap, und der Scanner läuft mit den Rechten von LCM.
const sandboxInstallScript = "set -e; " +
	"export DEBIAN_FRONTEND=noninteractive; " +
	"apt-get update; " +
	"apt-get install -y bubblewrap; " +
	"bwrap --version"

// aptCacherInstallScript installiert und aktiviert apt-cacher-ng (lauscht auf
// Port 3142). Läuft als root (privRun/sudo).
const aptCacherInstallScript = "set -e; " +
	"export DEBIAN_FRONTEND=noninteractive; " +
	"apt-get update; " +
	"apt-get install -y apt-cacher-ng; " +
	"systemctl enable --now apt-cacher-ng 2>/dev/null || service apt-cacher-ng start || true; " +
	"systemctl is-active apt-cacher-ng 2>/dev/null || true"

// hostScript liefert das Skript einer Host-Aktion für den Rechte-Modus des
// Servers: im Voll-Modus das Skript selbst (läuft als root), im
// eingeschränkten Modus den Aufruf des passenden Helper-Unterkommandos - der
// Helper trägt dasselbe Skript (siehe lcm-helper.sh) und läuft als root über
// die sudoers-Whitelist. So braucht auch der LCM-Host kein NOPASSWD:ALL.
func hostScript(server *domain.Server, full, sub string, args ...string) string {
	return rootStep(server.RestrictedSudo, full, sub, args...)
}

// rootStep ist hostScript für Aufrufer, die nur den Modus kennen: der Schritt,
// der root braucht, als Skript (Voll-Modus) oder als Helper-Aufruf.
func rootStep(restricted bool, full, sub string, args ...string) string {
	if restricted {
		return helperCmd(sub, args...)
	}
	return full
}

// shellVars liefert Variablenzuweisungen NAME='wert' (Paare name, wert), die
// einem Rumpf vorangestellt werden. Der Helper setzt dieselben Variablen aus
// seinen geprüften Parametern und führt denselben Rumpf aus.
func shellVars(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString(pairs[i] + "=" + shellQuote(pairs[i+1]) + "\n")
	}
	return b.String()
}

// LcmHostStatus beschreibt den Einrichtungszustand des LCM-Hosts.
type LcmHostStatus struct {
	IsLcmHost      bool   `json:"is_lcm_host"`
	PackageManager string `json:"package_manager"`
	// InContainer: LCM läuft in einem Container. Dann gibt es hier nichts
	// einzurichten - die Oberfläche erklärt das, statt Schaltflächen
	// anzubieten, die scheitern müssen.
	InContainer    bool `json:"in_container"`
	TrivyInstalled bool `json:"trivy_installed"` // Trivy auf dem LCM-Host verfügbar
	// SandboxRetrofit meldet, dass die Sandbox nachrüstbar ist: Der Scanner
	// läuft ungesperrt, obwohl der Host sie tragen könnte (apt-System).
	SandboxRetrofit       bool `json:"sandbox_retrofit"`
	AptCacherInstalled    bool `json:"apt_cacher_installed"`    // apt-cacher-ng im Paketbestand
	CrowdSecLapiInstalled bool `json:"crowdsec_lapi_installed"` // CrowdSec (LAPI-Server) im Paketbestand
	// Scanner ist der Stand des CVE-Scanners (Version, Datenbank, Sandbox),
	// sobald Trivy verfügbar ist - dieselbe Angabe wie GET /security/scanner,
	// damit die Karte mit einem Aufruf auskommt.
	Scanner *domain.CVEDBStatus `json:"scanner,omitempty"`
}

// inContainer meldet die Betriebsart. Als Methode (nicht als direkter Aufruf
// von runtimeenv), damit Tests beide Zweige prüfen können: Ohne das hinge das
// Ergebnis daran, wo die Tests gerade laufen - auf einem Entwicklerrechner
// „Host", im CI-Container „Container", der jeweils andere nie.
func (s *ServerService) inContainer() bool {
	if s.containerCheck != nil {
		return s.containerCheck()
	}
	return runtimeenv.InContainer()
}

// LcmHostStatus liefert den Einrichtungszustand des LCM-Hosts (nur sinnvoll,
// wenn der Server der LCM-Host ist - sonst is_lcm_host=false).
func (s *ServerService) LcmHostStatus(scope repositories.AccessScope, id uint) (*LcmHostStatus, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	st := &LcmHostStatus{IsLcmHost: server.IsLcmHost(), PackageManager: server.PackageManager}
	if !st.IsLcmHost {
		return st, nil
	}
	if server.IsDemo {
		demoLcmHostStatus(st, time.Now())
		s.fillHostPackages(st, id)
		return st, nil
	}
	if st.InContainer = s.inContainer(); st.InContainer {
		return st, nil
	}
	// Trivy: maßgeblich ist, ob der LCM-Prozess das Binary findet (== der
	// Zustand, den der CVE-Scan tatsächlich nutzt).
	st.TrivyInstalled = s.ScannerAvailable()
	if st.TrivyInstalled {
		scanner := s.ScannerStatus()
		st.Scanner = &scanner
	}
	st.SandboxRetrofit = sandboxRetrofitOffered(st.TrivyInstalled, sandbox.Available())
	s.fillHostPackages(st, id)
	return st, nil
}

// sandboxRetrofitOffered sagt, ob die Karte „Sandbox nachrüsten“ anbietet:
// sobald Trivy da ist und die Sperre fehlt oder nur auf Landlock ruht, weil
// bubblewrap fehlt. Wer Trivy eingerichtet hat, spielt keine Rolle - auch ein
// Trivy aus einer früheren Installation oder von Hand bekommt den Knopf. Ob
// das Nachrüsten dann klappt, entscheidet der Host: Der Knopf installiert
// bubblewrap und prüft neu. Ist bubblewrap schon da und startet nur nicht,
// änderte das Paket nichts; dort bleibt der Knopf stumm, wenn Landlock trägt.
func sandboxRetrofitOffered(trivyInstalled bool, st sandbox.Status) bool {
	return trivyInstalled && (!st.Active || st.BubblewrapMissing)
}

// fillHostPackages leitet apt-cacher-ng und crowdsec aus dem erfassten
// Paketbestand des Hosts ab.
func (s *ServerService) fillHostPackages(st *LcmHostStatus, id uint) {
	pkgs, err := s.servers.FindPackages(id)
	if err != nil {
		return
	}
	for i := range pkgs {
		switch pkgs[i].Name {
		case "apt-cacher-ng":
			st.AptCacherInstalled = true
		case "crowdsec":
			st.CrowdSecLapiInstalled = true
		}
	}
}

// InstallTrivy installiert Trivy samt Sandbox auf dem LCM-Host (Aqua-APT-Repo,
// bubblewrap und trivy in einem Lauf, siehe trivyInstallScript). Nur für den
// LCM-Host und nur auf apt-Systemen. Nach dem Job wird der Paketbestand neu
// erfasst (Trivy erscheint dann im Inventar), die Sandbox-Erkennung neu
// ausgewertet, damit der Scanner ohne Neustart gesperrt läuft, und LCM
// aktiviert den CVE-Scan selbsttätig (Trivy ist dann verfügbar).
func (s *ServerService) InstallTrivy(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	script := trivyHostScript(server)
	job, err := s.startPackageJob(scope, id, domain.RuleTypeScript,
		"Trivy mit Sandbox installieren & einrichten", func(string) string { return script }, actor)
	if err != nil {
		return nil, err
	}
	jobID := job.ID
	safego.Go("lcm-host:trivy-installed", func() {
		if !s.waitJobTerminal(jobID) {
			return
		}
		s.recheckSandbox("after trivy install")
		if s.enableCVEScan != nil {
			if err := s.enableCVEScan(); err != nil {
				s.noteFollowUpFailed(jobID, "Trivy ist installiert, der CVE-Scan ließ sich aber nicht einschalten", err)
			}
		}
	})
	return job, nil
}

// recheckSandbox wertet die Sandbox-Erkennung nach der Installation von
// bubblewrap neu aus. Der Scanner merkt sich seinen Status ebenfalls - sonst
// zeigte die Oberfläche trotz aktiver Sandbox weiter den alten Stand.
func (s *ServerService) recheckSandbox(reason string) {
	st := sandbox.Recheck()
	s.forgetScannerInfo()
	slog.Info("sandbox rechecked", "reason", reason, "active", st.Active, "backend", st.Backend, "detail", st.Reason)
}

// trivyPackage ist der Name des Trivy-Pakets aus dem Aqua-APT-Repo.
const trivyPackage = "trivy"

// ScannerStatus ist CVEDBStatus samt der Trivy-Version, die apt auf dem
// LCM-Host neu anbietet. Getrennt von CVEDBStatus, weil die Ampel jedes
// Servers CVEDBStatus fragt und dafür nicht jedes Mal den Paketbestand des
// Hosts lesen soll.
func (s *ServerService) ScannerStatus() domain.CVEDBStatus {
	st := s.CVEDBStatus()
	if st.Available {
		st.UpdateVersion = s.trivyUpdateVersion()
	}
	return st
}

// trivyUpdateVersion liest die angebotene Trivy-Version aus dem Paketbestand
// des LCM-Hosts. Sie ist so aktuell wie der letzte Paket-Scan des Hosts.
func (s *ServerService) trivyUpdateVersion() string {
	host := s.findLcmHost(repositories.ScopeAll())
	if host == nil {
		return ""
	}
	pkg, err := s.servers.FindPackage(host.ID, trivyPackage)
	if err != nil || pkg == nil || !pkg.Outdated() {
		return ""
	}
	return pkg.CandidateVersion
}

// UpdateTrivy spielt die neuere Trivy-Version auf dem LCM-Host ein - derselbe
// Weg wie ein gezieltes Paket-Update, danach liest der Scanner seine Version
// neu.
func (s *ServerService) UpdateTrivy(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	if _, err := s.requireLcmHostApt(scope, id); err != nil {
		return nil, err
	}
	job, err := s.UpdatePackages(scope, id, []string{trivyPackage}, "", actor)
	if err != nil {
		return nil, err
	}
	jobID := job.ID
	safego.Go("lcm-host:trivy-updated", func() {
		s.waitJobTerminal(jobID)
		s.forgetScannerInfo()
	})
	return job, nil
}

// forgetScannerInfo verwirft den gemerkten Stand des Scanners (Version,
// Sandbox), damit die Oberfläche nach einer Änderung den neuen sieht.
func (s *ServerService) forgetScannerInfo() {
	if f, ok := s.scanner.(interface{ ForgetInfo() }); ok {
		f.ForgetInfo()
	}
}

// InstallSandbox rüstet die Sandbox des CVE-Scanners nach (bubblewrap) und
// wertet die Erkennung anschließend neu aus - ohne Neustart des Dienstes.
// Gedacht für ältere Installationen, auf denen Trivy ohne Sandbox eingerichtet
// wurde; InstallTrivy bringt sie von Anfang an mit. Nur für den LCM-Host und
// nur auf apt-Systemen.
func (s *ServerService) InstallSandbox(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	script := sandboxHostScript(server)
	job, err := s.startPackageJob(scope, id, domain.RuleTypeScript,
		"Sandbox für den CVE-Scanner nachrüsten", func(string) string { return script }, actor)
	if err != nil {
		return nil, err
	}
	jobID := job.ID
	safego.Go("lcm-host:recheck-sandbox", func() {
		if s.waitJobTerminal(jobID) {
			s.recheckSandbox("after retrofit")
		}
	})
	return job, nil
}

// InstallAptCacher installiert und aktiviert apt-cacher-ng auf dem LCM-Host und
// trägt danach die lokale Cache-URL in die globalen Einstellungen ein.
func (s *ServerService) InstallAptCacher(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	cacheURL := lcmCacheURL(server)
	script := aptCacherHostScript(server)
	job, err := s.startPackageJob(scope, id, domain.RuleTypeScript,
		"apt-cacher-ng installieren & einrichten", func(string) string { return script }, actor)
	if err != nil {
		return nil, err
	}
	if s.setAptCacheURL != nil && cacheURL != "" {
		jobID, url := job.ID, cacheURL
		safego.Go("lcm-host:set-apt-cache-url", func() {
			if !s.waitJobTerminal(jobID) {
				return
			}
			if err := s.setAptCacheURL(url); err != nil {
				s.noteFollowUpFailed(jobID, "apt-cacher-ng ist installiert, die Cache-Adresse ließ sich aber nicht speichern", err)
			}
		})
	}
	return job, nil
}

// noteFollowUpFailed hält fest, dass nach einer gelungenen Einrichtung die
// zugehörige Einstellung fehlt - im Protokoll und am Job.
func (s *ServerService) noteFollowUpFailed(jobID, what string, cause error) {
	slog.Warn("lcm host setup: setting not applied", "job", jobID, "error", cause)
	if err := s.jobs.AppendNote(jobID, "HINWEIS: "+what+": "+cause.Error()); err != nil {
		slog.Warn("lcm host setup: note not added to job", "job", jobID, "error", err)
	}
}

// requireLcmHostApt stellt sicher, dass der Server der LCM-Host mit apt ist, und
// liefert ihn zurück.
func (s *ServerService) requireLcmHostApt(scope repositories.AccessScope, id uint) (*domain.Server, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	if err := s.checkLcmHostApt(server); err != nil {
		return nil, err
	}
	return server, nil
}

// checkLcmHostApt ist die Prüfung von requireLcmHostApt für einen bereits
// geladenen Server - die Befehlsvorschau nutzt sie ebenso.
func (s *ServerService) checkLcmHostApt(server *domain.Server) error {
	if !server.IsLcmHost() {
		return ErrNotLcmHost
	}
	// Die Aktionen wirken für die ganze Instanz (CVE-Scan, APT-Cache, LAPI).
	if !s.isTheLcmHost(server) {
		return ErrLcmHostAmbiguous
	}
	// Eine Stelle für alle vier Einrichtungs-Aktionen: Was hier durchkommt,
	// läuft anschließend per SSH als root auf dem vermeintlich eigenen Host.
	if s.inContainer() {
		return ErrLcmHostInContainer
	}
	if server.PackageManager != "apt" {
		return ErrLcmHostNotApt
	}
	return nil
}

// Skripte der Einrichtungs-Aktionen des LCM-Hosts. Lauf und Befehlsvorschau
// bauen sie mit diesen Funktionen.
func trivyHostScript(server *domain.Server) string {
	return hostScript(server, trivyInstallScript, "host-install", "trivy")
}

func sandboxHostScript(server *domain.Server) string {
	return hostScript(server, sandboxInstallScript, "host-install", "sandbox")
}

func aptCacherHostScript(server *domain.Server) string {
	return hostScript(server, aptCacherInstallScript, "host-install", "apt-cacher")
}

func crowdsecLapiHostScript(server *domain.Server, bouncer bool) string {
	variant := "plain"
	if bouncer {
		variant = "bouncer"
	}
	return hostScript(server, crowdsecLapiInstallScript(bouncer), "host-crowdsec-lapi", variant)
}

// lcmCacheURL leitet die von den verwalteten Servern erreichbare Cache-Adresse
// des LCM-Hosts ab: die erste Nicht-Loopback-IP des Hosts (Port 3142),
// ersatzweise sein Host-Name.
func lcmCacheURL(server *domain.Server) string {
	host := firstNonLoopbackIP(server.IPAddresses)
	if host == "" {
		host = strings.TrimSpace(server.Host)
	}
	if host == "" {
		host = "localhost"
	}
	return "http://" + bracketIPv6(host) + ":3142"
}

// bracketIPv6 fasst IPv6-Literale für URLs in eckige Klammern - sonst würde
// der erste Doppelpunkt als Port-Trenner gelesen.
func bracketIPv6(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func firstNonLoopbackIP(csv string) string {
	for _, part := range strings.Split(csv, ",") {
		ip := strings.TrimSpace(part)
		if ip == "" || ip == "::1" || strings.HasPrefix(ip, "127.") {
			continue
		}
		return ip
	}
	return ""
}

// ---- apt-cacher-ng: Statistik-/Einstellungsseite -----------------------

// aptCacherRestartScript startet den Dienst neu und meldet den neuen Zustand.
const aptCacherRestartScript = "systemctl restart apt-cacher-ng && systemctl is-active apt-cacher-ng"

// aptCacherPermanentCacheFile ist die von Debian vorgesehene Schalterdatei:
// /etc/cron.daily/apt-cacher-ng (der tägliche Wartungs-/Ablauf-Job) liest
// NO_CRON_RUN von hier und überspringt den kompletten Lauf, wenn gesetzt -
// der offizielle Weg, die automatische Cache-Bereinigung abzuschalten, ohne
// an der eigentlichen apt-cacher-ng-Konfiguration zu schrauben.
const aptCacherPermanentCacheFile = "/etc/default/apt-cacher-ng"

// aptCacherPermanentCacheScript setzt bzw. entfernt NO_CRON_RUN=1 in der
// Schalterdatei - idempotent, ersetzt eine vorhandene Zeile statt sie zu
// duplizieren.
func aptCacherPermanentCacheScript(enable bool) string {
	if enable {
		return strings.Join([]string{
			"touch " + aptCacherPermanentCacheFile,
			"grep -q '^NO_CRON_RUN=' " + aptCacherPermanentCacheFile +
				" && sed -i 's/^NO_CRON_RUN=.*/NO_CRON_RUN=1/' " + aptCacherPermanentCacheFile +
				" || echo 'NO_CRON_RUN=1' >> " + aptCacherPermanentCacheFile,
		}, " && ")
	}
	return "sed -i '/^NO_CRON_RUN=/d' " + aptCacherPermanentCacheFile + " 2>/dev/null || true"
}

// aptCacherPermanentCacheCheckCmd meldet "yes"/"no", ob die Schalterdatei den
// automatischen Wartungslauf aktuell deaktiviert.
const aptCacherPermanentCacheCheckCmd = "grep -qs '^NO_CRON_RUN=1' " + aptCacherPermanentCacheFile + " && echo yes || echo no"

// aptCacherDiskUsageCmd meldet die Gesamtgröße des Cache-Verzeichnisses
// menschenlesbar (z.B. "1,2G"); leer, wenn das Verzeichnis fehlt.
const aptCacherDiskUsageCmd = "du -sh /var/cache/apt-cacher-ng 2>/dev/null | cut -f1"

// AptCacherDetail bündelt Installationsstatus, Live-Erreichbarkeit,
// Transfer-Statistiken und die "permanentes Caching"-Einstellung für die
// apt-cacher-ng-Detailseite eines LCM-Hosts.
type AptCacherDetail struct {
	Installed      bool            `json:"installed"`
	PermanentCache bool            `json:"permanent_cache"`
	Status         *AptCacheStatus `json:"status,omitempty"`
	Stats          *AptCacheStats  `json:"stats,omitempty"`
}

// AptCacherDetail liefert die Datengrundlage der apt-cacher-ng-Detailseite:
// Installationsstatus aus dem erfassten Paketbestand, Live-Erreichbarkeit +
// Transfer-Statistiken per HTTP-Report (wie CheckAptCache) und den aktuellen
// Stand des "permanentes Caching"-Schalters per SSH-Lesezugriff.
func (s *ServerService) AptCacherDetail(scope repositories.AccessScope, id uint) (*AptCacherDetail, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	detail := &AptCacherDetail{}
	if pkgs, err := s.servers.FindPackages(id); err == nil {
		for i := range pkgs {
			if pkgs[i].Name == "apt-cacher-ng" {
				detail.Installed = true
				break
			}
		}
	}
	if !detail.Installed {
		return detail, nil
	}
	detail.Status, detail.Stats = fetchAcngReport(s.hostAptCacheURL(server))
	if conn, err := s.connectRead(server); err == nil {
		out, code, runErr := conn.Run(privRun(server, aptCacherPermanentCacheCheckCmd))
		if runErr == nil && code == 0 {
			detail.PermanentCache = strings.TrimSpace(out) == "yes"
		}
		conn.Close()
	}
	return detail, nil
}

// AptCacheOverview bündelt alles für die zentrale APT-Cache-Seite: die
// konfigurierte URL, Live-Erreichbarkeit + Transfer-Statistiken (für JEDE URL,
// egal wo der Cache läuft) und - falls apt-cacher-ng auf dem LCM-Host selbst
// betrieben wird - dessen Verwaltbarkeit (Server-ID für Neustart/Einstellungen,
// Installationsstatus, permanentes Caching, Platten-Belegung des Cache-Verzeichnisses).
type AptCacheOverview struct {
	URL            string          `json:"url"`
	Status         *AptCacheStatus `json:"status,omitempty"`
	Stats          *AptCacheStats  `json:"stats,omitempty"`
	Managed        bool            `json:"managed"` // acng läuft verwaltbar auf dem LCM-Host
	ServerID       uint            `json:"server_id,omitempty"`
	Installed      bool            `json:"installed"`
	PermanentCache bool            `json:"permanent_cache"`
	DiskUsage      string          `json:"disk_usage,omitempty"`
}

// AptCacheOverview liefert die Datengrundlage der zentralen APT-Cache-Seite.
// Erreichbarkeit und Statistiken werden per HTTP-Report für die konfigurierte
// URL ermittelt (funktioniert unabhängig davon, wo der Cache läuft). Die
// Verwaltungs-Aktionen (Neustart, permanentes Caching) sind nur möglich, wenn
// apt-cacher-ng auf dem LCM-Host selbst betrieben wird - nur dorthin hat LCM den
// nötigen SSH-Zugriff; das signalisiert Managed=true samt ServerID.
//
// cacheID wählt, welcher der APT-Caches gezeigt wird (0 = der einzige). Die
// Verwaltungs-Angaben gelten immer dem apt-cacher-ng auf dem LCM-Host.
func (s *ServerService) AptCacheOverview(scope repositories.AccessScope, cacheID uint) (*AptCacheOverview, error) {
	ov := &AptCacheOverview{}
	if s.aptCacheURL != nil {
		if url, err := s.aptCacheURL(cacheID); err == nil {
			ov.URL = url
		}
	}
	if ov.URL != "" {
		ov.Status, ov.Stats = fetchAcngReport(ov.URL)
	}
	host := s.findLcmHost(scope)
	if host == nil {
		return ov, nil
	}
	ov.ServerID = host.ID
	if pkgs, err := s.servers.FindPackages(host.ID); err == nil {
		for i := range pkgs {
			if pkgs[i].Name == "apt-cacher-ng" {
				ov.Installed = true
				break
			}
		}
	}
	if !ov.Installed {
		return ov, nil
	}
	ov.Managed = true
	if conn, err := s.connectRead(host); err == nil {
		if out, code, runErr := conn.Run(privRun(host, aptCacherPermanentCacheCheckCmd)); runErr == nil && code == 0 {
			ov.PermanentCache = strings.TrimSpace(out) == "yes"
		}
		if out, code, runErr := conn.Run(privRun(host, aptCacherDiskUsageCmd)); runErr == nil && code == 0 {
			ov.DiskUsage = strings.TrimSpace(out)
		}
		conn.Close()
	}
	return ov, nil
}

// hostAptCacheURL ist die Adresse, unter der der apt-cacher-ng des LCM-Hosts
// geprüft wird: der einzige hinterlegte Cache, wenn es genau einen gibt
// (dort steht die Adresse so, wie die Server sie nutzen), sonst die eigene.
func (s *ServerService) hostAptCacheURL(host *domain.Server) string {
	if s.aptCacheURL != nil {
		if url, err := s.aptCacheURL(0); err == nil {
			return url
		}
	}
	return lcmCacheURL(host)
}

// isTheLcmHost meldet, ob der Server der eine, eindeutige LCM-Host ist.
func (s *ServerService) isTheLcmHost(server *domain.Server) bool {
	host := LcmHostServer(s.servers)
	return host != nil && host.ID == server.ID
}

// findLcmHost liefert den LCM-Host (localhost, apt), wenn der Aufrufer ihn
// sehen darf - dort läuft und verwaltet LCM apt-cacher-ng ggf. selbst. Ob er
// eindeutig ist, entscheidet der ganze Bestand, nicht die Sicht des Aufrufers.
func (s *ServerService) findLcmHost(scope repositories.AccessScope) *domain.Server {
	host := LcmHostServer(s.servers)
	if host == nil || host.PackageManager != "apt" {
		return nil
	}
	visible, err := s.servers.FindByID(scope, host.ID)
	if err != nil {
		return nil
	}
	return visible
}

// RunLcmHostScript führt ein Skript als normalen Job auf dem LCM-Host aus
// (Subscription: apt-Kanal-Umstellung). after wird - sofern gesetzt - nach
// Job-Ende asynchron mit dem Erfolg gerufen; so setzen Aufrufer Folgezustand
// erst, wenn der Job WIRKLICH durch ist, nicht schon beim Start. secret liest
// das Skript von stdin ($LCM_LINE); leer, wenn es keines braucht.
func (s *ServerService) RunLcmHostScript(name, script, secret, actor string, after func(ok bool)) (*domain.Job, error) {
	plan := packagePlan{jobType: domain.RuleTypeScript, name: name, script: script, secret: secret}
	return s.runLcmHostPlan(plan, actor, after)
}

// RunLcmHostJob ist dasselbe mit wählbarer Job-Art. Die Art ist nicht
// kosmetisch: Sie entscheidet, ob der eingeschränkte Service-User den Lauf
// überhaupt darf (restrictedAllowsRule) und ob der Wiederanlauf einen vom
// Update abgeschnittenen Job als Erfolg wertet (selfUpdateJobTypes).
func (s *ServerService) RunLcmHostJob(jobType, name, script, actor string, after func(ok bool)) (*domain.Job, error) {
	return s.runLcmHostPlan(packagePlan{jobType: jobType, name: name, script: script}, actor, after)
}

func (s *ServerService) runLcmHostPlan(want packagePlan, actor string, after func(ok bool)) (*domain.Job, error) {
	host := s.findLcmHost(repositories.ScopeAll())
	if host == nil {
		return nil, ErrNotLcmHost
	}
	// basePackagePlan: Diese Skripte koppeln sich, wo nötig, selbst ab (das
	// Selbst-Update per systemd-run) - ein zweites Abkoppeln verschachtelte
	// die Units.
	job, err := s.runPlanned(repositories.ScopeAll(), host.ID, actor, func(server *domain.Server) (packagePlan, error) {
		p, err := s.basePackagePlan(server, want.jobType, want.name, func(string) string { return want.script })
		p.secret = want.secret
		return p, err
	})
	if err != nil {
		return nil, err
	}
	if after != nil {
		jobID := job.ID
		safego.Go("lcm-host:script-after", func() { after(s.waitJobTerminal(jobID)) })
	}
	return job, nil
}

// RestartAptCacher startet den apt-cacher-ng-Dienst auf dem LCM-Host neu.
func (s *ServerService) RestartAptCacher(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	script := hostScript(server, aptCacherRestartScript, "host-apt-cacher", "restart")
	return s.startPackageJob(scope, id, domain.RuleTypeScript,
		"apt-cacher-ng neu starten", func(string) string { return script }, actor)
}

// SetAptCacherPermanentCache schaltet den automatischen nächtlichen
// Wartungs-/Ablauflauf von apt-cacher-ng ab (enabled=true → nichts läuft je
// ab, "permanentes Caching") bzw. wieder ein.
func (s *ServerService) SetAptCacherPermanentCache(scope repositories.AccessScope, id uint, enabled bool, actor string) (*domain.Job, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	name, mode := "apt-cacher-ng: permanentes Caching aktivieren", "cache-on"
	if !enabled {
		name, mode = "apt-cacher-ng: permanentes Caching deaktivieren", "cache-off"
	}
	script := hostScript(server, aptCacherPermanentCacheScript(enabled), "host-apt-cacher", mode)
	return s.startPackageJob(scope, id, domain.RuleTypeScript, name, func(string) string { return script }, actor)
}
