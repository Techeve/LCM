package services

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/crypto"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// managedMarker grenzt den von LCM verwalteten Block in authorized_keys
// ab - so bleiben manuell hinterlegte Keys unangetastet.
const (
	managedBegin = "# >>> LCM managed keys >>>"
	managedEnd   = "# <<< LCM managed keys <<<"
)

// ProvisioningService synchronisiert Server: aktualisiert Hardware-/Paket-
// Daten und richtet die zugeordneten Linux-Benutzer (Accounts + SSH-Keys +
// optionales sudo) auf den Zielsystemen ein.
type ProvisioningService struct {
	linux    *repositories.LinuxUserRepository
	servers  *repositories.ServerRepository
	cipher   *crypto.Cipher
	audit    *AuditService
	recorder *SSHRecorder
	connect  func(*domain.Server) (sshx.Conn, error)
	// dnsDomains liefert die zu prüfenden DNS-Test-Domains (globale
	// Einstellung). Optional; nil = eingebaute Standardliste.
	dnsDomains func() []string
	// pending ist der Rückstand offener Benutzer-Abgleiche (siehe
	// user_sync_backlog.go). Optional; ohne ihn entfällt das Nachholen.
	pending *repositories.PendingUserSyncRepository
	// sshlog ist LCMs eigenes Sitzungsprotokoll - die einzige Quelle für die
	// Anmeldungen des Zugangsbenutzers (siehe applyServiceUserLogins).
	sshlog *repositories.SSHLogRepository
	// profiles liefert die Berechtigungsprofile. Optional; ohne sie fällt der
	// Sync auf das alte sudo-Bit zurück.
	profiles *repositories.PrivilegeProfileRepository
	// reconciles zählt die laufenden Abgleiche im Hintergrund (ReconcileServer).
	reconciles sync.WaitGroup
}

// WithProfiles verdrahtet die Berechtigungsprofile. Optional, damit schlanke
// Tests ohne sie auskommen.
func (s *ProvisioningService) WithProfiles(repo *repositories.PrivilegeProfileRepository) *ProvisioningService {
	s.profiles = repo
	return s
}

// WithSSHLog verdrahtet das Sitzungsprotokoll. Optional; ohne es bleibt der
// Zugangsbenutzer in der Übersicht ohne Anmeldungen.
func (s *ProvisioningService) WithSSHLog(repo *repositories.SSHLogRepository) *ProvisioningService {
	s.sshlog = repo
	return s
}

// WithDNSTestDomains verdrahtet die DNS-Test-Domains, damit der Sync denselben
// DNS-Befund erhebt wie der Hardware-Refresh. Optional.
func (s *ProvisioningService) WithDNSTestDomains(fn func() []string) *ProvisioningService {
	s.dnsDomains = fn
	return s
}

// dnsTestDomainList liefert die effektive Liste (Standard, wenn nicht verdrahtet).
func (s *ProvisioningService) dnsTestDomainList() []string {
	if s.dnsDomains != nil {
		return s.dnsDomains()
	}
	return (&domain.GlobalSettings{}).DNSTestDomainList()
}

func NewProvisioningService(linux *repositories.LinuxUserRepository, servers *repositories.ServerRepository, cipher *crypto.Cipher, connect func(*domain.Server) (sshx.Conn, error)) *ProvisioningService {
	return &ProvisioningService{linux: linux, servers: servers, cipher: cipher, connect: connect}
}

// WithAudit hängt einen AuditService an (optionale Verdrahtung, da der
// Executor den Service ohne Audit-Kontext erzeugt).
func (s *ProvisioningService) WithAudit(audit *AuditService) *ProvisioningService {
	s.audit = audit
	return s
}

// WithRecorder verdrahtet die SSH-Protokollierung.
func (s *ProvisioningService) WithRecorder(rec *SSHRecorder) *ProvisioningService {
	s.recorder = rec
	return s
}

// connectRec verbindet und legt den Protokoll-Decorator um die Verbindung.
func (s *ProvisioningService) connectRec(server *domain.Server, ctx SessionContext) (sshx.Conn, error) {
	conn, err := s.connect(server)
	if err != nil {
		return nil, err
	}
	if ctx.Host == "" {
		ctx.Host = server.Host
	}
	if ctx.User == "" {
		ctx.User = server.ServiceUser
	}
	return s.recorder.Record(conn, ctx), nil
}

func (s *ProvisioningService) logAudit(actor, action, entity string, id uint, details string) {
	if s.audit != nil {
		s.audit.Log(actor, action, entity, id, details)
	}
}

// SyncServer synchronisiert einen Server: aktualisiert Hardware-/Paket-
// Daten via Scan und verteilt die Linux-Benutzer. Liefert den
// Konsolen-Output fürs Job-Protokoll.
func (s *ProvisioningService) SyncServer(server *domain.Server, ctx SessionContext) (string, error) {
	conn, err := s.connectRec(server, ctx)
	if err != nil {
		return "", fmt.Errorf("verbindung: %w", err)
	}
	defer conn.Close()

	var log strings.Builder

	// 1. Hardware-/Paket-Scan aktualisieren.
	scan := scanServerMode(conn, server.ServiceUser, server.RestrictedSudo)
	if scan.Err != nil {
		return scan.Output, scanInterrupted(scan.Err)
	}
	fresh := *server
	applyScan(&fresh, scan)
	// Dieselbe Quelle wie der Voll-Refresh (siehe scanFields). Vorher stand
	// hier eine eigene, von Hand gepflegte Liste - sie war zurückgeblieben
	// und warf neunzehn erfasste Werte weg.
	fields := scanFields(&fresh)

	// DNS gehört zur Grunderfassung - und zwar in JEDEM Scan-Weg. Lief der
	// Befund nur beim manuellen Hardware-Refresh, blieben die DNS-Daten auf
	// allen Servern leer, die ausschließlich der geplante Sync anfasst.
	// Rein lesend und sudo-frei, kostet also nichts.
	if !server.IsRouterOS() {
		for k, v := range dnsScanFields(conn, sanitizeDNSDomains(s.dnsTestDomainList())) {
			fields[k] = v
		}
	}
	if err := s.servers.UpdateFields(server.ID, fields); err != nil {
		return log.String(), err
	}
	_ = s.servers.ReplacePackages(server.ID, scan.Packages)
	_ = s.servers.ReplaceSnapPackages(server.ID, scan.Snaps)
	_ = s.servers.ReplaceRepositories(server.ID, scan.Repositories)
	_ = s.servers.ReplaceDiskVolumes(server.ID, scan.DiskVolumes)
	_ = s.servers.ReplaceStorageHealth(server.ID, scan.StorageHealth)
	_ = s.servers.ReplaceServerUsers(server.ID, scan.Users)
	_ = s.servers.ReplaceServerUserLogins(server.ID, scan.UserLogins)
	storeDockerInventory(s.servers, server.ID, scan)
	fmt.Fprintf(&log, "Hardware-Sync: %d Pakete, %d Snaps, %s, Disk %d%%\n",
		len(scan.Packages), len(scan.Snaps), dockerCounts(scan), fresh.DiskUsagePercent())
	if scan.DockerUnreadable {
		log.WriteString(dockerWarning(errDockerUnreadable))
	}

	// 2. Linux-Benutzer verteilen.
	out, err := s.distributeUsers(conn, server)
	log.WriteString(out)
	return log.String(), err
}

// distributeUsers legt für jeden zugeordneten Linux-Benutzer den Account
// an (idempotent) und schreibt dessen Public-Keys in einen von LCM
// verwalteten Block der authorized_keys - so kann sich der Benutzer direkt
// mit Zertifikat anmelden.
func (s *ProvisioningService) distributeUsers(conn sshx.Conn, server *domain.Server) (string, error) {
	// Proxmox verwaltet seine Benutzer selbst (PAM/PVE-Realm) - LCM legt
	// dort keine Linux-Accounts an und verteilt keine authorized_keys.
	// Zentraler Sperrpunkt: deckt Gruppen-Sync, Sync-Rules und alle
	// automatischen Verteilwege ab.
	if server.IsProxmox() {
		return "Proxmox-System: Linux-Benutzer-Sync übersprungen (von LCM gesperrt).\n", nil
	}
	if server.IsRouterOS() {
		return "MikroTik RouterOS: Linux-Benutzer-Sync übersprungen (keine Linux-Benutzerverwaltung).\n", nil
	}
	if server.IsSynologyDSM() {
		return "Synology DSM: Linux-Benutzer-Sync übersprungen - DSM verwaltet seine Benutzer selbst.\n", nil
	}
	// In den Server-Einstellungen abgeschaltet: Zuweisungen bleiben bestehen,
	// aber der Server wird nicht angefasst.
	if server.UserSyncDisabled {
		return "Benutzer-Sync für diesen Server deaktiviert - übersprungen.\n", nil
	}
	// ALLE zugeordneten Benutzer - auch deaktivierte. Ein deaktivierter
	// Benutzer wird auf dem Zielsystem GESPERRT (Passwort gesperrt,
	// LCM-Key-Block raus, sudo weg); ihn nur aus der Soll-Liste zu filtern
	// ließ Konto, Schlüssel und Root-Rechte unangetastet, während LCM
	// „deaktiviert" anzeigte (R2-039 - der Notaus wirkte nicht).
	users, err := s.linux.AssignedForServer(server.ID)
	if err != nil {
		return "", err
	}
	// Auf DIESEM Server gesperrte Konten: Der Betreiber hat sie über die
	// Benutzer-Übersicht stillgelegt. Ohne diese Abfrage würde der Sync sie
	// gleich wieder provisionieren und entsperren - die Sperre wäre ein
	// Knopf ohne Wirkung, und niemand bekäme mit, dass LCM sie aufhebt.
	blocked, err := s.servers.BlockedServerUsers(server.ID)
	if err != nil {
		return "", err
	}
	var log strings.Builder
	var failed []error
	// Sperren zuerst, und jedes Konto für sich: Weder ein Fehler beim
	// Einrichten der Profile noch der eines anderen Kontos darf eine Sperre
	// aufhalten.
	var active []*domain.LinuxUser
	for i := range users {
		u := &users[i]
		if !blocked[u.Username] && u.Active {
			active = append(active, u)
			continue
		}
		warnings, err := lockUser(conn, server, u.Username)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if blocked[u.Username] {
			log.WriteString("gesperrt (auf diesem Server blockiert): " + u.Username + "\n")
		} else {
			log.WriteString("gesperrt (deaktiviert): " + u.Username + " - Passwort gesperrt, Konto abgelaufen, Sitzungen beendet, LCM-Schlüssel, sudo und Profilgruppen entfernt\n")
		}
		log.WriteString(warnings)
	}
	// Wirksames Profil je Konto ermitteln und die dafür nötigen Gruppen und
	// sudoers-Dateien auf dem Server einrichten - VOR den Konten, damit die
	// Gruppe existiert, wenn das Konto ihr zugeordnet wird.
	profiles, profileLog, err := s.applyProfiles(conn, server, users)
	log.WriteString(profileLog)
	if err != nil {
		failed = append(failed, err)
		// Ohne die Zuordnung entschiede das alte sudo-Bit: dann lieber kein
		// Konto anfassen.
		if profiles == nil {
			return log.String(), errors.Join(failed...)
		}
	}
	for _, u := range active {
		line, err := s.provisionAccount(conn, server, u, profiles[u.Username])
		log.WriteString(line)
		if err != nil {
			failed = append(failed, err)
		}
	}
	if log.Len() == 0 && len(failed) == 0 {
		return "keine linux-benutzer für diesen server\n", nil
	}
	return log.String(), errors.Join(failed...)
}

// provisionAccount richtet ein Konto ein und liefert seine Zeilen für den
// Bericht.
func (s *ProvisioningService) provisionAccount(conn sshx.Conn, server *domain.Server, u *domain.LinuxUser, profile *domain.PrivilegeProfile) (string, error) {
	// Passwort (falls per Aktivierung gesetzt) entschlüsseln, damit es
	// via chpasswd auf dem Server gesetzt werden kann. Ein Entschlüsselungs-
	// Fehler darf nicht stumm bleiben - der Benutzer würde sonst ohne
	// Passwort provisioniert und niemand wüsste warum.
	password, warning := "", ""
	if u.PasswordEnc != "" && s.cipher != nil {
		if pw, err := s.cipher.DecryptString(u.PasswordEnc); err == nil {
			password = pw
		} else {
			slog.Warn("linux user: password not decryptable - user provisioned without password",
				"user", u.Username, "error", err)
			warning = fmt.Sprintf("WARNUNG: Passwort von %s nicht entschlüsselbar - ohne Passwort provisioniert.\n", u.Username)
		}
	}
	if _, skipped := managedKeyBlock(u); skipped > 0 {
		warning += fmt.Sprintf("WARNUNG: %d SSH-Schlüssel von %s bestehen aus mehreren Zeilen und werden nicht verteilt - bitte neu hinterlegen.\n", skipped, u.Username)
	}
	effect := effectFor(u, profile)
	script, stdin := provisionScript(u, password, effect)
	// Eingeschränkter Modus: die gleiche Wirkung über den validierenden
	// LCM-Helper (kein Root-Shell-Skript).
	if server.RestrictedSudo {
		script, stdin = helperUserSyncCmd(u, password, effect)
	}
	out, code, runErr := conn.RunStdin(rootStdinCmd(server, script, stdin), stdin)
	if runErr != nil {
		return warning, fmt.Errorf("linux-user %s provisionieren: %w", u.Username, runErr)
	}
	if code != 0 {
		return warning, fmt.Errorf("linux-user %s provisionieren: exit %d: %s", u.Username, code, summarize(out))
	}
	if password != "" && server.RestrictedSudo && passwordRejected(out) {
		return warning, fmt.Errorf("linux-user %s: der server hat das passwort abgelehnt: %s", u.Username, summarize(out))
	}
	return warning + "provisioniert: " + u.Username + " (" + itoaKeys(len(u.SSHKeys)) +
		", " + profileLabel(profile) + ")\n", nil
}

// managedKeyBlock ist der von LCM verwaltete Block in authorized_keys. Früher
// gespeicherte Schlüssel aus mehreren Zeilen fehlen darin (skipped): Ein Teil
// läge außerhalb des Blocks, und LCM nähme ihn nie mehr zurück.
func managedKeyBlock(u *domain.LinuxUser) (block string, skipped int) {
	lines := []string{managedBegin}
	for _, k := range u.SSHKeys {
		key := strings.TrimSpace(k.PublicKey)
		if !isSingleKeyLine(key) {
			skipped++
			continue
		}
		lines = append(lines, key)
	}
	return strings.Join(append(lines, managedEnd), "\n") + "\n", skipped
}

// lockUser sperrt ein Konto und liefert, was dabei liegen blieb.
func lockUser(conn sshx.Conn, server *domain.Server, username string) (string, error) {
	script := lockUserScript(username, server.ServiceUser)
	if server.RestrictedSudo {
		script = helperCmd("user-lock", username)
	}
	out, code, runErr := conn.Run(privRun(server, script))
	if runErr != nil {
		return "", fmt.Errorf("linux-user %s sperren: %w", username, runErr)
	}
	if code != 0 {
		return "", fmt.Errorf("linux-user %s sperren: exit %d: %s", username, code, summarize(out))
	}
	return lockWarnings(out), nil
}

// provisionScript baut das idempotente Shell-Skript, das einen Linux-User
// anlegt/aktualisiert, dessen authorized_keys-Block setzt, sudo regelt und
// - falls ein Passwort übergeben wird - dieses via chpasswd setzt.
//
// Das Passwort steht NIE im Skript: sudo protokolliert die Kommandozeile, und
// die Prozessliste zeigt sie jedem auf dem Server. Es kommt als zweiter
// Rückgabewert und wird über stdin eingespeist (rootStdinCmd).
func provisionScript(u *domain.LinuxUser, password string, effect profileEffect) (script, stdin string) {
	shell := u.Shell
	if shell == "" {
		shell = "/bin/bash"
	}

	block, _ := managedKeyBlock(u)

	group := ""
	if effect.GroupSlug != "" {
		group = domain.ProfileGroupName(effect.GroupSlug)
	}
	steps := []string{
		"LCM_RC=0",
	}
	// Zuerst entziehen, was das Profil nicht (mehr) gewährt: Das hängt an
	// keinem der folgenden Schritte und an nichts, worüber der Benutzer
	// bestimmt.
	if !effect.FullRoot {
		steps = append(steps, fmt.Sprintf("rm -f /etc/sudoers.d/lcm-%s || LCM_RC=1", u.Username))
	}
	steps = append(steps,
		// Werkzeug nach Verfügbarkeit wählen und die Passwortsperre des neuen
		// Kontos aufheben - dieselben zwei Gründe, aus denen der Service-User
		// auf Alpine und openSUSE scheiterte, betreffen das gesamte
		// Benutzer-Provisioning: LCM meldete für jede Zuweisung "ok", die
		// Konten konnten sich aber nicht anmelden (BUG-028).
		createUserWithShellScript(u.Username, shell),
		fmt.Sprintf("id -u %s >/dev/null 2>&1 || exit 1", u.Username),
		fmt.Sprintf("lcm_leave_profile_groups %s %s || LCM_RC=1", u.Username, shellQuote(group)),
		unlockAccountScript(u.Username),
		accountUnexpireFragment(u.Username),
		fmt.Sprintf("usermod -s %s %s 2>/dev/null || true", shell, u.Username),
	)
	if u.FullName != "" {
		steps = append(steps, fmt.Sprintf("chfn -f %[1]s %[2]s 2>/dev/null || usermod -c %[1]s %[2]s 2>/dev/null || true", shellQuote(u.FullName), u.Username))
	}
	// Passwort setzen (falls per Aktivierungslink hinterlegt) und Account
	// entsperren, damit Passwort-Login möglich ist.
	if password != "" {
		steps = append(steps, setPasswordStep(u.Username))
	}
	// Rechte aus dem Berechtigungsprofil: entweder der per-Benutzer-Grant mit
	// vollen Root-Rechten (mitgeliefertes Voll-Profil) oder die Mitgliedschaft
	// in genau einer Profilgruppe. Beides schließt einander aus - sonst
	// summierten sich Rechte beim Profilwechsel auf.
	if effect.FullRoot {
		steps = append(steps, fmt.Sprintf(
			"{ printf '%%s ALL=(ALL) NOPASSWD:ALL\\n' %[1]s > /etc/sudoers.d/lcm-%[1]s && chmod 440 /etc/sudoers.d/lcm-%[1]s; } || LCM_RC=1",
			u.Username))
	}
	if group != "" {
		steps = append(steps, joinProfileGroupStep(u.Username, group))
	}
	if effect.NoShell {
		// Kontotyp „nur Dateizugriff": Die Shell wird weggenommen, damit auch
		// ein Zugang an sshd vorbei (su, cron) keine bekommt.
		// Und sshd muss die Beschränkung auf Dateizugriff belegen.
		steps = append(steps, nologinShellStep(u.Username),
			fmt.Sprintf("lcm_require_sftp_only %s || LCM_RC=1", u.Username))
	}
	// Die Schlüssel zuletzt: Sie liegen in einem Ordner, über den der Benutzer
	// bestimmt.
	steps = append(steps, fmt.Sprintf("lcm_authorized_keys %s %s || LCM_RC=1", u.Username, shellQuote(block)))
	if password != "" {
		steps = append(steps, passwordSetCheck)
	}
	script = accountScript(strings.Join(append(steps, "exit $LCM_RC"), "\n"))
	if password == "" {
		return script, ""
	}
	return readSecretLine + script, password + "\n"
}

// readSecretLine liest das Passwort, bevor ein anderes Kommando stdin
// verbraucht. IFS= und -r lassen Leerzeichen und Backslashes stehen.
const readSecretLine = "IFS= read -r LCM_LINE || exit 1\n"

// setPasswordStep setzt das Passwort aus readSecretLine und entsperrt das Konto.
// printf ist in der Shell eingebaut und erscheint nicht in der Prozessliste.
// Ein Fehler bricht nicht ab, damit die Rechte danach trotzdem stimmen;
// passwordSetCheck meldet ihn am Ende.
func setPasswordStep(username string) string {
	return fmt.Sprintf("if printf '%%s:%%s\\n' %[1]s \"$LCM_LINE\" | chpasswd; then LCM_PW_SET=1; "+
		"usermod -U %[1]s 2>/dev/null || true; else LCM_PW_SET=0; fi", username)
}

const passwordSetCheck = `{ [ "$LCM_PW_SET" = 1 ] || { echo 'LCM: Das Passwort ließ sich nicht setzen.' >&2; exit 1; }; }`

// passwordRejected erkennt an der Ausgabe von chpasswd, dass das Passwort nicht
// gesetzt ist: Der LCM-Helper meldet auch dann Erfolg. BusyBox bestätigt auch das
// gelungene Setzen in einer Zeile ("password for 'x' changed").
func passwordRejected(out string) bool {
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "chpasswd: ") && !strings.HasSuffix(line, "' changed") {
			return true
		}
	}
	return false
}

// rootStdinCmd führt ein Skript mit Root-Rechten aus und reicht ihm stdin
// durch. privRunStdin deckt nur den eingeschränkten Modus ab; privRun schließt
// stdin.
func rootStdinCmd(server *domain.Server, script, stdin string) string {
	switch {
	case server.RestrictedSudo || stdin == "":
		return privRunStdin(server, script, stdin)
	case server.ServiceUser == "root":
		return "sh -c " + shellQuote(script)
	}
	return "sudo sh -c " + shellQuote(script)
}

// lockUserScript sperrt einen deaktivierten Benutzer auf dem Zielsystem (siehe
// lcm_lock_account). Konto und Home bleiben - Deaktivierung ist umkehrbar;
// endgültiges Entfernen ist die getrennte Deprovisionierung. Idempotent; ein
// fehlendes Konto ist kein Fehler (der Benutzer war dort nie provisioniert).
func lockUserScript(username, serviceUser string) string {
	return accountScript(fmt.Sprintf(
		"if id -u %[1]s >/dev/null 2>&1; then lcm_lock_account %[1]s %[2]s || exit 1; "+
			"else rm -f /etc/sudoers.d/lcm-%[1]s; fi",
		username, shellQuote(serviceUser)))
}

// accountUnexpireFragment hebt das Ablaufdatum auf, das LCM beim Deaktivieren
// setzt (usermod -e 1: Tag 1, der 02.01.1970) - nur genau dieses, ein von Hand
// gesetztes Datum bleibt stehen. Ohne den Schritt bliebe ein wieder
// aktivierter Benutzer ausgesperrt, während LCM „provisioniert" meldet.
// nameExpr ist der Kontoname als Shell-Ausdruck (Voll-Modus und Helper).
func accountUnexpireFragment(nameExpr string) string {
	return fmt.Sprintf(`[ "$(awk -F: -v u=%[1]s '$1==u{print $8}' /etc/shadow 2>/dev/null)" != 1 ] || `+
		`usermod -e '' %[1]s 2>/dev/null || chage -E -1 %[1]s 2>/dev/null || true`, nameExpr)
}

// removeUserScript entfernt einen Benutzer ENDGÜLTIG vom Zielsystem (siehe
// lcm_remove_account): erst sperren, Prozesse beenden, dann löschen - und am
// Ende NACHWEISEN, dass das Konto weg ist, sonst exit != 0.
func removeUserScript(username, serviceUser string) string {
	return accountScript(fmt.Sprintf("lcm_remove_account %s %s", username, shellQuote(serviceUser)))
}

// escapeSed maskiert einen Kommentar-Marker für die sed-Adressierung.
func escapeSed(s string) string {
	s = strings.ReplaceAll(s, "/", `\/`)
	return s
}

func itoaKeys(n int) string {
	if n == 1 {
		return "1 key"
	}
	return fmt.Sprintf("%d keys", n)
}

// ---- Server ↔ Linux-User-Zuordnung ------------------------------------------

// AssignLinuxUserToServer ordnet einen Linux-Benutzer einem Server zu und
// löst sofort die Verteilung aus (best effort - die Zuordnung bleibt bei
// Verbindungsfehler bestehen und wird beim nächsten Sync erneut versucht).
//
// Mit der Zuordnung landen Schlüssel und Passwort des Benutzers auf dem Server.
// scope begrenzt deshalb, wen der Aufrufer holen darf (FindReleased).
func (s *ProvisioningService) AssignLinuxUserToServer(scope repositories.AccessScope, server *domain.Server, linuxUserID uint, actor string) error {
	// Auf Proxmox-Systemen ist die Benutzer-Provisionierung gesperrt -
	// gar nicht erst zuordnen (klare Meldung statt stiller Skip).
	if server.IsProxmox() {
		return ErrProxmoxRestricted
	}
	if err := ensureNotRouterOS(server); err != nil {
		return err
	}
	// Erst prüfen, ob es den Benutzer überhaupt gibt: ohne diese Prüfung
	// schlug der rohe Datenbankfehler bis zur API durch und der Anwender sah
	// "interner Serverfehler" - das sieht nach einem Programmfehler aus,
	// obwohl bloß eine ID falsch war (BUG-017).
	user, err := s.linux.FindReleased(scope, linuxUserID)
	if err != nil {
		return err
	}
	if err := s.linux.AssignToServer(linuxUserID, server.ID); err != nil {
		return err
	}
	s.logAudit(actor, "server.assign-user", "server", server.ID, user.Username)
	return s.syncUsersOnly(server, actor)
}

// RemoveLinuxUserFromServer entzieht die Zuordnung und entfernt das Konto
// vom Server - sofern der Benutzer nicht über eine Gruppe weiterhin dorthin
// berechtigt ist. Ist der Server gerade nicht erreichbar, bleibt der Auftrag
// im Rückstand und wird nachgeholt.
//
// Gehört der Benutzer weder zum Server noch zu dessen Rückstand, ist das
// ErrNotFound. Offene Aktivierungslinks verfallen nur mit einer direkten
// Zuordnung: Sonst entwertete ein Gruppenverwalter mit geratenen Nummern die
// Links fremder Konten.
func (s *ProvisioningService) RemoveLinuxUserFromServer(server *domain.Server, linuxUserID uint, actor string) error {
	user, err := s.linux.FindByID(linuxUserID)
	if err != nil {
		return err
	}
	direct := slices.ContainsFunc(user.Servers, func(srv domain.Server) bool { return srv.ID == server.ID })
	if !direct {
		if err := s.ensureRemovalOpen(server.ID, user); err != nil {
			return err
		}
	}
	before := s.EntitledUsernames(server.ID)
	if direct {
		if err := s.linux.RemoveFromServer(linuxUserID, server.ID); err != nil {
			return err
		}
	}
	s.logAudit(actor, "server.remove-user", "server", server.ID, user.Username)
	return s.ReconcileServerNow(server, before, actor)
}

// ensureRemovalOpen prüft ohne direkte Zuordnung, ob es trotzdem etwas
// abzugleichen gibt: eine Gruppe oder ein noch offener Entzug.
func (s *ProvisioningService) ensureRemovalOpen(serverID uint, user *domain.LinuxUser) error {
	viaGroup, err := s.linux.AssignedViaGroup(user.ID, serverID)
	if err != nil || viaGroup {
		return err
	}
	open, err := s.PendingUserSyncs(serverID)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(open, func(p domain.PendingUserSync) bool { return p.Username == user.Username }) {
		return nil
	}
	return repositories.ErrNotFound
}

// DeprovisionUser entfernt einen Linux-Benutzer AKTIV vom Zielserver:
// löscht den Account samt Home-Verzeichnis (userdel -r) und die
// zugehörige sudoers-Datei. Idempotent (fehlt der Account, kein Fehler).
// Demo-Server werden nicht kontaktiert.
func (s *ProvisioningService) DeprovisionUser(server *domain.Server, username, actor string) (string, error) {
	if server.IsDemo {
		return "demo-server: übersprungen", nil
	}
	conn, err := s.connectRec(server, SessionContext{
		ServerID: server.ID, Actor: actor, Purpose: "deprovision-user:" + username,
	})
	if err != nil {
		return "", fmt.Errorf("verbindung: %w", err)
	}
	defer conn.Close()
	return s.removeUserOnConn(conn, server, username)
}

// removeUserOnConn löscht das Konto über eine bereits offene Verbindung.
// Distributionsbewusst (userdel/deluser) und mit Nachweis, dass das Konto
// wirklich weg ist - die alte Fassung unterdrückte den userdel-Fehlschlag auf
// BusyBox doppelt und meldete „entfernt", während der Zugang bestehen blieb
// (R2-040).
func (s *ProvisioningService) removeUserOnConn(conn sshx.Conn, server *domain.Server, username string) (string, error) {
	script := removeUserScript(username, server.ServiceUser)
	if server.RestrictedSudo {
		script = helperCmd("user-remove", username)
	}
	out, code, runErr := conn.Run(privRun(server, script))
	if runErr == nil && code != 0 {
		runErr = fmt.Errorf("entfernen von %s fehlgeschlagen (exit %d): %s", username, code, summarize(out))
	}
	return out, runErr
}

// SyncUsers forciert die Linux-Benutzer-Verteilung auf einem Server.
func (s *ProvisioningService) SyncUsers(server *domain.Server, actor string) (string, error) {
	// Manueller Sync auf Proxmox: klare Fehlermeldung statt No-Op -
	// der Aufrufer soll wissen, dass hier nichts verteilt wird.
	if server.IsProxmox() {
		return "", ErrProxmoxRestricted
	}
	if err := ensureNotRouterOS(server); err != nil {
		return "", err
	}
	// Manueller Sync bei deaktiviertem Benutzer-Sync: klare Fehlermeldung
	// statt No-Op - der Aufrufer soll wissen, dass hier nichts verteilt wird.
	if server.UserSyncDisabled {
		return "", ErrUserSyncDisabled
	}
	s.logAudit(actor, "server.sync-users", "server", server.ID, "")
	conn, err := s.connectRec(server, SessionContext{
		ServerID: server.ID, Actor: actor, Purpose: "sync-users",
	})
	if err != nil {
		return "", fmt.Errorf("verbindung: %w", err)
	}
	defer conn.Close()
	// Liegt ein Rückstand, arbeitet ihn der Abgleich gleich mit ab: Er enthält
	// das Verteilen, und ohne das bliebe „Abgleich steht aus" stehen, obwohl
	// der Server eben abgeglichen wurde.
	if report, err := s.DrainOnConn(conn, server, actor); report != "" || err != nil {
		return report, err
	}
	return s.distributeUsers(conn, server)
}

// syncUsersOnly verteilt nur die Benutzer (ohne Hardware-Scan). Bei nicht
// erreichbarem Server kein harter Fehler - der reguläre Sync-Schedule
// holt es nach.
func (s *ProvisioningService) syncUsersOnly(server *domain.Server, actor string) error {
	if server.IsDemo {
		return nil
	}
	// Benutzer-Sync deaktiviert: Zuordnung nur speichern, Server nicht anfassen.
	if server.UserSyncDisabled {
		return nil
	}
	conn, err := s.connectRec(server, SessionContext{
		ServerID: server.ID, Actor: actor, Purpose: "provision-users",
	})
	if err != nil {
		// Nicht erreichbar: Auftrag in den Rückstand, damit er beim nächsten
		// Kontakt nachgeholt wird statt bis zum nächsten geplanten Sync zu warten.
		if s.pending != nil {
			if qErr := s.pending.Queue(server.ID, ""); qErr != nil {
				slog.Error("user sync: backlog entry not stored", "server", server.ID, "error", qErr)
			}
		}
		return nil
	}
	defer conn.Close()
	_, err = s.distributeUsers(conn, server)
	return err
}
