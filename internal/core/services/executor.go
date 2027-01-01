package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/dbmetrics"
	"LCM/internal/infrastructure/registry"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/safego"
	"LCM/internal/storage/repositories"
)

// commandForRule liefert das Shell-Kommando eines Rule-Typs, das auf den
// Zielservern ausgeführt wird. Serverlose Systemtypen (backup/cleanup)
// haben keins und werden separat behandelt.
func commandForRule(r *domain.Rule) string {
	switch r.Type {
	case domain.RuleTypeScript:
		return r.Command
	case domain.RuleTypeHealth:
		return healthProbeCmd
	case domain.RuleTypeSync:
		return "" // Sync läuft über den ProvisioningService, nicht als reines Kommando
	default:
		// Paket-Update-Typen (update/packages/security) laufen über den
		// dedizierten apt-Pfad (runAptRule), nicht hier.
		return ""
	}
}

// healthProbeCmd ist der Health-Ping selbst: Der Beweis liegt darin, dass die
// Verbindung zustande kommt und ein Kommando zurückkehrt - nicht in dessen
// Ausgabe. Als Konstante, weil der SSH-Recorder ihn wiedererkennen muss, um
// ihn NICHT zu protokollieren (siehe trivialCommands).
const healthProbeCmd = "echo lcm-health-ok"

// Executor führt Rules und Ad-hoc-Kommandos auf Servern aus. Jede
// Ausführung wird als Job protokolliert (mit exaktem Konsolen-Output);
// der Concurrency-Lock des JobService verhindert überlappende Jobs pro
// Server.
type Executor struct {
	// aptCaches löst die APT-Cache-Auswahl einer Regel auf (siehe
	// ruleAptCacheURL).
	aptCaches     func(cacheID uint) (string, error)
	servers       *repositories.ServerRepository
	groups        *repositories.GroupRepository
	profiles      *repositories.PrivilegeProfileRepository
	jobs          *JobService
	audit         *AuditService
	provisioning  *ProvisioningService
	backups       *BackupService
	settings      *repositories.SettingsRepository
	connect       func(*domain.Server) (sshx.Conn, error)
	recorder      *SSHRecorder
	compact       func() (string, error)
	customActions *repositories.CustomActionRepository
	scanner       VulnScanner
	registry      registry.Checker
	// cveDBFailJobAt ist die Unix-Zeit des letzten Fehler-Jobs des
	// Datenbank-Abgleichs (siehe RefreshCVEDB).
	cveDBFailJobAt atomic.Int64
	// pins sind die Paket-Pins, die eine Aufräum-Regel beachten muss. Optional.
	pins *repositories.PackagePinRepository
	// lcmListeners nennt die Ports, auf denen LCM selbst lauscht (withOwnPorts).
	lcmListeners func() ([]domain.ListeningPort, error)
	// apps ist der Anwendungskatalog - nur für den zentralen Anwendungs-Check.
	apps       *AppService
	alerts     *AlertService
	advisories *AdvisoryService
	// capabilities hält die Ergebnisse des flottenweiten CVE-Scans fest (er ist
	// ein serverloser Job und erreicht die Betriebsfähigkeit nicht über den
	// Job-Hook). Optional.
	capabilities *CapabilityService
	// ipAllowlistExpand löst benannte IP-Allowlists (IDs) in Quell-CIDRs auf -
	// für die Quell-Einschränkung in Firewall-Grundsatz-Regeln. Optional.
	ipAllowlistExpand func([]uint) ([]string, error)
	// dsmRefresh erhebt den Zustand eines Synology-DSM-Geräts über die
	// DSM-Web-API neu (ServerService.refreshDSM). Als Closure, weil der
	// Executor den ServerService nicht kennt - dasselbe Muster wie connect.
	dsmRefresh func(*domain.Server) (string, error)
	// slots ist die prozessweite Schranke für Server-Läufe (siehe
	// GlobalServerSlots). Sie gehört an den Executor und nicht an den
	// einzelnen Regel-Lauf, weil genau das der Punkt ist: Sie muss über
	// mehrere gleichzeitig gestartete Zeitpläne hinweg gelten.
	slots chan struct{}
	// permDrifts merkt sich die zuletzt gemeldete Rechte-Abweichung je Server
	// und Regel (siehe enforcePermSync).
	permDrifts driftMemory
}

// WithLcmListeners hinterlegt die eigenen Ports von LCM: Auf dem LCM-Host
// bleiben sie beim Durchsetzen einer Firewall-Regel offen.
func (e *Executor) WithLcmListeners(fn func() ([]domain.ListeningPort, error)) *Executor {
	e.lcmListeners = fn
	return e
}

// WithIPAllowlists verdrahtet die Auflösung benannter IP-Allowlists für die
// Firewall-Grundsatz-Regeln (Enforce-Pfad).
func (e *Executor) WithIPAllowlists(expand func([]uint) ([]string, error)) *Executor {
	e.ipAllowlistExpand = expand
	return e
}

// WithDSMRefresh verdrahtet die Zustandserhebung für Synology-DSM-Geräte
// (Web-API statt SSH). Optional - fehlt sie, melden DSM-Regeln das klar,
// statt still zu scheitern.
func (e *Executor) WithDSMRefresh(fn func(*domain.Server) (string, error)) *Executor {
	e.dsmRefresh = fn
	return e
}

// WithCompactor verdrahtet die Verdichtung der Datenbank, die am Ende jeder
// Log-Bereinigung läuft (siehe storage.CompactDatabase).
func (e *Executor) WithCompactor(compact func() (string, error)) *Executor {
	e.compact = compact
	return e
}

// WithRecorder verdrahtet die SSH-Protokollierung.
func (e *Executor) WithRecorder(rec *SSHRecorder) *Executor {
	e.recorder = rec
	return e
}

// WithScanner verdrahtet den CVE-Scanner (Trivy). Optional - fehlt er, wird
// der CVE-Scan sauber übersprungen (graceful degrade).
func (e *Executor) WithScanner(scanner VulnScanner) *Executor {
	e.scanner = scanner
	return e
}

// WithPackagePins verdrahtet die Paket-Pins für Aufräum-Regeln.
func (e *Executor) WithPackagePins(repo *repositories.PackagePinRepository) *Executor {
	e.pins = repo
	return e
}

// WithCustomActions verdrahtet die benutzerdefinierten Aktionen (für den
// Rule-Typ "custom").
func (e *Executor) WithCustomActions(repo *repositories.CustomActionRepository) *Executor {
	e.customActions = repo
	return e
}

// WithAlerts verdrahtet den Alert-Service für die periodische Auswertung der
// Monitoring-/Trigger-Kriterien. Optional - fehlt er, entfällt der Alarm-Check.
func (e *Executor) WithAlerts(alerts *AlertService) *Executor {
	e.alerts = alerts
	return e
}

// WithAdvisories verdrahtet die Fruehwarnung (OSV-Poller). Optional - ohne
// sie faellt der Poll-Takt ersatzlos aus, alles andere laeuft weiter.
func (e *Executor) WithAdvisories(svc *AdvisoryService) *Executor {
	e.advisories = svc
	return e
}

// WithCapabilities verdrahtet die Betriebsfähigkeit für den flottenweiten
// CVE-Scan. Optional - ohne sie bleibt dessen Ergebnis unvermerkt.
func (e *Executor) WithCapabilities(svc *CapabilityService) *Executor {
	e.capabilities = svc
	return e
}

// HasAdvisories meldet, ob die Fruehwarnung verdrahtet ist (steuert die
// Registrierung des Poll-Takts im Scheduler).
func (e *Executor) HasAdvisories() bool { return e.advisories != nil }

// HasAlerts meldet, ob der Alarm-Check verdrahtet ist (steuert die
// Registrierung des Alarm-Schedules).
func (e *Executor) HasAlerts() bool { return e.alerts != nil }

func NewExecutor(
	servers *repositories.ServerRepository,
	groups *repositories.GroupRepository,
	jobs *JobService,
	audit *AuditService,
	provisioning *ProvisioningService,
	backups *BackupService,
	settings *repositories.SettingsRepository,
	connect func(*domain.Server) (sshx.Conn, error),
) *Executor {
	return &Executor{
		servers: servers, groups: groups, jobs: jobs, audit: audit,
		provisioning: provisioning, backups: backups, settings: settings,
		connect: connect,
		slots:   make(chan struct{}, GlobalServerSlots),
	}
}

// RunSchedule führt alle aktiven Rules eines Schedules nacheinander aus -
// mit Zeitfenster (SpreadMinutes) über die Server verteilt, siehe runSpread.
func (e *Executor) RunSchedule(schedule *domain.Schedule, triggeredBy string) {
	var rules []domain.Rule
	for _, rule := range schedule.Rules {
		if rule.Enabled {
			rules = append(rules, rule)
		}
	}
	if schedule.SpreadMinutes > 0 && triggeredBy == ActorScheduler {
		e.runSpread(rules, time.Duration(schedule.SpreadMinutes)*time.Minute, triggeredBy)
		return
	}
	for i := range rules {
		e.RunRule(&rules[i], triggeredBy)
	}
}

// runSpread verteilt einen Zeitplan-Lauf über ein Zeitfenster: Jeder Server
// beginnt zu seinem eigenen Versatz (spreadOffset) und arbeitet dort ALLE
// Regeln des Zeitplans nacheinander ab. Ohne Fenster läuft dagegen Regel für
// Regel über die ganze Gruppe - verteilte man jede Regel einzeln, dauerte der
// Lauf ein Fenster je Regel, und die zweite Regel träfe wieder alle Server
// zugleich.
//
// Zentrale Regeln (Docker-, Anwendungs-Check) betreffen keinen einzelnen
// Server; sie laufen einmal, wenn alle Server durch sind.
func (e *Executor) runSpread(rules []domain.Rule, window time.Duration, triggeredBy string) {
	var perServer, central []domain.Rule
	for _, rule := range rules {
		if isCentralRule(rule.Type) {
			central = append(central, rule)
		} else {
			perServer = append(perServer, rule)
		}
	}
	if len(perServer) > 0 {
		e.runSpreadServers(perServer, window, triggeredBy)
	}
	for i := range central {
		e.RunRule(&central[i], triggeredBy)
	}
}

func (e *Executor) runSpreadServers(rules []domain.Rule, window time.Duration, triggeredBy string) {
	servers, err := e.serversForRule(&rules[0])
	if err != nil {
		slog.Error("spread run: group servers not loadable", "rule", rules[0].ID, "error", err)
		return
	}
	// Feste Reihenfolge: Jeder Server behält seinen Platz im Fenster und
	// wird damit jede Nacht etwa zur selben Zeit bearbeitet.
	sort.Slice(servers, func(i, j int) bool { return servers[i].ID < servers[j].ID })
	plans := make([]runPlan, len(rules))
	for i := range rules {
		plans[i] = e.planFor(&rules[i], triggeredBy)
	}
	slog.Debug("spread run starting", "rules", len(rules), "servers", len(servers), "window", window.String())

	sem := make(chan struct{}, ruleParallelism)
	var wg sync.WaitGroup
	for i := range servers {
		server := &servers[i]
		delay := spreadOffset(i, len(servers), window)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer safego.Recover("spread-server:"+server.Name, nil)
			time.Sleep(delay)
			current, ok := e.spreadTarget(server.ID)
			if !ok {
				return
			}
			for j := range rules {
				e.runOnServer(current, &rules[j], triggeredBy, plans[j], sem)
			}
		}()
	}
	wg.Wait()
}

// spreadTarget liest einen Server nach seinem Versatz im Fenster neu. Die
// Liste stammt vom Fensterbeginn, und bis zum letzten Server können Stunden
// vergehen: Wer inzwischen gelöscht oder in Wartung genommen wurde, bleibt
// unangetastet - wie bei serversForRule, nur zum Zeitpunkt des Laufs.
func (e *Executor) spreadTarget(id uint) (*domain.Server, bool) {
	server, err := e.servers.FindByIDUnscoped(id)
	switch {
	case errors.Is(err, repositories.ErrNotFound):
		slog.Info("spread run: server deleted while waiting - skipped", "server_id", id)
		return nil, false
	case err != nil:
		slog.Error("spread run: server not loadable - skipped", "server_id", id, "error", err)
		return nil, false
	case server.InMaintenance():
		slog.Info("spread run: server in maintenance - skipped", "server", server.Name)
		return nil, false
	}
	return server, true
}

// spreadOffset verteilt n Server gleichmäßig über das Fenster: Der erste
// beginnt sofort, der letzte eine Lücke vor dem Fensterende.
func spreadOffset(i, n int, window time.Duration) time.Duration {
	return window * time.Duration(i) / time.Duration(n)
}

// isCentralRule meldet die Regeln, die einmal je Lauf auf dem LCM-Host
// laufen statt auf jedem Server (siehe RunRule).
func isCentralRule(ruleType string) bool {
	return ruleType == domain.RuleTypeDockerCheck || ruleType == domain.RuleTypeAppCheck
}

// ruleParallelism begrenzt, wie viele Server einer Rule GLEICHZEITIG
// abgearbeitet werden. Parallelität verkürzt Gruppen-Läufe erheblich
// (20 Server × 3 Min laufen sonst 1 h seriell); die Grenze schützt den
// LCM-Host und das Netz vor einem Verbindungs-Burst. Der Job-Lock pro
// Server bleibt davon unberührt.
const ruleParallelism = 4

// GlobalServerSlots begrenzt dasselbe noch einmal über ALLE Regel-Läufe
// hinweg. ruleParallelism allein reicht nicht: Fallen mehrere Zeitpläne auf
// dieselbe Minute - beim mitgelieferten Stand tun das der Viertelstunden-
// Health-Check und der nächtliche System-Sync -, dann gilt die Grenze je Lauf
// und die Last addiert sich.
//
// Die Schranke staut die Läufe stattdessen auf: Ein nächtlicher Durchgang
// dauert etwas länger, dafür bleiben LCM-Host und Netz ansprechbar.
const GlobalServerSlots = 8

// RunRule führt eine Rule aus. Serverbezogene Rules laufen auf ALLEN
// Servern der Gruppe (jeder Server als eigener Job mit Concurrency-Lock,
// begrenzt parallel); serverlose System-Rules (Backup, Cleanup) laufen
// einmalig. Kehrt erst zurück, wenn alle Server abgearbeitet sind - die
// Rules eines Schedules bleiben damit untereinander strikt sequenziell.
func (e *Executor) RunRule(rule *domain.Rule, triggeredBy string) {
	if triggeredBy == ActorScheduler && isCentralRule(rule.Type) && !e.centralRuleDue(rule) {
		return
	}
	// Der Docker-Check ist ein zentraler Lauf auf dem LCM-Host (Registry-
	// Update-Check + Trivy-Image-Scan über ALLE erfassten Images) - er
	// läuft einmal pro Schedule-Lauf, nicht pro Server.
	if rule.Type == domain.RuleTypeDockerCheck {
		e.RunDockerCheck(triggeredBy)
		return
	}
	// Ebenso der Anwendungs-Check: Er fragt die Quellen der Katalogeinträge ab
	// und rührt die Server nicht an.
	if rule.Type == domain.RuleTypeAppCheck {
		e.RunAppCheck(triggeredBy)
		return
	}
	servers, err := e.serversForRule(rule)
	if err != nil {
		slog.Error("rule execution: group servers not loadable", "rule", rule.ID, "error", err)
		return
	}
	plan := e.planFor(rule, triggeredBy)

	slog.Debug("rule starting", "rule", rule.Name, "type", rule.Type,
		"servers", len(servers), "priority", plan.priority,
		"interval", plan.interval.String(), "queueable", plan.queueable)

	sem := make(chan struct{}, ruleParallelism)
	var wg sync.WaitGroup
	for i := range servers {
		server := &servers[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Panic-Schutz INNEN (nicht über safego.Go): wg.Done muss in
			// jedem Fall laufen, sonst blockierte wg.Wait() den Gruppen-Lauf
			// für immer.
			defer safego.Recover("rule-server:"+server.Name, nil)
			e.runOnServer(server, rule, triggeredBy, plan, sem)
		}()
	}
	wg.Wait()
}

// takeSlot/freeSlot belegen einen Platz der prozessweiten Schranke. Ein
// Executor ohne slots (Tests, die ihn direkt bauen) läuft ungebremst weiter -
// die Schranke ist eine Betriebsgrenze, keine fachliche Bedingung.
func (e *Executor) takeSlot() {
	if e.slots != nil {
		e.slots <- struct{}{}
	}
}

func (e *Executor) freeSlot() {
	if e.slots != nil {
		<-e.slots
	}
}

// serversForRule liefert die Zielserver einer Rule: Rules der System-Gruppe
// gelten für ALLE Server (Basis-Schedules wie Health-Check und Sync), alle
// anderen für die Mitglieds-Server ihrer Gruppe.
func (e *Executor) serversForRule(rule *domain.Rule) ([]domain.Server, error) {
	group, err := e.groups.GroupByID(rule.GroupID)
	if err != nil {
		return nil, err
	}
	var servers []domain.Server
	if group.IsSystem {
		servers, err = e.servers.FindAllUnscoped()
	} else {
		servers, err = e.groups.ServersOfGroup(rule.GroupID)
	}
	if err != nil {
		return nil, err
	}
	// Server in Wartung bleiben unangetastet - hier greift die Ausnahme für
	// ALLE Zeitplan-Läufe auf einmal (Health-Check, Sync, Updates, Firewall).
	return domain.ActiveServers(servers), nil
}

// ActorScheduler ist der Auslöser der zeitgesteuerten Läufe. Er steht hier als
// Konstante, weil an ihm eine Entscheidung hängt: Nur der Zeitplan darf einen
// Health-Ping auslassen - wer ihn von Hand anstößt, will einen frischen
// Kontakt und bekommt ihn.
const ActorScheduler = "scheduler"

// scheduleInterval liefert den Takt des Zeitplans, an dem eine Regel hängt -
// den Abstand zwischen ihren nächsten beiden Läufen. 0 = kein Zeitplan oder
// unlesbarer Ausdruck.
//
// Der Wert trägt zwei Entscheidungen: Wie lange ein Wartender in der
// Schlange bleiben darf (StartOrQueue), und ob ein Health-Ping entfallen kann
// (healthSkipWindow). Beide fragen dasselbe - „wann kommt der nächste
// Durchgang?" - und müssen dieselbe Antwort bekommen.
func (e *Executor) scheduleInterval(rule *domain.Rule) time.Duration {
	if rule.ScheduleID == nil {
		return 0
	}
	sched, err := e.groups.FindSchedule(repositories.ScopeAll(), *rule.ScheduleID)
	if err != nil {
		return 0
	}
	return cronInterval(sched.CronExpr)
}

// cronInterval liefert den kürzesten Abstand zwischen den nächsten Läufen
// eines Cron-Ausdrucks. 0 = unlesbarer Ausdruck oder kein weiterer Lauf.
//
// Der kürzeste, nicht der nächste: Bei „0 3 * * 1-5" liegen zwischen Freitag
// und Montag drei Tage, sonst einer. Wer nur den nächsten Abstand misst,
// bekommt je nach Wochentag eine andere Antwort - und ließe freitags ein
// Zeitfenster zu, das ab Montag in den Folgelauf reicht.
func cronInterval(expr string) time.Duration {
	spec, err := parseStoredSchedule(expr)
	if err != nil {
		return 0
	}
	const samples = 8
	var shortest time.Duration
	prev := spec.Next(time.Now())
	if prev.IsZero() {
		return 0
	}
	for range samples {
		next := spec.Next(prev)
		if next.IsZero() {
			break
		}
		if gap := next.Sub(prev); shortest == 0 || gap < shortest {
			shortest = gap
		}
		prev = next
	}
	return shortest
}

// healthSkipWindow liefert die Frist, innerhalb derer ein Health-Ping
// entfallen darf: den eigenen Takt des Zeitplans.
//
// Der Takt ist das richtige Maß und keine gegriffene Zahl. Läuft der Ping alle
// 15 Minuten, ist der letzte planmäßige Kontakt beim nächsten Mal genau 15
// Minuten alt - er löst also nie eine Auslassung aus. Was den Ping erspart,
// ist ausschließlich ein ANDERER Kontakt dazwischen: ein Sync, ein Update, ein
// Neustart. Und stellt der Betreiber den Takt auf fünf Minuten, schrumpft die
// Frist mit - eine feste Zahl hätte bei einem kürzeren Takt alle Pings
// verschluckt.
//
// 0 heißt: nicht auslassen (kein Zeitplan, unlesbarer Ausdruck, manueller
// Lauf).
func (e *Executor) healthSkipWindow(rule *domain.Rule, interval time.Duration, triggeredBy string) time.Duration {
	if rule.Type != domain.RuleTypeHealth || triggeredBy != ActorScheduler {
		return 0
	}
	return interval
}

// skipHealthPing meldet, ob der Kontakt zu diesem Server frisch genug ist,
// dass ein Ping nichts Neues erführe - und nennt den Grund fürs Protokoll.
//
// Der Gedanke dahinter: Ein erfolgreicher Job IST das Lebenszeichen. Wer
// gerade ein Paket-Update auf einer Maschine durchgeführt hat, muss sie danach
// nicht anpingen, um zu erfahren, ob sie erreichbar ist. Nachts, wenn Sync und
// Updates laufen, verschwindet der Health-Check damit fast vollständig - genau
// in dem Fenster, in dem der Dienst die Last am wenigsten brauchen kann.
func skipHealthPing(server *domain.Server, window time.Duration, now time.Time) (string, bool) {
	if window <= 0 || server.LastSeenAt == nil || !server.Reachable {
		return "", false
	}
	age := now.Sub(*server.LastSeenAt)
	if age < 0 || age >= window {
		return "", false
	}
	return "letzter erfolgreicher Kontakt vor " + age.Round(time.Second).String() +
		" (Takt " + window.String() + ")", true
}

// healthPingHasWork meldet Arbeit, die allein der Health-Ping erledigt:
// Grundsatz-Regeln, liegen gebliebene Benutzer-Abgleiche und die fällige
// Speichermessung. Dann läuft er trotz frischem Kontakt, sonst verhinderten
// häufige andere Kontakte sie auf Dauer.
func (e *Executor) healthPingHasWork(server *domain.Server) bool {
	rules, err := e.groups.FindEnforceRulesForServer(server.ID)
	return err != nil || len(rules) > 0 || e.provisioning.HasOpenTasks(server) || e.storageSampleDue(server.ID)
}

// runPlan bündelt, was für ALLE Server eines Regel-Laufs gleich gilt.
type runPlan struct {
	// interval ist der Takt des Zeitplans - die Frist, die ein Wartender in
	// der Warteschlange bekommt.
	interval time.Duration
	// priority ist der Vorrang der Gruppe, aus der die Regel stammt.
	priority int
	// queueable: Darf dieser Lauf warten? Nur Zeitplan-Läufe dürfen das -
	// hinter einer Aktion von Hand steht jemand, der eine Antwort erwartet.
	queueable bool
	// healthSkip ist die Frist, innerhalb derer ein Health-Ping entfällt.
	healthSkip time.Duration
}

// planFor ermittelt den Plan eines Regel-Laufs - einmal je Lauf, nicht je
// Server: Takt und Vorrang hängen am Zeitplan und an der Gruppe, nicht am
// einzelnen Server.
func (e *Executor) planFor(rule *domain.Rule, triggeredBy string) runPlan {
	plan := runPlan{
		interval:  e.scheduleInterval(rule),
		priority:  e.rulePriority(rule),
		queueable: triggeredBy == ActorScheduler,
	}
	plan.healthSkip = e.healthSkipWindow(rule, plan.interval, triggeredBy)
	return plan
}

// rulePriority liefert den Vorrang der Gruppe, aus der eine Regel stammt.
// Unbekannt ⇒ der schwächste Vorrang: Wer sich nicht einordnen lässt, drängt
// sich nicht vor.
func (e *Executor) rulePriority(rule *domain.Rule) int {
	group, err := e.groups.GroupByID(rule.GroupID)
	if err != nil || group == nil {
		return domain.SystemGroupPriority
	}
	return group.Priority
}

// runOnServer führt eine Rule auf einem einzelnen Server aus.
func (e *Executor) runOnServer(server *domain.Server, rule *domain.Rule, triggeredBy string, plan runPlan, sem chan struct{}) {
	// Vor dem Job-Start prüfen: Ein übersprungener Ping kostet dann weder
	// Verbindung noch Slot noch eine einzige Zeile in der Datenbank.
	//
	// Bewusst OHNE Job-Eintrag: Bei dreihundert Servern wären das
	// achtundzwanzigtausend Zeilen am Tag, die dokumentieren, dass nichts
	// passiert ist. Die sichtbare Wahrheit steht ohnehin am Server - sein
	// letzter Kontakt ist frisch, und genau deshalb entfiel der Ping. Bleibt
	// der Kontakt aus, wächst sein Alter über den Takt und der Ping läuft
	// wieder; die Auslassung kann sich also nicht verselbständigen.
	if reason, skip := skipHealthPing(server, plan.healthSkip, time.Now()); skip && !e.healthPingHasWork(server) {
		slog.Debug("health ping skipped", "server", server.Name, "reason", reason)
		return
	}

	// Warten OHNE Ausführungs-Slots: Ein Wartender darf nicht die Arbeit an
	// ganz anderen Servern blockieren. Erst wenn er an der Reihe ist, belegt
	// er einen Platz.
	job, err := e.startOnServer(server, rule, triggeredBy, plan)
	if err != nil {
		switch {
		case errors.Is(err, ErrJobSuperseded):
			slog.Info("scheduled run skipped", "server", server.Name, "rule", rule.Name)
		case errors.Is(err, ErrServerBusy):
			slog.Info("job blocked (server busy)", "server", server.Name, "rule", rule.Name)
		case errors.Is(err, ErrMaintenance):
			slog.Info("job held back (lcm is updating)", "server", server.Name, "rule", rule.Name)
		default:
			slog.Error("job start failed", "server", server.Name, "error", err)
		}
		return
	}

	e.runStarted(job, server, rule, triggeredBy, sem)
}

// errRuleWithoutAction erklärt den Lauf einer Alt-Regel, die nichts ausführen
// kann: Als Erfolg sähe er nach einer Sicherung aus, die es nicht gibt.
var errRuleWithoutAction = errors.New("dieser regeltyp führt auf servern nichts aus - die sicherung richtest du unter Einstellungen → Backups ein, " +
	"die aufbewahrung unter Einstellungen → Allgemein; diese regel kannst du abschalten oder löschen")

// ruleWithoutAction nennt die Typen, die nur als System-Lauf etwas tun. Als
// Gruppen-Regel gibt es sie noch aus früheren Versionen.
func ruleWithoutAction(ruleType string) bool {
	return ruleType == domain.RuleTypeBackup || ruleType == domain.RuleTypeCleanup
}

// runStarted führt einen bereits angelegten Job aus. Von runOnServer getrennt,
// damit auch ein einzelner Wiederholungslauf (RunRuleOnServer) denselben Weg
// nimmt, ohne ihn zu kopieren. sem darf nil sein: Ein Einzellauf von Hand
// teilt sich keinen Gruppen-Lauf, nur die prozessweite Schranke.
func (e *Executor) runStarted(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string, sem chan struct{}) {
	if sem != nil {
		sem <- struct{}{}
		defer func() { <-sem }()
	}
	e.takeSlot()
	defer e.freeSlot()
	if triggeredBy == ActorScheduler {
		var due bool
		if server, rule, due = e.stillDue(job, server, rule); !due {
			return
		}
	}
	slog.Debug("job running", "job", job.ID, "server", server.Name, "rule", rule.Name)

	if ruleWithoutAction(rule.Type) {
		e.jobs.Complete(job, "", nil, errRuleWithoutAction)
		return
	}

	// Demo-Server werden nie kontaktiert - die Simulation liefert plausiblen
	// Output und zieht den Datenbestand nach (siehe demo_sim.go).
	if server.IsDemo {
		e.jobs.CompleteSkipped(job, demoRuleOutput(e.servers, server, rule))
		return
	}

	// Eingeschränkter Service-User: Aktionstypen außerhalb der Whitelist
	// (script/custom, docker-container-update - siehe restrictedAllowsRule)
	// sauber überspringen, statt mit einem kryptischen sudo-Fehler zu enden -
	// so bleibt ein gemischter Schedule grün.
	if server.RestrictedSudo && !restrictedAllowsRule(rule.Type) {
		e.jobs.CompleteSkipped(job, restrictedSkipNote(rule.Type))
		return
	}

	// Firewall und APT-Cache regelt je Server nur die führende Gruppe; die
	// Regel einer anderen Gruppe wird benannt übersprungen (enforce_priority.go).
	if note, yields := e.yieldToStrongerGroup(server, rule); yields {
		e.jobs.CompleteSkipped(job, note)
		return
	}

	// Synology DSM: kein SSH, keine Shell - Regeln laufen hier über die
	// DSM-Web-API oder gar nicht. Health-Check und System-Sync erheben den
	// Gerätezustand neu (das ist auf einem API-Gerät genau die Entsprechung
	// eines Health-Pings), alles Shell-Gestützte wird benannt übersprungen,
	// damit ein gemischter Schedule grün bleibt statt an einem Gerätetyp zu
	// scheitern.
	if server.IsSynologyDSM() {
		e.runDSMRule(job, server, rule)
		return
	}

	// Sync-Rules laufen über den ProvisioningService (User-Zertifikate +
	// Hardware-Refresh), nicht als reines Kommando.
	if rule.Type == domain.RuleTypeSync {
		out, runErr := e.provisioning.SyncServer(server, SessionContext{
			ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
			Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
		})
		e.finishWithHealth(job, server, out, runErr)
		return
	}

	// Firewall-Rules aktivieren ufw auf allen Servern der Gruppe mit den in
	// Command hinterlegten zusätzlichen TCP-Ports.
	if rule.Type == domain.RuleTypeFirewall {
		e.runFirewallRule(job, server, rule, triggeredBy)
		return
	}

	// Paket-Update-Rules (update/packages/security) laufen als root über die
	// erkannte Paketverwaltung (apt/dnf/zypper) und frischen danach den
	// Paketbestand auf.
	if script, ok := ruleScript(e.settings, e.servers, server, rule, effectivePinsOf(e.pins, server)); ok {
		e.runAptRule(job, server, rule, script, triggeredBy)
		return
	}

	// Custom-Aktionen führen die hinterlegte Command-Liste sequenziell aus.
	if rule.Type == domain.RuleTypeCustom {
		e.runCustomRule(job, server, rule, triggeredBy)
		return
	}

	// Docker-Prune räumt ungenutzte Images auf und liest das Inventar neu ein.
	if rule.Type == domain.RuleTypeDockerPrune {
		e.runDockerPruneRule(job, server, rule, triggeredBy)
		return
	}

	// Docker-Update-Unused zieht neue Versionen ungenutzter Images.
	if rule.Type == domain.RuleTypeDockerUpdateUnused {
		e.runDockerUpdateUnusedRule(job, server, rule, triggeredBy)
		return
	}
	if rule.Type == domain.RuleTypeDockerComposeUpdate {
		e.runDockerComposeUpdateRule(job, server, rule, triggeredBy)
		return
	}
	if rule.Type == domain.RuleTypeDockerContainerUpdate {
		e.runDockerContainerUpdateRule(job, server, rule, triggeredBy)
		return
	}

	// APT-Proxy bindet den Server an den zentralen APT-Cache an.
	if rule.Type == domain.RuleTypeAptProxy {
		e.runAptProxyRule(job, server, rule, triggeredBy)
		return
	}

	// Neustart des Servers - planmäßig oder nur bei Bedarf.
	if rule.Type == domain.RuleTypeReboot || rule.Type == domain.RuleTypeRebootIfNeeded {
		e.runRebootRule(job, server, rule, triggeredBy)
		return
	}

	// DNS-Verfügbarkeitstest (rein lesend).
	if rule.Type == domain.RuleTypeDNSTest {
		e.runDNSTestRule(job, server, rule, triggeredBy)
		return
	}

	// Deep Scan (Kernel-Reboot-Lücke, Kernel-CVEs, Härtungs-Audit; rein lesend).
	if rule.Type == domain.RuleTypeDeepScan {
		e.runDeepScanRule(job, server, rule, triggeredBy)
		return
	}

	// Rechte-Soll / ACL am Zeitplan: derselbe Abgleich wie als
	// Grundsatz-Regel, nur zur Uhrzeit des Zeitplans und als eigener Job.
	if rule.Type == domain.RuleTypePermSync || rule.Type == domain.RuleTypeACLSetup {
		e.runStateRule(job, server, rule, triggeredBy)
		return
	}

	cmd := commandForRule(rule)
	if cmd == "" {
		e.jobs.CompleteSkipped(job, "kein kommando für rule-typ "+rule.Type)
		return
	}

	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	// Health-Ping-Sessions bekommen einen stabilen Zweck ("health-check"),
	// damit sie im Protokoll-Tab zuverlässig ausgeblendet werden können -
	// unabhängig vom (frei umbenennbaren) Rule-Namen.
	purpose := "rule:" + rule.Name
	if rule.Type == domain.RuleTypeHealth {
		purpose = domain.HealthCheckPurpose
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: purpose, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	// Ein Skript läuft als root, wie die Oberfläche es zusagt - bis dahin
	// lief es als Service-User und scheiterte an allem, was Rechte braucht.
	// Der Health-Ping bleibt unprivilegiert: Er beweist nur die Verbindung.
	if rule.Type == domain.RuleTypeScript {
		cmd = privRun(server, cmd)
	}
	output, code, runErr := conn.Run(cmd)
	if runErr == nil && code != 0 {
		runErr = fmt.Errorf("kommando endete mit exit-code %d", code)
	}

	// Beim Health-Ping werden zusätzlich alle Grundsatz-Regeln (Enforce)
	// des Servers geprüft und bei Abweichung durchgesetzt - auf derselben
	// Verbindung, protokolliert im selben Job.
	if rule.Type == domain.RuleTypeHealth && runErr == nil {
		// Der Server hat geantwortet. Was danach scheitert, lässt nur den Job
		// scheitern, sonst bliebe er trotz Kontakt als offline stehen.
		_ = e.servers.UpdateFields(server.ID, reachableFields(time.Now()))
		report, enfErr := e.enforceOnConn(conn, server)
		if report != "" {
			output = strings.TrimSpace(output) + "\n\n" + report
		}
		// Festplattenbelegung stündlich (gedrosselt) messen und im
		// Speicher-Verlauf fortschreiben - auf derselben Verbindung.
		e.sampleStorage(conn, server)
		// Liegengebliebene Benutzer-Abgleiche nachholen: Der Server ist
		// gerade erreichbar, die Verbindung steht ohnehin. Ohne das bliebe
		// ein entzogener Zugang bis zum nächsten geplanten Sync nutzbar.
		if report, syncErr := e.provisioning.DrainOnConn(conn, server, triggeredBy); report != "" || syncErr != nil {
			if report != "" {
				output = strings.TrimSpace(output) + "\n\n" + strings.TrimSpace(report)
			}
			if enfErr == nil {
				enfErr = syncErr
			}
		}
		runErr = enfErr
	}

	e.finishWithHealth(job, server, output, runErr)
}

// queueWaitShare begrenzt, welchen Teil seines eigenen Takts ein Lauf mit
// Warten verbringen darf.
//
// Warum nicht den ganzen Takt: Die Regeln eines Zeitplans laufen bewusst
// nacheinander (siehe RunRule) - erst Update, dann Neustart, die Reihenfolge
// trägt Bedeutung. Ein Lauf, der seinen vollen Takt lang wartet, nähme damit
// den übrigen Regeln desselben Zeitplans ihre gesamte Zeit; beim täglichen
// System-Sync wären das vierundzwanzig Stunden. Die Hälfte ist der Ausgleich:
// lange genug, um ein mehrstündiges Update auf schwacher Hardware
// abzuwarten, und kurz genug, dass der Rest des Zeitplans noch eine halbe
// Runde für sich hat.
const queueWaitShare = 2

// startOnServer legt den Job an - wartend, wenn er warten darf.
//
// Ein Zeitplan-Lauf reiht sich ein, statt verworfen zu werden. Seine Frist
// bemisst sich am eigenen Takt: Wer länger wartet, wird vom nächsten
// Durchgang überholt und wäre beim Laufen schon überholt. Alles andere - eine
// Aktion von Hand, ein manuell ausgelöster Zeitplan - bekommt weiterhin sofort
// eine Antwort, weil dort jemand davorsteht.
func (e *Executor) startOnServer(server *domain.Server, rule *domain.Rule, triggeredBy string, plan runPlan) (*domain.Job, error) {
	ruleID := ruleIDOf(rule)
	name := rule.Name + " @ " + server.Name
	if !plan.queueable || plan.interval <= 0 {
		return e.jobs.Start(&server.ID, ruleID, rule.Type, name, triggeredBy)
	}
	return e.jobs.StartOrQueue(QueuedStart{
		ServerID: server.ID, RuleID: ruleID, Type: rule.Type, Name: name,
		TriggeredBy: triggeredBy, Priority: plan.priority,
		MaxWait: plan.interval / queueWaitShare,
	})
}

// storageSampleInterval ist der Mindestabstand zwischen zwei Speicher-Messungen
// je Server. Der Health-Check läuft häufiger (alle 15 Min); ein Snapshot wird
// aber nur ~stündlich genommen und zum Tagesdurchschnitt verdichtet.
const storageSampleInterval = time.Hour

// sampleStorage misst die Festplattenbelegung des Servers über die bereits
// offene Health-Check-Verbindung - höchstens einmal pro Stunde (Drosselung
// über den Zeitpunkt der letzten Messung). Die Messung aktualisiert den
// Live-Wert am Server und fließt in den Tagesdurchschnitt des Speicher-Verlaufs
// ein. Fehler sind unkritisch (best effort) und brechen den Health-Check nicht.
func (e *Executor) sampleStorage(conn sshx.Conn, server *domain.Server) {
	if !e.storageSampleDue(server.ID) {
		return // innerhalb der letzten Stunde bereits gemessen
	}
	out, code, runErr := conn.Run(diskUsageCmd)
	if runErr != nil || code != 0 {
		return
	}
	total, used := parseTwoInts(out)
	if total <= 0 {
		return
	}
	now := time.Now()
	_ = e.servers.UpdateFields(server.ID, map[string]any{"disk_total_mb": total, "disk_used_mb": used})
	_ = e.servers.RecordStorageSample(server.ID, now.Format("2006-01-02"), total, used, now)
}

func (e *Executor) storageSampleDue(serverID uint) bool {
	last, err := e.servers.LatestStorageSampleAt(serverID)
	return err != nil || last.IsZero() || time.Since(last) >= storageSampleInterval
}

// recordEnforcement hält einen tatsächlichen Eingriff einer Grundsatz-Regel
// fest: als INFO im Log und als Audit-Eintrag.
//
// Bis dahin war eine bestandsweite Firewall-Änderung nur an einer
// DEBUG-Zeile und im Output des Health-Check-Jobs erkennbar - für eine
// Aktion, die auf allen Servern einer Gruppe Dienstports schließen kann, ist
// das zu wenig (R2-082 Punkt 4).
func (e *Executor) recordEnforcement(server *domain.Server, rule *domain.Rule, detail string) {
	slog.Info("enforce rule applied", "rule", rule.Name, "server", server.Name, "detail", detail)
	if e.audit != nil {
		e.audit.Log("scheduler", "rule.enforce", "server", server.ID,
			fmt.Sprintf("%s: %s (Grundsatz-Regel „%s\")", server.Name, detail, rule.Name))
	}
}

// enforceOnConn prüft die Grundsatz-Regeln (Enforce) eines Servers auf einer
// bereits offenen Verbindung. Geprüft wird zuerst der Ist-Zustand; NUR bei
// Abweichung wird die Regel durchgesetzt. Liefert einen Report für den
// Job-Output und einen Fehler, wenn eine Durchsetzung fehlschlug.
// WithProfiles verdrahtet die Berechtigungsprofile - gebraucht von der
// Grundsatz-Regel „Rechte-Soll", die die gesetzten Verzeichnisrechte prüft.
func (e *Executor) WithProfiles(repo *repositories.PrivilegeProfileRepository) *Executor {
	e.profiles = repo
	return e
}

func (e *Executor) enforceOnConn(conn sshx.Conn, server *domain.Server) (string, error) {
	rules, err := e.groups.FindEnforceRulesForServer(server.ID)
	if err != nil {
		return "", err
	}
	if len(rules) == 0 {
		return "", nil
	}
	// Regeln desselben Typs aus mehreren Gruppen schließen einander aus -
	// es greift die Gruppe mit dem stärksten Vorrang, die übrigen werden
	// benannt statt ausgeführt.
	active, superseded := resolveEnforceRules(rules)
	active, superseded = e.yieldEnforceToScheduled(server, active, superseded)
	lines := make([]string, 0, len(rules)+1)
	lines = append(lines, "Grundsatz-Regeln:")
	var firstErr error
	for i := range active {
		line, err := e.enforceRule(conn, server, &active[i])
		lines = append(lines, line)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, s := range superseded {
		lines = append(lines, supersededNote(s))
	}
	return strings.Join(lines, "\n"), firstErr
}

// enforceRule setzt eine einzelne Grundsatz-Regel um (prüfen → nur bei
// Abweichung anwenden).
func (e *Executor) enforceRule(conn sshx.Conn, server *domain.Server, rule *domain.Rule) (string, error) {
	// Eingeschränkter Modus: script-Grundsatzregeln brauchen eine Root-Shell -
	// sauber überspringen statt fehlzuschlagen.
	if server.RestrictedSudo && rule.Type == domain.RuleTypeScript {
		return fmt.Sprintf("  [%s] im eingeschränkten modus übersprungen", rule.Name), nil
	}
	switch rule.Type {
	case domain.RuleTypeFirewall:
		// Proxmox-Systeme: die Firewall-Grundsatz-Regel greift dort nicht
		// (Proxmox-eigene Firewall) - dokumentierter Skip statt Durchsetzung.
		if server.IsProxmox() {
			return fmt.Sprintf("  [%s] proxmox-system - firewall-regel übersprungen", rule.Name), nil
		}
		if server.IsRouterOS() {
			return fmt.Sprintf("  [%s] routeros - firewall-regel übersprungen (keine LCM-Firewall-Verwaltung)", rule.Name), nil
		}
		rules, err := parseFirewallRuleSpec(rule.Command)
		if err != nil {
			// Konfigurationsfehler der Regel: melden, aber den Health-Lauf
			// nicht als Serverfehler werten.
			return fmt.Sprintf("  [%s] ungültige firewall-regel: %v", rule.Name, err), nil
		}
		// Netz für den Altbestand: Regeln, die vor der Eingabeprüfung ohne
		// Soll-Zustand angelegt wurden, dürfen nicht weiter still „alles außer
		// SSH" durchsetzen (R2-082). Nur ein ausdrückliches [] bedeutet das.
		if len(rules) == 0 && strings.TrimSpace(rule.Command) != "[]" {
			slog.Warn("firewall enforce rule without target state - not enforced",
				"rule", rule.Name, "server", server.Name)
			return fmt.Sprintf("  [%s] NICHT durchgesetzt - die Regel trägt keinen erkennbaren Soll-Zustand. "+
				"Freizugebende Ports in der Regel hinterlegen; für „nur SSH offen\" ausdrücklich [] eintragen.", rule.Name), nil
		}
		backend := firewallBackendFor(server)
		be := firewallBackendOf(server, backend)
		// Benannte Allowlists auflösen (angewendet werden die Quellen, der
		// Hash erfasst sie → Änderungen an Listen lösen ein Neu-Anwenden aus).
		ssh, applied, fwWarnings, err := expandServerRules(server, rules, e.ipAllowlistExpand, e.lcmListeners)
		if err != nil {
			return fmt.Sprintf("  [%s] allowlists auflösen fehlgeschlagen: %v", rule.Name, err), err
		}
		// Portliste und Meldung geben den TATSÄCHLICH angewandten Stand
		// wieder - übersprungene Regeln zählen nicht als offen (R2-071).
		portsCSV := firewallRulesPortsCSV(applied)
		want := strings.TrimSuffix(fmt.Sprintf("%d,%s", server.SSHPort, portsCSV), ",")
		warnSuffix := ""
		if len(fwWarnings) > 0 {
			warnSuffix = "\n  " + strings.Join(fwWarnings, "\n  ")
		}
		status, code, err := conn.Run(privRun(server, be.statusCmd))
		if err == nil && code == 0 && be.inSync(status, ssh, applied) {
			_ = e.servers.UpdateFields(server.ID, map[string]any{
				"firewall_active": true, "firewall_tool": backend,
				"firewall_rules": firewallRulesJSON(rules), "firewall_allowed_ports": portsCSV, "firewall_found": firewallRulesJSON(applied),
				"firewall_foreign": firewallForeignValue(status),
			})
			return fmt.Sprintf("  [%s] firewall ok - regel umgesetzt (ports: %s)%s%s", rule.Name, want, firewalldOpenNote(status), warnSuffix), nil
		}
		output, usedBackend, appliedStatus, err := applyFirewallRules(conn, server, ssh, applied, true)
		if err != nil {
			return fmt.Sprintf("  [%s] ABWEICHUNG - durchsetzung fehlgeschlagen: %v", rule.Name, err), err
		}
		_ = e.servers.UpdateFields(server.ID, map[string]any{
			"firewall_active": true, // durch applyFirewallRules verifiziert
			"firewall_tool":   usedBackend,
			"firewall_rules":  firewallRulesJSON(rules), "firewall_allowed_ports": portsCSV, "firewall_found": firewallRulesJSON(applied),
			"firewall_foreign": firewallForeignValue(appliedStatus),
		})
		// Eine Grundsatz-Regel, die WIRKLICH eingreift, ändert den Zustand
		// eines Produktivsystems - das gehört ins Log und ins Audit, nicht nur
		// in den Output eines fremden Jobs (R2-082 Punkt 4).
		removed := firewalldRemovedNote(output)
		e.recordEnforcement(server, rule, fmt.Sprintf("Firewall (%s) neu angewendet - Ports: %s%s", usedBackend, want, removed))
		return fmt.Sprintf("  [%s] abweichung erkannt - firewall (%s) neu angewendet (ports: %s)%s%s%s", rule.Name, usedBackend, want, removed, firewalldOpenNote(appliedStatus), warnSuffix), nil

	case domain.RuleTypeScript:
		// Ein Shell-Kommando hat keinen Soll-Zustand - es lief hier
		// BEDINGUNGSLOS bei jedem Health-Check: auf der System-Gruppe 1344
		// Ausführungen am Tag, keine davon in Job-Historie, Audit oder Log
		// oberhalb von DEBUG (R2-087). Neue script-Grundsatzregeln lehnt
		// DefineRule inzwischen ab; der Altbestand wird hier NICHT mehr
		// ausgeführt, sondern sichtbar gemeldet - ein unbemerkt weiterlaufendes
		// Root-Kommando ist das größere Risiko als eine ausgesetzte Regel.
		slog.Warn("script enforce rule skipped - convert to a schedule",
			"rule", rule.Name, "server", server.Name)
		return fmt.Sprintf("  [%s] NICHT ausgeführt - script-Grundsatzregeln werden nicht mehr unterstützt "+
			"(ein Kommando hat keinen Soll-Zustand und lief hier unprotokolliert alle 15 Minuten). "+
			"Die Regel in einen Zeitplan verschieben; dort erscheint jede Ausführung als eigener Job.", rule.Name), nil

	case domain.RuleTypePermSync:
		return e.enforcePermSync(conn, server, rule)

	case domain.RuleTypeACLSetup:
		return e.enforceACLSetup(conn, server, rule)

	case domain.RuleTypeAptProxy:
		cacheURL, err := e.ruleAptCacheURL(rule)
		if err != nil {
			// Als Fehler: Sonst meldet der Health-Check Erfolg, während die
			// Regel nichts mehr durchsetzt.
			return fmt.Sprintf("  [%s] NICHT umgesetzt: %v", rule.Name, err),
				fmt.Errorf("grundsatz-regel %q: %w", rule.Name, err)
		}
		// Drift-Check: Drop-in vorhanden UND zeigt auf die aktuelle Cache-URL?
		current, _, err := conn.Run(privRun(server, "cat "+aptProxyDropin+" 2>/dev/null || true"))
		if err == nil && strings.Contains(current, `"`+cacheURL+`"`) {
			_ = e.servers.UpdateFields(server.ID, map[string]any{"apt_proxy_active": true, "apt_proxy_url": cacheURL})
			return fmt.Sprintf("  [%s] apt-cache ok - regel umgesetzt (%s)", rule.Name, domain.WithoutUserinfo(cacheURL)), nil
		}
		out, code, err := conn.Run(privRun(server, aptProxyEnableCmd(server, cacheURL)))
		if err == nil && code != 0 {
			err = fmt.Errorf("exit-code %d: %s", code, summarize(hideCacheLogin(out, cacheURL)))
		}
		if err != nil {
			return fmt.Sprintf("  [%s] ABWEICHUNG - durchsetzung fehlgeschlagen: %v", rule.Name, err), err
		}
		_ = e.servers.UpdateFields(server.ID, map[string]any{"apt_proxy_active": true, "apt_proxy_url": cacheURL})
		e.recordEnforcement(server, rule, "APT-Cache neu angebunden: "+domain.WithoutUserinfo(cacheURL))
		return fmt.Sprintf("  [%s] abweichung erkannt - apt-cache neu angebunden (%s)", rule.Name, domain.WithoutUserinfo(cacheURL)), nil
	}
	return fmt.Sprintf("  [%s] typ %q wird als grundsatz-regel nicht unterstützt", rule.Name, rule.Type), nil
}

// ruleAptCacheURL liefert die Adresse des Caches, den eine apt-proxy-Regel
// gewählt hat (Command = Cache-ID; leer = der einzige, wenn es genau einen
// gibt).
func (e *Executor) ruleAptCacheURL(rule *domain.Rule) (string, error) {
	if e.aptCaches == nil {
		return "", ErrNoAptCacheURL
	}
	return e.aptCaches(ruleAptCacheID(rule))
}

// WithAptCaches verdrahtet die Auflösung der APT-Caches für die Regel
// „APT-Cache anbinden".
func (e *Executor) WithAptCaches(fn func(cacheID uint) (string, error)) *Executor {
	e.aptCaches = fn
	return e
}

// runAptProxyRule bindet einen Server per Gruppen-Regel an den zentralen
// APT-Cache an - gleiche Skriptlogik wie die Server-Aktion (Drop-in schreiben,
// per apt-Update prüfen, bei Fehlschlag zurückrollen).
func (e *Executor) runAptProxyRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	cacheURL, err := e.ruleAptCacheURL(rule)
	if err != nil {
		e.jobs.Complete(job, "", nil, err)
		return
	}
	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	output, code, runErr := conn.Run(privRun(server, aptProxyEnableCmd(server, cacheURL)))
	if runErr == nil && code != 0 {
		runErr = fmt.Errorf("apt-cache-anbindung endete mit exit-code %d", code)
	}
	fields := map[string]any{"apt_proxy_active": runErr == nil}
	if runErr == nil {
		fields["apt_proxy_url"] = cacheURL
	}
	_ = e.servers.UpdateFields(server.ID, fields)
	e.finishWithHealth(job, server, hideCacheLogin(output, cacheURL), runErr)
}

// runDNSTestRule prüft per Gruppen-Regel auf jedem Server, ob die gepflegten
// DNS-Test-Domains aufgelöst werden können, und speichert das dreistufige
// Ergebnis (full/partial/none) am Server. Rein lesend - gleiche Skriptlogik wie
// die Server-Aktion DNSTest.
// runStateRule führt eine Soll-Zustands-Regel (Rechte-Soll, ACL) am Zeitplan
// aus. Der Abgleich ist derselbe wie bei der Grundsatz-Regel: Er greift nur
// bei Abweichung ein und meldet, was er vorfand.
func (e *Executor) runStateRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	var output string
	if rule.Type == domain.RuleTypePermSync {
		output, err = e.enforcePermSync(conn, server, rule)
	} else {
		output, err = e.enforceACLSetup(conn, server, rule)
	}
	e.finishWithHealth(job, server, output, err)
}

func (e *Executor) runDNSTestRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	// RouterOS hat keine POSIX-Shell - getent/nslookup würden in der
	// RouterOS-CLI nur Syntaxfehler produzieren.
	if server.IsRouterOS() {
		e.jobs.CompleteSkipped(job, "routeros: dns-test nicht anwendbar - übersprungen")
		return
	}
	settings, err := e.settings.Get()
	if err != nil {
		e.jobs.Complete(job, "", nil, err)
		return
	}
	domains := ruleTestDomains(rule, settings)
	if len(domains) == 0 {
		e.jobs.CompleteSkipped(job, "keine DNS-Test-Domains gepflegt (Einstellungen → DNS)")
		return
	}
	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	output, _, runErr := conn.Run(dnsTestScript(domains))
	if runErr == nil {
		status, detail := parseDNSTest(output)
		fields := map[string]any{
			"dns_test_status": status,
			"dns_test_at":     time.Now(),
			"dns_test_detail": detail,
		}
		if cur, _, curErr := conn.Run(dnsCurrentScript()); curErr == nil {
			fields["dns_current"] = parseDNSList(cur)
		}
		_ = e.servers.UpdateFields(server.ID, fields)
	}
	e.finishWithHealth(job, server, output, runErr)
}

// runFirewallRule wendet eine Firewall-Gruppenregel auf einen Server an:
// bestimmt das Backend (ufw/firewalld/nftables, erkanntes Werkzeug gewinnt),
// installiert es bei Bedarf und gibt SSH + die in rule.Command hinterlegten
// Regeln frei. Die Konfiguration wird am Server persistiert (Anzeige).
func (e *Executor) runFirewallRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	// Proxmox bringt seine eigene Firewall mit - sie wird dort nie angefasst.
	if server.IsProxmox() {
		e.jobs.CompleteSkipped(job, "proxmox-system: firewall-regel übersprungen (proxmox verwaltet die firewall selbst)")
		return
	}
	if server.IsRouterOS() {
		e.jobs.CompleteSkipped(job, "routeros: firewall-regel übersprungen (keine LCM-Firewall-Verwaltung möglich)")
		return
	}
	rules, err := parseFirewallRuleSpec(rule.Command)
	if err != nil {
		e.jobs.Complete(job, "", nil, fmt.Errorf("ungültige firewall-regel: %w", err))
		return
	}
	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	ssh, applied, warnings, err := expandServerRules(server, rules, e.ipAllowlistExpand, e.lcmListeners)
	if err != nil {
		e.jobs.Complete(job, "", nil, fmt.Errorf("allowlists auflösen: %w", err))
		return
	}
	output, usedBackend, status, runErr := applyFirewallRules(conn, server, ssh, applied, true)
	if len(warnings) > 0 {
		output += "\n\n" + strings.Join(warnings, "\n")
	}
	if runErr == nil {
		_ = e.servers.UpdateFields(server.ID, map[string]any{
			"firewall_active": true, // durch applyFirewallRules verifiziert
			"firewall_tool":   usedBackend,
			// Ehrlicher Portbestand: nur tatsächlich angewandte Regeln (R2-071).
			"firewall_rules": firewallRulesJSON(rules), "firewall_allowed_ports": firewallRulesPortsCSV(applied),
			"firewall_found":   firewallRulesJSON(applied),
			"firewall_foreign": firewallForeignValue(status),
		})
	}
	e.finishWithHealth(job, server, output, runErr)
}

// runAptRule führt eine Paket-Update-Rule als root aus und liest danach
// den Paketbestand des Servers neu ein.
func (e *Executor) runAptRule(job *domain.Job, server *domain.Server, rule *domain.Rule, script, triggeredBy string) {
	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	output, code, runErr := conn.Run(privRun(server, script))
	code, runErr = packageRunResult(rule.Type, server.PackageManager, output, code, runErr)
	if runErr == nil {
		rescanPackagesInto(e.servers, conn, server)
		// Nach dem Update die CVE-Bewertung auffrischen, damit keine veralteten
		// Sicherheits-Labels an bereits aktualisierten Paketen hängen bleiben.
		output = strings.TrimSpace(output) + rescanCVEsAfterPackageUpdate(e.scanner, e.servers, e.cveRescanEnabled(), server)
	}
	e.finishWithHealthCode(job, server, output, code, runErr)
}

// cveRescanEnabled meldet, ob nach einem Paket-Update die CVE-Bewertung
// automatisch aufgefrischt werden soll (globale Einstellung; Default an).
func (e *Executor) cveRescanEnabled() bool {
	st, err := e.settings.Get()
	return err != nil || st.CVEScanEnabled
}

// dockerPruneDisabledNote steht im Job, wenn die Aufräum-Regel einen Server
// wegen des Schalters auslässt.
const dockerPruneDisabledNote = "docker-updates sind für diesen server abgeschaltet - übersprungen"

// runDockerPruneRule entfernt ungenutzte Docker-Images auf dem Server
// (Variante in rule.Command) und liest danach das Docker-Inventar neu ein.
// Auf Servern ohne Docker oder mit abgeschalteten Docker-Updates ist der Lauf
// ein sauberer No-Op.
func (e *Executor) runDockerPruneRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	if !server.HasDocker {
		e.jobs.CompleteSkipped(job, "docker nicht vorhanden - nichts aufzuräumen")
		return
	}
	// Alte Stände behält dort jemand zum Zurückrollen; von Hand bleibt das
	// Aufräumen erlaubt.
	if server.DockerUpdatesDisabled {
		e.jobs.CompleteSkipped(job, dockerPruneDisabledNote)
		return
	}
	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	output, code, runErr := conn.Run(privRun(server, dockerPruneScript(rule.Command)))
	if runErr == nil && code != 0 {
		runErr = fmt.Errorf("docker-prune endete mit exit-code %d", code)
	}
	if runErr == nil {
		output += dockerWarning(rescanDockerInto(e.servers, conn, server))
	}
	e.finishWithHealth(job, server, output, runErr)
}

// runDockerUpdateUnusedRule zieht neue Versionen aller UNGENUTZTEN Images
// (kein Container referenziert sie), für die der zentrale Registry-Check ein
// Update gemeldet hat, und liest danach das Docker-Inventar neu ein. Genutzte
// Images bleiben unberührt - deren Update läuft bewusst über Compose/Pull.
// Auf Servern ohne Docker ist der Lauf ein sauberer No-Op. Hinweis: die
// Update-Erkennung stammt aus dem täglichen Docker-Check - frisch gezogene
// Stände werden erst nach dessen nächstem Lauf wieder als aktuell gemeldet.
func (e *Executor) runDockerUpdateUnusedRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	if !server.HasDocker {
		e.jobs.CompleteSkipped(job, "docker nicht vorhanden - nichts zu aktualisieren")
		return
	}
	// Kein Fehler, sondern eine Entscheidung: Der Server ist bewusst
	// ausgenommen. Ein Regellauf über eine Gruppe darf davon nicht rot
	// werden - sonst erzöge die Ausnahme zum Wegsehen bei echten Fehlern.
	if server.DockerUpdatesDisabled {
		e.jobs.CompleteSkipped(job, "docker-updates sind für diesen server abgeschaltet - übersprungen")
		return
	}
	images, err := e.servers.FindDockerImages(server.ID)
	if err != nil {
		e.jobs.Complete(job, "", nil, fmt.Errorf("docker-inventar laden: %w", err))
		return
	}
	var targets []string
	for i := range images {
		img := &images[i]
		if !img.InUse && img.UpdateAvailable && img.Tag != "" {
			targets = append(targets, img.Ref())
		}
	}
	if len(targets) == 0 {
		e.jobs.CompleteSkipped(job, "keine ungenutzten images mit verfügbarem update")
		return
	}

	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	var log strings.Builder
	for _, ref := range targets {
		out, code, runErr := conn.Run(privRun(server, dockerPullScript(ref)))
		if runErr == nil && code != 0 {
			runErr = fmt.Errorf("docker pull %s endete mit exit-code %d: %s", ref, code, summarize(out))
		}
		if runErr != nil {
			e.finishWithHealth(job, server, log.String(), runErr)
			return
		}
		log.WriteString("aktualisiert: " + ref + "\n")
	}
	log.WriteString(dockerWarning(rescanDockerInto(e.servers, conn, server)))
	e.finishWithHealth(job, server, log.String(), nil)
}

// runCustomRule führt die Command-Liste einer Custom-Aktion der Reihe nach
// auf dem Server aus (eine Verbindung, protokolliert). Bricht beim ersten
// fehlschlagenden Kommando ab und meldet, welches es war.
func (e *Executor) runCustomRule(job *domain.Job, server *domain.Server, rule *domain.Rule, triggeredBy string) {
	if e.customActions == nil {
		e.jobs.Complete(job, "", nil, fmt.Errorf("custom-aktionen nicht verfügbar"))
		return
	}
	actionID, err := parseCustomActionID(rule.Command)
	if err != nil {
		e.jobs.Complete(job, "", nil, fmt.Errorf("custom-aktion nicht referenziert (command=%q)", rule.Command))
		return
	}
	action, err := e.customActions.FindByID(actionID)
	if err != nil {
		e.jobs.Complete(job, "", nil, fmt.Errorf("custom-aktion %d nicht gefunden: %w", actionID, err))
		return
	}
	commands := parseActionCommands(action.Commands)
	if len(commands) == 0 {
		e.jobs.CompleteSkipped(job, "custom-aktion enthält keine kommandos")
		return
	}

	conn, err := e.connect(server)
	if err != nil {
		e.markUnreachable(server, err)
		e.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = e.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: triggeredBy,
		Purpose: "rule:" + rule.Name, Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	var log strings.Builder
	fmt.Fprintf(&log, "Custom-Aktion %q - %d Kommando(s)\n", action.Name, len(commands))
	runErr := runActionCommands(conn, server, &log, commands)
	e.finishWithHealth(job, server, log.String(), runErr)
}

// runActionCommands führt eine Kommandoliste der Reihe nach aus und schreibt
// mit, was dabei herauskommt. Beim ersten Fehlschlag ist Schluss - was danach
// käme, setzte auf einem Zustand auf, den es nicht gibt.
//
// Kommandos laufen als root (wie alle LCM-Aktionen) - so funktionieren z.B.
// apt/systemctl ohne manuelles sudo.
func runActionCommands(conn sshx.Conn, server *domain.Server, log *strings.Builder, commands []string) error {
	for i, cmd := range commands {
		fmt.Fprintf(log, "\n$ %s\n", cmd)
		out, code, err := conn.Run(privRun(server, cmd))
		log.WriteString(out)
		if err != nil {
			return fmt.Errorf("kommando %d/%d fehlgeschlagen: %w", i+1, len(commands), err)
		}
		if code != 0 {
			return fmt.Errorf("kommando %d/%d endete mit exit-code %d", i+1, len(commands), code)
		}
	}
	return nil
}

// finishWithHealth schließt den Job ab und aktualisiert den
// Erreichbarkeits-Zustand des Servers (letzter Kontakt / Fehler).
func (e *Executor) finishWithHealth(job *domain.Job, server *domain.Server, output string, runErr error) {
	e.finishWithHealthCode(job, server, output, 0, runErr)
}

// finishWithHealthCode wie finishWithHealth, reicht aber den echten Exit-Code
// des Fehlschlags durch. Der Klassifizierer braucht ihn: Ohne ihn ginge LCMs
// eigener Code 75 („apt ist belegt") verloren, Job.Complete setzte 1 ein.
func (e *Executor) finishWithHealthCode(job *domain.Job, server *domain.Server, output string, code int, runErr error) {
	if runErr == nil {
		_ = e.servers.UpdateFields(server.ID, reachableFields(time.Now()))
		e.jobs.Complete(job, output, ptrInt(0), nil)
		return
	}
	var exit *int
	if code > 0 { // -1 = Transportfehler, kein Exit-Code des Kommandos
		exit = ptrInt(code)
	}
	e.jobs.Complete(job, output, exit, runErr)
}

// markUnreachable setzt einen Server auf nicht erreichbar (=> rote Ampel) und
// zaehlt den Fehlschlag mit. Erst mehrere in Folge machen aus „gerade nicht
// erreicht" ein „offline" (siehe domain.OfflineAfterFailedChecks).
func (e *Executor) markUnreachable(server *domain.Server, cause error) {
	recordUnreachable(e.servers, server, cause)
}

// recordUnreachable hält einen fehlgeschlagenen Kontakt fest
// (ServerRepository.MarkUnreachable zählt den Fehlschlag in der Datenbank).
//
// Jeder Fehlschlag landet auch im LOG - hier, damit ALLE Pfade (Health-Check,
// Refresh, Docker, Reboot) dieselbe Zeile schreiben: zu tagelang scheiternden
// Health-Checks stand vorher nichts in der Logdatei, und ein Host-Key-
// Mismatch (moegliche MitM-Attacke) ist ein sicherheitsrelevantes Ereignis,
// das eine Log-Auswertung/SIEM sehen muss, nicht nur die Job-Historie
// (R2-018).
func recordUnreachable(servers *repositories.ServerRepository, server *domain.Server, cause error) {
	if errors.Is(cause, sshx.ErrHostKeyMismatch) {
		slog.Warn("host key mismatch - possible mitm attack",
			"server", server.Name, "host", server.Host, "error", cause)
	} else {
		slog.Warn("server unreachable", "server", server.Name, "host", server.Host, "error", cause)
	}
	_ = servers.MarkUnreachable(server.ID, cause.Error())
}

// reachableFields sind die Felder eines erfolgreichen Kontakts - inklusive
// Zaehler-Rueckstellung: Wer antwortet, ist nicht offline.
func reachableFields(now time.Time) map[string]any {
	return map[string]any{
		"reachable": true, "last_seen_at": now, "last_error": "",
		"failed_checks": 0,
	}
}

// runSystemJob führt einen serverlosen System-Job aus (Backup, Cleanup).
// Diese Schedules hängen nicht an einer Servergruppe, sondern werden vom
// Scheduler direkt aus den globalen Einstellungen abgeleitet.
func (e *Executor) runSystemJob(jobType, triggeredBy, name string, fn func() (string, error)) {
	job, err := e.jobs.Start(nil, nil, jobType, name, triggeredBy)
	if err != nil {
		logStartFailure("system job", name, err)
		return
	}
	// System-Jobs treiben die Datenbank (Backup, Bereinigung, CVE-Scan) und
	// stehen deshalb neben VACUUM und Checkpoint in den Läufen der Messung.
	done := dbmetrics.Track("job", name)
	out, runErr := fn()
	done(runErr)
	e.jobs.Complete(job, out, ptrInt(0), runErr)
	if runErr != nil {
		// Ein gescheiterter System-Job (Backup!) stand bisher NUR in der
		// Job-Historie - im Log fand sich keine Zeile dazu, und wer nicht
		// gezielt nachsah, erfuhr nichts (R2-028).
		slog.Warn("system job failed", "job", name, "error", runErr)
	}
}

// RunBackup erstellt ein System-Backup (als serverloser Job protokolliert).
func (e *Executor) RunBackup(triggeredBy string) {
	e.runSystemJob(domain.RuleTypeBackup, triggeredBy, "System-Backup", func() (string, error) {
		// Geplantes Backup: Passphrase aus LCM_BACKUP_PASSPHRASE (Parameter leer).
		b, err := e.backups.Create(triggeredBy, "")
		if err != nil {
			return "", err
		}
		return "Backup erstellt: " + b.FileName, nil
	})
}

// HasCVEScanner meldet, ob ein CVE-Scanner bereitsteht.
func (e *Executor) HasCVEScanner() bool {
	return e.scanner != nil && e.scanner.Available()
}

// RunCVEDBUpdate gleicht die Datenbank auf Anforderung ab. Anders als der
// stille Stundentakt legt das einen Job an: „Ausführen" verspricht ein Ergebnis
// in den Jobs.
func (e *Executor) RunCVEDBUpdate(triggeredBy string) {
	e.runSystemJob(domain.RuleTypeScript, triggeredBy, "CVE-Datenbank aktualisieren", func() (string, error) {
		update, err := e.scanner.UpdateDB(context.Background())
		return update.Output, err
	})
}

// cveDBFailJobInterval begrenzt die Fehler-Jobs des stündlichen Abgleichs: Ein
// Host ohne Netz soll das Protokoll nicht mit 24 gleichen Einträgen am Tag
// füllen. Der Grund steht je Lauf im Log, eine überalterte Datenbank meldet
// die Ampel.
const cveDBFailJobInterval = 6 * time.Hour

// RefreshCVEDB gleicht die Trivy-Datenbank ab - der stille Gegenpart zum
// Knopf „CVE-Datenbank aktualisieren" (ServerService.UpdateCVEDB): Der
// Scheduler ruft das stündlich auf, damit ein neuer Stand kurz nach dem Bau
// ankommt. Erfolg wird nur geloggt - ein Job je Stunde wäre Rauschen. Erst ein
// Fehlschlag erzeugt einen Job mit der vollen Trivy-Ausgabe (Proxy, Rate-Limit,
// kein Netz), damit die Ursache im Protokoll steht statt nur im Log. Ohne
// Scanner passiert nichts: eine Instanz ohne Trivy soll nicht stündlich einen
// Fehler produzieren.
func (e *Executor) RefreshCVEDB(triggeredBy string) {
	if e.scanner == nil || !e.scanner.Available() {
		return
	}
	update, err := e.scanner.UpdateDB(context.Background())
	if err == nil {
		if update.Updated {
			slog.Info("cve database refreshed")
		}
		return
	}
	slog.Warn("cve database refresh failed", "error", err)
	if triggeredBy == "scheduler" {
		now := time.Now()
		if now.Sub(time.Unix(e.cveDBFailJobAt.Load(), 0)) < cveDBFailJobInterval {
			return
		}
		e.cveDBFailJobAt.Store(now.Unix())
	}
	job, jobErr := e.jobs.Start(nil, nil, domain.RuleTypeScript, "CVE-Datenbank aktualisieren", triggeredBy)
	if jobErr != nil {
		logStartFailure("cve db refresh", "CVE-Datenbank aktualisieren", jobErr)
		return
	}
	e.jobs.Complete(job, update.Output, nil, err)
}

// RunAdvisoryPoll fragt die Online-Quellen nach Befunden zum installierten
// Paketbestand (Fruehwarnung). Laeuft alle 15 Minuten und ist deshalb - wie
// der Datenbank-Zug - LEISE: Der Normalfall ist „nichts Neues", und 96
// Job-Eintraege pro Tag wuerden die Historie unbrauchbar machen. Erst ein
// Fehlschlag erzeugt einen Job, damit eine dauerhaft unerreichbare Quelle
// nicht unbemerkt bleibt.
func (e *Executor) RunAdvisoryPoll(triggeredBy string) {
	if e.advisories == nil || !e.advisories.Enabled() {
		return
	}
	summary, err := e.advisories.Poll(context.Background())
	if err == nil {
		slog.Info("advisory poll finished", "summary", summary)
		return
	}
	slog.Warn("advisory poll failed", "error", err)
	job, jobErr := e.jobs.Start(nil, nil, domain.RuleTypeScript, "Fruehwarnung: Abfrage", triggeredBy)
	if jobErr != nil {
		logStartFailure("advisory poll", "Fruehwarnung: Abfrage", jobErr)
		return
	}
	e.jobs.Complete(job, "", nil, err)
}

// StartAdvisoryPoll und StartAdvisoryMirror stossen die Laeufe an und geben
// den Job ZURUECK, damit die Oberflaeche auf sein Ergebnis warten kann.
//
// Ohne die Rueckgabe blieb es bei „gestartet": Ob der Lauf etwas gefunden,
// nichts zu tun gehabt oder abgebrochen hat, erfuhr niemand - man druckte
// den Knopf erneut. Genau dasselbe Muster nutzt schon der Knopf fuer die
// CVE-Datenbank.
func (e *Executor) StartAdvisoryPoll(actor string) (*domain.Job, error) {
	return e.startAdvisoryJob(actor, "Fruehwarnung: Abfrage", func() (string, error) {
		return e.advisories.Poll(context.Background())
	})
}

func (e *Executor) StartAdvisoryMirror(actor string) (*domain.Job, error) {
	return e.startAdvisoryJob(actor, "Fruehwarnung: lokale Kopie spiegeln", func() (string, error) {
		return e.advisories.RefreshLocalCopy(context.Background())
	})
}

// startAdvisoryJob legt den Job an, startet die Arbeit im Hintergrund und
// liefert den Job sofort zurueck.
func (e *Executor) startAdvisoryJob(actor, name string, fn func() (string, error)) (*domain.Job, error) {
	if e.advisories == nil {
		return nil, fmt.Errorf("die fruehwarnung ist auf dieser instanz nicht eingerichtet")
	}
	job, err := e.jobs.Start(nil, nil, domain.RuleTypeScript, name, actor)
	if err != nil {
		return nil, err
	}
	return startJob(e.jobs, "job:advisory", job, func() {
		out, runErr := fn()
		e.jobs.Complete(job, out, ptrInt(0), runErr)
		if runErr != nil {
			slog.Warn("advisory job failed", "job", name, "error", runErr)
		}
	}), nil
}

// RunAdvisoryMirror spiegelt die OSV-Datenbank fuer die lokale Kopie.
//
// Anders als Poll und Anreicherung ist dieser Lauf NICHT leise: Er laeuft
// einmal taeglich, dauert Minuten und laedt zig Megabyte - das gehoert
// sichtbar ins Protokoll, samt Umfang. Und scheitert er, faellt die
// Fruehwarnung im lokalen Betrieb komplett aus; das darf nicht nur eine
// Log-Zeile sein.
func (e *Executor) RunAdvisoryMirror(triggeredBy string) {
	if e.advisories == nil || !e.advisories.UsesLocalCopy() {
		return
	}
	e.runSystemJob(domain.RuleTypeScript, triggeredBy, "Fruehwarnung: lokale Kopie spiegeln", func() (string, error) {
		return e.advisories.RefreshLocalCopy(context.Background())
	})
}

// RunAdvisoryEnrich holt das Ausnutzungs-Signal (EUVD) und markiert die
// betroffenen Befunde. Taeglich statt viertelstuendlich: Die Liste aendert
// sich in Tagen, nicht in Minuten, und die Quelle gilt als leistungsschwach.
// Leise wie der Poll-Lauf; nur ein Fehlschlag erzeugt einen Job.
func (e *Executor) RunAdvisoryEnrich(triggeredBy string) {
	if e.advisories == nil {
		return
	}
	summary, err := e.advisories.EnrichExploited(context.Background())
	if err == nil {
		slog.Info("advisory enrichment finished", "summary", summary)
		return
	}
	slog.Warn("advisory enrichment failed", "error", err)
	job, jobErr := e.jobs.Start(nil, nil, domain.RuleTypeScript, "Fruehwarnung: Ausnutzungs-Signal", triggeredBy)
	if jobErr != nil {
		logStartFailure("advisory enrichment", "Fruehwarnung: Ausnutzungs-Signal", jobErr)
		return
	}
	e.jobs.Complete(job, "", nil, err)
}

// RunCVEScan prüft den Paketbestand ALLER Server gegen Trivy (serverloser
// System-Job, analog zu Backup/Cleanup). Fehlt Trivy, endet der Job mit einem
// klaren Hinweis statt mit einem Fehler (graceful degrade) - an den Servern
// steht der fehlende Scanner trotzdem (Kategorie cve_scan, siehe
// recordCVEScan).
func (e *Executor) RunCVEScan(triggeredBy string) {
	e.runSystemJob(domain.RuleTypeCVEScan, triggeredBy, "CVE-Scan", func() (string, error) {
		if e.scanner == nil || !e.scanner.Available() {
			e.recordScannerUnavailable()
			return errCVEScannerUnavailable.Error(), nil
		}
		// Datenbank direkt vor dem Durchlauf abgleichen - der Lauf soll mit
		// der frischesten Ausgabe arbeiten, auch wenn der stündliche Abgleich
		// sie noch nicht geholt hat. Ein Fehlschlag ist nicht fatal: dann wird
		// wie bisher mit dem vorhandenen Stand gescannt, und der Grund steht
		// im Job - die Ampel meldet eine überalterte Datenbank ohnehin.
		var dbNote string
		if _, err := e.scanner.UpdateDB(context.Background()); err != nil {
			dbNote = fmt.Sprintf("Datenbank-Aktualisierung vor dem Scan fehlgeschlagen - gescannt wird mit dem vorhandenen Stand: %v\n", err)
		}
		servers, err := e.servers.FindAllUnscoped()
		if err != nil {
			return "", err
		}
		var scanned, failed, crit, high int
		var unreachable []string
		for i := range servers {
			// Demo-Server sind erfunden, Server in Wartung sollen nicht
			// angefasst werden - beide liefern keinen verwertbaren Befund.
			if servers[i].IsDemo || servers[i].InMaintenance() {
				continue
			}
			c, h, err := scanServerCVEs(context.Background(), e.scanner, e.servers, &servers[i])
			if errors.Is(err, ErrCVEScanUnreachable) {
				// Kein Fehler, sondern eine bewusste Auslassung (R2-017) -
				// sie gehört benannt ins Protokoll, nicht ins WARN-Log, und
				// nicht in die Betriebsfähigkeit.
				unreachable = append(unreachable, servers[i].Name)
				continue
			}
			e.recordCVEScan(&servers[i], err)
			if err != nil {
				failed++
				slog.Warn("cve scan failed", "server", servers[i].Name, "error", err)
				continue
			}
			scanned++
			crit += c
			high += h
		}
		// Container-Images erfasst der tägliche Docker-Check (eigene
		// Systemregel, eigener Trivy-Lauf je Image-Digest) - hier zu sagen,
		// woher die Container-Zahlen kommen, verhindert dieselbe
		// Fehldeutung wie beim Einzelscan (R2-086).
		summary := cveScanSummary(scanned, failed, crit, high)
		if len(unreachable) > 0 {
			summary += fmt.Sprintf("\nÜbersprungen, weil nicht erreichbar: %s - deren CVE-Stand und Scan-Zeit bleiben unverändert (R2-017: kein Scan über veraltete Paketdaten).",
				strings.Join(unreachable, ", "))
		}
		return dbNote + summary +
			"\nContainer-Images erfasst der Docker-Check (eigene Systemregel).", nil
	})
}

// RunCVEScanServer prüft einen einzelnen Server (manueller Trigger). Läuft
// asynchron; das Ergebnis erscheint als Job in der Historie.
func (e *Executor) RunCVEScanServer(id uint, triggeredBy string) {
	server, err := e.servers.FindByIDUnscoped(id)
	if err != nil {
		slog.Error("cve scan: server not loadable", "server", id, "error", err)
		return
	}
	job, err := e.jobs.Start(&server.ID, nil, domain.RuleTypeCVEScan, "CVE-Scan @ "+server.Name, triggeredBy)
	if err != nil {
		if !heldBack(err) {
			slog.Error("cve scan job start failed", "server", server.Name, "error", err)
		}
		return
	}
	e.runCVEScanJob(job, server)
}

// runCVEScanJob führt den Einzelscan für einen bereits angelegten Job aus.
func (e *Executor) runCVEScanJob(job *domain.Job, server *domain.Server) {
	if server.IsDemo {
		output, err := demoCVEScan(e.servers, server)
		if err != nil {
			e.jobs.Complete(job, "", nil, err)
			return
		}
		e.jobs.Complete(job, output, ptrInt(0), nil)
		return
	}
	if e.scanner == nil || !e.scanner.Available() {
		// Ein Fehlschlag, kein Erfolg: Der Server wurde nicht geprüft, und die
		// Betriebsfähigkeit (cve_scan) muss das zeigen.
		e.jobs.Complete(job, "", nil, errCVEScannerUnavailable)
		return
	}
	ctx := context.Background()
	crit, high, scanErr := scanServerCVEs(ctx, e.scanner, e.servers, server)
	if scanErr != nil {
		e.jobs.Complete(job, "", nil, scanErr)
		return
	}
	summary := cveScanSummary(1, 0, crit, high)
	// Container-Images gehören dazu. Der Einzelscan erfasste bisher nur
	// Betriebssystempakete und meldete trotzdem eine Gesamtzahl: auf einem
	// Server mit 2475 Container-Funden (22 kritisch, 291 hoch) lautete die
	// Antwort „0 kritische, 0 hohe" - formal auf den eigenen Ausschnitt
	// bezogen richtig, in der Sache eine Entwarnung für etwas, das gar nicht
	// geprüft wurde (R2-086). Wer nach einer Meldung gezielt nachscannt,
	// bekommt jetzt beide Quellen.
	summary += "\n" + e.scanServerDockerImages(ctx, server)
	e.jobs.Complete(job, summary, ptrInt(0), nil)
}

// recordCVEScan hält das Ergebnis des flottenweiten Scans für einen Server in
// seiner Betriebsfähigkeit fest. Geräte ohne Linux-Paketbestand (RouterOS, DSM)
// scannt scanServerCVEs gar nicht - ein „Erfolg" dort wäre erfunden.
func (e *Executor) recordCVEScan(server *domain.Server, err error) {
	if e.capabilities == nil || server.IsAPIDevice() {
		return
	}
	e.capabilities.RecordCVEScan(server.ID, err)
}

// recordScannerUnavailable meldet allen Servern, die der flottenweite Scan
// geprüft hätte, dass der Scanner fehlt.
func (e *Executor) recordScannerUnavailable() {
	if e.capabilities == nil {
		return
	}
	servers, err := e.servers.FindAllUnscoped()
	if err != nil {
		slog.Warn("cve scan: servers not loadable to record missing scanner", "error", err)
		return
	}
	for i := range servers {
		if servers[i].IsDemo || servers[i].InMaintenance() {
			continue
		}
		e.recordCVEScan(&servers[i], errCVEScannerUnavailable)
	}
}

// scanServerDockerImages scannt die Container-Images EINES Servers auf CVEs
// (Teilmenge dessen, was der tägliche Docker-Check flottenweit tut) und
// liefert die Zeile fürs Job-Protokoll.
func (e *Executor) scanServerDockerImages(ctx context.Context, server *domain.Server) string {
	if !server.HasDocker {
		return "Container-Images: keine - auf diesem Server ist kein Docker erfasst."
	}
	images, err := e.servers.FindDockerImages(server.ID)
	if err != nil {
		slog.Warn("docker images not loadable for cve scan", "server", server.Name, "error", err)
		return "Container-Images: Bestand nicht lesbar - nur Betriebssystempakete geprüft."
	}
	// Ein von Hand gestarteter Einzelscan gilt auch in der Wartung.
	return e.scanDockerImages(ctx, images, map[uint]bool{server.ID: server.IsDemo})
}

// RunAlertCheck wertet die Monitoring-/Trigger-Kriterien aus und löst bei
// Bedarf Benachrichtigungen aus (serverloser System-Job).
func (e *Executor) RunAlertCheck(triggeredBy string) {
	if e.alerts == nil {
		return
	}
	e.runSystemJob(domain.RuleTypeAlertCheck, triggeredBy, "Alarm-Auswertung", func() (string, error) {
		return e.alerts.Evaluate(triggeredBy)
	})
}

// RunCleanup setzt die Log-Retention um (als serverloser Job).
func (e *Executor) RunCleanup(triggeredBy string) {
	e.runSystemJob(domain.RuleTypeCleanup, triggeredBy, "Log-Bereinigung", func() (string, error) {
		return e.runCleanup()
	})
}

// runCleanup setzt die Log-Retention um (konfigurierbare Frist).
func (e *Executor) runCleanup() (string, error) {
	settings, err := e.settings.Get()
	if err != nil {
		return "", err
	}
	deleted, err := e.jobs.CleanupOlderThan(settings.LogRetentionDays)
	if err != nil {
		return "", err
	}
	// SSH-Protokolle und Alarm-Events nach derselben Frist bereinigen.
	var logsDeleted, alertsDeleted int64
	if settings.LogRetentionDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -settings.LogRetentionDays)
		logsDeleted, _ = e.recorder.CleanupOlderThan(cutoff)
		if e.alerts != nil {
			alertsDeleted, _ = e.alerts.CleanupEventsOlderThan(cutoff)
		}
	}
	routine := e.cleanupRoutineLogs(settings.RoutineLogRetentionDays)
	if note := e.cleanScanCache(time.Now()); note != "" {
		routine += "\n" + note
	}
	// Backups über der Aufbewahrungsgrenze ebenfalls entfernen.
	e.backups.Prune(settings.BackupRetention)
	// Speicher-Verlauf nach der (auf 90-365 Tage begrenzten) Frist bereinigen.
	storageRetention := domain.ClampStorageHistoryRetention(settings.StorageHistoryRetentionDays)
	cutoff := time.Now().AddDate(0, 0, -storageRetention).Format("2006-01-02")
	storageDeleted, _ := e.servers.DeleteStorageHistoryOlderThan(cutoff)
	// Deep-Scan-Historie: nach ANZAHL statt nach Alter begrenzt. Ein Server,
	// der selten gescannt wird, soll seine wenigen Läufe behalten - auch wenn
	// der letzte Monate zurückliegt; wer täglich scannt, sammelt sonst
	// unbegrenzt Befunde an.
	reportsDeleted, _ := e.servers.CleanupDeepScanReports(deepScanReportsKept)
	report := fmt.Sprintf("%d alte job-einträge, %d ssh-protokolle, %d alarm-events, %d speicher-snapshots und %d deep-scan-berichte gelöscht (retention: %d tage logs, %d tage speicher, %d berichte je server)\n%s",
		deleted, logsDeleted, alertsDeleted, storageDeleted, reportsDeleted,
		settings.LogRetentionDays, storageRetention, deepScanReportsKept, routine)
	// Verdichten erst NACH dem Löschen: Erst dann sind die Seiten frei, die
	// ein VACUUM zurückgeben kann.
	return e.compactDatabase(report)
}

// scanCacheCleanDay: nur wöchentlich. Ein täglich leerer Cache hieße, vor
// jeder Docker-Prüfung alle Image-Schichten neu zu laden.
const scanCacheCleanDay = time.Sunday

// scanCacheCleanTimeout deckt das Warten auf einen laufenden Image-Scan ab.
const scanCacheCleanTimeout = 30 * time.Minute

// cleanScanCache leert die Ergebnisse der Container-Scans, die sonst
// unbegrenzt wachsen. Ein Fehlschlag (etwa ein Trivy ohne „clean“) steht im
// Protokoll, lässt die Bereinigung aber nicht scheitern.
func (e *Executor) cleanScanCache(now time.Time) string {
	if now.Weekday() != scanCacheCleanDay || e.scanner == nil || !e.scanner.Available() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanCacheCleanTimeout)
	defer cancel()
	if err := e.scanner.CleanScanCache(ctx); err != nil {
		slog.Warn("trivy scan cache not cleaned", "error", err)
		return fmt.Sprintf("container-scan-cache nicht geleert: %v", err)
	}
	return "container-scan-cache geleert"
}

// cleanupRoutineLogs entfernt die Ausgaben der Routine-Protokolle nach ihrer
// kurzen Frist - die Einträge selbst bleiben bis zur allgemeinen Frist.
func (e *Executor) cleanupRoutineLogs(days int) string {
	if days <= 0 {
		return "routine-protokolle: keine frist gesetzt"
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	jobs, jobErr := e.jobs.ReplaceRoutineOutputOlderThan(cutoff)
	commands, cmdErr := e.recorder.DeleteRoutineCommandsOlderThan(cutoff)
	if err := errors.Join(jobErr, cmdErr); err != nil {
		return fmt.Sprintf("routine-protokolle: fehler beim kürzen: %v", err)
	}
	return fmt.Sprintf("routine-protokolle: %d job-ausgaben und %d health-check-kommandos entfernt (älter als %d tage)",
		jobs, commands, days)
}

// compactDatabase hängt das Ergebnis der Datenbank-Verdichtung an den
// Bericht. Ein Fehler dort lässt den Lauf scheitern, die Bereinigung davor
// ist aber bereits geschehen - der Bericht nennt sie trotzdem.
func (e *Executor) compactDatabase(report string) (string, error) {
	if e.compact == nil {
		return report, nil
	}
	summary, err := e.compact()
	return report + "\n" + summary, err
}

// TriggerRuleManually führt eine Rule sofort asynchron aus.
func (e *Executor) TriggerRuleManually(rule *domain.Rule, actor string) {
	e.audit.Log(actor, "rule.trigger", "rule", rule.ID, rule.Name)
	safego.Go("rule:"+rule.Name, func() { e.RunRule(rule, actor) })
}

// TriggerScheduleManually führt alle Rules eines Schedules sofort
// asynchron aus.
func (e *Executor) TriggerScheduleManually(sched *domain.Schedule, actor string) {
	e.audit.Log(actor, "schedule.trigger", "schedule", sched.ID, sched.Name)
	safego.Go("schedule:"+sched.Name, func() { e.RunSchedule(sched, actor) })
}

func ptrInt(i int) *int { return &i }

// summarize kürzt einen Konsolen-Output für Log-Zwecke.
func summarize(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
