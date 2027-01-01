package services

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"LCM/internal/core/agentcaps"
	"LCM/internal/core/domain"
	"LCM/internal/core/events"
	"LCM/internal/storage/repositories"
)

// ErrServerBusy: Auf dem Server läuft bereits ein Job - parallel
// getriggerte Jobs werden blockiert, um Systemkollisionen zu verhindern
// (Concurrency Control laut Spezifikation).
var ErrServerBusy = errors.New("auf diesem Server läuft bereits ein Job - Ausführung blockiert")

// ErrJobNotRunning: Abbruch angefordert, aber der Job läuft (nicht mehr).
var ErrJobNotRunning = errors.New("dieser job läuft nicht (mehr)")

// ErrJobSuperseded: Der Zeitplan-Lauf kam nicht zum Zug und wird es auch
// nicht mehr - entweder stand derselbe Lauf für denselben Server schon in der
// Warteschlange, oder er hat länger gewartet, als sein eigener Takt lang ist.
// Beides ist KEIN Fehler, sondern die richtige Entscheidung: Der nächste
// Durchgang ist aktueller als er.
var ErrJobSuperseded = errors.New("zeitplan-lauf übersprungen - der nächste durchgang ist aktueller")

// watchdogActor ist der Actor, unter dem der Watchdog Jobs abbricht. An ihm
// unterscheidet sich ein Abbruch wegen Stillstand vom manuellen.
const watchdogActor = "job-watchdog"

// JobOutcome ist das Ende eines Jobs, wie es die Betriebsfähigkeit eines
// Servers braucht. ByWatchdog trennt den Abbruch wegen Stillstand (zählt als
// Fehlschlag des Servers) vom manuellen Abbruch (wird nur protokolliert).
// Skipped: Der Job gilt als Erfolg, hat aber nichts ausgeführt (siehe
// CompleteSkipped) und sagt nichts über den Server.
type JobOutcome struct {
	Job        *domain.Job
	ByWatchdog bool
	Skipped    bool
}

// activeJob ist das Laufzeit-Handle eines laufenden Jobs: die zugehörigen
// SSH-Verbindungen (zum Zwangs-Schließen beim Abbruch) und das
// Finalisierungs-Flag, das das Rennen zwischen Abort und Complete entscheidet.
type activeJob struct {
	closers   []io.Closer
	finalized bool  // true: Abort hat den Job bereits abgeschlossen
	serverID  *uint // Server des Jobs (nil: System-Job) - für job.progress
}

// JobService verwaltet den Lebenszyklus aller Jobs und erzwingt den
// Concurrency-Lock pro Server.
type JobService struct {
	jobs *repositories.JobRepository
	// audit protokolliert Abbrüche (manuell + Watchdog) im revisionssicheren
	// Log. Vorher fehlte der Watchdog-Abbruch dort ganz und der manuelle
	// verwies mit entity_id=0 auf keinen Job (R2-067). Optional (nil = kein
	// Audit; Tests).
	audit *AuditService

	// mu serialisiert die Prüfung "läuft schon ein Job?" + Job-Anlage,
	// damit zwei gleichzeitige Trigger nicht beide durchkommen. Schützt
	// zugleich die active-Registry.
	mu sync.Mutex
	// active hält die Laufzeit-Handles aller in DIESEM Prozess laufenden
	// Jobs (jobID → Handle) - Grundlage für Abbruch und Watchdog.
	active map[string]*activeJob

	// queues hält je Server die wartenden Zeitplan-Läufe (siehe StartOrQueue),
	// stärkster Vorrang zuerst. Sie stehen unter demselben Mutex wie active:
	// „läuft schon einer?" und „wer ist als Nächstes dran?" sind dieselbe
	// Frage und dürfen nicht auseinanderlaufen.
	queues map[uint][]*queuedJob

	// maintenance hält neue Jobs zurück, solange LCM sich selbst aktualisiert;
	// pass lässt dabei den Update-Lauf durch (siehe job_maintenance.go). Beide
	// stehen unter mu, denn sie entscheiden mit über „darf er starten?".
	maintenance bool
	pass        *maintenancePass

	// onFinished erfährt vom Ende jedes Jobs (serverID nil: serverloser
	// System-Job) - damit verwirft der ServerService die zwischengespeicherte
	// Ampel des Servers. Optional.
	onFinished func(serverID *uint)

	// onOutcome erfährt vom Ergebnis jedes regulär beendeten Jobs und jedes
	// Watchdog-Abbruchs - Grundlage der Betriebsfähigkeit. Optional.
	onOutcome func(JobOutcome)

	// activity hält je überwachtem Job den Zeitpunkt seines letzten
	// Lebenszeichens. Bewusst mit EIGENEM Mutex: Der Eintrag wird bei jedem
	// Ausgabe-Block der Gegenseite fortgeschrieben, und diese Schreibvorgänge
	// dürfen nicht hinter mu warten, das Start() über zwei Datenbankzugriffe
	// hinweg hält - sonst stockte der Ausgabestrom aller laufenden Jobs,
	// sobald irgendwo ein neuer startet.
	//
	// Wer hier KEINEN Eintrag hat, wird nicht überwacht: reine System-Jobs
	// (Backup, CVE-Scan) lassen kein Kommando auf einem fremden System
	// laufen und können dort folglich auch nicht hängen.
	activityMu sync.Mutex
	activity   map[string]time.Time
	// progress drosselt job.progress je überwachtem Job (siehe job_events.go).
	// Steht unter activityMu.
	progress map[string]*progressMark

	// bus meldet Start, Ende und Warteschlange der Jobs (siehe job_events.go).
	// Optional - nil = keine Ereignisse.
	bus *events.Bus
}

// WithAudit verdrahtet das Audit-Log für Job-Abbrüche (R2-067).
func (s *JobService) WithAudit(audit *AuditService) *JobService {
	s.audit = audit
	return s
}

func NewJobService(jobs *repositories.JobRepository) *JobService {
	return &JobService{
		jobs:     jobs,
		active:   map[string]*activeJob{},
		activity: map[string]time.Time{},
		progress: map[string]*progressMark{},
		queues:   map[uint][]*queuedJob{},
	}
}

// createLocked legt die Job-Zeile an. Erwartet den gehaltenen Mutex - die
// Prüfung „läuft schon einer?" und das Anlegen müssen ein Schritt sein.
// running-Jobs bekommen ihren Startzeitpunkt, wartende nicht: Bei ihnen ist
// CreatedAt die Einreihung und StartedAt bleibt leer, bis sie wirklich laufen.
func (s *JobService) createLocked(serverID, ruleID *uint, jobType, name, triggeredBy, status string) (*domain.Job, error) {
	job := &domain.Job{
		ServerID:    serverID,
		RuleID:      ruleID,
		Type:        jobType,
		Name:        name,
		TriggeredBy: triggeredBy,
		Status:      status,
	}
	if status == domain.JobStatusRunning {
		now := time.Now()
		job.StartedAt = &now
	}
	if err := s.jobs.Create(job); err != nil {
		return nil, err
	}
	return job, nil
}

// Start legt einen Job im Status running an. Läuft auf dem Ziel-Server
// bereits ein Job, wird stattdessen ein blocked-Eintrag protokolliert
// und ErrServerBusy geliefert. serverID nil = serverloser System-Job
// (z.B. Backup), der nicht gegen Server-Locks läuft.
//
// Für Zeitplan-Läufe gibt es StartOrQueue: Die dürfen warten, statt verworfen
// zu werden. Start bleibt der Weg für unmittelbare Aktionen, hinter denen
// jemand steht und auf eine Antwort wartet.
func (s *JobService) Start(serverID, ruleID *uint, jobType, name, triggeredBy string) (*domain.Job, error) {
	job, err := s.start(serverID, ruleID, jobType, name, triggeredBy)
	switch {
	case err == nil:
		s.publishBusy(job, true)
	case job != nil && (errors.Is(err, ErrServerBusy) || errors.Is(err, ErrMaintenance)):
		s.publishFinished(job, false) // der blockierte Eintrag steht in der Historie
	}
	return job, err
}

// start ist Start ohne Ereignisse: Die Meldung darf erst nach dem Freigeben
// des Mutex raus, denn sie fragt die Warteschlange ab.
func (s *JobService) start(serverID, ruleID *uint, jobType, name, triggeredBy string) (*domain.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	job := &domain.Job{
		ServerID:    serverID,
		RuleID:      ruleID,
		Type:        jobType,
		Name:        name,
		TriggeredBy: triggeredBy,
		Status:      domain.JobStatusRunning,
		StartedAt:   &now,
	}

	if s.heldByMaintenanceLocked(serverID, jobType, name) {
		job.Status = domain.JobStatusBlocked
		job.FinishedAt = &now
		job.Output = "Blockiert: LCM wurde zum Trigger-Zeitpunkt aktualisiert. Nach dem Update lässt sich der Job wieder starten."
		_ = s.jobs.Create(job)
		return job, ErrMaintenance
	}
	if serverID != nil {
		running, err := s.busyLocked(*serverID)
		if err != nil {
			return nil, err
		}
		if running {
			job.Status = domain.JobStatusBlocked
			job.FinishedAt = &now
			job.Output = "Blockiert: auf dem Server lief zum Trigger-Zeitpunkt bereits ein Job."
			_ = s.jobs.Create(job)
			return job, ErrServerBusy
		}
	}
	if err := s.jobs.Create(job); err != nil {
		return nil, err
	}
	// Laufzeit-Handle registrieren - darüber können Abort und Watchdog den
	// Job später abbrechen und seine Verbindungen schließen.
	s.active[job.ID] = &activeJob{serverID: job.ServerID}
	return job, nil
}

// busyLocked meldet, ob auf dem Server ein Job läuft. Zuerst zählt das
// Laufzeit-Handle im Speicher: startNext setzt den Wartenden unter dem Mutex
// auf „läuft", schreibt die Zeile aber erst danach. Wer in dieser Lücke nur
// die Datenbank fragte, sah einen freien Server und startete einen zweiten
// Job daneben. Ein abgebrochener Job (finalized) belegt den Server nicht mehr
// - abort() hat ihn bereits freigegeben. Erwartet den gehaltenen Mutex.
func (s *JobService) busyLocked(serverID uint) (bool, error) {
	for _, entry := range s.active {
		if !entry.finalized && entry.serverID != nil && *entry.serverID == serverID {
			return true, nil
		}
	}
	return s.jobs.HasRunningForServer(serverID)
}

// --- Warteschlange je Server ------------------------------------------------

// queuedJob ist ein wartender Zeitplan-Lauf.
type queuedJob struct {
	job      *domain.Job
	ruleID   *uint
	priority int       // Gruppen-Vorrang, kleiner = stärker
	since    time.Time // Auslösezeitpunkt - entscheidet bei gleichem Vorrang
	// ready meldet dem Wartenden, dass sein Job jetzt läuft (nil) oder warum
	// nicht. Gepuffert, damit die Weitergabe nie am Wartenden hängenbleibt.
	ready chan error
}

// QueuedStart beschreibt einen Zeitplan-Lauf, der warten darf.
type QueuedStart struct {
	ServerID    uint
	RuleID      *uint
	Type        string
	Name        string
	TriggeredBy string
	// Priority ist der Vorrang der Gruppe, aus der die Regel stammt
	// (domain.ServerGroup.Priority; kleiner = stärker, System-Gruppe am
	// schwächsten).
	Priority int
	// MaxWait ist der Takt des eigenen Zeitplans. Wer länger wartet, wird vom
	// nächsten Durchgang überholt und deshalb verworfen. 0 = gar nicht warten.
	MaxWait time.Duration
}

// StartOrQueue startet einen Zeitplan-Lauf - oder reiht ihn ein und wartet,
// bis der Server frei ist.
//
// Das ist der Unterschied zu Start: Eine unmittelbare Aktion bekommt sofort
// ErrServerBusy, weil jemand davorsteht und auf eine Antwort wartet. Ein
// Zeitplan-Lauf hat es nicht eilig - er hat einen Takt. Ihn wegzuwerfen, nur
// weil zufällig gerade ein anderer Lauf aktiv war, hieß bisher: Der
// nächtliche System-Sync fiel für die Server aus, auf denen um vier Uhr noch
// der Health-Check lief. Jetzt reiht er sich ein.
//
// Der Aufruf BLOCKIERT, bis der Job läuft oder feststeht, dass er nicht mehr
// läuft. Der Aufrufer darf dabei keine Ausführungs-Slots halten - sonst
// blockierte ein Wartender die Arbeit an ganz anderen Servern.
func (s *JobService) StartOrQueue(in QueuedStart) (*domain.Job, error) {
	job, wait, err := s.enqueue(in)
	if err == nil {
		s.publishBusy(job, true) // läuft oder steht in der Schlange - der Server ist belegt
	}
	if err != nil || wait == nil {
		return job, err // sofort gestartet oder abgelehnt
	}

	timer := time.NewTimer(in.MaxWait)
	defer timer.Stop()
	select {
	case err := <-wait.ready:
		return wait.job, err
	case <-timer.C:
		// Zu lange gewartet - aber vielleicht ist er in genau diesem Moment
		// gestartet worden. Wer das Rennen verliert, bekommt seinen Job.
		if s.dropQueued(in.ServerID, wait, s.supersededReason(in.MaxWait)) {
			return nil, ErrJobSuperseded
		}
		return wait.job, <-wait.ready
	}
}

// supersededReason begründet, warum ein wartender Zeitplan-Lauf verworfen wird.
func (s *JobService) supersededReason(waited time.Duration) string {
	if s.InMaintenance() {
		return "Übersprungen: hat " + waited.String() + " auf das Ende des LCM-Updates gewartet - " +
			"der nächste Durchgang dieses Zeitplans ist aktueller."
	}
	return "Übersprungen: hat " + waited.String() +
		" auf einen freien Server gewartet - der nächste Durchgang dieses Zeitplans ist aktueller."
}

// enqueue legt den Job an: entweder sofort laufend, oder wartend in der
// Warteschlange des Servers. wait == nil heißt „läuft bereits".
func (s *JobService) enqueue(in QueuedStart) (*domain.Job, *queuedJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	running, err := s.busyLocked(in.ServerID)
	if err != nil {
		return nil, nil, err
	}
	// Freie Bahn heißt: kein laufender Job UND niemand, der schon länger
	// wartet. Ohne die zweite Bedingung überholte ein frisch ausgelöster Lauf
	// die gesamte Warteschlange. Während der Wartung reiht sich jeder ein.
	held := s.maintenance
	if !running && len(s.queues[in.ServerID]) == 0 && !held {
		job, err := s.createLocked(&in.ServerID, in.RuleID, in.Type, in.Name, in.TriggeredBy, domain.JobStatusRunning)
		if err != nil {
			return nil, nil, err
		}
		s.active[job.ID] = &activeJob{serverID: job.ServerID}
		return job, nil, nil
	}

	// Derselbe Lauf steht schon an: Ein zweiter brächte nichts. Nach einem
	// einstündigen Update stünden sonst vier Health-Checks in der Schlange,
	// die alle dasselbe prüfen.
	if in.RuleID != nil {
		for _, q := range s.queues[in.ServerID] {
			if q.ruleID != nil && *q.ruleID == *in.RuleID {
				return nil, nil, ErrJobSuperseded
			}
		}
	}
	if in.MaxWait <= 0 {
		if held {
			return nil, nil, ErrMaintenance
		}
		return nil, nil, ErrServerBusy
	}

	job, err := s.createLocked(&in.ServerID, in.RuleID, in.Type, in.Name, in.TriggeredBy, domain.JobStatusPending)
	if err != nil {
		return nil, nil, err
	}
	q := &queuedJob{
		job: job, ruleID: in.RuleID, priority: in.Priority,
		since: time.Now(), ready: make(chan error, 1),
	}
	s.queues[in.ServerID] = insertByPriority(s.queues[in.ServerID], q)
	slog.Debug("job queued", "job", job.ID, "name", in.Name,
		"priority", in.Priority, "position", positionOf(s.queues[in.ServerID], q),
		"queue_length", len(s.queues[in.ServerID]), "max_wait", in.MaxWait.String())
	return job, q, nil
}

// positionOf liefert den Platz eines Wartenden in der Schlange (1-basiert) -
// für das Debug-Protokoll, damit die Reihenfolge nachvollziehbar ist.
func positionOf(queue []*queuedJob, q *queuedJob) int {
	for i, other := range queue {
		if other == q {
			return i + 1
		}
	}
	return 0
}

// insertByPriority fügt einen Wartenden an seiner Stelle ein: stärkster
// Vorrang zuerst, bei gleichem Vorrang der zuerst Ausgelöste.
//
// Eingefügt statt hinterher sortiert, damit die Reihenfolge zu jedem Zeitpunkt
// gilt - auch wenn zwischen zwei Einreihungen ein Job weitergegeben wird.
func insertByPriority(queue []*queuedJob, q *queuedJob) []*queuedJob {
	at := len(queue)
	for i, other := range queue {
		if q.priority < other.priority ||
			(q.priority == other.priority && q.since.Before(other.since)) {
			at = i
			break
		}
	}
	queue = append(queue, nil)
	copy(queue[at+1:], queue[at:])
	queue[at] = q
	return queue
}

// dropQueued nimmt einen Wartenden aus der Schlange und schließt seinen Job
// mit Begründung ab. false heißt: Er stand nicht mehr drin - er wurde soeben
// gestartet, und der Aufrufer hat das Rennen verloren.
func (s *JobService) dropQueued(serverID uint, q *queuedJob, reason string) bool {
	s.mu.Lock()
	queue := s.queues[serverID]
	at := -1
	for i, other := range queue {
		if other == q {
			at = i
			break
		}
	}
	if at < 0 {
		s.mu.Unlock()
		return false
	}
	s.queues[serverID] = append(queue[:at], queue[at+1:]...)
	s.mu.Unlock()

	s.closeQueued(q, reason)
	return true
}

// DropQueued verwirft alle wartenden Läufe eines Servers - etwa, weil er
// abgebaut wird.
func (s *JobService) DropQueued(serverID uint, reason string) {
	s.mu.Lock()
	queue := s.queues[serverID]
	delete(s.queues, serverID)
	s.mu.Unlock()

	for _, q := range queue {
		s.closeQueued(q, reason)
		q.ready <- ErrJobSuperseded
	}
}

// closeQueued schließt den Job eines aus der Schlange genommenen Wartenden.
func (s *JobService) closeQueued(q *queuedJob, reason string) {
	now := time.Now()
	q.job.Status = domain.JobStatusBlocked
	q.job.FinishedAt = &now
	q.job.Output = reason
	if err := s.jobs.Update(q.job); err != nil {
		slog.Error("queued job could not be closed", "job", q.job.ID, "error", err)
	}
	s.publishFinished(q.job, false)
}

// startNext gibt den Server an den nächsten Wartenden weiter. Aufzurufen,
// sobald ein Job endet - von dort aus fließt die Schlange.
func (s *JobService) startNext(serverID uint) {
	s.mu.Lock()
	queue := s.queues[serverID]
	if len(queue) == 0 || s.maintenance {
		s.mu.Unlock()
		return // während der Wartung bleibt die Schlange stehen, EndMaintenance stößt sie an
	}
	// Auch hier prüfen: Zwischen dem Ende des einen und der Weitergabe kann
	// eine unmittelbare Aktion dazwischengegangen sein. Sie darf vor, aber
	// nicht neben dem Wartenden laufen.
	running, err := s.busyLocked(serverID)
	if err != nil || running {
		s.mu.Unlock()
		return
	}
	next := queue[0]
	s.queues[serverID] = queue[1:]
	now := time.Now()
	next.job.Status = domain.JobStatusRunning
	next.job.StartedAt = &now
	s.active[next.job.ID] = &activeJob{serverID: next.job.ServerID}
	s.mu.Unlock()

	err = s.jobs.Update(next.job)
	if err != nil {
		s.mu.Lock()
		delete(s.active, next.job.ID)
		s.mu.Unlock()
		slog.Error("queued job could not be started", "job", next.job.ID, "error", err)
	} else {
		slog.Info("queued job started", "job", next.job.ID, "name", next.job.Name,
			"waited", time.Since(next.since).Round(time.Second).String())
		s.publishBusy(next.job, true)
	}
	next.ready <- err
}

// QueuedForServer liefert die wartenden Jobs eines Servers in der Reihenfolge,
// in der sie an die Reihe kommen - für die Anzeige „was steht an".
func (s *JobService) QueuedForServer(serverID uint) []domain.Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.Job, 0, len(s.queues[serverID]))
	for _, q := range s.queues[serverID] {
		out = append(out, *q.job)
	}
	return out
}

// AttachCloser hängt eine offene Verbindung an einen laufenden Job - beim
// Abbruch (manuell oder Watchdog) wird sie zwangsweise geschlossen, wodurch
// ein hängendes Remote-Kommando sofort mit Fehler zurückkehrt. Wurde der Job
// bereits abgebrochen, wird die Verbindung direkt geschlossen (Abbruch war
// schneller als der Verbindungsaufbau).
func (s *JobService) AttachCloser(jobID string, closer io.Closer) {
	if closer == nil {
		return
	}
	s.mu.Lock()
	entry, ok := s.active[jobID]
	if ok && !entry.finalized {
		entry.closers = append(entry.closers, closer)
		serverID := entry.serverID
		s.mu.Unlock()
		// Ab der ersten Verbindung ist der Job überwacht: Von jetzt an muss
		// er Lebenszeichen liefern, sonst greift der Watchdog.
		s.startWatching(jobID)
		s.watchProgress(jobID, serverID)
		return
	}
	finalized := ok && entry.finalized
	s.mu.Unlock()
	if finalized {
		_ = closer.Close()
	}
}

// startWatching nimmt einen Job in die Überwachung auf.
func (s *JobService) startWatching(jobID string) {
	s.activityMu.Lock()
	s.activity[jobID] = time.Now()
	s.activityMu.Unlock()
}

// stopWatching nimmt einen abgeschlossenen Job aus der Überwachung.
func (s *JobService) stopWatching(jobID string) {
	s.activityMu.Lock()
	delete(s.activity, jobID)
	delete(s.progress, jobID)
	s.activityMu.Unlock()
}

// MarkActivity hält fest, dass der Job gerade arbeitet: Ausgabe der
// Gegenseite, Beginn oder Ende eines Kommandos, ein Takt einer Warteschleife.
// Der Watchdog bricht nur ab, was sich über die erlaubte Stille hinaus gar
// nicht mehr meldet - eine feste Maximaldauer gibt es nicht, weil sie einen
// langsamen Rechner und einen hängenden Prozess nicht unterscheiden kann.
//
// Nicht überwachte und bereits abgeschlossene Jobs sind ein No-Op: Der Eintrag
// entsteht mit der ersten Verbindung und verschwindet mit dem Abschluss.
func (s *JobService) MarkActivity(jobID string) {
	s.activityMu.Lock()
	if _, ok := s.activity[jobID]; ok {
		s.activity[jobID] = time.Now()
	}
	s.activityMu.Unlock()
	s.reportProgress(jobID)
}

// lastActivity liefert das letzte Lebenszeichen eines Jobs. ok=false, wenn er
// nicht überwacht wird - dann gibt es nichts abzubrechen.
func (s *JobService) lastActivity(jobID string) (time.Time, bool) {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	at, ok := s.activity[jobID]
	return at, ok
}

// Complete schließt einen Job ab: Output (exakter Konsolen-Output),
// Exit-Code und Erfolg/Fehlschlag werden permanent protokolliert.
// Wurde der Job zwischenzeitlich abgebrochen (Abort/Watchdog), ist die
// DB-Zeile bereits finalisiert - dann wird sie nicht mehr überschrieben.
func (s *JobService) Complete(job *domain.Job, output string, exitCode *int, runErr error) {
	s.complete(job, output, exitCode, runErr, false)
}

// CompleteSkipped schließt einen Job als Erfolg ab, der nichts ausgeführt hat
// und den Server nie kontaktierte (Demo-Server, eingeschränkter Modus,
// nicht zutreffender Gerätetyp, nichts zu tun). Für den Benutzer ist das ein
// grüner Job, für die Betriebsfähigkeit aber kein Beweis: Er erreichte weder
// den Server noch hat er eine Aktion durchgeführt - ein fehlgeschlagenes
// Update oder eine kaputte Verbindung bliebe sonst durch ihn „geheilt".
func (s *JobService) CompleteSkipped(job *domain.Job, output string) {
	s.complete(job, output, ptrInt(0), nil, true)
}

func (s *JobService) complete(job *domain.Job, output string, exitCode *int, runErr error, skipped bool) {
	s.mu.Lock()
	entry := s.active[job.ID]
	delete(s.active, job.ID)
	aborted := entry != nil && entry.finalized
	s.mu.Unlock()
	s.stopWatching(job.ID)
	// Der Server ist frei - der nächste Wartende darf. Nach einem Abbruch
	// hat abort() ihn schon weitergegeben; ein zweites Freigeben gäbe ihn an
	// einen weiteren Wartenden, während der erste bereits läuft.
	if !aborted {
		defer s.releaseServer(job)
	}
	// Die Meldung kommt nach dem Verwerfen der Ampel (onFinished läuft als
	// Erstes) und vor der Weitergabe an den nächsten Wartenden. Bei einem
	// Abbruch hat abort() schon gemeldet.
	defer func() {
		if !aborted {
			s.publishFinished(job, true)
		}
	}()
	if s.onFinished != nil {
		defer s.onFinished(job.ServerID)
	}
	if aborted {
		return
	}

	now := time.Now()
	job.FinishedAt = &now
	// Secrets aus dem Job-Output entfernen, bevor er (at-rest unverschlüsselt)
	// in jobs.output gespeichert wird - dieselbe Redaction wie im SSH-Protokoll.
	// Ein Kommando einer Custom-Aktion/Regel könnte sonst ein Passwort ausgeben.
	output = redactSecrets(output)
	job.Output = output
	job.ExitCode = exitCode
	if runErr != nil {
		job.Status = domain.JobStatusFailed
		// Das strukturierte exit_code-Feld muss den Fehlschlag widerspiegeln:
		// NIE null (836 von 849 fehlgeschlagenen Jobs im Langzeittest) und
		// NIE 0 (dort las ein Aufrufer, der auf exit_code==0 prüft, einen
		// Erfolg). Ein echter, von Null verschiedener Code (z.B. 3 aus einer
		// Custom Action) bleibt erhalten; fehlt er oder ist er 0, tritt ein
		// Sentinel an seine Stelle (R2-065).
		if exitCode == nil || *exitCode == 0 {
			code := 1
			job.ExitCode = &code
		}
		if output != "" {
			job.Output = output + "\n"
		}
		job.Output += "FEHLER: " + redactSecrets(runErr.Error())
	} else {
		job.Status = domain.JobStatusSuccess
	}
	_ = s.jobs.Update(job)
	// Vor onFinished (deferred): Der Statuscache wird erst danach verworfen und
	// die Ampel mit der neuen Betriebsfähigkeit neu berechnet.
	s.reportOutcome(JobOutcome{Job: job, Skipped: skipped})
}

// AppendNote hängt einem beendeten Job einen Hinweis an, etwa zu einem Schritt,
// den LCM erst danach ausführt.
func (s *JobService) AppendNote(jobID, note string) error {
	job, err := s.jobs.FindByID(repositories.ScopeAll(), jobID)
	if err != nil {
		return err
	}
	job.Output += "\n" + redactSecrets(note)
	return s.jobs.Update(job)
}

// reportOutcome meldet das Ergebnis an den Abonnenten, falls es einen gibt.
func (s *JobService) reportOutcome(o JobOutcome) {
	if s.onOutcome != nil {
		s.onOutcome(o)
	}
}

// OnOutcome meldet künftig das Ergebnis jedes Jobs an fn (siehe onOutcome).
func (s *JobService) OnOutcome(fn func(JobOutcome)) {
	s.onOutcome = fn
}

// OnFinished meldet künftig das Ende jedes Jobs an fn (siehe onFinished).
func (s *JobService) OnFinished(fn func(serverID *uint)) {
	s.onFinished = fn
}

// HistoryFiltered liefert die gefilterte, seitenweise Job-Historie samt
// Gesamtanzahl.
func (s *JobService) HistoryFiltered(scope repositories.AccessScope, f repositories.JobFilter) ([]domain.Job, int64, error) {
	return s.jobs.HistoryFiltered(scope, f)
}

// JobItem ist ein Eintrag der Job-Liste: der Job (ohne Ausgabe) mit dem Namen
// seines Servers und der Laufzeit.
type JobItem struct {
	domain.Job
	ServerName string `json:"server_name"`
	// DurationSeconds ist leer, solange der Job nicht gestartet und beendet ist.
	DurationSeconds *int64 `json:"duration_seconds"`
}

// List liefert die gefilterte Seite der Job-Liste als Einträge samt Gesamtzahl.
func (s *JobService) List(scope repositories.AccessScope, f repositories.JobFilter) ([]JobItem, int64, error) {
	jobs, total, err := s.jobs.HistoryFiltered(scope, f)
	if err != nil {
		return nil, 0, err
	}
	items := make([]JobItem, len(jobs))
	for i := range jobs {
		items[i] = JobItem{Job: jobs[i]}
		if jobs[i].Server != nil {
			items[i].ServerName = jobs[i].Server.Name
		}
		items[i].Server = nil // die Liste trägt nur den Namen
		if start, end := jobs[i].StartedAt, jobs[i].FinishedAt; start != nil && end != nil {
			seconds := int64(end.Sub(*start).Seconds())
			items[i].DurationSeconds = &seconds
		}
	}
	return items, total, nil
}

// FilterOptions liefert distinkte Typen und Auslöser für die Filter-Dropdowns.
func (s *JobService) FilterOptions(scope repositories.AccessScope, serverID uint) (types, triggeredBy []string, err error) {
	return s.jobs.FilterOptions(scope, serverID)
}

// ConsoleOutput liefert den exakten Stdout/Stderr-Output eines Jobs
// zur Fehleranalyse im Web-Interface.
func (s *JobService) ConsoleOutput(scope repositories.AccessScope, id string) (*domain.Job, string, error) {
	job, err := s.jobs.FindByID(scope, id)
	if err != nil {
		return nil, "", err
	}
	return job, job.Output, nil
}

// CleanupOlderThan setzt die Log-Retention um (Default 90 Tage).
func (s *JobService) CleanupOlderThan(days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	return s.jobs.DeleteOlderThan(cutoff)
}

// ReplaceRoutineOutputOlderThan entfernt die Ausgaben der Routine-Jobs
// (Health-Check, Alarm-Auswertung) nach ihrer kurzen Frist.
func (s *JobService) ReplaceRoutineOutputOlderThan(cutoff time.Time) (int64, error) {
	return s.jobs.ReplaceOutputOlderThan(domain.RoutineJobTypes, cutoff, domain.RoutineOutputRemoved)
}

// RunningForServer liefert den aktuell laufenden Job eines Servers (nil,
// wenn keiner läuft) - für die Laufender-Job-Anzeige im Server-Detail.
func (s *JobService) RunningForServer(serverID uint) (*domain.Job, error) {
	return s.jobs.RunningForServer(serverID)
}

// Status liefert den aktuellen Zustand eines Jobs (systemintern, ohne
// Scope-Prüfung) - z.B. um im Bulk-Update auf den Abschluss zu warten.
func (s *JobService) Status(id string) (*domain.Job, error) {
	return s.jobs.FindByID(repositories.ScopeAll(), id)
}

// Abort bricht einen laufenden Job manuell ab (Aufhebung der Server-Sperre):
// die angehängten Verbindungen werden geschlossen und der Job als failed
// protokolliert. Die Sichtbarkeits-Prüfung läuft über den Scope des Aufrufers.
func (s *JobService) Abort(scope repositories.AccessScope, id, actor string) (*domain.Job, error) {
	job, err := s.jobs.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	switch job.Status {
	case domain.JobStatusRunning:
		return s.abort(job, actor, "Manuell abgebrochen von "+actor+" - die Server-Sperre wurde aufgehoben.")
	case domain.JobStatusPending:
		// Ein Wartender lässt sich ebenso abbrechen wie ein laufender: Er
		// steht sichtbar in der Liste, also muss man ihn dort auch wieder
		// herausnehmen können. Eine Sperre gibt er nicht frei - er hatte nie
		// eine.
		return s.abort(job, actor, "Manuell aus der Warteschlange genommen von "+actor+".")
	default:
		return nil, ErrJobNotRunning
	}
}

// abort finalisiert einen laufenden Job als failed und schließt seine
// Verbindungen. Das finalized-Flag sorgt dafür, dass ein späteres Complete
// der (ggf. noch laufenden) Goroutine die Zeile nicht mehr überschreibt.
func (s *JobService) abort(job *domain.Job, actor, reason string) (*domain.Job, error) {
	s.mu.Lock()
	entry := s.active[job.ID]
	var closers []io.Closer
	if entry != nil {
		if entry.finalized {
			s.mu.Unlock()
			return nil, ErrJobNotRunning
		}
		entry.finalized = true
		closers = entry.closers
		entry.closers = nil
	}
	s.mu.Unlock()
	s.stopWatching(job.ID)

	if entry == nil {
		// Kein Laufzeit-Handle (mehr): Der Job könnte soeben regulär beendet
		// worden sein - Status neu laden, damit kein Erfolg überschrieben wird.
		fresh, err := s.jobs.FindByID(repositories.AccessScope{All: true}, job.ID)
		if err != nil {
			return nil, err
		}
		switch fresh.Status {
		case domain.JobStatusRunning:
		case domain.JobStatusPending:
			// Ein Wartender lässt sich ebenfalls abbrechen - er steht
			// sichtbar in der Liste, also muss man ihn auch wieder
			// herausnehmen können. Er hält keine Verbindung; frei wird nur
			// sein Platz in der Schlange.
			s.removeFromQueue(fresh)
		default:
			return nil, ErrJobNotRunning
		}
		job = fresh
	}

	// Verbindungen zwangsweise schließen: hängende Remote-Kommandos kehren
	// damit sofort mit Transportfehler zurück, die Goroutine endet sauber.
	for _, c := range closers {
		_ = c.Close()
		appendAbortReport(job, c)
	}

	wasRunning := job.Status == domain.JobStatusRunning
	now := time.Now()
	job.FinishedAt = &now
	job.Status = domain.JobStatusAborted
	if job.Output != "" {
		job.Output += "\n"
	}
	job.Output += "ABGEBROCHEN: " + reason
	if err := s.jobs.Update(job); err != nil {
		return nil, err
	}
	if s.audit != nil {
		// Job-UUID + Name im details, da entity_id (INTEGER) die UUID nicht
		// fassen kann (R2-067). Watchdog-Abbruch trägt den Actor
		// "job-watchdog", damit er im Protokoll vom manuellen Abbruch
		// unterscheidbar ist.
		s.audit.Log(actor, "job.abort", "job", 0,
			"job "+job.ID+" ("+job.Name+"): "+reason)
	}
	// Nur der Watchdog-Abbruch sagt etwas über den Server (der Lauf hing); ein
	// manueller Abbruch ist eine Entscheidung des Benutzers.
	if actor == watchdogActor {
		s.reportOutcome(JobOutcome{Job: job, ByWatchdog: true})
	}
	s.publishFinished(job, wasRunning)
	s.releaseServer(job)
	return job, nil
}

// abortWait ist der Closer für Arbeit, die sich nicht mitten im Aufruf
// abschneiden lässt: Close bricht ctx ab und wartet, bis die Arbeit working
// wieder freigibt. Erst dann gibt abort() den Server frei. report schreibt
// die Arbeit vor dem Freigeben, abort() hängt ihn ans Protokoll.
type abortWait struct {
	ctx     context.Context
	cancel  context.CancelFunc
	working sync.Mutex
	report  string
}

func newAbortWait() *abortWait {
	ctx, cancel := context.WithCancel(context.Background())
	return &abortWait{ctx: ctx, cancel: cancel}
}

// Close erfüllt io.Closer.
func (a *abortWait) Close() error {
	a.cancel()
	a.working.Lock()
	defer a.working.Unlock()
	return nil
}

// appendAbortReport hängt an, wie weit die Arbeit beim Abbruch war.
func appendAbortReport(job *domain.Job, closer io.Closer) {
	wait, ok := closer.(*abortWait)
	if !ok {
		return
	}
	wait.working.Lock()
	defer wait.working.Unlock()
	if job.Output != "" && wait.report != "" {
		job.Output += "\n"
	}
	job.Output += redactSecrets(wait.report)
}

// removeFromQueue nimmt einen wartenden Job aus der Schlange seines Servers -
// ohne seine Zeile anzufassen; die schließt der Aufrufer.
func (s *JobService) removeFromQueue(job *domain.Job) {
	if job.ServerID == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queue := s.queues[*job.ServerID]
	for i, q := range queue {
		if q.job.ID != job.ID {
			continue
		}
		s.queues[*job.ServerID] = append(queue[:i], queue[i+1:]...)
		// Den Wartenden aufwecken, sonst hinge seine Goroutine bis zum
		// Ablauf seiner Frist.
		q.ready <- ErrJobSuperseded
		return
	}
}

// releaseServer gibt den Server eines beendeten Jobs an den nächsten
// Wartenden weiter. Serverlose System-Jobs (Backup, Cleanup) haben keine
// Warteschlange.
func (s *JobService) releaseServer(job *domain.Job) {
	if job != nil && job.ServerID != nil {
		s.startNext(*job.ServerID)
	}
}

// SelfUpdateRecovery beschreibt den einen Job-Abbruch, der keiner ist: Der
// Lauf hat LCM selbst aktualisiert, der Dienst wurde dabei neu gestartet und
// hat seine eigene Verbindung verloren. Match erkennt die betroffenen Jobs,
// Note begründet den Abschluss im Protokoll.
type SelfUpdateRecovery struct {
	Match func(*domain.Job) bool
	Note  string
	// Outcome liefert, falls vorhanden, das Ergebnis des abgekoppelten
	// Paketlaufs zum Job (hostPackageOutcome): Text fürs Protokoll und den
	// Exit-Code, nil solange der Lauf noch nicht fertig ist. Optional.
	Outcome func(*domain.Job) (text string, exitCode *int)
}

// complete schließt einen vom Update abgeschnittenen Job ab. Ohne Ergebnis
// des abgekoppelten Laufs gilt der Versionswechsel als Beleg für den Erfolg;
// liegt eines vor, entscheidet sein Exit-Code - auch ein Lauf, der LCM
// aktualisiert hat, kann danach an einem anderen Paket gescheitert sein.
func (r *SelfUpdateRecovery) complete(job *domain.Job) {
	job.Status = domain.JobStatusSuccess
	job.ExitCode = new(int) // 0 - der Lauf hat sein Ziel erreicht
	job.Output += r.Note
	if r.Outcome == nil {
		return
	}
	text, code := r.Outcome(job)
	if text != "" {
		job.Output += "\n\n" + text
	}
	if code != nil && *code != 0 {
		job.Status = domain.JobStatusFailed
		job.ExitCode = code
	}
}

// FailInterruptedOnStartup räumt verwaiste Jobs nach einem Dienst-Neustart
// auf: alle noch als laufend/wartend markierten Einträge werden abgeschlossen.
// Ohne diesen Schritt hielte ein beim Neustart unterbrochener Job die
// Server-Sperre für immer (Jobs laufen nur im Prozess - nach einem Neustart
// KANN keiner mehr legitim laufen). VOR dem Scheduler-Start aufrufen.
//
// Regelfall ist „failed": der Job hat sein Ziel nachweislich nicht erreicht.
// self (optional, nil = kein Versionswechsel bei diesem Start) hebt den
// Sonderfall heraus, in dem genau das Gegenteil gilt - das Update, das den
// Dienst mitgenommen hat, ist durchgelaufen, sonst liefe jetzt nicht die neue
// Version. Solche Jobs als Fehler zu melden, wäre schlicht falsch.
func (s *JobService) FailInterruptedOnStartup(self *SelfUpdateRecovery) {
	// Meldet bewusst kein OnOutcome: Der Dienst-Neustart ist nicht Schuld des
	// Servers und darf seine Betriebsfähigkeit nicht verschlechtern.
	jobs, err := s.jobs.FindUnfinished()
	if err != nil {
		slog.Error("orphaned jobs could not be determined", "error", err)
		return
	}
	var failed, selfUpdate, queued int
	for i := range jobs {
		job := &jobs[i]
		now := time.Now()
		job.FinishedAt = &now
		if job.Output != "" {
			job.Output += "\n"
		}
		switch {
		case job.Status == domain.JobStatusPending:
			// Er stand nur in der Warteschlange und hat nie gelaufen - ihn als
			// Fehlschlag zu melden, wäre schlicht falsch. Sein Zeitplan holt
			// ihn beim nächsten Durchgang ohnehin nach.
			job.Status = domain.JobStatusBlocked
			job.Output += "Nicht ausgeführt: stand beim Dienst-Neustart noch in der Warteschlange."
			queued++
		case self != nil && self.Match != nil && self.Match(job):
			self.complete(job)
			selfUpdate++
		case job.AgentRequestID != "":
			// Der Agent führt das Kommando zu Ende; die Kennung bleibt stehen,
			// damit sein Ergebnis den Job findet (LateResult). Fehlgeschlagen
			// gilt er trotzdem - nur so wird die Server-Sperre frei.
			job.Status = domain.JobStatusFailed
			job.Output += "UNTERBROCHEN: LCM wurde neu gestartet, während der Agent das Kommando ausführte. " +
				"Der Agent führt es zu Ende; sein Ergebnis wird hier nachgetragen, sobald er sich wieder meldet."
			failed++
		default:
			job.Status = domain.JobStatusFailed
			job.Output += "ABGEBROCHEN: Vom Dienst-Neustart unterbrochen - die Server-Sperre wurde aufgehoben."
			failed++
		}
		if err := s.jobs.Update(job); err != nil {
			slog.Error("orphaned job could not be completed", "job", job.ID, "error", err)
		}
		// Ein Laufzeit-Handle gibt es nach einem echten Neustart nicht; bleibt
		// doch eines stehen, hielte es die Sperre (busyLocked) über den Abschluss
		// hinaus fest.
		s.mu.Lock()
		delete(s.active, job.ID)
		s.mu.Unlock()
	}
	if failed > 0 {
		slog.Warn("orphaned jobs marked as failed after restart", "count", failed)
	}
	if selfUpdate > 0 {
		slog.Info("orphaned jobs completed as self-update after restart", "count", selfUpdate)
	}
	if queued > 0 {
		slog.Info("queued jobs discarded after restart", "count", queued)
	}
}

// DefaultJobIdleTimeout ist die erlaubte Stille, solange die Einstellungen
// nicht lesbar sind - großzügig gewählt: Im Zweifel ist ein Lauf, der noch
// arbeiten könnte, weniger schädlich als ein grundlos abgeschnittener.
const DefaultJobIdleTimeout = 30 * time.Minute

// JobIdleLimit baut die Nachschlagefunktion für RunWatchdog: Sie liefert die
// erlaubte Stille eines Jobs aus den globalen Einstellungen - für Jobs auf
// schwacher Hardware den größeren Wert, weil dort lange stille Phasen zum
// Normalbetrieb gehören (siehe domain.Server.IsSlowHardware).
//
// Jobs auf Agent-Servern mit dauerhaften Jobs (jobs-v2) überwacht der Watchdog
// nicht: Dort beurteilt der Agent selbst, ob ein Kommando noch arbeitet (er
// sieht den Prozess), und ein laufendes Kommando wird nie von LCM abgebrochen.
// Die Frist gilt für SSH und für ältere Agenten, deren hängendes Kommando den
// Server sonst für immer festhielte.
func JobIdleLimit(settings *repositories.SettingsRepository, servers *repositories.ServerRepository) func(*domain.Job) time.Duration {
	return func(job *domain.Job) time.Duration {
		var server *domain.Server
		if job.ServerID != nil {
			if found, err := servers.FindByIDUnscoped(*job.ServerID); err == nil {
				server = found
			}
		}
		if server != nil && server.IsAgent() && server.Agent().Supports(agentcaps.FeatureDurableJobs) {
			return 0
		}
		st, err := settings.Get()
		if err != nil {
			return DefaultJobIdleTimeout
		}
		if st.JobIdleTimeoutMinutes <= 0 {
			return 0 // Watchdog aus
		}
		minutes := st.JobIdleTimeoutMinutes
		if server != nil && server.IsSlowHardware() {
			minutes = st.JobIdleTimeoutSlowMinutes
		}
		return time.Duration(domain.ClampJobIdleTimeout(minutes)) * time.Minute
	}
}

// watchdogInterval ist der Prüfabstand des Job-Watchdogs.
const watchdogInterval = time.Minute

// RunWatchdog bricht Jobs ab, die keine Lebenszeichen mehr geben, und gibt
// damit die Server-Sperre wieder frei. Läuft als Goroutine über die gesamte
// Prozess-Lebensdauer.
//
// Maßgeblich ist die STILLE, nicht die Gesamtdauer: Solange auf der Gegenseite
// Ausgabe entsteht, arbeitet der Lauf - ob er dafür zehn Minuten oder sechs
// Stunden braucht, ist die Sache des Rechners, nicht die des Watchdogs. Ein
// Upgrade über 200 Pakete auf einem alten Raspberry Pi ist kein Fehlerfall;
// eine feste Maximaldauer hätte genau diesen Lauf mitten im dpkg-Durchgang
// abgeschnitten. Umgekehrt ist ein apt, das seit einer halben Stunde auf einen
// dpkg-Lock wartet, auch dann tot, wenn die Frist noch lange nicht um wäre.
//
// idleLimit liefert die erlaubte Stille für einen Job (0 = nicht überwachen)
// - sie hängt am Ziel-Server, weil schwache Hardware längere stille Phasen
// hat (siehe domain.Server.IsSlowHardware).
func (s *JobService) RunWatchdog(idleLimit func(job *domain.Job) time.Duration) {
	ticker := time.NewTicker(watchdogInterval)
	defer ticker.Stop()
	for range ticker.C {
		running, err := s.jobs.FindRunning()
		if err != nil {
			slog.Error("job watchdog: running jobs not determinable", "error", err)
			continue
		}
		for i := range running {
			s.abortIfStalled(&running[i], idleLimit)
		}
	}
}

// abortIfStalled bricht einen Job ab, wenn seit dem letzten Lebenszeichen
// mehr Zeit vergangen ist, als für ihn erlaubt ist.
func (s *JobService) abortIfStalled(job *domain.Job, idleLimit func(job *domain.Job) time.Duration) {
	limit := idleLimit(job)
	if limit <= 0 {
		return
	}
	last, ok := s.lastActivity(job.ID)
	if !ok {
		return // kein Laufzeit-Handle oder keine Quelle für Lebenszeichen
	}
	idle := time.Since(last)
	if idle < limit {
		return
	}
	reason := "Ohne Lebenszeichen: seit " + idle.Round(time.Second).String() +
		" kam keine Ausgabe mehr (erlaubt sind " + limit.String() +
		") - der Lauf gilt als hängend, die Server-Sperre wurde aufgehoben."
	if _, err := s.abort(job, watchdogActor, reason); err != nil {
		if !errors.Is(err, ErrJobNotRunning) {
			slog.Error("job watchdog: abort failed", "job", job.ID, "error", err)
		}
		return
	}
	slog.Warn("job watchdog: job aborted after silence",
		"job", job.ID, "name", job.Name, "idle", idle.String(), "idle_limit", limit.String())
}
