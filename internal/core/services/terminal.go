package services

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	"LCM/internal/core/agentcaps"
	"LCM/internal/core/domain"
	"LCM/internal/core/events"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Web-Konsole: eine interaktive Shell auf einem verwalteten Server, im Browser.
//
// Das ist die eingriffsstärkste Funktion, die LCM hat, und sie verändert seine
// Zusage: Bis hierher führte LCM DEFINIERTE Aktionen aus, jede einzelne im
// Protokoll. Eine Konsole heißt, dass jemand mit dem passenden Recht über
// LCMs Schlüssel eine Root-Shell auf jedem verwalteten Server bekommt.
//
// Deshalb hängen an ihr drei Schlösser, und keines davon ist Zierrat:
//
//   - eine EIGENE Berechtigung (servers:console), die nicht in servers:write
//     mitgeliefert wird und im Auslieferungszustand nur bei admin liegt;
//   - ein globaler Schalter, mit dem ein Betreiber die Fähigkeit ganz aus dem
//     Haus nehmen kann;
//   - der Mitschnitt jeder Sitzung (siehe recordingTerminal) - ohne ihn hätte
//     die Beweiskette ihr Loch genau dort, wo am meisten möglich ist.
//
// Eine Sitzung sperrt den Server nicht: Sie belegt einen eigenen Konsolen-Platz
// (siehe connectTerminal), nicht den Exec-Slot. Zeitpläne, Updates und Aktionen
// laufen daneben weiter; treffen apt-Läufe aufeinander, wartet LCM auf die
// Paketverwaltung.

// ErrTerminalDisabled: Der Betreiber hat die Konsole global abgeschaltet.
var ErrTerminalDisabled = errors.New("die web-konsole ist auf dieser installation abgeschaltet")

// ErrTerminalNotPossible: Auf diesem Server gibt es keine Konsole - Demo-Server
// werden nie kontaktiert, Synology DSM hat keine Shell.
var ErrTerminalNotPossible = errors.New("auf diesem server ist keine konsole möglich")

// ErrTerminalAgentOutdated: Der Agent des Servers kennt die Konsole noch nicht
// (meldet die Fähigkeit nicht) und muss erst aktualisiert werden.
var ErrTerminalAgentOutdated = errors.New("der lcm-agent dieses servers kann noch keine konsole - bitte aktualisieren")

// ErrTerminalAgentDisabled: Der Betreiber hat die Konsole auf dem Server
// abgeschaltet (lcm-agent terminal off).
var ErrTerminalAgentDisabled = errors.New("die konsole ist auf diesem server abgeschaltet (lcm-agent terminal on schaltet sie ein)")

// TerminalIdleTimeout beendet eine Sitzung, in der nichts mehr getippt wird.
//
// Ohne sie hielte ein vergessener Browser-Tab eine Shell auf dem Server und
// einen seiner Konsolen-Plätze auf Dauer offen. Variable, damit Tests sie
// herunterdrehen können.
var TerminalIdleTimeout = 15 * time.Minute

// TerminalRecheckInterval ist der Takt, in dem eine offene Konsole prüft, ob
// ihr Inhaber sie noch haben darf - für jeden Weg, den kein Ereignis meldet
// (Kommandozeile, Ablauf, globaler Schalter). Variable für Tests.
var TerminalRecheckInterval = 10 * time.Second

// TerminalRecheckGrace ist, wie lange eine Konsole offen bleibt, wenn die
// Nachprüfung selbst scheitert (Datenbank kurz nicht erreichbar): Sofort zu
// trennen risse bei jedem Schluckauf die Arbeit ab, ohne Grenze bliebe die
// Konsole bei dauerhaftem Fehler ungeprüft offen. Variable für Tests.
var TerminalRecheckGrace = time.Minute

// ConsoleTerminal ist eine offene Web-Konsole.
type ConsoleTerminal interface {
	sshx.Terminal
	// Recheck meldet, dass sich etwas geändert hat und sofort neu zu prüfen
	// ist, ob die Konsole offen bleiben darf.
	Recheck() <-chan struct{}
}

// CheckConsole meldet, ob auf diesem Server für diesen Sichtbereich eine
// Konsole offen sein darf (nil: ja).
func (s *ServerService) CheckConsole(scope repositories.AccessScope, id uint) error {
	_, err := s.consoleServer(scope, id)
	return err
}

// RecheckConsoles lässt jede offene Konsole sofort prüfen, ob sie noch offen
// sein darf - nach jeder Änderung, die einen Entzug bedeuten kann.
func (s *ServerService) RecheckConsoles() { s.consoles.recheckAll() }

// consoleServer liefert den Server, wenn auf ihm eine Konsole erlaubt ist.
func (s *ServerService) consoleServer(scope repositories.AccessScope, id uint) (*domain.Server, error) {
	// Ohne verdrahtete Einstellungen bleibt die Konsole zu - siehe
	// WithSettings. Lieber eine Funktion, die nicht geht, als eine, die
	// entgegen dem Willen des Betreibers doch geht.
	if s.settings == nil {
		return nil, ErrTerminalDisabled
	}
	st, err := s.settings.Get()
	if err != nil {
		return nil, err
	}
	if !st.TerminalEnabled {
		return nil, ErrTerminalDisabled
	}
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	if err := terminalPossible(server); err != nil {
		return nil, err
	}
	return server, nil
}

// OpenTerminal öffnet eine interaktive Sitzung auf einem Server.
//
// Der Aufrufer MUSS die Sitzung schließen - daran hängen der Mitschnitt, die
// SSH-Verbindung, der Konsolen-Platz und der Eintrag in OpenConsoles.
func (s *ServerService) OpenTerminal(scope repositories.AccessScope, id uint, actor, term string, cols, rows int) (ConsoleTerminal, error) {
	server, err := s.consoleServer(scope, id)
	if err != nil {
		return nil, err
	}

	conn, err := s.connectTerminal(server)
	if err != nil {
		return nil, err
	}
	// Über den Recorder, nicht daran vorbei: Er legt die Sitzungszeile an und
	// hängt sich in den Ausgabestrom (siehe recordingConn.Terminal).
	conn = s.recorder.Record(conn, SessionContext{
		ServerID: server.ID, Actor: actor, Purpose: "terminal",
		Host: server.Host, User: server.ServiceUser,
	})

	tc, ok := conn.(sshx.TerminalConn)
	if !ok {
		conn.Close()
		return nil, ErrTerminalUnsupported
	}
	t, err := tc.Terminal(term, cols, rows)
	if err != nil {
		conn.Close()
		return nil, err
	}

	s.audit.Log(actor, "server.terminal.open", "server", id, server.Name)
	slog.Info("terminal opened", "server", server.Name, "actor", actor)
	recheck, unregister := s.registerConsole(id, actor)
	return &serverTerminal{Terminal: t, conn: conn, server: server.Name, actor: actor, audit: s.audit, id: id,
		recheck: recheck, unregister: unregister}, nil
}

// registerConsole trägt eine offene Konsole ein und meldet es als server.status:
// Wer die Seite des Servers offen hat, soll die Konsole sofort sehen (und nicht
// erst beim nächsten Nachfragen). Die Meldung heißt hier „an diesem Server hat
// sich etwas geändert, neu laden" - die Ampel selbst bleibt unberührt. Die
// zurückgegebene Funktion trägt wieder aus und meldet ebenso.
func (s *ServerService) registerConsole(id uint, actor string) (<-chan struct{}, func()) {
	recheck, remove := s.consoles.add(id, actor)
	s.bus.Publish(events.ServerStatus(&id))
	return recheck, func() {
		remove()
		s.bus.Publish(events.ServerStatus(&id))
	}
}

// OpenConsoles liefert die gerade offenen Web-Konsolen auf den Servern, die
// der Aufrufer sehen darf.
func (s *ServerService) OpenConsoles(scope repositories.AccessScope) ([]OpenConsole, error) {
	all := s.consoles.list()
	if scope.All || len(all) == 0 {
		return all, nil
	}
	visible, err := s.servers.FindAll(scope)
	if err != nil {
		return nil, err
	}
	allowed := make(map[uint]bool, len(visible))
	for _, srv := range visible {
		allowed[srv.ID] = true
	}
	out := all[:0]
	for _, c := range all {
		if allowed[c.ServerID] {
			out = append(out, c)
		}
	}
	return out, nil
}

// SetConsoleDisabled schaltet die Web-Konsole für einen Server ab oder wieder
// frei.
//
// Eigener Weg statt eines Feldes in den Einstellungen: Jene Route verlangt
// servers:write, und wer Server konfigurieren darf, soll über die Konsole
// nicht mitbestimmen - das Recht dafür liegt allein bei admin
// (PermServersConsole). Getrennte Route, getrenntes Recht.
func (s *ServerService) SetConsoleDisabled(scope repositories.AccessScope, id uint, disabled bool, actor string) error {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return err
	}
	if err := s.servers.UpdateFields(id, map[string]any{"console_disabled": disabled}); err != nil {
		return err
	}
	zustand := "frei"
	if disabled {
		zustand = "gesperrt"
	}
	s.audit.Log(actor, "server.console."+zustand, "server", id, server.Name)
	return nil
}

// terminalPossible prüft, ob dieser Servertyp überhaupt eine Shell hat.
func terminalPossible(server *domain.Server) error {
	var agentErr error
	if server.IsAgent() {
		agentErr = agentConsoleError(server)
	}
	switch {
	case server.ConsoleDisabled:
		// Für diesen Server ausdrücklich abgeschaltet. Die Prüfung steht hier
		// und nicht nur in der Oberfläche: Wer die Adresse kennt, bekommt
		// sonst trotzdem eine Fahrkarte.
		return ErrTerminalNotPossible
	case server.IsDemo:
		// Demo-Server sind erfunden - es gibt nichts, womit man sprechen könnte.
		return ErrTerminalNotPossible
	case server.IsSynologyDSM():
		// DSM verwaltet LCM über die Web-API; eine Shell ist dort nicht
		// vorgesehen und wäre auch nicht die Art, ein DSM zu bedienen.
		return ErrTerminalNotPossible
	case agentErr != nil:
		return agentErr
	case server.InMaintenance():
		// In Wartung heißt: bewusst außer Betrieb. Wer trotzdem heranwill,
		// beendet erst die Wartung - sonst hebelt die Konsole eine
		// Entscheidung aus, die jemand ausdrücklich getroffen hat.
		return ErrTerminalNotPossible
	}
	return nil
}

// agentConsoleError sagt, warum der Agent des Servers keine Konsole öffnet
// (nil, wenn er es kann). Die Frage beantwortet agentcaps an einer Stelle:
// Fähigkeit, Mindestversion, vom Betreiber abgeschaltet.
func agentConsoleError(server *domain.Server) error {
	support := server.Agent().Check(agentcaps.FeatureConsole)
	switch {
	case support.Supported:
		return nil
	case support.Reason == agentcaps.ReasonDisabled:
		// Der Betreiber des Servers hat es dort abgeschaltet.
		return ErrTerminalAgentDisabled
	default:
		// Älterer Agent: Er bekäme Rahmen, die er nicht kennt, und LCM
		// wartete ins Leere.
		return ErrTerminalAgentOutdated
	}
}

// serverTerminal schließt beim Beenden auch die Verbindung - und damit den
// Mitschnitt und den Konsolen-Platz des Servers - und trägt sich aus
// OpenConsoles aus. Close ist idempotent: Das Ende der Sitzung kann von
// beiden Seiten kommen (Browser weg, Shell beendet).
type serverTerminal struct {
	sshx.Terminal
	conn       sshx.Conn
	server     string
	actor      string
	audit      *AuditService
	id         uint
	recheck    <-chan struct{}
	unregister func()
	closeOnce  sync.Once
	closeErr   error
}

func (t *serverTerminal) Recheck() <-chan struct{} { return t.recheck }

func (t *serverTerminal) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = t.Terminal.Close() // schreibt den Mitschnitt
		t.conn.Close()                  // gibt den Konsolen-Platz frei
		t.unregister()
		if t.audit != nil {
			t.audit.Log(t.actor, "server.terminal.close", "server", t.id, t.server)
		}
		slog.Info("terminal closed", "server", t.server, "actor", t.actor)
	})
	return t.closeErr
}

// --- Einmal-Fahrkarten für den Verbindungsaufbau ------------------------------

// TerminalTickets vergibt kurzlebige Einmal-Fahrkarten, mit denen der Browser
// die WebSocket-Verbindung aufbaut.
//
// Der Umweg ist nötig, weil die WebSocket-Schnittstelle des Browsers keine
// eigenen Kopfzeilen setzen kann - der Anmelde-Token käme dort nicht an. Der
// naheliegende Ausweg wäre, ihn an die URL zu hängen; genau das verbietet
// sich: URLs stehen in Zugriffs- und Proxy-Protokollen, und dieser Token
// öffnet eine Root-Shell.
//
// Eine Fahrkarte ist deshalb das Gegenteil davon: Sie gilt dreißig Sekunden,
// genau einmal, für genau einen Server und genau die Anmeldung, mit der sie
// geholt wurde. Steht sie später in einem Protokoll, ist sie längst wertlos.
type TerminalTickets struct {
	store *ticketStore[terminalTicket]
}

// ConsoleLogin ist die Anmeldung, mit der eine Konsole geholt wurde. Sie wird
// beim Einlösen und danach, solange die Konsole offen ist, erneut geprüft.
type ConsoleLogin struct {
	UserID uint
	// Credential ist die öffentliche ID der Browser-Sitzung oder, mit ViaAPIKey,
	// der API-Schlüssel. Er bleibt nur im Speicher und wird nie protokolliert.
	Credential string
	ViaAPIKey  bool
}

type terminalTicket struct {
	login    ConsoleLogin
	serverID uint
	// viaCookie: Der Browser meldet sich per Cookie an und schickt es auch beim
	// Verbinden mit. Dann löst nur dieselbe Sitzung die Fahrkarte ein - eine
	// mitgelesene nützt woanders nichts.
	viaCookie bool
}

func NewTerminalTickets() *TerminalTickets {
	return &TerminalTickets{store: newTicketStore[terminalTicket]()}
}

// Issue stellt eine Fahrkarte für eine Anmeldung und einen Server aus.
// viaCookie sagt, ob die Anmeldung per Cookie kam.
func (t *TerminalTickets) Issue(login ConsoleLogin, serverID uint, viaCookie bool) (string, error) {
	return t.store.issue(terminalTicket{login: login, serverID: serverID, viaCookie: viaCookie})
}

// Redeem löst eine Fahrkarte ein. Sie gilt genau einmal und nur für den Server,
// für den sie ausgestellt wurde. sessionID ist die Sitzung, die beim Verbinden
// mitkam ("" = keine); bei einer Anmeldung per Cookie muss es dieselbe sein. Ob
// die Anmeldung noch gilt, prüft der Aufrufer.
//
// An die Client-Adresse ist sie nicht gebunden: Bei IPv4 und IPv6 nebeneinander
// wählt der Browser den Weg je Verbindung, die Adresse wechselt also zwischen
// Holen und Einlösen.
func (t *TerminalTickets) Redeem(token string, serverID uint, sessionID string) (ConsoleLogin, bool) {
	ticket, ok := t.store.redeem(token, func(tk terminalTicket) bool {
		return tk.serverID == serverID && (!tk.viaCookie || tk.login.Credential == sessionID)
	})
	return ticket.login, ok
}
