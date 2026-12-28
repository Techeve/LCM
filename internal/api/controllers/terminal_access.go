package controllers

import (
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
	"LCM/internal/api/middlewares"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/safego"
	"LCM/internal/storage/repositories"
)

// Wer eine Konsole offen haben darf, entscheidet sich nicht nur beim Öffnen:
// Eine Root-Shell darf die Sperre, die Abmeldung oder den Entzug ihres Inhabers
// nicht überleben. Deshalb prüft jede offene Konsole im Takt
// (services.TerminalRecheckInterval) und zusätzlich sofort nach jeder
// ändernden Anfrage an die API (ServerService.RecheckConsoles).

const (
	// closeConsoleRevoked ist der Schließcode einer entzogenen Konsole; der
	// Text des Schließrahmens ist der API-Fehlercode mit dem Grund.
	closeConsoleRevoked = 4403
	// consoleCloseWait ist die Frist für den Schließrahmen an einen Browser,
	// der nichts mehr abnimmt.
	consoleCloseWait = time.Second
)

// errConsoleRevoked: Die Anmeldung gilt nicht mehr, oder ihr fehlt das Recht.
var errConsoleRevoked = errors.New("die anmeldung darf keine konsole mehr öffnen")

// consoleLogin hält fest, womit sich die Anfrage angemeldet hat.
func consoleLogin(c fiber.Ctx) services.ConsoleLogin {
	login := services.ConsoleLogin{UserID: middlewares.CurrentUser(c).ID, Credential: middlewares.CurrentSessionID(c)}
	if middlewares.CurrentAPIKeyPrefix(c) != "" {
		// Kopie: Die Zeichenkette aus der Kopfzeile gilt nur während der Anfrage.
		login.Credential, login.ViaAPIKey = strings.Clone(c.Get("X-API-Key")), true
	}
	return login
}

// holder liefert den Benutzer hinter der Anmeldung, wenn er jetzt eine Konsole
// öffnen darf. errConsoleRevoked: Er darf nicht; jeder andere Fehler heißt, dass
// die Prüfung selbst gescheitert ist.
func (ctrl *TerminalController) holder(login services.ConsoleLogin) (*domain.User, error) {
	cred := credential{credSession, login.Credential}
	if login.ViaAPIKey {
		cred.kind = credAPIKey
	}
	user, err := ctrl.validate(cred)
	switch {
	case errors.Is(err, services.ErrInvalidSession), errors.Is(err, services.ErrAPIKeyInvalid), errors.Is(err, apierr.Forbidden):
		return nil, errConsoleRevoked
	case err != nil:
		return nil, err
	case user.ID != login.UserID || !user.HasPermission(domain.PermServersConsole):
		return nil, errConsoleRevoked
	}
	return user, nil
}

// check liefert den Grund, aus dem eine offene Konsole enden muss (nil: sie darf
// bleiben). Ein Fehler heißt: Die Prüfung ist gescheitert.
func (ctrl *TerminalController) check(login services.ConsoleLogin, serverID uint) (*apierr.Error, error) {
	user, err := ctrl.holder(login)
	if err == nil {
		err = ctrl.servers.CheckConsole(scopeOfUser(user), serverID)
	}
	if errors.Is(err, errConsoleRevoked) || errors.Is(err, repositories.ErrNotFound) {
		return errTerminalAccessRevoked, nil
	}
	if reason := matchSentinel(err, terminalErrors); reason != nil {
		return reason, nil
	}
	return nil, err
}

// guardedPump ist pump mit Aufsicht: Sie prüft neben der Ein- und Ausgabe, die
// dadurch nie auf eine Prüfung warten. Es kehrt erst zurück, wenn auch die
// Aufsicht beendet ist.
func guardedPump(ws wsConn, term services.ConsoleTerminal, check func() (*apierr.Error, error)) {
	done, watched := make(chan struct{}), make(chan struct{})
	safego.Go("terminal-access", func() {
		defer close(watched)
		// Auch nach einem Panic in der Prüfung: ohne Aufsicht keine Shell.
		defer term.Close()
		if reason := watchAccess(done, term.Recheck(), check); reason != nil {
			revokeConsole(ws, term, reason)
		}
	})
	pump(ws, term)
	close(done)
	<-watched
}

// watchAccess prüft sofort, im Takt und auf Zuruf. Es liefert den Grund, aus
// dem die Konsole enden muss, oder nil, wenn sie von selbst geendet ist.
func watchAccess(done, recheck <-chan struct{}, check func() (*apierr.Error, error)) *apierr.Error {
	tick := time.NewTicker(services.TerminalRecheckInterval)
	defer tick.Stop()
	grace := services.TerminalRecheckGrace
	confirmed := time.Now()
	for {
		reason, err := check()
		switch {
		case reason != nil:
			return reason
		case err == nil:
			confirmed = time.Now()
		case time.Since(confirmed) >= grace:
			return errTerminalCheckFailed
		default:
			slog.Warn("terminal access could not be verified", "error", err)
		}
		select {
		case <-done:
			return nil
		case <-tick.C:
		case <-recheck:
		}
	}
}

// revokeConsole beendet eine Konsole, deren Freigabe weg ist. Die Reihenfolge
// zählt: erst der Grund an den Browser (danach nimmt die Verbindung keine
// Ausgabe mehr an), dann die Shell zu, dann die wartende Eingabe wecken.
func revokeConsole(ws wsConn, term services.ConsoleTerminal, reason *apierr.Error) {
	slog.Info("terminal revoked", "reason", reason.Code)
	_ = ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(closeConsoleRevoked, reason.Code), time.Now().Add(consoleCloseWait))
	// Ein Browser, der nichts mehr abnimmt, hielte die Ausgabe sonst im
	// Schreiben fest.
	_ = ws.NetConn().SetWriteDeadline(time.Now().Add(consoleCloseWait))
	term.Close()
	_ = ws.SetReadDeadline(time.Now())
}
