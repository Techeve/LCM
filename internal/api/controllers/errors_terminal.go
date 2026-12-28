package controllers

import (
	"LCM/internal/api/apierr"
	"LCM/internal/core/services"
)

// Web-Konsole.
var (
	errTerminalDisabled      = apierr.Define(403, "terminal.disabled", "the web console is disabled")
	errTerminalUnsupported   = apierr.Define(400, "terminal.unsupported", "a console is not possible on this server")
	errTerminalAgentOutdated = apierr.Define(400, "terminal.agent_outdated", "the agent of this server cannot open a console yet - update it")
	errTerminalAgentDisabled = apierr.Define(403, "terminal.agent_disabled", "the console is switched off on this server")
	errTooManyConsoles       = apierr.Define(409, "terminal.too_many_consoles", "too many consoles are already open on this server")
	errTerminalTicketFailed  = apierr.Define(500, "terminal.ticket_failed", "console ticket could not be created")
	errTerminalTicketInvalid = apierr.Define(401, "terminal.ticket_invalid", "invalid or expired console ticket")
	errTerminalUpgradeFailed = apierr.Define(400, "terminal.upgrade_failed", "websocket upgrade failed")
	// Die beiden folgenden stehen nur als Grund im Schließrahmen einer offenen
	// Konsole.
	errTerminalAccessRevoked = apierr.Define(403, "terminal.access_revoked", "the sign-in or the permission for this console is no longer valid")
	errTerminalCheckFailed   = apierr.Define(500, "terminal.check_failed", "the permission for this console could not be verified")
)

// terminalErrors ordnet die Absagen der Konsole ihren API-Fehlern zu.
var terminalErrors = []sentinelCode{
	{services.ErrTerminalDisabled, errTerminalDisabled},
	{services.ErrTerminalNotPossible, errTerminalUnsupported},
	{services.ErrTerminalAgentOutdated, errTerminalAgentOutdated},
	{services.ErrTerminalAgentDisabled, errTerminalAgentDisabled},
	{services.ErrTerminalUnsupported, errTerminalUnsupported},
	{services.ErrTooManyConsoles, errTooManyConsoles},
	{services.ErrTooManyConnections, errConnectionLimit},
}
