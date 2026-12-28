package mcp

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"
)

// mcpProtocolVersion ist die von diesem Server angebotene MCP-Protokollversion.
// Bei initialize wird die vom Client angeforderte Version gespiegelt, wenn
// vorhanden - ansonsten diese.
const mcpProtocolVersion = "2025-06-18"

// AuthFunc prüft den Bearer-Token einer Anfrage und liefert die Sicht, die
// ihrem Besitzer zusteht. ErrForbidden: gültiger MCP-Key, aber der Besitzer
// darf keine Server lesen. Jeder andere Fehler: kein gültiger MCP-Key.
type AuthFunc func(token string) (Provider, error)

// ErrForbidden weist einen gültigen Key ab, dessen Besitzer nicht lesen darf.
var ErrForbidden = errors.New("the owner of this API key may not read servers " +
	"(permission servers:read, pending password change or 2FA setup)")

// Handler bündelt die Abhängigkeiten des MCP-JSON-RPC-Endpunkts.
type Handler struct {
	auth         AuthFunc
	serverName   string
	serverVers   string
	instructions string
}

// NewHandler erstellt den MCP-Handler.
func NewHandler(auth AuthFunc, serverName, serverVersion string) *Handler {
	return &Handler{
		auth:       auth,
		serverName: serverName,
		serverVers: serverVersion,
		instructions: "Read-only-Zugriff auf die von LCM verwalteten Server. " +
			"Nutze list_servers/get_server/fleet_summary, um Eigenschaften abzurufen. " +
			"Es gibt keine schreibenden Aktionen und keine Zugangsdaten.",
	}
}

// --- JSON-RPC 2.0 Nachrichten ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"` // fehlt/null bei Notifications
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// Fiber gibt den POST-/mcp-Handler zurück. Authentifizierung per
// `Authorization: Bearer <api-key>` (MCP-Scope-Pflicht).
func (h *Handler) Fiber() fiber.Handler {
	return func(c fiber.Ctx) error {
		// Auth zuerst - ohne gültigen MCP-Key kein Zugriff.
		provider, err := h.authenticate(c)
		if err != nil {
			return rejectRequest(c, err)
		}

		var req rpcRequest
		if err := json.Unmarshal(c.Body(), &req); err != nil {
			return c.JSON(errResponse(nil, codeParse, "JSON could not be parsed"))
		}
		if req.JSONRPC != "2.0" || req.Method == "" {
			return c.JSON(errResponse(req.ID, codeInvalidRequest, "invalid JSON-RPC 2.0 request"))
		}

		// Notifications (ohne ID, z.B. notifications/initialized) werden
		// quittiert, ohne dass ein Ergebnis zurückkommt (HTTP 202).
		isNotification := len(req.ID) == 0 || string(req.ID) == "null"

		switch req.Method {
		case "initialize":
			return c.JSON(okResponse(req.ID, h.initializeResult(req.Params)))
		case "notifications/initialized", "notifications/cancelled":
			return c.SendStatus(fiber.StatusAccepted)
		case "ping":
			return c.JSON(okResponse(req.ID, map[string]any{}))
		case "tools/list":
			return c.JSON(okResponse(req.ID, map[string]any{"tools": toolDefs}))
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if len(req.Params) > 0 {
				if err := json.Unmarshal(req.Params, &p); err != nil {
					return c.JSON(errResponse(req.ID, codeInvalidParams, "invalid tools/call parameters"))
				}
			}
			if p.Name == "" {
				return c.JSON(errResponse(req.ID, codeInvalidParams, "tool name is missing"))
			}
			return c.JSON(okResponse(req.ID, callTool(provider, p.Name, p.Arguments)))
		default:
			if isNotification {
				return c.SendStatus(fiber.StatusAccepted)
			}
			return c.JSON(errResponse(req.ID, codeMethodNotFound, "unknown method: "+req.Method))
		}
	}
}

var errNoKey = errors.New("invalid or missing MCP API key (Authorization: Bearer …)")

// authenticate liefert die Sicht zum Bearer-Token der Anfrage.
func (h *Handler) authenticate(c fiber.Ctx) (Provider, error) {
	token := bearerToken(c.Get("Authorization"))
	if token == "" || h.auth == nil {
		return nil, errNoKey
	}
	return h.auth(token)
}

// rejectRequest antwortet 403, wenn dem Besitzer das Recht fehlt, sonst 401.
func rejectRequest(c fiber.Ctx, err error) error {
	if errors.Is(err, ErrForbidden) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": ErrForbidden.Error()})
	}
	c.Set("WWW-Authenticate", `Bearer realm="LCM MCP"`)
	return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": errNoKey.Error()})
}

// initializeResult beantwortet den MCP-Handshake.
func (h *Handler) initializeResult(params json.RawMessage) map[string]any {
	version := mcpProtocolVersion
	if len(params) > 0 {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
			version = p.ProtocolVersion // die Version des Clients spiegeln
		}
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": h.serverName, "version": h.serverVers},
		"instructions":    h.instructions,
	}
}

func okResponse(id json.RawMessage, result any) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func errResponse(id json.RawMessage, code int, msg string) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

// bearerToken extrahiert den Token aus einem "Bearer <token>"-Header.
func bearerToken(header string) string {
	if t, ok := strings.CutPrefix(header, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}
