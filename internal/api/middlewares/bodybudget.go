package middlewares

import (
	"io"
	"strings"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/apierr"
)

// BodyBudget begrenzt Request-Rümpfe je Route, BEVOR sie gelesen werden.
//
// Fiber kennt nur EIN Body-Limit für die ganze App, und das muss groß genug
// für den größten legitimen Upload sein (das Backup-Archiv beim Restore,
// 64 MiB). Ohne diese Middleware gälte dieselbe Grenze auch für die
// Anmeldung - ein unangemeldeter Client könnte den Dienst mit 64-MiB-Rümpfen
// auf /auth/login den Arbeitsspeicher füllen. Zusammen mit
// fiber.Config.StreamRequestBody greift die Prüfung hier auf die Kopfzeilen,
// bevor der Rumpf im Speicher liegt.
//
// upload nennt die Pfade, die das große Limit uploadLimit brauchen. Es gilt
// dort nur einem Formular mit Datei (multipart/form-data): Alles andere läse
// die Eingabeprüfung schon vor der Rechteprüfung ganz ein. Rümpfe ohne
// Längenangabe (Transfer-Encoding: chunked) werden außer beim Upload
// abgewiesen: Browser und übliche Clients schicken die Länge immer mit, und
// ohne sie ließe sich die Grenze nicht vorab prüfen. Beim Upload begrenzt das
// Lesen des Formulars den Strom auf das BodyLimit (Fiber, MultipartForm).
func BodyBudget(limit, uploadLimit int, upload func(path string) bool) fiber.Handler {
	return func(c fiber.Ctx) error {
		if upload(c.Path()) && bodyMediaType(c.Get(fiber.HeaderContentType)) == fiber.MIMEMultipartForm {
			return uploadBudget(c, uploadLimit)
		}
		// fasthttp meldet -1 für chunked; -2 steht für „keine Angabe" und
		// bedeutet bei Anfragen einen leeren Rumpf (HTTP/1.1 §6).
		length := c.Request().Header.ContentLength()
		if length == -1 {
			return reject(c, errLengthRequired)
		}
		if length > limit {
			return reject(c, errBodyTooLarge)
		}
		err := c.Next()
		drainUnread(c, limit)
		return err
	}
}

// uploadBudget lässt einen Upload bis limit zu, auch ohne Längenangabe.
func uploadBudget(c fiber.Ctx, limit int) error {
	if c.Request().Header.ContentLength() > limit {
		return reject(c, errBodyTooLarge)
	}
	err := c.Next()
	length := c.Request().Header.ContentLength()
	if c.Request().IsBodyStream() && (length > 0 || length == -1) && !c.RequestCtx().Hijacked() {
		// Ein ungelesener Upload ist zu groß zum Leerlesen - dann lieber
		// die Verbindung beenden als Müll als nächste Anfrage.
		c.RequestCtx().SetConnectionClose()
	}
	return err
}

// RefuseEncodedBody weist gepackte Rümpfe ab, ohne sie zu lesen. Die Budgets
// zählen übertragene Bytes, Fiber entpackt danach bis zum BodyLimit: Aus
// wenigen Kilobyte würden sonst viele Megabyte, auch ohne Anmeldung. Keiner
// der Clients von LCM packt Anfragen.
func RefuseEncodedBody() fiber.Handler {
	return func(c fiber.Ctx) error {
		for _, line := range c.Request().Header.PeekAll(fiber.HeaderContentEncoding) {
			for _, coding := range strings.Split(string(line), ",") {
				if coding = strings.TrimSpace(coding); coding != "" && !strings.EqualFold(coding, "identity") {
					return reject(c, errEncodedBody)
				}
			}
		}
		return c.Next()
	}
}

// drainUnread liest einen Rumpf zu Ende, den der Handler nicht angefasst hat
// (etwa weil RequirePermission vorher mit 403 abgebrochen hat). Mit Streaming
// bleibt er sonst auf der Leitung liegen, und fasthttp läse ihn als nächste
// Anfrage derselben Keep-Alive-Verbindung - die dann mit 400 scheiterte.
// Gelesen wird höchstens das Budget: mehr hat die Kopfzeile nicht zugelassen.
func drainUnread(c fiber.Ctx, limit int) {
	req := c.Request()
	if !req.IsBodyStream() || req.Header.ContentLength() <= 0 || c.RequestCtx().Hijacked() {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(req.BodyStream(), int64(limit)))
	_ = req.CloseBodyStream()
}

// reject beantwortet einen abgewiesenen Rumpf und schließt die Verbindung
// danach: Der ungelesene Rumpf liegt noch auf der Leitung, und fasthttp würde
// ihn sonst als nächste Anfrage zu lesen versuchen.
func reject(c fiber.Ctx, apiErr *apierr.Error) error {
	c.RequestCtx().SetConnectionClose()
	return apiErr
}
