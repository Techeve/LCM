// Package httperr bereinigt Fehler aus net/http und net/url.
package httperr

import (
	"errors"
	"net/url"
)

// WithoutURL nimmt die URL aus einem Fehler. Adressen können Zugangsdaten
// tragen (Webhooks), und Fehlertexte wandern bis in Log, Protokoll und
// API-Antwort - was dort einmal steht, bleibt dort stehen.
func WithoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
