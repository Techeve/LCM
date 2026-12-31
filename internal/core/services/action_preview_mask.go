package services

import "strings"

// previewMask ersetzt Geheimnisse in der Befehlsvorschau.
const previewMask = "••••"

// MaskSecrets verbirgt Geheimnisse in frei geschriebenen Befehlen vor Lesern,
// die sie nicht bearbeiten dürfen.
func MaskSecrets(commands string) string { return maskPreviewSecrets(commands) }

// maskPreviewSecrets verdeckt genau das, was auch die Protokolle verdecken
// (redactSecrets), nur mit dem Platzhalter der Oberfläche.
func maskPreviewSecrets(s string) string {
	return strings.ReplaceAll(redactSecrets(s), redactPlaceholder, previewMask)
}
