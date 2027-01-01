package services

import "strings"

// previewMask ersetzt Geheimnisse in der Befehlsvorschau.
const previewMask = "••••"

// maskPreviewSecrets verdeckt genau das, was auch die Protokolle verdecken
// (redactSecrets), nur mit dem Platzhalter der Oberfläche.
func maskPreviewSecrets(s string) string {
	return strings.ReplaceAll(redactSecrets(s), redactPlaceholder, previewMask)
}
