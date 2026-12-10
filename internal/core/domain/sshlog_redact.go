package domain

import "regexp"

// helperUserPasswordRedacted ersetzt das Passwort in einem Helper-Aufruf.
const helperUserPasswordRedacted = "«redacted»"

// reHelperUserPassword trifft das sechste Argument von
// `lcm-helper user-ensure <name> <shell> <schlüssel_b64> <sudo> <name_b64> <passwort_b64>`.
// Frühere LCM-Versionen gaben das Passwort des verwalteten Benutzers so an den
// Helper - base64 ist kodiert, nicht verschlüsselt. Auch in der Form '\” der
// sudo-Verpackung. Ein "-" bedeutet „kein Passwort" und bleibt stehen.
var reHelperUserPassword = regexp.MustCompile(
	`(lcm-helper user-ensure(?: (?:'\\''|')[^']*(?:'\\''|')){5} (?:'\\''|'))` +
		`(?:[^'-][^']*|-[^']+)((?:'\\''|'))`)

// RedactHelperUserPassword schwärzt das Passwort-Argument eines
// `lcm-helper user-ensure`-Aufrufs. Gemeinsame Grundlage der SSH-Protokollierung
// (Schutz beim Schreiben) und der einmaligen Bereinigung gespeicherter
// Protokolle. Idempotent.
func RedactHelperUserPassword(cmd string) string {
	return reHelperUserPassword.ReplaceAllString(cmd, "${1}"+helperUserPasswordRedacted+"${2}")
}
