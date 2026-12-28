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

// reLapiPasswordMarker trifft das Passwort, das die Einrichtung der
// CrowdSec-LAPI ausgibt. Im Skript selbst steht dort eine Shell-Variable, die
// lesbar bleibt.
var reLapiPasswordMarker = regexp.MustCompile(`(LCM-LAPI-PW:[ \t]*)[^\s$"'][^\s]*`)

// RedactLapiPassword schwärzt das erzeugte LAPI-Passwort in einer Ausgabe.
func RedactLapiPassword(s string) string {
	return reLapiPasswordMarker.ReplaceAllString(s, "${1}"+helperUserPasswordRedacted)
}

// SSHOutputWithheld steht im SSH-Protokoll statt einer Ausgabe, die
// Geheimnisse enthält.
const SSHOutputWithheld = "(Ausgabe nicht protokolliert: sie enthält Geheimnisse)"
