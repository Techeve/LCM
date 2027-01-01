package services

import (
	"regexp"
	"slices"
	"strings"

	"LCM/internal/core/domain"
)

// redactPlaceholder ersetzt erkannte Geheimnisse in Protokollen.
const redactPlaceholder = "«redacted»"

// Redaction-Muster für die SSH-Protokollierung. Ziel ist, dass Passwörter
// und andere Geheimnisse NICHT im Klartext in den Protokollen landen, ohne
// den Protokollwert (Nachvollziehbarkeit) zu zerstören.
var (
	// Frühere Versionen übergaben Passwörter via "printf '%s:%s' user 'secret' |
	// chpasswd", heute kommen sie über stdin (provisionScript). Gezielt an der
	// %s:%s-printf verankert (robust auch bei shell-escapten Quotes '\'' durch
	// die sudo-Verpackung) und nur bis zur Pipe - so bleibt der restliche
	// Kontext im Protokoll erhalten.
	reChpasswd = regexp.MustCompile(`printf\s+(?:'\\''|')%s:%s(?:'\\''|').*?\|\s*chpasswd`)

	// curl/wget-Credentials: -u user:pass bzw. --user=user:pass.
	reCurlUser = regexp.MustCompile(`((?:-u|--user)[ =][^\s:]+:)(\S+)`)

	// Generische Schlüssel=Wert-Geheimnisse. Verlangt einen '='/':'-Trenner,
	// damit z.B. "PasswordAuthentication no" NICHT fälschlich getroffen wird.
	// Steht der Name selbst in Anführungszeichen (JSON, auch maskiert), wird nur
	// die Zeichenkette dahinter verdeckt. Ein Muster für beides, weil jedes über
	// die ganze Ausgabe läuft.
	reKeyValueSecret = keyValueSecret(`password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token`)

	// Seltenere Namen. Eigenes Muster, das nur läuft, wenn einer davon vorkommt
	// (rareSecretNames): Im Muster oben verdreifachen sie die Laufzeit.
	// Ohne Bindestrich: „Private-Key: (2048 bit)“ ist die Ausgabe von openssl.
	reRareKeyValueSecret = keyValueSecret(`passphrase|credentials?|secret[_-]key|(?:secret|private|preshared|signing|encryption|deploy|ssh|master)_?key`)

	// Basic-Auth in URLs: https://user:pass@host -> pass unkenntlich.
	reURLBasicAuth = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+:)([^@/\s]+)(@)`)

	// Geheimnisse, die LCM einem Skript-Rumpf als Shell-Variable mitgibt
	// (shellVars): Zugangsschlüssel des Enterprise-Kanals, LAPI-Passwort und
	// Console-Key von CrowdSec. Auch in der Form '\'' der sudo-Verpackung.
	reShellVarSecret = regexp.MustCompile(`\b(SECRET|LAPI_PW_B64|CONSOLE_KEY)=(?:'\\''|')[^']*(?:'\\''|')`)
)

// rareSecretNames sind die Namen aus reRareKeyValueSecret, kleingeschrieben.
var rareSecretNames = []string{
	"passphrase", "credential", "secret-key", "secret_key", "secretkey", "private_key", "privatekey",
	"preshared_key", "presharedkey", "signing_key", "signingkey", "encryption_key", "encryptionkey",
	"deploy_key", "deploykey", "ssh_key", "sshkey", "master_key", "masterkey",
}

// keyValueSecret baut das Schlüssel=Wert-Muster für die genannten Namen.
func keyValueSecret(names string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(` + names + `)(?:` +
		`(\s*[=:]\s*)(?:` +
		// Zuerst Werte in Anführungszeichen über mehrere Zeilen.
		`"[^"\n]*\n[^"]*"|'[^'\n]*\n[^']*'|` + domain.SecretValue + `|\S+)` +
		`|((?:'\\''|\\*["'])\s*:\s*)(?:` +
		`'\\''.*?'\\''|\\"(?:\\\\\\"|\\[^"\n]|[^"\\\n])*\\"|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'))`)
}

func mentionsRareSecret(s string) bool {
	lower := strings.ToLower(s)
	return slices.ContainsFunc(rareSecretNames, func(name string) bool { return strings.Contains(lower, name) })
}

// redactSecrets entfernt bekannte Geheimnisse aus einer Kommandozeile oder
// deren Ausgabe. Idempotent und robust gegenüber mehreren Fundstellen.
func redactSecrets(s string) string {
	if s == "" {
		return s
	}
	s = reChpasswd.ReplaceAllString(s, "printf '%s:%s' "+redactPlaceholder+" | chpasswd")
	s = reCurlUser.ReplaceAllString(s, "${1}"+redactPlaceholder)
	// Vor dem allgemeinen Schlüssel=Wert-Muster: das kennt die Form '\'' der
	// sudo-Verpackung nicht und ließe von SECRET='\''abc'\'' den Wert stehen.
	s = reShellVarSecret.ReplaceAllString(s, "${1}="+redactPlaceholder)
	// Zweite Verteidigungslinie: LCM übergibt das Passwort eines neuen Benutzers
	// über stdin (helperUserEnsureCmd), frühere Versionen als Argument.
	s = domain.RedactHelperUserPassword(s)
	s = domain.RedactLapiPassword(s)
	// Vor dem Schlüssel=Wert-Muster, das sonst nur einen Teil des Werts träfe.
	s = domain.RedactCommandSecrets(s)
	// Je Fundstelle ist nur eine der Gruppen 2 und 3 belegt.
	s = reKeyValueSecret.ReplaceAllString(s, "${1}${2}${3}"+redactPlaceholder)
	if mentionsRareSecret(s) {
		s = reRareKeyValueSecret.ReplaceAllString(s, "${1}${2}${3}"+redactPlaceholder)
	}
	s = reURLBasicAuth.ReplaceAllString(s, "${1}"+redactPlaceholder+"${3}")
	return s
}

// Grenzen für die gespeicherte Kommando-Ausgabe: sehr lange Ausgaben (z.B.
// ein volles apt-upgrade) werden in der Mitte gekürzt - Anfang UND Ende
// bleiben erhalten (Fehler stehen oft am Ende).
const (
	maxOutputBytes  = 60_000
	keepHeadBytes   = 40_000
	keepTailBytes   = 16_000
	truncationNotic = "\n\n… [Ausgabe gekürzt] …\n\n"
)

// truncateOutput kürzt eine übergroße Ausgabe mittig.
func truncateOutput(s string) string {
	if len(s) <= maxOutputBytes {
		return s
	}
	return s[:keepHeadBytes] + truncationNotic + s[len(s)-keepTailBytes:]
}
