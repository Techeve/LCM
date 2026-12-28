package domain

import (
	"regexp"
	"strings"
)

// Gängige Schreibweisen, in denen eigene Befehle ein Passwort oder Token
// tragen. Sie gelten für das SSH-Protokoll, die Befehlsvorschau und die
// einmalige Bereinigung gespeicherter Protokolle.

// secretValue ist ein Wert in Anführungszeichen (auch in der Form '\” der
// sudo-Verpackung) oder ohne, bis zum nächsten Leerzeichen.
const secretValue = `(?:'\\''.*?'\\''|"[^"\n]*"|'[^'\n]*'|[^\s'"\\;&|]+)`

// commandStart steht vor einem Programmnamen: Zeilenanfang (auch mit „+ “ aus
// set -x), Trenner,
// Anführungszeichen (sh -c '…'), ein bin-Pfad oder sudo, exec und
// Umgebungszuweisungen. Ein Dateiname wie in „find -name mysql“ zählt nicht.
const commandStart = `(?m:^(?:\++ )?|[;&|(` + "`" + `'"]|/s?bin/|\bsudo[ \t]|\bexec(?:[ \t]+-[^\s]+)*[ \t]+[^\s-][^\s]*[ \t]|--[ \t]|\b[A-Z_][A-Z0-9_]*=[^\s]*[ \t])[ \t]*`

// commandSecretPattern ist ein Muster mit seiner Vorprüfung. Die Muster sind
// teuer; über Ausgaben von zehntausenden Zeilen läuft deshalb nur, was die
// Vorprüfung für eine Zeile zulässt.
type commandSecretPattern struct {
	mayMatch func(lower string) bool
	re       *regexp.Regexp
}

var commandSecretPatterns = []commandSecretPattern{
	// mysql -pGEHEIM: nur angehängt - mit Leerzeichen fragt mysql nach.
	{has("-p", "mysql", "mariadb"), regexp.MustCompile(`(` + commandStart + `(?:mysql|mariadb)(?:dump|admin|import|check|show|pump|binlog|-dump|-admin)?` +
		`(?:[ \t]+[^\s;&|]+)*?[ \t]+-p)` + secretValue)},
	{has("sshpass"), regexp.MustCompile(`(\bsshpass(?:[ \t]+(?:-[vh]+|-P[ \t]*[^\s]+))*[ \t]+-p[ \t]*)` + secretValue)},
	{has("-p", "login"), regexp.MustCompile(`(\b(?:docker|podman|nerdctl|skopeo|buildah|oras|helm)(?:[ \t]+registry)?[ \t]+login` +
		`(?:[ \t]+[^\s;&|]+)*?[ \t]+(?:-p[ \t]*|--password[ \t=]+))` + secretValue)},
	// Token als alleiniger Benutzerteil einer URL. Kurze Namen (git@, oauth2@)
	// bleiben lesbar.
	{has("@", "://"), regexp.MustCompile(`(\bhttps?://)[^/@\s:'"\\]{12,}(@)`)},
	// Anmelde-Kopfzeilen, mit und ohne Verfahren.
	{has(":", "auth"), regexp.MustCompile(`(?i)(\b(?:authorization|x-auth)[ \t]*:[ \t]*(?:(?:bearer|basic|token|apikey|digest)[ \t]+)?)[^\s'"\\]+`)},
	// Schlüssel und Signaturen in der Abfrage einer URL.
	{has("=", "?", "&"), regexp.MustCompile(`([?&](?:key|sig|signature|auth|apikey)=)[^&\s'"\\]+`)},
}

// has verlangt first und mindestens eines der weiteren Wörter (ohne weitere
// Wörter nur first). Geprüft wird ohne Groß-/Kleinschreibung.
func has(first string, anyOf ...string) func(lower string) bool {
	return func(lower string) bool {
		if !strings.Contains(lower, first) {
			return false
		}
		for _, word := range anyOf {
			if strings.Contains(lower, word) {
				return true
			}
		}
		return len(anyOf) == 0
	}
}

// RedactCommandSecrets schwärzt Passwörter und Tokens in den oben genannten
// Schreibweisen. Kein Muster reicht über eine Zeile hinaus. Idempotent.
func RedactCommandSecrets(s string) string {
	lines := strings.SplitAfter(s, "\n")
	for i, line := range lines {
		lines[i] = redactCommandLine(line)
	}
	return strings.Join(lines, "")
}

func redactCommandLine(line string) string {
	lower := strings.ToLower(line)
	for _, p := range commandSecretPatterns {
		if !p.mayMatch(lower) {
			continue
		}
		// Das URL-Muster hat hinter dem Geheimnis eine zweite Gruppe (@); für
		// die übrigen ist sie leer.
		line = p.re.ReplaceAllString(line, "${1}"+helperUserPasswordRedacted+"${2}")
	}
	return line
}
