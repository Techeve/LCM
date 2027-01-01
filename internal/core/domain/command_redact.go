package domain

import (
	"regexp"
	"strings"
)

// Gängige Schreibweisen, in denen eigene Befehle ein Passwort oder Token
// tragen. Sie gelten für alles Gespeicherte (Job-Ausgabe, SSH-Protokoll), die
// Befehlsvorschau, die Aktionsliste und die einmalige Bereinigung.

// SecretValue trifft einen Wert, wie ihn die Shell zu einem Wort zusammensetzt:
// Stücke in Anführungszeichen (auch $'…' und in der Form '\” der
// sudo-Verpackung), maskierte Zeichen und alles Übrige bis zum Leerzeichen. Ein
// Anführungszeichen, auf das ein Leerzeichen oder „)“ folgt, gehört zur
// Umgebung wie das Ende von sh -c '…' und bleibt stehen.
const SecretValue = `(?:` + valueStart + valueRest + `*)`

const (
	dollarQuoted = `\$'(?:\\.|[^'\\\n])*'|\$"(?:\\.|[^"\\\n])*"`
	unquoted     = `\\[^\s]|[^\s'"\\]`

	// Das letzte Stück ist je ein Anführungszeichen ohne Gegenstück.
	valueStart = `(?:'\\''.*?'\\''|'\\''[^\s)]|` + dollarQuoted + `|"(?:\\.|[^"\\\n])*"|'[^'\n]*'|` +
		unquoted + `|['"][^\s)])`
	// Weiter hinten beginnt ein Stück nicht mit Leerzeichen oder Trenner, sonst
	// reichte es vom Ende der Umgebung bis zum nächsten Anführungszeichen.
	valueRest = `(?:'\\''(?:[^\s;&|()<>].*?)??'\\''|` + dollarQuoted +
		`|"(?:(?:\\.|[^\s"\\;&|()<>])(?:\\.|[^"\\\n])*)?"|'(?:[^\s'\\;&|()<>][^'\n]*)?'|` +
		unquoted + `|'\\''[^\s)]|"[^\s)]|'(?:[^\s)\\]|\\[^\s']))`
)

// quote ist ein Anführungszeichen, auch in der Form '\” der sudo-Verpackung.
const quote = `(?:'\\''|['"])`

// commandStart steht vor einem Programmnamen: Zeilenanfang (auch mit „+ “ aus
// set -x), Trenner,
// Anführungszeichen (sh -c '…'), ein bin-Pfad oder sudo, exec und
// Umgebungszuweisungen. Ein Dateiname wie in „find -name mysql“ zählt nicht.
const commandStart = `(?m:^(?:\++ )?|[;&|(` + "`" + `'"]|/s?bin/|\bsudo[ \t]|\bexec(?:[ \t]+-[^\s]+)*[ \t]+[^\s-][^\s]*[ \t]|--[ \t]|\b[A-Z_][A-Z0-9_]*=[^\s]*[ \t])[ \t]*`

const (
	// envSecretName ist eine Zuweisung an eine Umgebungsvariable mit sprechendem
	// Namen: DB_PASSWORD=…, API_TOKEN=…. Bewusst nur GROSSGESCHRIEBENE Namen,
	// sonst träfe es Optionen wie StrictHostKeyChecking=no.
	envSecretName = `\b[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PASSWORD|PWD|CREDENTIAL|AUTH)[A-Z0-9_]*=`
	// secretOption trägt den Wert mit Leerzeichen statt '=': --password geheim,
	// --client-secret abc. Schalter wie --no-password haben keinen Wert.
	secretOption = `(?i:--(?:` + wordExceptNo + `[-_](?:[a-z0-9]+[-_])*)?` +
		`(?:password|passwd|passphrase|pass|token|secret|oauth2-bearer|api[-_]?key|access[-_]?key|secret[-_]?key))[ \t]+`
	// wordExceptNo ist jedes Wort außer „no“.
	wordExceptNo = `(?:[^n\W_][a-z0-9]*|n(?:[^o\W_][a-z0-9]*)?|no[a-z0-9]+)`
)

// reMultilineSecret trifft einen Wert in Anführungszeichen, der über mehrere
// Zeilen reicht. Er beginnt nicht mit Leerzeichen oder Trenner, sonst wäre es
// das Ende einer Zeichenkette wie in echo "TOKEN=".
var reMultilineSecret = regexp.MustCompile(`(` + envSecretName + `|` + secretOption + `)` +
	`(?:'[^\s'\\;&|()<>][^'\n]*\n[^']*'|"[^\s"\\;&|()<>][^"\n]*\n[^"]*")`)

// commandSecretPattern ist ein Muster mit seiner Vorprüfung. Die Muster sind
// teuer; über Ausgaben von zehntausenden Zeilen läuft deshalb nur, was die
// Vorprüfung für eine Zeile zulässt.
type commandSecretPattern struct {
	mayMatch func(lower string) bool
	re       *regexp.Regexp
}

var commandSecretPatterns = []commandSecretPattern{
	// Base64-verpackte Geheimnisse, die erst auf dem Server entpackt werden.
	// Zuerst: die folgenden Muster träfen sonst nur das „$(printf" davor.
	{has("base64", "printf"), regexp.MustCompile(`(printf[ \t]+` + quote + `%s` + quote + `[ \t]+` + quote + `)` +
		`[A-Za-z0-9+/=]+(` + quote + `[ \t]*\|[ \t]*base64 -d)`)},
	{has("=", "key", "secret", "token", "pass", "pwd", "credential", "auth"),
		regexp.MustCompile(`(` + envSecretName + `)` + SecretValue)},
	{has("--", "pass", "token", "secret", "key", "bearer"),
		regexp.MustCompile(`(` + secretOption + `)` + SecretValue)},
	// db_pass=…, auch kleingeschrieben. Nur mit '=': „pass: 12“ steht in jeder
	// Testausgabe.
	{has("pass="), regexp.MustCompile(`((?i:(?:\b|_)pass=))` + SecretValue)},
	// Passwort über stdin an sudo: echo 'geheim' | sudo -S …
	{has("sudo", "echo", "printf"), regexp.MustCompile(`((?:echo|printf)[ \t]+(?:-n[ \t]+)?(?:` + quote + `%s\\n` + quote + `[ \t]+)?)` +
		SecretValue + `([ \t]*\|[ \t]*sudo[ \t]+-S\b)`)},
	// Enrollment-Key der CrowdSec-Console, auch hinter Optionen.
	{has("enroll", "cscli"), regexp.MustCompile(`(cscli console enroll` +
		`(?:[ \t]+(?:--overwrite|--?(?:name|enable|disable|tags|n|e|t)(?:[ \t]+|=)` + SecretValue + `))*` +
		`[ \t]+` + quote + `?)[A-Za-z0-9]+`)},
	// mysql -pGEHEIM: nur angehängt - mit Leerzeichen fragt mysql nach.
	{has("-p", "mysql", "mariadb"), regexp.MustCompile(`(` + commandStart + `(?:mysql|mariadb)(?:dump|admin|import|check|show|pump|binlog|-dump|-admin)?` +
		`(?:[ \t]+[^\s;&|]+)*?[ \t]+-p)` + SecretValue)},
	{has("sshpass"), regexp.MustCompile(`(\bsshpass(?:[ \t]+(?:-[vh]+|-P[ \t]*[^\s]+))*[ \t]+-p[ \t]*)` + SecretValue)},
	{has("-p", "login"), regexp.MustCompile(`(\b(?:docker|podman|nerdctl|skopeo|buildah|oras|helm)(?:[ \t]+registry)?[ \t]+login` +
		`(?:[ \t]+[^\s;&|]+)*?[ \t]+(?:-p[ \t]*|--password[ \t=]+))` + SecretValue)},
	{has("-cli", "redis", "valkey"), regexp.MustCompile(`(` + commandStart + `(?:redis|valkey)-cli` +
		`(?:[ \t]+[^\s;&|]+)*?[ \t]+-a[ \t]*)` + SecretValue)},
	{has("curl", "-b", "--cookie"), regexp.MustCompile(`(\bcurl(?:[ \t]+[^\s;&|]+)*?[ \t]+(?:-b[ \t]*|--cookie[ \t=]+))` + SecretValue)},
	// Token als alleiniger Benutzerteil einer URL. Kurze Namen (git@, oauth2@)
	// bleiben lesbar.
	{has("@", "://"), regexp.MustCompile(`(\bhttps?://)[^/@\s:'"\\]{12,}(@)`)},
	// Anmelde-Kopfzeilen in Anführungszeichen oder allein auf einer Zeile: der
	// ganze Rest, denn Verfahren und Aufbau sind beliebig.
	{has(":", "authorization", "x-auth", "cookie"), regexp.MustCompile(`(?i)((?:^[<>*+ \t]*|['"])(?:(?:proxy-)?authorization|x-auth|(?:set-)?cookie)[ \t]*:[ \t]*` +
		`(?:(?:bearer|basic|token|apikey|digest)[ \t]+)?)[^\s'"\\][^'"\\\r\n]*`)},
	// Sonst das nächste Wort, mit und ohne Verfahren.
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

// rePrivateKey trifft einen Schlüsselblock, auch den noch nicht
// abgeschlossenen einer laufenden Ausgabe.
var rePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----` +
	`(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|(?:\r?\n[A-Za-z0-9+/=]{16,})+)`)

// RedactCommandSecrets schwärzt Passwörter, Tokens und private Schlüssel in den
// oben genannten Schreibweisen. Über eine Zeile hinaus reichen nur der
// Schlüsselblock und Werte in Anführungszeichen. Idempotent.
func RedactCommandSecrets(s string) string {
	if strings.Contains(s, "PRIVATE KEY-----") {
		s = rePrivateKey.ReplaceAllString(s, helperUserPasswordRedacted)
	}
	if strings.Contains(s, "\n") && (strings.Contains(s, "=") || strings.Contains(s, "--")) {
		s = reMultilineSecret.ReplaceAllString(s, "${1}"+helperUserPasswordRedacted)
	}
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
		// Manche Muster haben hinter dem Geheimnis eine zweite Gruppe; für die
		// übrigen ist sie leer.
		line = p.re.ReplaceAllString(line, "${1}"+helperUserPasswordRedacted+"${2}")
	}
	return line
}
