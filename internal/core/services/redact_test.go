package services

import (
	"strings"
	"testing"
)

// Das erzeugte LAPI-Passwort steht in der Ausgabe der Einrichtung; ins
// SSH-Protokoll kommt es nicht. Das Kommando selbst bleibt lesbar.
func TestRedactSecretsLapiPasswort(t *testing.T) {
	out := redactSecrets("cscli lapi status\nLCM-LAPI-PW: deadbeef1234\nfertig\n")
	if strings.Contains(out, "deadbeef1234") || !strings.Contains(out, "fertig") {
		t.Errorf("ausgabe: %q", out)
	}
	const script = `echo "LCM-LAPI-PW: $PW"`
	if got := redactSecrets(script); got != script {
		t.Errorf("kommando verändert: %q", got)
	}
}

// Gängige Passwort-Schreibweisen in eigenen Befehlen.
func TestRedactSecretsSchreibweisen(t *testing.T) {
	const r = redactPlaceholder
	cases := []struct{ name, in, want string }{
		{"mysql angehängt", "mysql -u root -pGeheim123 app", "mysql -u root -p" + r + " app"},
		{"mysqldump in Anführungszeichen", `mysqldump -uroot -p'ge heim' app > a.sql`, "mysqldump -uroot -p" + r + " app > a.sql"},
		{"mysql in der sudo-Verpackung", `sudo sh -c 'mysql -uroot -p'\''ge heim'\'' app'`, `sudo sh -c 'mysql -uroot -p` + r + ` app'`},
		{"mariadb im Container", "docker exec -i db mariadb -pGeheim123 app", "docker exec -i db mariadb -p" + r + " app"},
		{"mysql in der Ablaufverfolgung", "+ mysqldump -uroot -pGeheim123 app", "+ mysqldump -uroot -p" + r + " app"},
		{"mysql mit Pfad", "/usr/bin/mysqladmin -pGeheim123 ping", "/usr/bin/mysqladmin -p" + r + " ping"},
		{"mysql ohne Passwort fragt nach", "mysql -u root -p app", "mysql -u root -p app"},
		{"mysql als Suchbegriff", "find /etc -name mysql -print", "find /etc -name mysql -print"},
		{"Verzeichnis mysql", "mkdir -p /var/lib/mysql && chown mysql -path", "mkdir -p /var/lib/mysql && chown mysql -path"},
		{"sshpass", "sshpass -p Geheim123 ssh -p 2222 backup@host", "sshpass -p " + r + " ssh -p 2222 backup@host"},
		{"sshpass angehängt", `sshpass -v -p"Geheim 123" scp a b:`, "sshpass -v -p" + r + " scp a b:"},
		{"docker login", "docker login registry.test -u bot -p Geheim123", "docker login registry.test -u bot -p " + r},
		{"helm registry login", "helm registry login r.test -u bot --password Geheim123", "helm registry login r.test -u bot --password " + r},
		{"Passwort über stdin", "docker login -u bot --password-stdin r.test", "docker login -u bot --password-stdin r.test"},
		{"Port bei docker run", "docker run -p 8080:80 nginx", "docker run -p 8080:80 nginx"},
		{"Token in der URL", "git clone https://ghp_abcdef0123456789@github.com/o/r.git", "git clone https://" + r + "@github.com/o/r.git"},
		{"Benutzername in der URL", "git clone https://oauth2@git.test/r.git", "git clone https://oauth2@git.test/r.git"},
		{"@ im Pfad", "curl https://cdn.test/npm/@scope/paket", "curl https://cdn.test/npm/@scope/paket"},
		{"Authorization ohne Verfahren", "curl -H 'Authorization: abc123def' https://x.test", "curl -H 'Authorization: " + r + "' https://x.test"},
		{"X-Auth", `curl -H "X-Auth: abc123def" https://x.test`, `curl -H "X-Auth: ` + r + `" https://x.test`},
		{"Schlüssel in der Abfrage", "curl 'https://x.test/hook?key=abc123&n=1'", "curl 'https://x.test/hook?key=" + r + "&n=1'"},
		{"Signatur in der Abfrage", "curl 'https://x.test/h?a=1&sig=abc123'", "curl 'https://x.test/h?a=1&sig=" + r + "'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSecrets(tc.in)
			if got != tc.want {
				t.Errorf("redactSecrets(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
			if again := redactSecrets(got); again != got {
				t.Errorf("nicht idempotent: %q", again)
			}
		})
	}
}
