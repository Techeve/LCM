package services

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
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
		{"Ende eines sh -c", "sh -c 'DB_PASS=abc' && echo 'ok'", "sh -c 'DB_PASS=" + r + "' && echo 'ok'"},
		{"Ende einer Gruppe", "(sh -c 'DB_PASS=abc');ls 'x'", "(sh -c 'DB_PASS=" + r + "');ls 'x'"},
		{"Ende in der sudo-Verpackung", `sh -c 'echo '\''DB_PASS=abc'\'' ok'`, `sh -c 'echo '\''DB_PASS=` + r + `'\'' ok'`},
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
		{"Authorization mit unbekanntem Verfahren", "curl -H 'Authorization: Eigen id=7, sig=abc123' https://x.test", "curl -H 'Authorization: " + r + "' https://x.test"},
		{"Authorization ohne Anführungszeichen", "curl -H Authorization:abc123def https://x.test", "curl -H Authorization:" + r + " https://x.test"},
		{"Authorization in der Ausgabe", "> Authorization: Eigen abc123 def", "> Authorization: " + r},
		{"Cookie-Kopfzeile", `curl -H "Cookie: a=1; sid=abc123" https://x.test`, `curl -H "Cookie: ` + r + `" https://x.test`},
		{"Cookie-Option", "curl -s -b 'sid=abc123' https://x.test", "curl -s -b " + r + " https://x.test"},
		{"redis-cli", "redis-cli -h db -a Geheim123 ping", "redis-cli -h db -a " + r + " ping"},
		{"Option passphrase", "gpg --batch --passphrase Geheim123 -d x.gpg", "gpg --batch --passphrase " + r + " -d x.gpg"},
		{"Option mit Namensende pass", "rclone --sftp-pass Geheim123 ls r:", "rclone --sftp-pass " + r + " ls r:"},
		{"WireGuard", "PrivateKey = abc123def=\nAddress = 10.0.0.1/24", "PrivateKey = " + r + "\nAddress = 10.0.0.1/24"},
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

// Was die Aktionsliste verdeckt, steht auch in keinem Protokoll: weder im
// Befehl selbst noch in der sudo-Verpackung, in der er ins SSH-Protokoll geht.
func TestRedactSecretsEigeneBefehle(t *testing.T) {
	cases := map[string]string{
		"Option mit Leerzeichen":        "deploy --token geheim123",
		"Option in Anführungszeichen":   "deploy --password 'sehr geheim123'",
		"Option mit Gleichheitszeichen": "deploy --password='sehr geheim123'",
		"Option mit Maskierung":         `deploy --api-key geheim\$123`,
		"Umgebungsvariable":             "DB_PASS='sehr geheim123' ./run",
		"sudo über echo":                "echo 'sehr geheim123' | sudo -S apt-get update",
		"sudo über printf":              `printf '%s\n' geheim123 | sudo -S true`,
		"Console-Schlüssel":             "cscli console enroll geheim123",
		"Console-Schlüssel quotiert":    `cscli console enroll --overwrite --name web "geheim123"`,
		"base64":                        "PW=$(printf '%s' 'geheim123' | base64 -d)",
		"base64 mit sprechendem Namen":  "API_TOKEN=$(printf '%s' 'geheim123' | base64 -d)",
		"privater Schlüssel":            "cat > k <<EOF\n" + strings.Replace(fakeKeyBlock(), "AAAA", "geheim123", 1) + "\nEOF",
		"JSON":                          `curl -d '{"user":"bot","password":"geheim123"}' https://x.test`,
		"JSON mit Leerzeichen":          `curl -d '{"client_secret" : "sehr geheim123"}' https://x.test`,
		"JSON mit Maskierung im Wert":   `curl -d '{"token":"a\"geheim123"}' https://x.test`,
		"JSON in Anführungszeichen":     `curl -d "{\"api_key\":\"sehr geheim123\"}" https://x.test`,
		"JSON doppelt maskiert":         `curl -d "{\"password\":\"a\\\"geheim123\"}" https://x.test`,
		"einfache Anführungszeichen":    `python3 -c "login({'password': 'sehr geheim123'})"`,
		"Option mit Namensende secret":  "deploy --client-secret geheim123",
		"Option mit Namensende pass":    "deploy --db-password 'sehr geheim123'",
		"Option mit Namensende token":   "deploy --private-token geheim123",
		"Option Zugangsschlüssel":       "aws configure --secret-access-key geheim123",
		"Option mit Unterstrich":        "deploy --admin_password geheim123",
		"Passphrase":                    "export borg_passphrase='sehr geheim123'",
		"Option passphrase mit =":       "gpg --passphrase=geheim123 -d x",
		"pass kleingeschrieben":         "db_pass='sehr geheim123' ./run",
		"Signaturschlüssel":             "signing_key=geheim123 ./sign",
		"privater Schlüssel als Wert":   "private_key=geheim123 ./run",
		"geheimer Schlüssel":            "secret_key=geheim123 ./run",
		"Zugangsdaten":                  "credential=geheim123 ./run",
		"Kopfzeile, eigenes Verfahren":  "curl -H 'Authorization: Eigen geheim123' https://x.test",
		"Kopfzeile Cookie":              "curl -H 'Cookie: sid=geheim123' https://x.test",
		"Cookie-Option":                 "curl --cookie 'a=1; sid=geheim123' https://x.test",
		"OAuth-Option":                  "curl --oauth2-bearer geheim123 https://x.test",
		"redis-cli":                     "redis-cli -a 'sehr geheim123' ping",
	}
	server := &domain.Server{ServiceUser: "lcm"}
	for name, command := range cases {
		for form, logged := range map[string]string{"roh": command, "sudo": privRun(server, command)} {
			got := redactSecrets(logged)
			if strings.Contains(got, "geheim") {
				t.Errorf("%s (%s) bleibt lesbar: %s", name, form, got)
			}
			if again := redactSecrets(got); again != got {
				t.Errorf("%s (%s) nicht idempotent: %s", name, form, again)
			}
		}
	}
}

// Die Shell setzt einen Wert aus beliebig gemischten Stücken zusammen; keines
// davon bleibt stehen, auch nicht in der sudo-Verpackung.
func TestRedactSecretsZusammengesetzteWerte(t *testing.T) {
	values := []string{
		`$'geheim'`, `$"geheim"`, `$'ab\'geheim'`, `"ab\"geheim"`,
		`abc'geheim'def`, `x'geheim'`, `ab\'geheim`, `ab\"geheim`, `''geheim`,
		`'abc'"$HOME"geheim`, `${PREFIX}geheim`, `abc&geheim`, `abc;geheim`, `abc|geheim`,
		`"geheim`, `$'geheim`, `;\geheim`, `&'geheim`, `"'geheim`, `'\geheim`,
	}
	commands := []string{
		"DB_PASS=%s ./run", "deploy --token %s", "deploy --password=%s",
		"echo %s | sudo -S true", "sshpass -p %s ssh host", "mysql -p%s app",
		"A_TOKEN=%s B_SECRET=%s ./run",
	}
	server := &domain.Server{ServiceUser: "lcm"}
	for _, command := range commands {
		for _, value := range values {
			in := strings.ReplaceAll(command, "%s", value)
			for form, logged := range map[string]string{"roh": in, "sudo": privRun(server, in)} {
				if got := redactSecrets(logged); strings.Contains(got, "geheim") {
					t.Errorf("%s: %q bleibt lesbar: %s", form, in, strings.SplitN(got, "__lf=", 2)[0])
				}
			}
		}
	}
}

// Ein Wert in Anführungszeichen über mehrere Zeilen bleibt ganz verdeckt.
func TestRedactSecretsMehrzeiligeWerte(t *testing.T) {
	for _, in := range []string{
		"API_CREDENTIALS='{\n  \"wert\": \"geheim\"\n}'\n./run",
		"DB_PASS=\"abc\ngeheim\"\n./run",
		"deploy --token 'abc\ngeheim'\n./run",
	} {
		got := redactSecrets(in)
		if strings.Contains(got, "geheim") || !strings.Contains(got, "./run") {
			t.Errorf("%q: %q", in, got)
		}
		if again := redactSecrets(got); again != got {
			t.Errorf("nicht idempotent: %q", again)
		}
	}
	const prose = "echo \"DB_PASS=\"\necho \"fertig\""
	if got := redactSecrets(prose); !strings.Contains(got, "fertig") {
		t.Errorf("zweite Zeile verschluckt: %q", got)
	}
}

// Ein Schlüssel, dessen Ende noch nicht geschrieben ist, steht in der laufenden
// Ausgabe - auch dann darf er nicht lesbar sein.
func TestRedactSecretsAngefangenerSchluessel(t *testing.T) {
	begin := strings.SplitAfter(fakeKeyBlock(), "-----\n")[0]
	got := redactSecrets(begin + "Z2VoZWltZ2VoZWltZ2VoZWlt\nZ2VoZWltZ2VoZWltZ2VoZWlt\n")
	if strings.Contains(got, "Z2VoZWlt") {
		t.Errorf("schlüssel lesbar: %q", got)
	}
}

// Gewöhnliche Ausgaben und Prosa bleiben unverändert.
func TestRedactSecretsKeineFehlalarme(t *testing.T) {
	cases := []string{
		"Reading package lists...\nSetting up passwd (1:4.13+dfsg1-1) ...\nProcessing triggers for man-db (2.11.2-2) ...\n",
		"W: GPG error: http://deb.example InRelease: NO_PUBKEY 0E98404D386FA1D9\n",
		"-rw-r--r-- 1 root root 3.2K Jan  1 00:00 /etc/passwd\n-rw------- 1 root root  411 ssh_host_ed25519_key\n",
		"● ssh.service - OpenBSD Secure Shell server\n   Active: active (running)\n   CGroup: └─712 sshd: /usr/sbin/sshd -D\n",
		"PasswordAuthentication no\nPermitRootLogin prohibit-password\n",
		"You must change your password before the next login.\nEnter the token you received by mail.\n",
		"docker login -u bot --password-stdin registry.example",
		"the options --token\nare described below",
		"cscli console enroll \"$LCM_LINE\" 2>/dev/null",
		"grep -q -- '-----BEGIN PRIVATE KEY-----' key.pem && echo vorhanden\nfertig\n",
		"printf '%s' aGFsbG8= | base64 -d > /tmp/x",
		"echo hallo | sudo tee /etc/motd",
		"deploy --password-file /etc/app/pw --token-ttl 5m --secret-name web",
		"pg_dump --no-password app > app.sql",
		"pass: 12\nfail: 0\nPASS: TestX\nbypass=1\n",
		"RSA Private-Key: (2048 bit, 2 primes)\npublic_key=abc primary_key=id\n",
		"Authorization required\nset-cookie policy unchanged\n",
		"redis-cli -h db ping -a\nsort -b file && curl -sS https://x.test\n",
		"systemctl --no-ask-password status ssh",
		`{"password_policy": {"min": 12}, "token_type": "Bearer", "secrets": [], "password": null}`,
		`curl -d "{\"password_policy\": \"streng\", \"token_ttl\": \"5m\"}" https://x.test`,
		"Unpacking libsecret-1-0:amd64 (0.20.5-3) over (0.20.4-2) ...\nSetting up password-store (1.7.4-6) ...\n",
		"systemd-ask-password-wall.path loaded active waiting Forward Password Requests to Wall\n",
		"passwordauthentication no\npermitemptypasswords no\nkbdinteractiveauthentication no\nauthorizedkeyscommand none\n",
	}
	for _, in := range cases {
		if got := redactSecrets(in); got != in {
			t.Errorf("verändert:\n got: %q\nwant: %q", got, in)
		}
	}
}
