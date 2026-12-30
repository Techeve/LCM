package storage

import (
	"strings"

	"LCM/internal/core/domain"
)

// Der Katalog der mitgelieferten Regelbausteine.
//
// Warum er so umfangreich ist: Ein Baustein ist erst dann eine Hilfe, wenn er
// den Dienst trifft, den jemand wirklich betreibt. „Systemd-Dienst betreiben“
// deckt formal alles ab - aber wer nginx betreut, braucht auch dessen
// Konfigurationsverzeichnis, sein Protokollverzeichnis und `nginx -t`. Genau
// diese Zusammenstellung von Hand zu schreiben ist der Punkt, an dem in der
// Praxis jemand entnervt „/usr/bin/systemctl“ einträgt und damit volle
// Root-Rechte vergibt.
//
// Zwei Rollen je Dienst, wo beide Sinn ergeben:
//
//   - BETREIBEN: den Dienst bedienen (starten, stoppen, neu laden, Zustand),
//     sein Journal lesen, sein Protokollverzeichnis einsehen und, wo das
//     unten Gesagte es zulässt, die eine Hauptkonfiguration bearbeiten. Das
//     ist die Bereitschafts-Rolle.
//   - VERWALTEN: zusätzlich die eigenen Werkzeuge der Anwendung
//     (Konfigurationsprüfung, Neuladen ohne Neustart) und Schreibrecht auf
//     ihre Daten und, unter demselben Vorbehalt, ihre Konfiguration. Das ist
//     die Betreuer-Rolle.
//
// Die Grenze des Katalogs: Kein Baustein gibt faktisch Root. Wer in eine
// Konfiguration, die als root gelesen wird, ein Modul, ein Skript oder ein
// Programm eintragen darf, IST root - solches Schreibrecht gibt es hier nicht.
// Der Betreiber vergibt es bei Bedarf bewusst selbst als eigene Pfadregel.
// Auch ein anderes Dienstkonto, Zugangsdaten oder fremde Daten gibt ein
// Baustein nur, wenn seine Beschreibung das ausdrücklich nennt.
//
// Die Verzeichnisrechte wirken über POSIX-ACLs auf dem Zielsystem. Fehlt dort
// das Paket „acl“, bleiben sie folgenlos - der Abgleich meldet das.
//
// Pfade und Unit-Namen sind je Distributionsfamilie hinterlegt, wo sie
// abweichen. Fehlt für eine Familie eine Variante, gilt der Baustein dort
// NICHT und der Sync-Bericht sagt es.

// serviceVariant baut den Kern jeder Rolle: die Unit bedienen und ihr Journal
// lesen. `--no-pager` ist Pflicht - ohne das liefe der Pager als root, und in
// `less` genügt `!sh` für eine Root-Shell.
func serviceVariant(family, unit, editPaths, pathRules string) domain.ProfileBlockVariant {
	return domain.ProfileBlockVariant{
		Family: family,
		SudoCommands: strings.Join([]string{
			"/usr/bin/systemctl --no-pager start " + unit,
			"/usr/bin/systemctl --no-pager stop " + unit,
			"/usr/bin/systemctl --no-pager restart " + unit,
			"/usr/bin/systemctl --no-pager reload " + unit,
			"/usr/bin/systemctl --no-pager status " + unit,
			"/usr/bin/journalctl --no-pager -u " + unit,
			"/usr/bin/journalctl --no-pager -u " + unit + " -n 200",
		}, "\n"),
		EditPaths: editPaths,
		PathRules: pathRules,
	}
}

// plus hängt weitere Kommandos an eine Variante - der Weg von „betreiben“ zu
// „verwalten“, ohne die gemeinsamen Zeilen zu wiederholen.
func plus(v domain.ProfileBlockVariant, commands ...string) domain.ProfileBlockVariant {
	v.SudoCommands = v.SudoCommands + "\n" + strings.Join(commands, "\n")
	return v
}

// allFamilies gilt, wenn Unit-Name und Pfade überall gleich sind.
const allFamilies = domain.BlockFamilyAll

// builtinProfileBlocks liefert den vollständigen Katalog. Die Reihenfolge ist
// die Anzeigereihenfolge: erst die allgemeinen Bausteine, dann die Dienste
// nach Themen.
func builtinProfileBlocks() []domain.ProfileBlock {
	blocks := []domain.ProfileBlock{
		// ---- Allgemein ----------------------------------------------------
		{
			Slug: "systemd-dienst", Name: "Systemd-Dienst betreiben",
			NameEN: "Operate a systemd service", DescriptionEN: "Start, stop and reload a single service and look at its state.",
			Description: "Einen einzelnen Dienst starten, stoppen, neu laden und seinen Zustand ansehen.",
			Params:      "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start {service}\n" +
					"/usr/bin/systemctl --no-pager stop {service}\n" +
					"/usr/bin/systemctl --no-pager restart {service}\n" +
					"/usr/bin/systemctl --no-pager reload {service}\n" +
					"/usr/bin/systemctl --no-pager status {service}",
			}},
		},
		{
			Slug: "dienst-neustarten", Name: "Dienst nur neu starten",
			NameEN: "Restart a service only", DescriptionEN: "The smallest sensible role: restart it and check whether it is running - nothing else. For on-call duty that has to get a hung service going again.",
			Description: "Die kleinste sinnvolle Rolle: neu starten und nachsehen, ob er läuft - sonst nichts. " +
				"Für Bereitschaften, die einen hängenden Dienst wieder in Gang bringen sollen.",
			Params: "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart {service}\n" +
					"/usr/bin/systemctl --no-pager status {service}",
			}},
		},
		{
			Slug: "dienst-logs", Name: "Logs eines Dienstes lesen",
			NameEN: "Read the logs of a service", DescriptionEN: "Inspect the journal of a unit - without the pager, which would otherwise run as root.",
			Description: "Das Journal einer Unit einsehen - ohne Pager, der sonst als root liefe.",
			Params:      "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/journalctl --no-pager -u {service}\n" +
					"/usr/bin/journalctl --no-pager -u {service} -n 200",
			}},
		},
		{
			Slug: "pakete-aktualisieren", Name: "Pakete aktualisieren",
			NameEN: "Update packages", DescriptionEN: "Refresh the package list and install updates - the matching calls per package manager. With apt, changed configuration files are kept and dpkg does not ask about them. CAUTION: package scripts run as root, and some Debian packages ask their own questions (debconf, ucf) that offer a shell - give this role only to people you trust with root on the server.",
			Description: "Paketliste und Aktualisierungen einspielen - je Paketverwaltung die passenden Aufrufe. " +
				"Unter apt bleiben geänderte Konfigurationsdateien erhalten, dpkg fragt nicht nach. " +
				"ACHTUNG: Paketskripte laufen als root, und einzelne Debian-Pakete stellen eigene Rückfragen " +
				"(debconf, ucf), die eine Shell anbieten - nur an Personen geben, denen Root auf dem Server " +
				"anvertraut ist.",
			Variants: []domain.ProfileBlockVariant{
				{Family: "apt", SudoCommands: "/usr/bin/apt-get update\n" +
					"/usr/bin/apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade"},
				{Family: "dnf", SudoCommands: "/usr/bin/dnf -y upgrade"},
				{Family: "zypper", SudoCommands: "/usr/bin/zypper -n update"},
				{Family: "pacman", SudoCommands: "/usr/bin/pacman -Syu --noconfirm"},
				{Family: "apk", SudoCommands: "/sbin/apk upgrade"},
			},
		},
		{
			Slug: "firewall-ansehen", Name: "Firewall ansehen und neu laden",
			NameEN: "View and reload the firewall", DescriptionEN: "Read the rule state and re-read the configuration - without being allowed to change any rules.",
			Description: "Den Regelstand lesen und die Konfiguration neu einlesen - ohne Regeln ändern zu dürfen.",
			Variants: []domain.ProfileBlockVariant{
				{Family: "apt", SudoCommands: "/usr/sbin/ufw status\n/usr/sbin/ufw status verbose\n/usr/sbin/ufw reload"},
				{Family: "dnf", SudoCommands: "/usr/bin/firewall-cmd --state\n/usr/bin/firewall-cmd --list-all\n/usr/bin/firewall-cmd --reload"},
				{Family: "zypper", SudoCommands: "/usr/bin/firewall-cmd --state\n/usr/bin/firewall-cmd --list-all\n/usr/bin/firewall-cmd --reload"},
				{Family: allFamilies, SudoCommands: "/usr/sbin/nft list ruleset"},
			},
		},

		// ---- Web und Proxy -------------------------------------------------
		{
			Slug: "nginx-betreiben", Name: "nginx betreiben",
			NameEN: "Operate nginx", DescriptionEN: "Operate nginx, read its journal and log directory. DELIBERATELY WITHOUT configuration access: nginx reads it as root, and load_module in it loads arbitrary code.",
			Description: "nginx bedienen, sein Journal und Protokollverzeichnis lesen. " +
				"BEWUSST OHNE Konfigurationszugriff: nginx liest die Konfiguration als root, und " +
				"load_module darin lädt beliebigen Code.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "nginx", "", "read /var/log/nginx"),
			},
		},
		{
			Slug: "nginx-verwalten", Name: "nginx verwalten",
			NameEN: "Manage nginx", DescriptionEN: "Everything from \"Operate nginx\" plus configuration check and reload without restart. On Debian/Ubuntu write access to /var/www is included; the RPM distributions put their web directory under /usr, and LCM protects that - there the directory belongs in the profile as a path rule. The write access also covers applications installed there: whoever has it can run code as the web user and thereby reach their credentials and data. DELIBERATELY WITHOUT write access to the configuration: whoever adds load_module to it and restarts runs their own code as root.",
			Description: "Alles aus „nginx betreiben“ plus Konfigurationsprüfung und Neuladen ohne Neustart. " +
				"Auf Debian/Ubuntu ist Schreibrecht auf /var/www dabei; die RPM-Distributionen legen ihr " +
				"Web-Verzeichnis unter /usr ab, und das schützt LCM - dort gehört das eigene Verzeichnis " +
				"als Pfadregel ins Profil. Das Schreibrecht gilt auch für Anwendungen, die dort liegen: Wer " +
				"es hat, kann Code als Web-Benutzer ausführen und so deren Zugangsdaten und Daten " +
				"erreichen. BEWUSST OHNE Schreibrecht auf die Konfiguration: Wer load_module " +
				"hineinschreibt und neu startet, führt eigenen Code als root aus.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant("apt", "nginx", "", "readwrite /var/www\nread /var/log/nginx"),
					"/usr/sbin/nginx -t", "/usr/sbin/nginx -s reload"),
				plus(serviceVariant(allFamilies, "nginx", "", "read /var/log/nginx"),
					"/usr/sbin/nginx -t", "/usr/sbin/nginx -s reload"),
			},
		},
		{
			Slug: "apache-betreiben", Name: "Apache betreiben",
			NameEN: "Operate Apache", DescriptionEN: "Operate Apache, read its journal and log directory. The unit is named differently per distribution (apache2 or httpd). DELIBERATELY WITHOUT configuration access: Apache reads it as root - LoadModule loads arbitrary code and a piped CustomLog starts arbitrary programs.",
			Description: "Apache bedienen, sein Journal und Protokollverzeichnis lesen. Die Unit heißt je " +
				"nach Distribution anders (apache2 bzw. httpd). BEWUSST OHNE Konfigurationszugriff: Apache " +
				"liest die Konfiguration als root - LoadModule lädt beliebigen Code, und ein CustomLog mit " +
				"Pipe startet beliebige Programme.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "apache2", "", "read /var/log/apache2"),
				serviceVariant("dnf", "httpd", "", "read /var/log/httpd"),
				serviceVariant("zypper", "apache2", "", "read /var/log/apache2"),
			},
		},
		{
			Slug: "apache-verwalten", Name: "Apache verwalten",
			NameEN: "Manage Apache", DescriptionEN: "Everything from \"Operate Apache\" plus configuration check, graceful restart and write access to the web directory. That also covers applications installed there: whoever has this role can run code as the web user and thereby reach their credentials and data. DELIBERATELY WITHOUT write access to the configuration: LoadModule and a piped CustomLog in it run arbitrary code as root.",
			Description: "Alles aus „Apache betreiben“ plus Konfigurationsprüfung, sanfter Neustart und " +
				"Schreibrecht auf das Web-Verzeichnis. Das gilt auch für Anwendungen, die dort liegen: Wer " +
				"die Rolle hat, kann Code als Web-Benutzer ausführen und so deren Zugangsdaten und Daten " +
				"erreichen. BEWUSST OHNE Schreibrecht auf die Konfiguration: " +
				"LoadModule und ein CustomLog mit Pipe führen daraus beliebigen Code als root aus.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant("apt", "apache2", "", "readwrite /var/www\nread /var/log/apache2"),
					"/usr/sbin/apache2ctl configtest", "/usr/sbin/apache2ctl graceful"),
				plus(serviceVariant("dnf", "httpd", "", "readwrite /var/www\nread /var/log/httpd"),
					"/usr/sbin/apachectl configtest", "/usr/sbin/apachectl graceful"),
				plus(serviceVariant("zypper", "apache2", "", "readwrite /srv/www\nread /var/log/apache2"),
					"/usr/sbin/apachectl configtest", "/usr/sbin/apachectl graceful"),
			},
		},
		{
			Slug: "caddy-betreiben", Name: "Caddy betreiben",
			NameEN: "Operate Caddy", DescriptionEN: "Operate Caddy, read the journal and edit the Caddyfile.",
			Description: "Caddy bedienen, Journal lesen und das Caddyfile bearbeiten.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "caddy", "/etc/caddy/Caddyfile", ""),
			},
		},
		{
			Slug: "caddy-verwalten", Name: "Caddy verwalten",
			NameEN: "Manage Caddy", DescriptionEN: "Everything from \"Operate Caddy\" plus write access to the configuration directory and read access to the data directory (which holds the certificates and their private keys). Reload with \"systemctl reload caddy\". DELIBERATELY WITHOUT \"caddy validate\" and \"caddy reload\" as root: validating creates the log files named in the Caddyfile as root - in any place.",
			Description: "Alles aus „Caddy betreiben“ plus Schreibrecht auf das Konfigurationsverzeichnis und " +
				"Lesezugriff auf das Datenverzeichnis (dort liegen die Zertifikate samt privaten Schlüsseln). Neu geladen wird mit " +
				"„systemctl reload caddy“. BEWUSST OHNE „caddy validate“ und „caddy reload“ als root: Beim " +
				"Prüfen entstehen die im Caddyfile genannten Protokolldateien als root - an jeder Stelle.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "caddy", "/etc/caddy/Caddyfile",
					"readwrite /etc/caddy\nread /var/lib/caddy"),
			},
		},
		{
			Slug: "haproxy-betreiben", Name: "HAProxy betreiben",
			NameEN: "Operate HAProxy", DescriptionEN: "Operate HAProxy and read its journal. DELIBERATELY WITHOUT configuration access: HAProxy starts as root, and lua-load or \"user root\" in the configuration run arbitrary code as root.",
			Description: "HAProxy bedienen und sein Journal lesen. BEWUSST OHNE Konfigurationszugriff: " +
				"HAProxy startet als root, und lua-load oder „user root“ in der Konfiguration führen " +
				"beliebigen Code als root aus.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "haproxy", "", ""),
			},
		},
		{
			Slug: "haproxy-verwalten", Name: "HAProxy verwalten",
			NameEN: "Manage HAProxy", DescriptionEN: "Currently the same as \"Operate HAProxy\". Write access to the configuration is DELIBERATELY missing: lua-load and \"user root\" in it run arbitrary code as root. The configuration check is missing too: \"haproxy -c\" uses the flag with which shells execute arbitrary code, and LCM rejects it on principle. The restart reports a configuration error anyway.",
			Description: "Derzeit gleich „HAProxy betreiben“. Das Schreibrecht auf die Konfiguration fehlt " +
				"BEWUSST: lua-load und „user root“ darin führen beliebigen Code als root aus. Auch die " +
				"Konfigurationsprüfung fehlt: „haproxy -c“ benutzt das Flag, mit dem Shells beliebigen Code " +
				"ausführen, und LCM weist es grundsätzlich ab. Der Neustart meldet einen Konfigurationsfehler " +
				"ohnehin.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "haproxy", "", ""),
			},
		},

		// ---- Datenbanken ---------------------------------------------------
		{
			Slug: "postgresql-betreiben", Name: "PostgreSQL betreiben",
			NameEN: "Operate PostgreSQL", DescriptionEN: "Operate the database service and read its log. Access to the data itself does NOT come with it - that is governed by PostgreSQL roles.",
			Description: "Den Datenbankdienst bedienen und sein Protokoll lesen. " +
				"Zugriff auf die Daten selbst ist damit NICHT verbunden - das regeln PostgreSQL-Rollen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "postgresql", "", "read /var/log/postgresql"),
				serviceVariant("dnf", "postgresql", "", "read /var/lib/pgsql/data/log"),
				serviceVariant("zypper", "postgresql", "", "read /var/log/postgresql"),
			},
		},
		{
			Slug: "postgresql-verwalten", Name: "PostgreSQL verwalten",
			NameEN: "Manage PostgreSQL", DescriptionEN: "On RHEL everything from \"Operate PostgreSQL\" plus editing the files postgresql.conf, pg_hba.conf and pg_ident.conf. CAUTION: whoever may write them can become database superuser and thereby run commands as the user postgres - that is, read and change all data. On Debian/Ubuntu and SUSE currently the same as \"Operate PostgreSQL\", DELIBERATELY WITHOUT write access to the configuration: on Debian/Ubuntu pg_ctlcluster runs as root and takes from /etc/postgresql which account and environment the server is started with - write access there would be root. On SUSE the server configuration is not stored there.",
			Description: "Auf RHEL alles aus „PostgreSQL betreiben“ plus Bearbeiten der Dateien postgresql.conf, " +
				"pg_hba.conf und pg_ident.conf. ACHTUNG: Wer sie schreiben darf, kann sich zum " +
				"Datenbank-Superuser machen und darüber Kommandos als Benutzer postgres ausführen - also " +
				"alle Daten lesen und ändern. Auf Debian/Ubuntu und SUSE derzeit gleich „PostgreSQL betreiben“, " +
				"BEWUSST OHNE Schreibrecht auf die Konfiguration: Auf Debian/Ubuntu läuft pg_ctlcluster als " +
				"root und nimmt aus /etc/postgresql, unter welchem Konto und mit welcher Umgebung der Server " +
				"startet - Schreibrecht dort wäre Root. Auf SUSE liegt die Serverkonfiguration nicht dort.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "postgresql", "", "read /var/log/postgresql"),
				// Auf RHEL liegt die Konfiguration im Datenverzeichnis: einzelne
				// Dateien statt des Verzeichnisses. Der Dienst läuft dort ganz als
				// postgres.
				serviceVariant("dnf", "postgresql",
					"/var/lib/pgsql/data/postgresql.conf\n"+
						"/var/lib/pgsql/data/pg_hba.conf\n"+
						"/var/lib/pgsql/data/pg_ident.conf",
					"read /var/lib/pgsql/data/log"),
				serviceVariant("zypper", "postgresql", "", "read /var/log/postgresql"),
			},
		},
		{
			Slug: "mariadb-betreiben", Name: "MariaDB/MySQL betreiben",
			NameEN: "Operate MariaDB/MySQL", DescriptionEN: "Operate the database service and read its log. On Debian/Ubuntu \"mariadb\" is the alias of the mysql unit.",
			Description: "Den Datenbankdienst bedienen und sein Protokoll lesen. Auf Debian/Ubuntu ist " +
				"„mariadb“ der Aliasname der mysql-Unit.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "mariadb", "", "read /var/log/mysql"),
				serviceVariant("dnf", "mariadb", "", "read /var/log/mariadb"),
				serviceVariant("zypper", "mariadb", "", "read /var/log/mysql"),
			},
		},
		{
			Slug: "mariadb-verwalten", Name: "MariaDB/MySQL verwalten",
			NameEN: "Manage MariaDB/MySQL", DescriptionEN: "Currently the same as \"Operate MariaDB/MySQL\". Write access to the configuration is DELIBERATELY missing: on Debian/Ubuntu it holds the start script debian-start, which runs as root, and programs that root starts read it too. Database users and their rights are granted by the database itself.",
			Description: "Derzeit gleich „MariaDB/MySQL betreiben“. Das Schreibrecht auf die Konfiguration " +
				"fehlt BEWUSST: Auf Debian/Ubuntu liegt dort das Startskript debian-start, das als root " +
				"läuft, und auch Programme, die root startet, lesen sie. Datenbank-Benutzer und -Rechte " +
				"vergibt die Datenbank selbst.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "mariadb", "", "read /var/log/mysql"),
				serviceVariant("dnf", "mariadb", "", "read /var/log/mariadb"),
				serviceVariant("zypper", "mariadb", "", "read /var/log/mysql"),
			},
		},
		{
			Slug: "redis-betreiben", Name: "Redis/Valkey betreiben",
			NameEN: "Operate Redis/Valkey", DescriptionEN: "Operate the cache service, read its journal and log directory. The unit is called redis-server on Debian/Ubuntu, redis elsewhere. DELIBERATELY WITHOUT configuration access: redis.conf can load a module, which runs code as the Redis service account and reaches all stored data. On Alpine the start of the service also evaluates the file as root. Whoever should edit it gets \"Manage Redis/Valkey\".",
			Description: "Den Zwischenspeicher-Dienst bedienen, sein Journal und Protokollverzeichnis lesen. " +
				"Die Unit heißt auf Debian/Ubuntu redis-server, sonst redis. BEWUSST OHNE Konfigurationszugriff: " +
				"Über die redis.conf lässt sich ein Modul laden, also Code als Redis-Dienstkonto ausführen, der " +
				"alle gespeicherten Daten erreicht. Auf Alpine wertet der Dienststart die Datei außerdem als " +
				"root aus. Wer sie bearbeiten soll, bekommt „Redis/Valkey verwalten“.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "redis-server", "", "read /var/log/redis"),
				serviceVariant(allFamilies, "redis", "", "read /var/log/redis"),
			},
		},
		{
			Slug: "redis-verwalten", Name: "Redis/Valkey verwalten",
			NameEN: "Manage Redis/Valkey", DescriptionEN: "Everything from \"Operate Redis/Valkey\" plus editing redis.conf on Debian/Ubuntu and RHEL up to 9. CAUTION: redis.conf can load a module. Whoever has this role can run their own code as the Redis service account and thereby reaches all stored data. Elsewhere currently the same as \"Operate Redis/Valkey\", DELIBERATELY WITHOUT editing: on Alpine the start of the service evaluates the file as root, on SUSE every instance has its own file. Where the distribution ships Valkey (Arch, Fedora, RHEL 10), the configuration is under /etc/valkey and this role does not edit it.",
			Description: "Alles aus „Redis/Valkey betreiben“ plus Bearbeiten der redis.conf auf Debian/Ubuntu " +
				"und RHEL bis 9. ACHTUNG: Über die redis.conf lässt sich ein Modul laden. Wer die Rolle hat, " +
				"kann eigenen Code als Redis-Dienstkonto ausführen und erreicht damit alle gespeicherten " +
				"Daten. Sonst derzeit gleich „Redis/Valkey betreiben“, BEWUSST OHNE Bearbeiten: Auf Alpine " +
				"wertet der Dienststart die Datei als root aus, auf SUSE hat jede Instanz ihre eigene Datei. " +
				"Wo die Distribution Valkey ausliefert (Arch, Fedora, RHEL 10), liegt die Konfiguration unter " +
				"/etc/valkey und wird mit dieser Rolle nicht bearbeitet.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "redis-server", "/etc/redis/redis.conf", "read /var/log/redis"),
				// RHEL 9 liest die erste Datei, RHEL 8 die zweite.
				serviceVariant("dnf", "redis", "/etc/redis/redis.conf\n/etc/redis.conf", "read /var/log/redis"),
				serviceVariant(allFamilies, "redis", "", "read /var/log/redis"),
			},
		},

		// ---- Container -----------------------------------------------------
		{
			Slug: "docker-container", Name: "Einen Docker-Container bedienen",
			NameEN: "Operate a single Docker container", DescriptionEN: "Start, stop and restart exactly ONE container and read its output. Deliberately narrow: whoever may run \"docker\" in general is effectively root - one container with the root directory mounted is enough for that. \"docker inspect\" is left out on purpose: it prints the environment variables of the container, including passwords.",
			Description: "Genau EINEN Container starten, stoppen, neu starten und seine Ausgabe lesen. " +
				"Bewusst eng: Wer „docker“ allgemein darf, ist faktisch root - ein Container mit " +
				"eingehängtem Wurzelverzeichnis genügt dafür. „docker inspect“ fehlt bewusst: Es zeigt die " +
				"Umgebungsvariablen des Containers samt Passwörtern.",
			Params: "container",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/docker ps\n" +
					"/usr/bin/docker start {container}\n" +
					"/usr/bin/docker stop {container}\n" +
					"/usr/bin/docker restart {container}\n" +
					"/usr/bin/docker logs {container}",
			}},
		},

		// ---- Mail ----------------------------------------------------------
		{
			Slug: "postfix-betreiben", Name: "Postfix betreiben",
			NameEN: "Operate Postfix", DescriptionEN: "Operate the mail server and read its journal. DELIBERATELY WITHOUT configuration access: Postfix starts as root and runs whatever master.cf and daemon_directory name.",
			Description: "Den Mailserver bedienen und sein Journal lesen. BEWUSST OHNE Konfigurationszugriff: " +
				"Postfix startet als root und führt aus, was master.cf und daemon_directory nennen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "postfix", "", ""),
			},
		},
		{
			Slug: "postfix-verwalten", Name: "Postfix verwalten",
			NameEN: "Manage Postfix", DescriptionEN: "Everything from \"Operate Postfix\" plus viewing and flushing the queue and configuration check. DELIBERATELY WITHOUT write access to the configuration: through master.cf Postfix starts arbitrary programs as root.",
			Description: "Alles aus „Postfix betreiben“ plus Warteschlange ansehen und erneut zustellen und " +
				"Konfigurationsprüfung. BEWUSST OHNE Schreibrecht auf die Konfiguration: Über master.cf " +
				"startet Postfix beliebige Programme als root.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant(allFamilies, "postfix", "", ""),
					"/usr/sbin/postfix check", "/usr/sbin/postqueue -p", "/usr/sbin/postqueue -f"),
			},
		},
		{
			Slug: "dovecot-betreiben", Name: "Dovecot betreiben",
			NameEN: "Operate Dovecot", DescriptionEN: "Operate the IMAP/POP3 service and read its journal. DELIBERATELY WITHOUT configuration access: Dovecot starts as root, and a service block with its own executable and user = root runs any program.",
			Description: "Den IMAP/POP3-Dienst bedienen und sein Journal lesen. BEWUSST OHNE " +
				"Konfigurationszugriff: Dovecot startet als root, und ein service-Block mit eigenem " +
				"executable und user = root führt jedes Programm aus.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "dovecot", "", ""),
			},
		},
		{
			Slug: "dovecot-verwalten", Name: "Dovecot verwalten",
			NameEN: "Manage Dovecot", DescriptionEN: "Everything from \"Operate Dovecot\" plus reload and list of logged-in users through doveadm. DELIBERATELY WITHOUT write access to the configuration: a service block in it runs any program as root.",
			Description: "Alles aus „Dovecot betreiben“ plus Neuladen und angemeldete Benutzer anzeigen über " +
				"doveadm. BEWUSST OHNE Schreibrecht auf die Konfiguration: Ein service-Block darin führt " +
				"jedes Programm als root aus.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant(allFamilies, "dovecot", "", ""),
					"/usr/bin/doveadm reload", "/usr/bin/doveadm who"),
			},
		},

		// ---- DNS und Netz ---------------------------------------------------
		{
			Slug: "bind-betreiben", Name: "BIND (named) betreiben",
			NameEN: "Operate BIND (named)", DescriptionEN: "Operate the name server and read its journal. On all current distributions the unit is called named.",
			Description: "Den Nameserver bedienen und sein Journal lesen. Die Unit heißt auf allen " +
				"aktuellen Distributionen named.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant("apt", "named", "", "read /var/log/named"),
				serviceVariant(allFamilies, "named", "", "read /var/named/data"),
			},
		},
		{
			Slug: "bind-verwalten", Name: "BIND (named) verwalten",
			NameEN: "Manage BIND (named)", DescriptionEN: "Everything from \"Operate BIND\" plus reloading zones and write access to the zone directory: on Debian/Ubuntu /var/lib/bind, on SUSE and Arch /var/named. DELIBERATELY WITHOUT /etc/bind: rndc runs as root, reads its configuration there and prints the contents of included files. DELIBERATELY WITHOUT zone files on RHEL: starting the service checks them as root and writes their contents into the journal. Also without named.conf outside Debian/Ubuntu, and without named-checkconf and named-checkzone as root: one loads modules from the file it checks, the other writes any file - both check without sudo too.",
			Description: "Alles aus „BIND betreiben“ plus Zonen neu laden und Schreibrecht auf das " +
				"Zonen-Verzeichnis: auf Debian/Ubuntu /var/lib/bind, auf SUSE und Arch /var/named. BEWUSST OHNE " +
				"/etc/bind: rndc läuft als root, liest dort seine Konfiguration und gibt Inhalte eingebundener " +
				"Dateien aus. BEWUSST OHNE Zonendateien auf RHEL: Der Dienststart prüft sie als root und " +
				"schreibt Inhalte daraus ins Journal. Ebenso ohne named.conf außerhalb von Debian/Ubuntu und " +
				"ohne named-checkconf und named-checkzone als root: Das eine lädt Module aus der geprüften " +
				"Datei, das andere schreibt beliebige Dateien - beide prüfen auch ohne sudo.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant("apt", "named", "", "readwrite /var/lib/bind\nread /var/log/named"),
					"/usr/sbin/rndc status", "/usr/sbin/rndc reload"),
				plus(serviceVariant("dnf", "named", "", "read /var/named/data"),
					"/usr/sbin/rndc status", "/usr/sbin/rndc reload"),
				plus(serviceVariant(allFamilies, "named", "",
					"readwrite /var/named\nread /var/named/data"),
					"/usr/sbin/rndc status", "/usr/sbin/rndc reload"),
			},
		},
		{
			Slug: "adguard-betreiben", Name: "AdGuard Home betreiben",
			NameEN: "Operate AdGuard Home", DescriptionEN: "Operate the DNS filter and read its journal. Independently of the distribution AdGuard Home lives under /opt/AdGuardHome. DELIBERATELY WITHOUT the data directory: it holds the query log of all clients and the web sessions.",
			Description: "Den DNS-Filter bedienen und sein Journal lesen. AdGuard Home liegt " +
				"unabhängig von der Distribution unter /opt/AdGuardHome. BEWUSST OHNE Datenverzeichnis: " +
				"Dort liegen das Abfrageprotokoll aller Clients und die Web-Sitzungen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "AdGuardHome", "", ""),
			},
		},
		{
			Slug: "adguard-verwalten", Name: "AdGuard Home verwalten",
			NameEN: "Manage AdGuard Home", DescriptionEN: "Currently the same as \"Operate AdGuard Home\". Write access to AdGuardHome.yaml and to the data directory is DELIBERATELY missing: AdGuard Home runs as root, and both steer where it writes. Administer it through its web interface.",
			Description: "Derzeit gleich „AdGuard Home betreiben“. Das Schreibrecht auf AdGuardHome.yaml und " +
				"das Datenverzeichnis fehlt BEWUSST: AdGuard Home läuft als root, und beides lenkt, wohin " +
				"es schreibt. Verwaltet wird es über seine Weboberfläche.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "AdGuardHome", "", ""),
			},
		},
		{
			Slug: "pihole-betreiben", Name: "Pi-hole betreiben",
			NameEN: "Operate Pi-hole", DescriptionEN: "Restart the DNS service, look at its state and update the filter lists. The sub-actions are hard-wired - \"pihole\" on its own would put a root shell within reach.",
			Description: "Den DNS-Dienst neu starten, den Zustand ansehen und die Filterlisten aktualisieren. " +
				"Die Unteraktionen sind fest verdrahtet - „pihole“ allein wäre eine Root-Shell in Reichweite.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/local/bin/pihole status\n" +
					"/usr/local/bin/pihole restartdns\n" +
					"/usr/local/bin/pihole -g",
				PathRules: "read /var/log/pihole",
			}},
		},
		{
			Slug: "wireguard-betreiben", Name: "WireGuard betreiben",
			NameEN: "Operate WireGuard", DescriptionEN: "Bring a WireGuard interface up and down and look at its state. DELIBERATELY WITHOUT configuration access: a WireGuard configuration contains PostUp - whoever may write it executes arbitrary commands as root.",
			Description: "Eine WireGuard-Schnittstelle an- und abschalten und ihren Zustand ansehen. " +
				"BEWUSST OHNE Konfigurationszugriff: In einer WireGuard-Konfiguration steht PostUp - " +
				"wer sie schreiben darf, führt beliebige Kommandos als root aus.",
			Params: "interface",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start wg-quick@{interface}\n" +
					"/usr/bin/systemctl --no-pager stop wg-quick@{interface}\n" +
					"/usr/bin/systemctl --no-pager restart wg-quick@{interface}\n" +
					"/usr/bin/systemctl --no-pager status wg-quick@{interface}\n" +
					"/usr/bin/wg show",
			}},
		},

		// ---- Datei- und Sicherheitsdienste -----------------------------------
		{
			Slug: "samba-betreiben", Name: "Samba betreiben",
			NameEN: "Operate Samba", DescriptionEN: "Operate the file and name services and read their journals.",
			Description: "Die Datei- und Namensdienste bedienen und ihre Journale lesen.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart smbd\n" +
					"/usr/bin/systemctl --no-pager reload smbd\n" +
					"/usr/bin/systemctl --no-pager status smbd\n" +
					"/usr/bin/systemctl --no-pager restart nmbd\n" +
					"/usr/bin/systemctl --no-pager status nmbd\n" +
					"/usr/bin/journalctl --no-pager -u smbd -n 200",
				PathRules: "read /var/log/samba",
			}},
		},
		{
			Slug: "samba-verwalten", Name: "Samba verwalten",
			NameEN: "Manage Samba", DescriptionEN: "Everything from \"Operate Samba\" plus configuration check and re-reading the configuration. DELIBERATELY WITHOUT write access to the configuration: \"root preexec\" in it names what Samba runs as root.",
			Description: "Alles aus „Samba betreiben“ plus Konfigurationsprüfung und Neueinlesen der " +
				"Konfiguration. BEWUSST OHNE Schreibrecht auf die Konfiguration: Mit „root preexec“ steht " +
				"darin, was Samba als root ausführt.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart smbd\n" +
					"/usr/bin/systemctl --no-pager reload smbd\n" +
					"/usr/bin/systemctl --no-pager status smbd\n" +
					"/usr/bin/systemctl --no-pager restart nmbd\n" +
					"/usr/bin/journalctl --no-pager -u smbd -n 200\n" +
					"/usr/bin/testparm -s\n" +
					"/usr/bin/smbcontrol all reload-config",
				PathRules: "read /var/log/samba",
			}},
		},
		{
			Slug: "fail2ban-betreiben", Name: "Fail2ban betreiben",
			NameEN: "Operate Fail2ban", DescriptionEN: "Operate the service, look at its state and read its journal.",
			Description: "Den Dienst bedienen, seinen Zustand ansehen und sein Journal lesen.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant(allFamilies, "fail2ban", "", "read /var/log/fail2ban.log"),
					"/usr/bin/fail2ban-client status", "/usr/bin/fail2ban-client ping"),
			},
		},
		{
			Slug: "fail2ban-verwalten", Name: "Fail2ban verwalten",
			NameEN: "Manage Fail2ban", DescriptionEN: "Everything from \"Operate Fail2ban\" plus lifting bans and reloading the configuration. DELIBERATELY WITHOUT write access to the configuration: Fail2ban runs the actionban lines in it as root.",
			Description: "Alles aus „Fail2ban betreiben“ plus Sperren aufheben und Konfiguration neu laden. " +
				"BEWUSST OHNE Schreibrecht auf die Konfiguration: Die actionban-Zeilen darin führt Fail2ban " +
				"als root aus.",
			Params: "ip",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant(allFamilies, "fail2ban", "", "read /var/log/fail2ban.log"),
					"/usr/bin/fail2ban-client status", "/usr/bin/fail2ban-client reload",
					"/usr/bin/fail2ban-client unban {ip}"),
			},
		},
		{
			Slug: "certbot-verwalten", Name: "Zertifikate erneuern (certbot)",
			NameEN: "Renew certificates (certbot)", DescriptionEN: "List and renew certificates. The existing deploy hooks run along with it - whoever may write them has root; that is why there is NO write access to /etc/letsencrypt here.",
			Description: "Zertifikate auflisten und erneuern. Die vorhandenen Deploy-Hooks laufen dabei " +
				"mit - wer sie schreiben darf, hat root; deshalb gibt es hier KEIN Schreibrecht auf /etc/letsencrypt.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/certbot certificates\n" +
					"/usr/bin/certbot renew\n" +
					"/usr/bin/certbot renew --dry-run",
				PathRules: "read /var/log/letsencrypt",
			}},
		},

		// ---- Anwendungen und Überwachung ------------------------------------
		{
			Slug: "jellyfin-betreiben", Name: "Jellyfin betreiben",
			NameEN: "Operate Jellyfin", DescriptionEN: "Operate the media server and read its logs.",
			Description: "Den Medienserver bedienen und seine Protokolle lesen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "jellyfin", "", "read /var/log/jellyfin"),
			},
		},
		{
			Slug: "jellyfin-verwalten", Name: "Jellyfin verwalten",
			NameEN: "Manage Jellyfin", DescriptionEN: "Everything from \"Operate Jellyfin\" plus write access to the configuration and data directory (libraries, metadata, plugins). CAUTION: plugins are program code that Jellyfin executes. Whoever has this role acts as the Jellyfin service account and thereby reaches the database with user accounts and access keys, and all media the service may access.",
			Description: "Alles aus „Jellyfin betreiben“ plus Schreibrecht auf Konfigurations- und " +
				"Datenverzeichnis (Bibliotheken, Metadaten, Plugins). ACHTUNG: Plugins sind Programmcode, den " +
				"Jellyfin ausführt. Wer die Rolle hat, handelt als Dienstkonto von Jellyfin und erreicht damit " +
				"die Datenbank mit Benutzerkonten und Zugangsschlüsseln und alle Medien, auf die der Dienst " +
				"zugreifen darf.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "jellyfin", "",
					"readwrite /etc/jellyfin\nreadwrite /var/lib/jellyfin\nread /var/log/jellyfin"),
			},
		},
		{
			Slug: "grafana-betreiben", Name: "Grafana betreiben",
			NameEN: "Operate Grafana", DescriptionEN: "Operate the dashboard interface, read its journal and log directory.",
			Description: "Die Auswertungs-Oberfläche bedienen, ihr Journal und Protokollverzeichnis lesen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "grafana-server", "", "read /var/log/grafana"),
			},
		},
		{
			Slug: "grafana-verwalten", Name: "Grafana verwalten",
			NameEN: "Manage Grafana", DescriptionEN: "Everything from \"Operate Grafana\" plus editing grafana.ini and write access to the configuration directory (data sources, provisioning).",
			Description: "Alles aus „Grafana betreiben“ plus Bearbeiten der grafana.ini und Schreibrecht " +
				"auf das Konfigurationsverzeichnis (Datenquellen, Bereitstellungen).",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "grafana-server", "/etc/grafana/grafana.ini",
					"readwrite /etc/grafana\nread /var/log/grafana"),
			},
		},
		{
			Slug: "prometheus-betreiben", Name: "Prometheus betreiben",
			NameEN: "Operate Prometheus", DescriptionEN: "Operate the metrics collector and read its journal.",
			Description: "Den Messwert-Sammler bedienen und sein Journal lesen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "prometheus", "", ""),
			},
		},
		{
			Slug: "prometheus-verwalten", Name: "Prometheus verwalten",
			NameEN: "Manage Prometheus", DescriptionEN: "Everything from \"Operate Prometheus\" plus write access to the configuration directory (targets, alerting rules). DELIBERATELY WITHOUT promtool as root: it prints the contents of files the configuration names. The check works without sudo: promtool check config /etc/prometheus/prometheus.yml",
			Description: "Alles aus „Prometheus betreiben“ plus Schreibrecht auf das Konfigurationsverzeichnis " +
				"(Ziele, Alarmregeln). BEWUSST OHNE promtool als root: Es gibt Inhalte der Dateien aus, die die " +
				"Konfiguration nennt. Die Prüfung geht ohne sudo: " +
				"promtool check config /etc/prometheus/prometheus.yml",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "prometheus", "/etc/prometheus/prometheus.yml",
					"readwrite /etc/prometheus"),
			},
		},

		// ---- Dateidienste und Container-Cluster ------------------------------
		{
			Slug: "nextcloud-betreiben", Name: "Nextcloud betreiben",
			NameEN: "Operate Nextcloud", DescriptionEN: "Query the state and toggle maintenance mode, without access to any files: the data directory holds the files of all users. The occ commands run as the WEB user, not as root: starting occ as root wrecks the file permissions of the whole installation, and Nextcloud warns about it itself. The parameter is the folder under /var/www (default: nextcloud). The PHP service and the web server are served by their own blocks - \"Operate a systemd service\" and \"Operate nginx\".",
			Description: "Zustand abfragen und den Wartungsmodus schalten, ohne Dateizugriff: Im " +
				"Datenverzeichnis liegen die Dateien aller Benutzer. Die occ-Kommandos laufen als " +
				"WEB-Benutzer, nicht als root: occ als root zu starten verstellt die Dateirechte der " +
				"ganzen Installation, davor warnt Nextcloud selbst. Der Parameter ist der Ordner unter " +
				"/var/www (Voreinstellung: nextcloud). PHP-Dienst und Webserver bedienen ihre eigenen " +
				"Bausteine - „Systemd-Dienst betreiben“ und „nginx betreiben“.",
			Params: "instance",
			Variants: []domain.ProfileBlockVariant{
				nextcloudVariant("apt", "www-data", false),
				nextcloudVariant("dnf", "apache", false),
				nextcloudVariant("zypper", "wwwrun", false),
			},
		},
		{
			Slug: "nextcloud-verwalten", Name: "Nextcloud verwalten",
			NameEN: "Manage Nextcloud", DescriptionEN: "Everything from \"Operate Nextcloud\" plus the maintenance commands (scan files, add missing indices, finish an upgrade, list apps). Here too the commands run as the web user. DELIBERATELY WITHOUT write access to the configuration directory: config.php is PHP code that would run as the web user.",
			Description: "Alles aus „Nextcloud betreiben“ plus die Wartungskommandos (Dateien einlesen, " +
				"fehlende Indizes anlegen, Aktualisierung abschließen, App-Liste). Auch hier laufen die " +
				"Kommandos als Web-Benutzer. BEWUSST OHNE Schreibrecht auf das Konfigurationsverzeichnis: " +
				"config.php ist PHP-Code und liefe als Web-Benutzer.",
			Params: "instance",
			Variants: []domain.ProfileBlockVariant{
				nextcloudVariant("apt", "www-data", true),
				nextcloudVariant("dnf", "apache", true),
				nextcloudVariant("zypper", "wwwrun", true),
			},
		},
		{
			Slug: "seafile-betreiben", Name: "Seafile betreiben",
			NameEN: "Operate Seafile", DescriptionEN: "Operate Seafile and Seahub and read their logs. Expects the standard installation under /opt/seafile.",
			Description: "Seafile und Seahub bedienen und ihre Protokolle lesen. Erwartet die " +
				"Standard-Installation unter /opt/seafile.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start seafile\n" +
					"/usr/bin/systemctl --no-pager stop seafile\n" +
					"/usr/bin/systemctl --no-pager restart seafile\n" +
					"/usr/bin/systemctl --no-pager status seafile\n" +
					"/usr/bin/systemctl --no-pager restart seahub\n" +
					"/usr/bin/systemctl --no-pager status seahub\n" +
					"/usr/bin/journalctl --no-pager -u seafile -n 200\n" +
					"/usr/bin/journalctl --no-pager -u seahub -n 200",
				PathRules: "read /opt/seafile/logs",
			}},
		},
		{
			Slug: "seafile-verwalten", Name: "Seafile verwalten",
			NameEN: "Manage Seafile", DescriptionEN: "Everything from \"Operate Seafile\" plus write access to the configuration directory. CAUTION: it holds Python files (seahub_settings.py, gunicorn.conf.py) that Seahub executes at start, and the database credentials. Whoever has this role acts as the Seafile service account and thereby also reaches the users' files; if the service runs as root, that is root.",
			Description: "Alles aus „Seafile betreiben“ plus Schreibrecht auf das Konfigurationsverzeichnis. " +
				"ACHTUNG: Darin liegen Python-Dateien (seahub_settings.py, gunicorn.conf.py), die Seahub beim " +
				"Start ausführt, und die Zugangsdaten der Datenbank. Wer die Rolle hat, handelt als " +
				"Dienstkonto von Seafile und erreicht damit auch die Dateien der Benutzer; läuft der Dienst " +
				"als root, ist das Root.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start seafile\n" +
					"/usr/bin/systemctl --no-pager stop seafile\n" +
					"/usr/bin/systemctl --no-pager restart seafile\n" +
					"/usr/bin/systemctl --no-pager status seafile\n" +
					"/usr/bin/systemctl --no-pager restart seahub\n" +
					"/usr/bin/systemctl --no-pager status seahub\n" +
					"/usr/bin/journalctl --no-pager -u seafile -n 200\n" +
					"/usr/bin/journalctl --no-pager -u seahub -n 200",
				PathRules: "readwrite /opt/seafile/conf\nread /opt/seafile/logs",
			}},
		},
		{
			Slug: "podman-container", Name: "Einen Podman-Container bedienen",
			NameEN: "Operate a single Podman container", DescriptionEN: "Start, stop and restart exactly ONE container and read its output. Deliberately as narrow as the Docker block: whoever may run \"podman\" as root in general is root. Rootless containers do not need this block - there the user's own account suffices. \"podman inspect\" is left out on purpose: it prints the environment variables of the container, including passwords.",
			Description: "Genau EINEN Container starten, stoppen, neu starten und seine Ausgabe lesen. " +
				"Wie beim Docker-Baustein bewusst eng: Wer „podman“ allgemein als root darf, ist root. " +
				"Rootless betriebene Container braucht dieser Baustein nicht - dort genügt der eigene Account. " +
				"„podman inspect“ fehlt bewusst: Es zeigt die Umgebungsvariablen des Containers samt Passwörtern.",
			Params: "container",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/podman ps\n" +
					"/usr/bin/podman start {container}\n" +
					"/usr/bin/podman stop {container}\n" +
					"/usr/bin/podman restart {container}\n" +
					"/usr/bin/podman logs {container}",
			}},
		},
		{
			Slug: "k3s-betreiben", Name: "k3s betreiben",
			NameEN: "Operate k3s", DescriptionEN: "Operate the k3s service and read its journal - server as well as agent nodes. Access to the cluster itself sits in the kubeconfig, not here.",
			Description: "Den k3s-Dienst bedienen und sein Journal lesen - Server- wie Agent-Knoten. " +
				"Der Zugriff auf den Cluster selbst steckt in der kubeconfig, nicht hier.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start k3s\n" +
					"/usr/bin/systemctl --no-pager stop k3s\n" +
					"/usr/bin/systemctl --no-pager restart k3s\n" +
					"/usr/bin/systemctl --no-pager status k3s\n" +
					"/usr/bin/systemctl --no-pager restart k3s-agent\n" +
					"/usr/bin/systemctl --no-pager status k3s-agent\n" +
					"/usr/bin/journalctl --no-pager -u k3s -n 200\n" +
					"/usr/bin/journalctl --no-pager -u k3s-agent -n 200",
			}},
		},
		{
			Slug: "kubernetes-knoten", Name: "Kubernetes-Knoten betreiben",
			NameEN: "Operate a Kubernetes node", DescriptionEN: "Operate kubelet and the container runtime and read their journals - the block for kubeadm clusters. What happens on the cluster is still governed by RBAC in Kubernetes; the pod logs on the node are therefore not part of this role.",
			Description: "kubelet und die Container-Laufzeit bedienen und ihre Journale lesen - der " +
				"Baustein für kubeadm-Cluster. Was auf dem Cluster passiert, regelt weiterhin RBAC in Kubernetes; " +
				"die Pod-Protokolle auf dem Knoten gehören deshalb nicht dazu.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart kubelet\n" +
					"/usr/bin/systemctl --no-pager status kubelet\n" +
					"/usr/bin/systemctl --no-pager restart containerd\n" +
					"/usr/bin/systemctl --no-pager status containerd\n" +
					"/usr/bin/journalctl --no-pager -u kubelet -n 200\n" +
					"/usr/bin/journalctl --no-pager -u containerd -n 200",
			}},
		},
		{
			Slug: "kubectl-lesen", Name: "Cluster ansehen (kubectl)",
			NameEN: "View the cluster (kubectl)", DescriptionEN: "The read-only view of the cluster with the node's administrator kubeconfig. The sub-actions are hard-wired: \"kubectl\" on its own also permits exec and edit - both are a break-out. The path is the one k3s uses; with kubeadm kubectl lives under /usr/bin.",
			Description: "Der Nur-Lese-Blick auf den Cluster mit der Administrator-kubeconfig des Knotens. " +
				"Die Unteraktionen sind fest verdrahtet: „kubectl“ allein erlaubt auch exec und edit - " +
				"beides ist ein Ausbruch. Der Pfad ist der von k3s; bei kubeadm liegt kubectl unter /usr/bin.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/local/bin/kubectl version\n" +
					"/usr/local/bin/kubectl cluster-info\n" +
					"/usr/local/bin/kubectl get nodes\n" +
					"/usr/local/bin/kubectl get pods -A\n" +
					"/usr/local/bin/kubectl get deployments -A\n" +
					"/usr/local/bin/kubectl get services -A\n" +
					"/usr/local/bin/kubectl get events -A\n" +
					"/usr/local/bin/kubectl top nodes",
			}},
		},
		// ---- Techeve ---------------------------------------------------------
		{
			Slug: "lcm-betreiben", Name: "LCM betreiben",
			NameEN: "Operate LCM", DescriptionEN: "Operate the LCM service itself and read its journal. The data directory /var/lib/lcm stays out - that is where master key and database live, and LCM protects the path against its own rules.",
			Description: "Den LCM-Dienst selbst bedienen und sein Journal lesen. Das Datenverzeichnis " +
				"/var/lib/lcm bleibt außen vor - dort liegen Master-Key und Datenbank, und LCM schützt " +
				"den Pfad gegen seine eigenen Regeln.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "lcm", "", ""),
			},
		},
		{
			Slug: "lcm-verwalten", Name: "LCM verwalten",
			NameEN: "Manage LCM", DescriptionEN: "Currently the same as \"Operate LCM\". Editing config.json is DELIBERATELY missing: whoever may write it controls LCM and thereby every managed server.",
			Description: "Derzeit gleich „LCM betreiben“. Das Bearbeiten der config.json fehlt BEWUSST: " +
				"Wer sie schreiben darf, hat die Kontrolle über LCM und damit über alle verwalteten Server.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "lcm", "", ""),
			},
		},
		{
			Slug: "form-gateway-betreiben", Name: "Form-Gateway betreiben",
			NameEN: "Operate Form Gateway", DescriptionEN: "Operate the Techeve Form Gateway, read its journal and edit the configuration. config.json holds the credentials for sending mail.",
			Description: "Das Techeve Form-Gateway bedienen, sein Journal lesen und die Konfiguration " +
				"bearbeiten. In der config.json stehen die Zugangsdaten des Mailversands.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "form-gateway", "/etc/form-gateway/config.json", ""),
			},
		},
		{
			Slug: "dnseditor-betreiben", Name: "DNS-Editor betreiben",
			NameEN: "Operate DNS Editor", DescriptionEN: "Operate the DNS Editor and read its journal. The parameter is the unit name of the edition: dnseditor (CE), dnseditor-cloud or dnseditor-ee.",
			Description: "Den DNS-Editor bedienen und sein Journal lesen. Der Parameter ist der Unit-Name " +
				"der Ausgabe: dnseditor (CE), dnseditor-cloud oder dnseditor-ee.",
			Params: "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start {service}\n" +
					"/usr/bin/systemctl --no-pager stop {service}\n" +
					"/usr/bin/systemctl --no-pager restart {service}\n" +
					"/usr/bin/systemctl --no-pager status {service}\n" +
					"/usr/bin/journalctl --no-pager -u {service} -n 200",
			}},
		},
		{
			Slug: "dnseditor-verwalten", Name: "DNS-Editor verwalten",
			NameEN: "Manage DNS Editor", DescriptionEN: "Everything from \"Operate DNS Editor\" plus editing the environment file. CAUTION: through it you can start your own code as the service's account, and it can hold credentials. Whoever has this role acts as the DNS Editor service account and thereby also reaches zones, keys and user data.",
			Description: "Alles aus „DNS-Editor betreiben“ plus Bearbeiten der Umgebungsdatei. ACHTUNG: Über " +
				"sie lässt sich eigener Code unter dem Konto des Dienstes starten, und dort können " +
				"Zugangsdaten stehen. Wer die Rolle hat, handelt als Dienstkonto des DNS-Editors und erreicht " +
				"damit auch Zonen, Schlüssel und Benutzerdaten.",
			Params: "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start {service}\n" +
					"/usr/bin/systemctl --no-pager stop {service}\n" +
					"/usr/bin/systemctl --no-pager restart {service}\n" +
					"/usr/bin/systemctl --no-pager status {service}\n" +
					"/usr/bin/journalctl --no-pager -u {service} -n 200",
				EditPaths: "/etc/{service}/env",
			}},
		},
		{
			Slug: "dnseditor-agenten", Name: "DNS-Editor-Agenten betreiben",
			NameEN: "Operate the DNS Editor agents", DescriptionEN: "Operate the certificate agent and the DynDNS client and read their journals - the two helpers that run on the target systems.",
			Description: "Zertifikats-Agent und DynDNS-Client bedienen und ihre Journale lesen - die " +
				"beiden Helfer, die auf den Zielsystemen laufen.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart dnseditor-cert-agent\n" +
					"/usr/bin/systemctl --no-pager status dnseditor-cert-agent\n" +
					"/usr/bin/systemctl --no-pager restart dnseditor-dyndns-client\n" +
					"/usr/bin/systemctl --no-pager status dnseditor-dyndns-client\n" +
					"/usr/bin/journalctl --no-pager -u dnseditor-cert-agent -n 200\n" +
					"/usr/bin/journalctl --no-pager -u dnseditor-dyndns-client -n 200",
			}},
		},

		// ---- Weitere verbreitete Dienste --------------------------------------
		{
			Slug: "rustdesk-betreiben", Name: "RustDesk-Server betreiben",
			NameEN: "Operate the RustDesk server", DescriptionEN: "Operate the rendezvous and relay service (hbbs/hbbr) and read their journals.",
			Description: "Signal- und Relay-Dienst (hbbs/hbbr) bedienen und ihre Journale lesen.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart rustdesk-hbbs\n" +
					"/usr/bin/systemctl --no-pager status rustdesk-hbbs\n" +
					"/usr/bin/systemctl --no-pager restart rustdesk-hbbr\n" +
					"/usr/bin/systemctl --no-pager status rustdesk-hbbr\n" +
					"/usr/bin/journalctl --no-pager -u rustdesk-hbbs -n 200\n" +
					"/usr/bin/journalctl --no-pager -u rustdesk-hbbr -n 200",
			}},
		},
		{
			Slug: "odoo-betreiben", Name: "Odoo betreiben",
			NameEN: "Operate Odoo", DescriptionEN: "Operate the Odoo service and read its logs.",
			Description: "Den Odoo-Dienst bedienen und seine Protokolle lesen.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "odoo", "", "read /var/log/odoo"),
			},
		},
		{
			Slug: "odoo-verwalten", Name: "Odoo verwalten",
			NameEN: "Manage Odoo", DescriptionEN: "Everything from \"Operate Odoo\" plus editing odoo.conf and write access to the addons directory - the way to install a module. CAUTION: modules are Python code that Odoo executes, and odoo.conf holds the database and master password. Whoever has this role acts as the Odoo service account and thereby reaches database, attachments and filestore.",
			Description: "Alles aus „Odoo betreiben“ plus Bearbeiten der odoo.conf und Schreibrecht auf " +
				"das Addons-Verzeichnis - der Weg, ein Modul einzuspielen. ACHTUNG: Module sind " +
				"Python-Code, den Odoo ausführt, und in odoo.conf stehen Datenbank- und Master-Passwort. " +
				"Wer die Rolle hat, handelt als Odoo-Dienstkonto und erreicht damit Datenbank, Anhänge " +
				"und Filestore.",
			Params: "addons",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "odoo", "/etc/odoo/odoo.conf",
					"readwrite {addons}\nread /var/log/odoo"),
			},
		},
		{
			Slug: "intrexx-betreiben", Name: "Intrexx-Portal betreiben",
			NameEN: "Operate an Intrexx portal", DescriptionEN: "Operate the supervisor, the portal and Solr. The parameter is the portal name - the unit is called upixp_<portalname>. Expects the installation under /opt/intrexx.",
			Description: "Supervisor, Portal und Solr bedienen. Der Parameter ist der Portalname - die " +
				"Unit heißt upixp_<Portalname>. Erwartet die Installation unter /opt/intrexx.",
			Params: "portal",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager restart upixsupervisor\n" +
					"/usr/bin/systemctl --no-pager status upixsupervisor\n" +
					"/usr/bin/systemctl --no-pager restart upixp_{portal}\n" +
					"/usr/bin/systemctl --no-pager status upixp_{portal}\n" +
					"/usr/bin/systemctl --no-pager restart upixsolr\n" +
					"/usr/bin/systemctl --no-pager status upixsolr\n" +
					"/usr/bin/journalctl --no-pager -u upixp_{portal} -n 200",
			}},
		},
		{
			Slug: "gitea-betreiben", Name: "Gitea/Forgejo betreiben",
			NameEN: "Operate Gitea/Forgejo", DescriptionEN: "Operate the git service and read its journal. The parameter is the unit: gitea or forgejo.",
			Description: "Den Git-Dienst bedienen und sein Journal lesen. Der Parameter ist die Unit: " +
				"gitea oder forgejo.",
			Params: "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start {service}\n" +
					"/usr/bin/systemctl --no-pager stop {service}\n" +
					"/usr/bin/systemctl --no-pager restart {service}\n" +
					"/usr/bin/systemctl --no-pager status {service}\n" +
					"/usr/bin/journalctl --no-pager -u {service} -n 200",
				PathRules: "read /var/lib/{service}/log",
			}},
		},
		{
			Slug: "gitea-verwalten", Name: "Gitea/Forgejo verwalten",
			NameEN: "Manage Gitea/Forgejo", DescriptionEN: "Everything from \"Operate Gitea/Forgejo\" plus editing app.ini. CAUTION: it can name programs that the service starts and holds keys and the database password. Whoever has this role acts as the user of the git service and thereby reaches all repositories.",
			Description: "Alles aus „Gitea/Forgejo betreiben“ plus Bearbeiten der app.ini. ACHTUNG: In ihr " +
				"lassen sich Programme eintragen, die der Dienst startet, und dort stehen Schlüssel und " +
				"Datenbank-Passwort. Wer die Rolle hat, handelt als Benutzer des Git-Dienstes und erreicht " +
				"damit alle Repositories.",
			Params: "service",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/systemctl --no-pager start {service}\n" +
					"/usr/bin/systemctl --no-pager stop {service}\n" +
					"/usr/bin/systemctl --no-pager restart {service}\n" +
					"/usr/bin/systemctl --no-pager status {service}\n" +
					"/usr/bin/journalctl --no-pager -u {service} -n 200",
				EditPaths: "/etc/{service}/app.ini",
				PathRules: "read /var/lib/{service}/log",
			}},
		},
		{
			Slug: "gitlab-betreiben", Name: "GitLab betreiben (Omnibus)",
			NameEN: "Operate GitLab (Omnibus)", DescriptionEN: "Operate the GitLab services through gitlab-ctl and read the logs. DELIBERATELY WITHOUT gitlab.rb and without reconfigure: whoever may do both executes arbitrary commands as root through the Chef configuration - that is no longer a bounded role.",
			Description: "Die GitLab-Dienste über gitlab-ctl bedienen und die Protokolle lesen. " +
				"BEWUSST OHNE gitlab.rb und ohne reconfigure: Wer beides darf, führt über die " +
				"Chef-Konfiguration beliebige Kommandos als root aus - das ist keine abgegrenzte Rolle mehr.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/gitlab-ctl status\n" +
					"/usr/bin/gitlab-ctl restart\n" +
					"/usr/bin/gitlab-ctl stop\n" +
					"/usr/bin/gitlab-ctl start",
				PathRules: "read /var/log/gitlab",
			}},
		},
		{
			Slug: "aptly-betreiben", Name: "Aptly betreiben",
			NameEN: "Operate Aptly", DescriptionEN: "Operate the Aptly API service, read its journal and look at the inventory (repositories, publications, mirrors).",
			Description: "Den Aptly-API-Dienst bedienen, sein Journal lesen und den Bestand ansehen " +
				"(Repositories, Veröffentlichungen, Spiegel).",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant(allFamilies, "aptly-api", "", ""),
					"/usr/bin/aptly repo list", "/usr/bin/aptly publish list", "/usr/bin/aptly mirror list"),
			},
		},
		{
			Slug: "aptly-verwalten", Name: "Aptly verwalten",
			NameEN: "Manage Aptly", DescriptionEN: "Everything from \"Operate Aptly\" plus cleaning up the database and read access to the published tree under /var/lib/aptly. DELIBERATELY WITHOUT write access to aptly.conf: aptly runs as root here and takes its directory from that file. The rest of the Aptly directory stays out too - the signing key may live there.",
			Description: "Alles aus „Aptly betreiben“ plus Aufräumen der Datenbank und Lesezugriff auf " +
				"den veröffentlichten Baum unter /var/lib/aptly. BEWUSST OHNE Schreibrecht auf die " +
				"aptly.conf: aptly läuft hier als root und nimmt von dort sein Verzeichnis. Auch der Rest " +
				"des Aptly-Verzeichnisses bleibt außen vor - dort kann der Signierschlüssel liegen.",
			Variants: []domain.ProfileBlockVariant{
				plus(serviceVariant(allFamilies, "aptly-api", "",
					"read /var/lib/aptly/public\nread /var/lib/aptly/.aptly/public"),
					"/usr/bin/aptly repo list", "/usr/bin/aptly publish list",
					"/usr/bin/aptly mirror list", "/usr/bin/aptly db cleanup"),
			},
		},
		{
			Slug: "acl-ansehen", Name: "Dateirechte ansehen (ACL)",
			NameEN: "View file permissions (ACL)", DescriptionEN: "List the POSIX ACLs actually set on a directory - the way to check what of a profile's directory permissions arrived on the target. Read-only: ACLs are set by LCM itself, not by hand. It does not grant access to the contents of the files.",
			Description: "Die tatsächlich gesetzten POSIX-ACLs eines Verzeichnisses auflisten - der " +
				"Weg nachzusehen, was von den Verzeichnisrechten eines Profils auf dem Ziel angekommen " +
				"ist. Rein lesend: Gesetzt werden ACLs von LCM selbst, nicht von Hand. Zugriff auf die " +
				"Inhalte der Dateien ist damit nicht verbunden.",
			Params: "path",
			Variants: []domain.ProfileBlockVariant{{
				Family:       allFamilies,
				SudoCommands: "/usr/bin/getfacl {path}\n/usr/bin/getfacl -R {path}",
			}},
		},
		{
			Slug: "minio-betreiben", Name: "MinIO betreiben",
			NameEN: "Operate MinIO", DescriptionEN: "Operate the object store and read its journal. The data directory stays out - that is where the objects live.",
			Description: "Den Objektspeicher bedienen und sein Journal lesen. Das Datenverzeichnis " +
				"bleibt außen vor - dort liegen die Objekte.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "minio", "", ""),
			},
		},
		{
			Slug: "minio-verwalten", Name: "MinIO verwalten",
			NameEN: "Manage MinIO", DescriptionEN: "Everything from \"Operate MinIO\" plus editing the environment file /etc/default/minio. CAUTION: it holds the access key and the root password, and through it you can start your own code as the service's account. Whoever has this role acts as the MinIO service account and thereby reaches all stored objects.",
			Description: "Alles aus „MinIO betreiben“ plus Bearbeiten der Umgebungsdatei " +
				"/etc/default/minio. ACHTUNG: Dort stehen Zugangsschlüssel und Wurzelkennwort, und über die " +
				"Datei lässt sich eigener Code unter dem Konto des Dienstes starten. Wer die Rolle hat, " +
				"handelt als Dienstkonto von MinIO und erreicht damit alle gespeicherten Objekte.",
			Variants: []domain.ProfileBlockVariant{
				serviceVariant(allFamilies, "minio", "/etc/default/minio", ""),
			},
		},
		{
			Slug: "mailcow-betreiben", Name: "mailcow betreiben",
			NameEN: "Operate mailcow", DescriptionEN: "Inspect and restart the mailcow stack under /opt/mailcow-dockerized. DELIBERATELY WITHOUT write access to mailcow.conf and the compose file: whoever can change them mounts a directory of their choice into a container - and is thereby root on the host. mailcow is still updated through its own update.sh. Also without read access to data/conf: mailcow keeps files with credentials there.",
			Description: "Den mailcow-Stack unter /opt/mailcow-dockerized ansehen und neu starten. " +
				"BEWUSST OHNE Schreibrecht auf mailcow.conf und die Compose-Datei: Wer sie ändern kann, " +
				"hängt ein Verzeichnis seiner Wahl in einen Container - und ist damit root auf dem Wirt. " +
				"Aktualisiert wird mailcow weiterhin über sein eigenes update.sh. Auch ohne Lesezugriff " +
				"auf data/conf: Dort liegen Dateien mit Zugangsdaten.",
			Variants: []domain.ProfileBlockVariant{{
				Family: allFamilies,
				SudoCommands: "/usr/bin/docker compose -f /opt/mailcow-dockerized/docker-compose.yml ps\n" +
					"/usr/bin/docker compose -f /opt/mailcow-dockerized/docker-compose.yml restart\n" +
					"/usr/bin/docker compose -f /opt/mailcow-dockerized/docker-compose.yml logs --tail 200",
			}},
		},
	}
	for i := range blocks {
		blocks[i].Builtin = true
	}
	return blocks
}

// nextcloudVariant baut die occ-Regeln für eine Distribution. manage=true
// nimmt die Wartungskommandos mit. Verzeichnisrechte gibt es keine: Im
// Datenverzeichnis liegen die Dateien aller Benutzer, und config.php ist Code.
//
// Der Zielbenutzer ist der Kern: occ MUSS als der Benutzer laufen, dem die
// Installation gehört - auf Debian www-data, auf RHEL apache, auf SUSE
// wwwrun. Als root ausgeführt legt es Dateien an, die der Webserver danach
// nicht mehr lesen kann.
func nextcloudVariant(family, webUser string, manage bool) domain.ProfileBlockVariant {
	occ := "/var/www/{instance}/occ"
	commands := []string{
		occ + " status",
		occ + " maintenance:mode --on",
		occ + " maintenance:mode --off",
	}
	if manage {
		commands = append(commands,
			occ+" app:list",
			occ+" files:scan --all",
			occ+" db:add-missing-indices",
			occ+" upgrade")
	}
	return domain.ProfileBlockVariant{
		Family:       family,
		RunAs:        webUser,
		SudoCommands: strings.Join(commands, "\n"),
	}
}
