package storage

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// TestBuiltinBlocksBestehenDiePruefung ist die Abnahme des mitgelieferten
// Katalogs: Jede Variante läuft durch DIESELBE Prüfung, die auch ein von Hand
// angelegter Baustein bestehen muss.
//
// Ohne diesen Test fiele ein Tippfehler im Katalog erst auf dem Zielsystem
// auf - und zwar als fehlendes Recht, das niemand erwartet.
func TestBuiltinBlocksBestehenDiePruefung(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		if len(block.Variants) == 0 {
			t.Errorf("%s: keine Variante hinterlegt", block.Slug)
			continue
		}
		for _, variant := range block.Variants {
			if err := domain.ValidateBlockVariant(variant, block.Params); err != nil {
				t.Errorf("%s: %v", block.Slug, err)
			}
		}
	}
}

// TestBuiltinBlocksSindEindeutig: Slug und Name sind eindeutige Spalten. Zwei
// gleiche Einträge im Katalog liefen erst beim Seeding auf einen
// Datenbankfehler - und dann steht die Installation.
func TestBuiltinBlocksSindEindeutig(t *testing.T) {
	slugs, names := map[string]bool{}, map[string]bool{}
	for _, block := range builtinProfileBlocks() {
		if !domain.ValidBlockSlug(block.Slug) {
			t.Errorf("ungültiger slug %q", block.Slug)
		}
		if slugs[block.Slug] {
			t.Errorf("slug %q kommt doppelt vor", block.Slug)
		}
		if names[block.Name] {
			t.Errorf("name %q kommt doppelt vor", block.Name)
		}
		slugs[block.Slug], names[block.Name] = true, true
		if strings.TrimSpace(block.Description) == "" {
			t.Errorf("%s: ohne Beschreibung ist ein Baustein nicht auswählbar", block.Slug)
		}
	}
}

// TestBuiltinBlocksSindMitgeliefert: Alle Einträge müssen als mitgeliefert
// markiert sein - sonst wären sie änderbar und eine LCM-Aktualisierung würde
// die Änderung stillschweigend überschreiben.
func TestBuiltinBlocksSindMitgeliefert(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		if !block.Builtin {
			t.Errorf("%s ist nicht als mitgeliefert markiert", block.Slug)
		}
	}
}

// TestBuiltinBlocksDeckenDieFamilienAb: Ein Baustein, der für eine Familie
// keine Variante hat, gilt dort NICHT. Das ist erlaubt (Apache heißt auf
// pacman-Systemen anders und ist dort selten), muss aber Absicht sein: Wer
// keine „all“-Variante hat, braucht mindestens apt UND dnf - sonst ist der
// Baustein auf der Hälfte der verbreiteten Server wirkungslos.
func TestBuiltinBlocksDeckenDieFamilienAb(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		familien := map[string]bool{}
		for _, v := range block.Variants {
			familien[v.Family] = true
		}
		if familien[domain.BlockFamilyAll] {
			continue
		}
		if !familien["apt"] || !familien["dnf"] {
			t.Errorf("%s hat weder eine all-Variante noch apt+dnf - auf vielen Servern wirkungslos", block.Slug)
		}
	}
}

// TestBuiltinBlocksWerdenAktualisiert: Mitgelieferte Bausteine sind nicht
// änderbar - dafür werden sie gepflegt. Eine korrigierte Regel muss auch auf
// einer bestehenden Installation ankommen, sonst wäre die Zusage leer.
func TestBuiltinBlocksWerdenAktualisiert(t *testing.T) {
	db := newMigrationTestDB(t)

	// Stand einer älteren Installation nachstellen: derselbe Slug, aber mit
	// veralteter Beschreibung und einer überholten Variante.
	old := domain.ProfileBlock{
		Slug: "nginx-betreiben", Name: "nginx betreiben", Builtin: true,
		Description: "alter Stand",
		Variants: []domain.ProfileBlockVariant{
			{Family: domain.BlockFamilyAll, SudoCommands: "/usr/bin/systemctl --no-pager restart nginx"},
		},
	}
	if err := db.Create(&old).Error; err != nil {
		t.Fatal(err)
	}

	if err := ensureProfileBlocks(db); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	var updated domain.ProfileBlock
	if err := db.Preload("Variants").Where("slug = ?", "nginx-betreiben").First(&updated).Error; err != nil {
		t.Fatal(err)
	}
	if updated.Description == "alter Stand" {
		t.Error("die Beschreibung wurde nicht nachgezogen")
	}
	if updated.ID != old.ID {
		t.Error("der Baustein wurde ersetzt statt aktualisiert - Profile, die ihn nutzen, verlören ihn")
	}
	if len(updated.Variants) != 1 || !strings.Contains(updated.Variants[0].PathRules, "/var/log/nginx") {
		t.Errorf("die Varianten wurden nicht ersetzt: %+v", updated.Variants)
	}
}

// TestSelbstAngelegterBausteinBleibt: Wer vor uns einen Baustein unter
// demselben Slug angelegt hat, behält ihn. Ihn zu überschreiben hieße, jemandem
// seine Arbeit unter den Händen wegzunehmen.
func TestSelbstAngelegterBausteinBleibt(t *testing.T) {
	db := newMigrationTestDB(t)
	eigen := domain.ProfileBlock{
		Slug: "nginx-betreiben", Name: "Mein nginx", Builtin: false,
		Description: "selbst gebaut",
		Variants: []domain.ProfileBlockVariant{
			{Family: domain.BlockFamilyAll, SudoCommands: "/usr/bin/systemctl --no-pager restart nginx"},
		},
	}
	if err := db.Create(&eigen).Error; err != nil {
		t.Fatal(err)
	}

	if err := ensureProfileBlocks(db); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	var nachher domain.ProfileBlock
	if err := db.Where("slug = ?", "nginx-betreiben").First(&nachher).Error; err != nil {
		t.Fatal(err)
	}
	if nachher.Description != "selbst gebaut" || nachher.Builtin {
		t.Errorf("der selbst angelegte Baustein wurde überschrieben: %+v", nachher)
	}
}

// TestNextcloudLaeuftNichtAlsRoot hält den Grund fest, aus dem es RunAs an
// den Varianten überhaupt gibt: Nextclouds occ als root auszuführen verstellt
// die Dateirechte der Installation - die Anwendung warnt selbst davor. Ein
// Baustein, der das täte, wäre schlimmer als keiner.
func TestNextcloudLaeuftNichtAlsRoot(t *testing.T) {
	expected := map[string]string{"apt": "www-data", "dnf": "apache", "zypper": "wwwrun"}
	for _, slug := range []string{"nextcloud-betreiben", "nextcloud-verwalten"} {
		block := findBuiltinBlock(t, slug)
		for _, v := range block.Variants {
			if v.RunAs == "" || v.RunAs == "root" {
				t.Errorf("%s/%s läuft als root", slug, v.Family)
			}
			if want := expected[v.Family]; want != "" && v.RunAs != want {
				t.Errorf("%s/%s läuft als %q, erwartet %q", slug, v.Family, v.RunAs, want)
			}
		}
	}
}

// TestContainerBausteineBleibenEng: Docker und Podman als root sind faktisch
// root - ein Container mit eingehängtem Wurzelverzeichnis genügt. Deshalb
// darf kein Kommando ohne festen Container-Namen durchrutschen, und „run“
// gehört gar nicht erst hinein.
func TestContainerBausteineBleibenEng(t *testing.T) {
	for _, slug := range []string{"docker-container", "podman-container"} {
		block := findBuiltinBlock(t, slug)
		for _, v := range block.Variants {
			for _, cmd := range domain.BlockLines(v.SudoCommands) {
				if strings.Contains(cmd, " run") || strings.Contains(cmd, " exec") {
					t.Errorf("%s: %q startet beliebige Programme", slug, cmd)
				}
			}
		}
	}
}

// TestBuiltinBlocksOhneUngenanntenZugriff hält fest, was diese Bausteine
// NICHT mehr geben: Zugangsdaten, fremde Daten und Code als anderes Konto,
// ohne den sie ihre Aufgabe erfüllen.
func TestBuiltinBlocksOhneUngenanntenZugriff(t *testing.T) {
	tests := []struct {
		slug      string
		forbidden []string // Teilstücke, die in keiner Regel stehen dürfen
	}{
		{"docker-container", []string{"inspect"}},
		{"podman-container", []string{"inspect"}},
		{"nextcloud-betreiben", []string{"/data", "/config"}},
		{"nextcloud-verwalten", []string{"/data", "/config"}},
		{"mailcow-betreiben", []string{"data/conf"}},
		{"adguard-betreiben", []string{"/opt/AdGuardHome"}},
		{"adguard-verwalten", []string{"/opt/AdGuardHome"}},
		{"kubernetes-knoten", []string{"/var/log/pods"}},
		{"acl-ansehen", []string{"read "}},
		{"postgresql-verwalten", []string{"readwrite /var/lib/pgsql"}},
		{"redis-betreiben", []string{"redis.conf"}},
	}
	for _, tt := range tests {
		for _, v := range findBuiltinBlock(t, tt.slug).Variants {
			rules := v.SudoCommands + "\n" + v.EditPaths + "\n" + v.PathRules
			for _, part := range tt.forbidden {
				if strings.Contains(rules, part) {
					t.Errorf("%s/%s enthält %q:\n%s", tt.slug, v.Family, part, rules)
				}
			}
		}
	}
}

// TestBuiltinBlocksNennenDasDienstkonto: Wer über Konfiguration oder Daten
// eigenen Code als Dienstkonto starten kann, muss das vor der Zuweisung lesen.
func TestBuiltinBlocksNennenDasDienstkonto(t *testing.T) {
	for _, slug := range []string{"dnseditor-verwalten", "jellyfin-verwalten", "minio-verwalten", "redis-verwalten"} {
		block := findBuiltinBlock(t, slug)
		if !strings.Contains(block.Description, "Dienstkonto") {
			t.Errorf("%s: Beschreibung nennt das Dienstkonto nicht: %s", slug, block.Description)
		}
		if !strings.Contains(block.DescriptionEN, "service account") {
			t.Errorf("%s: englische Beschreibung nennt das Dienstkonto nicht: %s", slug, block.DescriptionEN)
		}
	}
}

// TestRedisKonfigurationNurWoBelegt: Bearbeitet wird die redis.conf nur auf
// Familien, deren Unit sie ausschließlich als Dienstkonto liest und deren Pfad
// bekannt ist. Sonst gilt dasselbe wie beim Betreiben.
func TestRedisKonfigurationNurWoBelegt(t *testing.T) {
	betreiben, verwalten := findBuiltinBlock(t, "redis-betreiben"), findBuiltinBlock(t, "redis-verwalten")
	editable := map[string]string{
		"apt":    "/etc/redis/redis.conf",
		"dnf":    "/etc/redis/redis.conf\n/etc/redis.conf",
		"zypper": "", "pacman": "", "apk": "",
	}
	for family, want := range editable {
		operate, manage := betreiben.VariantForFamily(family), verwalten.VariantForFamily(family)
		if operate == nil || manage == nil {
			t.Fatalf("%s: Variante fehlt", family)
		}
		if manage.EditPaths != want {
			t.Errorf("%s: bearbeitbar %q, erwartet %q", family, manage.EditPaths, want)
		}
		if manage.SudoCommands != operate.SudoCommands || manage.PathRules != operate.PathRules {
			t.Errorf("%s: Umfang weicht sonst von „betreiben“ ab", family)
		}
	}
}

// TestAptlyLiestNurDenVeroeffentlichtenBaum: Im Aptly-Verzeichnis liegt auch
// der Signierschlüssel; freigegeben wird nur, was ohnehin veröffentlicht ist.
func TestAptlyLiestNurDenVeroeffentlichtenBaum(t *testing.T) {
	for _, v := range findBuiltinBlock(t, "aptly-verwalten").Variants {
		for _, line := range domain.BlockLines(v.PathRules) {
			mode, dir, _ := domain.ParseBlockPathRule(line)
			if mode != domain.PathModeRead || path.Base(dir) != "public" {
				t.Errorf("aptly-verwalten gibt zu viel frei: %q", line)
			}
		}
	}
}

// TestAptUpgradeFragtNichtNachKonfigurationen: Die Rückfrage von dpkg zu
// einer geänderten Konfigurationsdatei bietet eine Shell an - als root.
func TestAptUpgradeFragtNichtNachKonfigurationen(t *testing.T) {
	for _, v := range findBuiltinBlock(t, "pakete-aktualisieren").Variants {
		for _, cmd := range domain.BlockLines(v.SudoCommands) {
			if v.Family != "apt" || !strings.HasSuffix(cmd, " upgrade") {
				continue
			}
			for _, option := range []string{"Dpkg::Options::=--force-confdef", "Dpkg::Options::=--force-confold"} {
				if !strings.Contains(cmd, option) {
					t.Errorf("%q ohne %s", cmd, option)
				}
			}
		}
	}
}

// TestBuiltinBlocksErgebenGueltigeSudoers: So wie LCM sie schreibt, muss
// visudo jede Zeile annehmen - eine abgelehnte verwirft die ganze Datei.
func TestBuiltinBlocksErgebenGueltigeSudoers(t *testing.T) {
	visudo, err := exec.LookPath("visudo")
	if err != nil {
		t.Skip("kein visudo")
	}
	var content strings.Builder
	for _, block := range builtinProfileBlocks() {
		probe := map[string]string{}
		for _, name := range domain.BlockParamNames(block.Params) {
			probe[name] = "probe"
		}
		for _, v := range block.Variants {
			for _, cmd := range domain.BlockLines(v.SudoCommands) {
				rendered := domain.SudoersCommand(domain.SubstituteBlockParams(cmd, probe))
				content.WriteString("%lcm-prof-probe ALL=(root) NOPASSWD: " + rendered + "\n")
			}
		}
	}
	file := filepath.Join(t.TempDir(), "profil")
	if err := os.WriteFile(file, []byte(content.String()), 0o440); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(visudo, "-cf", file).CombinedOutput(); err != nil {
		t.Errorf("visudo: %v\n%s", err, out)
	}
}

// rootGeladeneKonfigurationen: Was dort steht, führt root aus oder lädt es als
// Modul. Schreibrecht darauf ist deshalb Root.
var rootGeladeneKonfigurationen = []string{
	"/etc/postgresql",  // pg_ctlcluster läuft als root und nimmt von dort Konto und Umgebung des Servers
	"/etc/nginx",       // load_module
	"/etc/apache2",     // LoadModule, CustomLog mit Pipe, envvars
	"/etc/httpd",       // LoadModule, CustomLog mit Pipe
	"/etc/haproxy",     // lua-load, user root
	"/etc/postfix",     // master.cf, daemon_directory
	"/etc/dovecot",     // service { executable, user = root }
	"/etc/samba",       // root preexec
	"/etc/fail2ban",    // actionban
	"/etc/mysql",       // debian-start läuft als root
	"/etc/my.cnf",      // Programme, die root startet: plugin-dir, pager
	"/etc/my.cnf.d",    // wie /etc/my.cnf
	"/etc/named.conf",  // der Dienststart prüft sie als root und lädt Module
	"/opt/AdGuardHome", // Dienst läuft als root: Konfiguration und Daten lenken, wohin er schreibt
	"/etc/aptly.conf",  // aptly-Kommandos laufen als root und nehmen ihr Verzeichnis daraus
	"/etc/lcm",         // Datenbankpfad, Admin-Passwort, DNS-Programm von LCM
	// rndc läuft als root (auch beim Neuladen des Dienstes) und nennt in
	// Fehlermeldungen, was in eingebundenen Dateien steht.
	"/etc/bind/rndc.conf",
	"/etc/bind/rndc.key",
}

// beimStartVonRootGelesen: Auf dieser Familie prüft der Dienststart als root,
// was dort liegt, und nennt im Journal Wörter daraus.
var beimStartVonRootGelesen = map[string]string{
	"apk": "/etc/redis.conf", // das Init-Skript legt als root die darin genannten Verzeichnisse an
	"dnf": "/var/named",      // ExecStartPre named-checkconf -z
}

// ladendeProgramme dürfen nicht als root laufen, wenn ihre Eingaben aus der
// Rolle kommen.
var ladendeProgramme = map[string]string{
	"caddy":           "legt beim Prüfen die Protokolldateien aus dem Caddyfile an",
	"named-checkconf": "lädt die Module aus der geprüften Datei",
	"named-checkzone": "schreibt mit -o beliebige Dateien",
	"promtool":        "gibt Inhalte der Dateien aus, die die geprüfte Datei nennt",
}

// schreibbar sind alle Pfade, die eine Variante ändern lässt.
func schreibbar(v domain.ProfileBlockVariant) []string {
	writable := domain.BlockLines(v.EditPaths)
	for _, line := range domain.BlockLines(v.PathRules) {
		if mode, dir, ok := domain.ParseBlockPathRule(line); ok && mode == domain.PathModeReadWrite {
			writable = append(writable, dir)
		}
	}
	return writable
}

// rootWege nennt alles, womit eine Variante an Root käme.
func rootWege(v domain.ProfileBlockVariant) []string {
	var found []string
	for _, p := range schreibbar(v) {
		for _, blocked := range rootGeladeneKonfigurationen {
			if domain.GrantReaches(p, domain.PathModeReadWrite, blocked) {
				found = append(found, "Schreibrecht auf "+p)
			}
		}
	}
	for _, cmd := range domain.BlockLines(v.SudoCommands) {
		name := path.Base(strings.Fields(cmd)[0])
		if reason, blocked := ladendeProgramme[name]; blocked && v.RunAs == "" {
			found = append(found, cmd+" - "+reason)
		}
	}
	return found
}

// TestBuiltinBlocksFuehrenNichtZuRoot: Kein mitgelieferter Baustein gibt
// faktisch Root, auch nicht über die Konfiguration seines Dienstes.
func TestBuiltinBlocksFuehrenNichtZuRoot(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		for _, v := range block.Variants {
			for _, way := range rootWege(v) {
				t.Errorf("%s/%s: %s", block.Slug, v.Family, way)
			}
		}
	}
}

// TestBuiltinBlocksBeimDienststartNichtBeschreibbar prüft je Familie die
// Variante, die dort wirklich gilt - auch die für „alle“.
func TestBuiltinBlocksBeimDienststartNichtBeschreibbar(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		for family, checked := range beimStartVonRootGelesen {
			v := block.VariantForFamily(family)
			if v == nil {
				continue
			}
			for _, p := range schreibbar(*v) {
				if domain.GrantReaches(p, domain.PathModeReadWrite, checked) {
					t.Errorf("%s/%s: Schreibrecht auf %s, das der Dienststart als root liest", block.Slug, family, p)
				}
			}
		}
	}
}

// gepruefteSchreibrechte sind alle Schreibrechte des Katalogs mit dem Konto,
// das liest, was dort steht. Ein neues gehört erst hierher, wenn weder ein als
// root laufendes Programm noch ein Dienststart als root daraus liest.
var gepruefteSchreibrechte = map[string]string{
	"/var/www":                            "Web-Benutzer",
	"/srv/www":                            "Web-Benutzer",
	"/etc/caddy":                          "caddy",
	"/etc/caddy/Caddyfile":                "caddy",
	"/var/lib/pgsql/data/postgresql.conf": "postgres (nur RHEL)",
	"/var/lib/pgsql/data/pg_hba.conf":     "postgres (nur RHEL)",
	"/var/lib/pgsql/data/pg_ident.conf":   "postgres (nur RHEL)",
	"/var/lib/bind":                       "bind",
	"/var/named":                          "named (RHEL: siehe beimStartVonRootGelesen)",
	"/etc/jellyfin":                       "jellyfin",
	"/var/lib/jellyfin":                   "jellyfin",
	"/etc/grafana":                        "grafana",
	"/etc/grafana/grafana.ini":            "grafana",
	"/etc/prometheus":                     "prometheus",
	"/etc/prometheus/prometheus.yml":      "prometheus",
	"/opt/seafile/conf":                   "Dienstkonto von Seafile (Beschreibung nennt den Fall root)",
	"/etc/form-gateway/config.json":       "form-gateway",
	"/etc/{service}/env":                  "systemd setzt die Umgebung, der Dienst läuft unter eigenem Konto",
	"/etc/odoo/odoo.conf":                 "odoo",
	"{addons}":                            "odoo",
	"/etc/{service}/app.ini":              "Benutzer des Git-Dienstes",
	"/etc/default/minio":                  "systemd setzt die Umgebung, MinIO läuft als minio-user",
	"/etc/redis/redis.conf":               "redis (Debian/Ubuntu, RHEL 9)",
	"/etc/redis.conf":                     "redis (RHEL 8; Alpine: siehe beimStartVonRootGelesen)",
}

// gepruefteProgramme sind alle per sudo erlaubten Programme mit dem, was sie
// als root lesen. Nichts davon darf ein Baustein beschreibbar machen.
var gepruefteProgramme = map[string]string{
	"systemctl":       "Unit-Dateien",
	"journalctl":      "Journal",
	"apt-get":         "/etc/apt",
	"dnf":             "/etc/dnf, /etc/yum.repos.d",
	"zypper":          "/etc/zypp",
	"pacman":          "/etc/pacman.conf",
	"apk":             "/etc/apk",
	"ufw":             "/etc/ufw",
	"firewall-cmd":    "nichts (spricht mit firewalld)",
	"nft":             "nichts",
	"nginx":           "/etc/nginx",
	"apache2ctl":      "/etc/apache2",
	"apachectl":       "/etc/httpd bzw. /etc/apache2",
	"docker":          "/root/.docker, Compose-Datei samt .env",
	"podman":          "/etc/containers",
	"postfix":         "/etc/postfix",
	"postqueue":       "/etc/postfix",
	"doveadm":         "/etc/dovecot",
	"rndc":            "/etc/bind/rndc.conf bzw. /etc/rndc.conf",
	"pihole":          "/etc/pihole",
	"wg":              "nichts",
	"testparm":        "/etc/samba",
	"smbcontrol":      "/etc/samba",
	"fail2ban-client": "/etc/fail2ban",
	"certbot":         "/etc/letsencrypt",
	"occ":             "nicht als root (RunAs)",
	"kubectl":         "/root/.kube bzw. /etc/rancher",
	"gitlab-ctl":      "/etc/gitlab, /opt/gitlab",
	"aptly":           "/etc/aptly.conf, /root/.aptly.conf",
	"getfacl":         "nur Metadaten",
}

// TestBuiltinBlocksSindGeprueft: Die Listen oben benennen nur bekannte Wege.
// Ein neues Schreibrecht oder Programm fällt hier auf.
func TestBuiltinBlocksSindGeprueft(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		for _, v := range block.Variants {
			for _, p := range schreibbar(v) {
				if gepruefteSchreibrechte[p] == "" {
					t.Errorf("%s/%s: Schreibrecht auf %s ist nicht geprüft", block.Slug, v.Family, p)
				}
			}
			for _, cmd := range domain.BlockLines(v.SudoCommands) {
				if name := path.Base(strings.Fields(cmd)[0]); gepruefteProgramme[name] == "" {
					t.Errorf("%s/%s: %s ist nicht geprüft", block.Slug, v.Family, name)
				}
			}
		}
	}
}

// TestBuiltinBlocksKommandosHabenArgumente: In sudoers erlaubt ein Kommando
// ohne Argumente BELIEBIGE Argumente.
func TestBuiltinBlocksKommandosHabenArgumente(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		for _, v := range block.Variants {
			for _, cmd := range domain.BlockLines(v.SudoCommands) {
				if len(strings.Fields(cmd)) < 2 {
					t.Errorf("%s/%s: %q nimmt beliebige Argumente", block.Slug, v.Family, cmd)
				}
			}
		}
	}
}

// TestSelbstVergebenesSchreibrechtBleibtMoeglich: Was der Katalog nicht mehr
// gibt, darf der Betreiber bewusst als eigene Pfadregel vergeben - so steht es
// in der Doku. Ausgenommen ist LCM selbst: Daran hängen alle anderen Server.
func TestSelbstVergebenesSchreibrechtBleibtMoeglich(t *testing.T) {
	for _, dir := range rootGeladeneKonfigurationen {
		if dir == "/etc/lcm" {
			continue
		}
		if err := domain.ValidatePathRule(dir, domain.PathModeReadWrite); err != nil {
			t.Errorf("eigene Regel auf %s wird abgelehnt: %v", dir, err)
		}
	}
}

// TestBestehendeBausteineWerdenGekuerzt: Die Kürzung muss auch dort ankommen,
// wo der Baustein mit den alten Rechten schon in der Datenbank steht.
func TestBestehendeBausteineWerdenGekuerzt(t *testing.T) {
	db := newMigrationTestDB(t)
	old := []domain.ProfileBlock{
		{Slug: "prometheus-verwalten", Name: "Prometheus verwalten", Builtin: true, Variants: []domain.ProfileBlockVariant{{
			Family: domain.BlockFamilyAll, SudoCommands: "/usr/bin/promtool check config /etc/prometheus/prometheus.yml",
		}}},
		{Slug: "postgresql-verwalten", Name: "PostgreSQL verwalten", Builtin: true, Variants: []domain.ProfileBlockVariant{{
			Family: "apt", PathRules: "readwrite /etc/postgresql",
		}}},
		{Slug: "nginx-verwalten", Name: "nginx verwalten", Builtin: true, Variants: []domain.ProfileBlockVariant{{
			Family: domain.BlockFamilyAll, EditPaths: "/etc/nginx/nginx.conf", PathRules: "readwrite /etc/nginx",
		}}},
		{Slug: "bind-verwalten", Name: "BIND (named) verwalten", Builtin: true, Variants: []domain.ProfileBlockVariant{{
			Family: domain.BlockFamilyAll, SudoCommands: "/usr/bin/named-checkconf", EditPaths: "/etc/named.conf",
		}, {
			Family: "apt", PathRules: "readwrite /etc/bind",
		}}},
		{Slug: "lcm-verwalten", Name: "LCM verwalten", Builtin: true, Variants: []domain.ProfileBlockVariant{{
			Family: domain.BlockFamilyAll, EditPaths: "/etc/lcm/config.json",
		}}},
	}
	if err := db.Create(&old).Error; err != nil {
		t.Fatal(err)
	}

	if err := ensureProfileBlocks(db); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	for _, block := range old {
		var updated domain.ProfileBlock
		if err := db.Preload("Variants").First(&updated, block.ID).Error; err != nil {
			t.Fatal(err)
		}
		for _, v := range updated.Variants {
			for _, way := range rootWege(v) {
				t.Errorf("%s/%s nach dem Seeding: %s", updated.Slug, v.Family, way)
			}
		}
	}
}

// findBuiltinBlock holt einen Baustein aus dem Katalog.
func findBuiltinBlock(t *testing.T, slug string) domain.ProfileBlock {
	t.Helper()
	for _, block := range builtinProfileBlocks() {
		if block.Slug == slug {
			return block
		}
	}
	t.Fatalf("baustein %q fehlt im Katalog", slug)
	return domain.ProfileBlock{}
}

// TestGeschuetzteVerzeichnisseBleibenDraussen: An /var/lib/lcm hängen
// Master-Key und Datenbank, an /etc/ssh der Zugang. Kein mitgelieferter
// Baustein darf dorthin zeigen - LCM schützt diese Pfade auch gegen seine
// eigenen Regeln, und ein Katalog-Eintrag, der es versuchte, würde beim
// Anwenden still verworfen statt zu wirken.
func TestGeschuetzteVerzeichnisseBleibenDraussen(t *testing.T) {
	verboten := []string{"/var/lib/lcm", "/etc/ssh", "/etc/sudoers", "/root"}
	for _, block := range builtinProfileBlocks() {
		for _, v := range block.Variants {
			lines := append(domain.BlockLines(v.EditPaths), domain.BlockLines(v.PathRules)...)
			for _, line := range lines {
				for _, path := range verboten {
					if strings.Contains(line, path) {
						t.Errorf("%s zeigt auf den geschützten Pfad %s: %q", block.Slug, path, line)
					}
				}
			}
		}
	}
}

// TestMitgelieferteBausteineSindZweisprachig: Der Katalog steht in der
// Datenbank, nicht im Sprachkatalog der Oberfläche - ohne englische Fassung
// stünde in der englischen Oberfläche deutscher Text. Für die MITGELIEFERTEN
// Einträge ist das eine Zusage; selbst angelegte dürfen einsprachig bleiben.
func TestMitgelieferteBausteineSindZweisprachig(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		if strings.TrimSpace(block.NameEN) == "" {
			t.Errorf("%s: kein englischer Name", block.Slug)
		}
		if strings.TrimSpace(block.DescriptionEN) == "" {
			t.Errorf("%s: keine englische Beschreibung", block.Slug)
		}
		// Ein versehentlich kopierter deutscher Text ist schlimmer als keiner:
		// Er sieht nach Übersetzung aus und ist keine.
		if block.NameEN == block.Name {
			t.Errorf("%s: englischer Name gleicht dem deutschen", block.Slug)
		}
	}
}

// TestSprachwahlFaelltAufDeutschZurueck: Ein selbst angelegter Baustein ohne
// englische Fassung darf in der englischen Oberfläche nicht leer erscheinen.
func TestSprachwahlFaelltAufDeutschZurueck(t *testing.T) {
	eigen := domain.ProfileBlock{Name: "Eigener Baustein", Description: "Nur deutsch."}
	if got := eigen.LocalizedName("en"); got != "Eigener Baustein" {
		t.Errorf("Rückfall auf Deutsch fehlt: %q", got)
	}
	if got := eigen.LocalizedDescription("en"); got != "Nur deutsch." {
		t.Errorf("Rückfall auf Deutsch fehlt: %q", got)
	}

	zweisprachig := domain.ProfileBlock{
		Name: "Systemd-Dienst betreiben", NameEN: "Operate a systemd service",
		Description: "Deutsch.", DescriptionEN: "English.",
	}
	if got := zweisprachig.LocalizedName("en"); got != "Operate a systemd service" {
		t.Errorf("englische Fassung wurde nicht gewählt: %q", got)
	}
	if got := zweisprachig.LocalizedName("de"); got != "Systemd-Dienst betreiben" {
		t.Errorf("deutsche Fassung wurde nicht gewählt: %q", got)
	}
}

// TestWebVerzeichnisBausteineNennenDieReichweite: Im Web-Verzeichnis liegen
// auch Anwendungen samt Code und Zugangsdaten - wer dort schreiben darf, muss
// das aus der Beschreibung erfahren.
func TestWebVerzeichnisBausteineNennenDieReichweite(t *testing.T) {
	for _, block := range builtinProfileBlocks() {
		for _, v := range block.Variants {
			rules := v.PathRules
			if !strings.Contains(rules, "readwrite /var/www") && !strings.Contains(rules, "readwrite /srv/www") {
				continue
			}
			if !strings.Contains(block.Description, "Web-Benutzer") || !strings.Contains(block.DescriptionEN, "web user") {
				t.Errorf("%s (%s) beschreibt die Reichweite des Web-Verzeichnisses nicht", block.Slug, v.Family)
			}
		}
	}
}
