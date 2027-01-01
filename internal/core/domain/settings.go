package domain

import (
	"strings"
	"time"

	"gorm.io/gorm"
)

// GlobalSettings sind die über die UI konfigurierbaren Systemeinstellungen
// (genau eine Zeile, ID 1). Sensible Werte sind AES-GCM-verschlüsselt.
type GlobalSettings struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	UpdatedAt time.Time `json:"updated_at"`

	// System-Standard-Credentials für das Server-Onboarding (optional):
	// werden im Join-Formular als Default angeboten.
	DefaultSSHUser        string `json:"default_ssh_user"`
	DefaultSSHPasswordEnc string `json:"-"` // AES-GCM
	DefaultSSHPort        int    `gorm:"default:22" json:"default_ssh_port"`

	// Log Retention: Job-Historien und Konsolen-Outputs werden nach
	// dieser Frist automatisch gelöscht (0 = nie).
	LogRetentionDays int `gorm:"default:90" json:"log_retention_days"`
	// Routine-Protokolle (Health-Check, Alarm-Auswertung) laufen je Server
	// alle paar Minuten und sagen nach wenigen Tagen nichts mehr. Ihre
	// Ausgaben werden nach dieser Frist entfernt; der Eintrag selbst - dass
	// der Lauf stattfand, wann und mit welchem Ergebnis - bleibt bis zur
	// allgemeinen Frist stehen. Erlaubt sind 1-3650 Tage; eine 0 ersetzte der
	// gorm-Default beim Anlegen stillschweigend durch 7.
	RoutineLogRetentionDays int `gorm:"default:7" json:"routine_log_retention_days"`

	// Speicher-Verlauf: Aufbewahrung der täglichen Festplatten-Snapshots
	// (Tagesdurchschnitte). Über die UI einstellbar, wird auf 90-365 Tage
	// begrenzt.
	StorageHistoryRetentionDays int `gorm:"default:90" json:"storage_history_retention_days"`

	// Automatische System-Backups (DB + Konfiguration).
	BackupEnabled       bool   `gorm:"default:true" json:"backup_enabled"`
	BackupIntervalHours int    `gorm:"default:24" json:"backup_interval_hours"`
	BackupRetention     int    `gorm:"default:14" json:"backup_retention"` // Anzahl aufbewahrter Backups
	BackupDir           string `json:"backup_dir"`                         // leer = <data>/backups
	// BackupTime verankert den Zeitplan an einer festen Uhrzeit (HH:MM,
	// Serverzeit). Vorher zählte ein @every-Intervall ab dem letzten
	// Scheduler-Reload - jedes Speichern der Einstellungen und jeder Neustart
	// verschob damit den Lauf, und wer öfter speicherte, als das Intervall
	// lang war, bekam nie ein Backup (R2-034). Bei Intervallen, die den Tag
	// teilen (1,2,3,4,6,8,12,24 h), läuft das Backup jetzt zu festen, aus
	// dieser Uhrzeit abgeleiteten Zeiten; andere Intervalle behalten @every
	// samt Nachhol-Watchdog. Leer = DefaultBackupTime.
	BackupTime string `json:"backup_time"`
	// BackupPassphraseEnc: Passphrase für UNBEAUFSICHTIGTE (geplante)
	// Backups, AES-GCM-verschlüsselt. Ohne sie (und ohne
	// LCM_BACKUP_PASSPHRASE) konnte das ab Werk aktive geplante Backup
	// PRINZIPBEDINGT nie laufen - 13 stille Fehlversuche im Langzeittest
	// (R2-027). Ins Archiv kommt sie nur, wenn es mit genau ihr verschlüsselt
	// ist: Sonst läse sie mit, wer das Archiv mit einem anderen Schlüssel
	// öffnet (Empfänger, eigene Passphrase, Umgebung).
	BackupPassphraseEnc string `json:"-"` // AES-GCM
	// BackupRecipients sind öffentliche age-Schlüssel (X25519, `age1…`), einer
	// je Zeile. Sind welche hinterlegt, verschlüsselt LCM Sicherungen AN sie
	// statt mit einer Passphrase: Für das Erstellen genügt der öffentliche
	// Teil, der private liegt nie auf dem Server - im Passwortmanager, auf
	// einem YubiKey, bei zwei Personen. Damit läuft das geplante Backup ohne
	// jedes Geheimnis auf der Maschine, und ein gestohlenes Archiv bleibt auch
	// zusammen mit einem übernommenen Host verschlossen. Die Wiederherstellung
	// braucht dann einen Menschen mit dem privaten Schlüssel.
	BackupRecipients string `json:"backup_recipients"`

	// RestoreAutoRestart: Wird ein Backup zur Wiederherstellung vorbereitet
	// (Staging), startet LCM sich bei true selbst neu, um es anzuwenden - sinnvoll
	// nur unter einem Prozess-Supervisor (systemd/Docker mit Restart-Policy).
	// Bei false bleibt der Restore vorbereitet und der Betreiber startet manuell.
	// Die Umgebungsvariable LCM_RESTORE_AUTO_RESTART hat Vorrang.
	RestoreAutoRestart bool `gorm:"default:false" json:"restore_auto_restart"`

	// MCP-Schnittstelle (Model Context Protocol): ein separater, per Bearer-
	// API-Key authentifizierter HTTP-Listener, über den KI-Agenten read-only
	// Server-Eigenschaften abrufen (nie Passwörter/Keys). Vollständig über
	// diese Einstellungen an-/abschaltbar (MCPEnabled) und im Port (MCPPort)
	// konfigurierbar. Der Listener wird beim Umschalten zur Laufzeit
	// gestartet/gestoppt.
	MCPEnabled  bool   `gorm:"default:false" json:"mcp_enabled"`
	MCPBindHost string `gorm:"default:'127.0.0.1'" json:"mcp_bind_host"`
	MCPPort     int    `gorm:"default:9330" json:"mcp_port"`
	// MCPTLS ist immer wahr: MCP spricht TLS mit dem Zertifikatspool von LCM
	// (Migration und Seed setzen es). Das Feld bleibt nur, weil ältere Clients es
	// lesen; es gilt nirgends mehr als Schalter. MCPBindHost ebenso: MCP bindet
	// an den Host der Oberfläche.
	MCPTLS bool `json:"mcp_tls"`

	// Erlaubte Netzbereiche je Dienst: kommagetrennte Liste aus Adressen und
	// CIDR-Netzen, leer = alle Netze (der Standard). Die Listen gehören nicht
	// zu den allgemeinen Einstellungen und stehen deshalb nicht in deren JSON;
	// sie laufen über /api/v1/system/network. Eine Liste in der config.json
	// (allowed_ips, agent_allowed_ips, mcp_allowed_ips) hat Vorrang.
	AllowedNetsUI    string `json:"-"`
	AllowedNetsAgent string `json:"-"`
	AllowedNetsMCP   string `json:"-"`

	// ACME: LCM holt und erneuert Zertifikate selbst bei einer ACME-CA. Wie
	// die Netzbereiche stehen die Felder nicht in der allgemeinen JSON; sie
	// laufen über /api/v1/system/acme.
	ACMEEnabled      bool   `gorm:"default:false" json:"-"`
	ACMEDirectoryURL string `gorm:"default:'https://acme-v02.api.letsencrypt.org/directory'" json:"-"`
	ACMEEmail        string `json:"-"`
	ACMENames        string `json:"-"`                          // kommagetrennt
	ACMEMode         string `gorm:"default:'single'" json:"-"`  // single oder per_name
	ACMEChallenge    string `gorm:"default:'http-01'" json:"-"` // http-01 oder dns-01
	// Bei dns-01: der Anbieter (Kennung aus acmex.DNSProviders), seine Werte
	// als verschlüsseltes JSON (Geheimnisse und der Rest zusammen) und die
	// Nameserver, über die LCM den Eintrag prüft (kommagetrennt, leer =
	// die des Systems).
	ACMEDNSProvider    string `json:"-"`
	ACMEDNSConfigEnc   string `json:"-"`
	ACMEDNSNameservers string `json:"-"`
	// ACMETermsDirectory ist die Verzeichnis-URL der CA, deren
	// Nutzungsbedingungen der Admin angenommen hat.
	ACMETermsDirectory string     `json:"-"`
	ACMELastRunAt      *time.Time `json:"-"`
	ACMELastError      string     `json:"-"`

	// CVE-Scan (Trivy): täglicher Abgleich des Paketbestands gegen die
	// Schwachstellen-Datenbank. Der Zeitplan ist ein Cron-Ausdruck.
	CVEScanEnabled bool `gorm:"default:true" json:"cve_scan_enabled"`
	// CVEScanCron: bewusst NICHT 04:00. Dort liegt der mitgelieferte
	// System-Sync, und der Trivy-Lauf ist der schwerste Posten des Tages -
	// beides zusammen auf einer kleinen Maschine hat den Dienst schon unter
	// den systemd-Watchdog gebracht. Bestandsinstallationen behalten ihren
	// eingestellten Wert; wer noch auf 04:00 steht, verschiebt ihn in den
	// Einstellungen.
	CVEScanCron string `gorm:"default:'30 2 * * *'" json:"cve_scan_cron"`
	// Frühwarnung (Etappe B): Zusätzlich zum täglichen Trivy-Scan fragt LCM
	// alle 15 Minuten die Online-Quelle OSV nach Befunden zum installierten
	// Paketbestand. Das ist die schnelle Spur - dort stehen neue Advisories
	// und Schadpaket-Meldungen binnen Minuten, während die Trivy-Datenbank
	// erst gebaut und heruntergeladen werden muss.
	//
	// Standard AUS und bewusst opt-in: Die Abfrage schickt den
	// (deduplizierten, serverlosen) Paketbestand an einen fremden Dienst.
	// Das ist eine Aussage über die eigene Infrastruktur, die der Betreiber
	// treffen muss - nicht die Voreinstellung.
	AdvisoryPollingEnabled bool `gorm:"default:false" json:"advisory_polling_enabled"`
	// AdvisoryLocalCopy stellt die Frühwarnung auf eine lokale Kopie der
	// OSV-Datenbank um: Der Paketbestand verlässt das Haus dann nicht mehr.
	// Der Preis ist ausdrücklich benannt - die Frühwarn-Latenz steigt vom
	// Minutentakt auf den Rhythmus des Spiegels, also etwa einen Tag.
	AdvisoryLocalCopy bool `gorm:"default:false" json:"advisory_local_copy"`
	// AdvisoryLastPollAt hält fest, wann die Frühwarnung zuletzt erfolgreich
	// durchgelaufen ist. Kein Konfigurationswert, sondern Betriebszustand -
	// er steht hier, weil die Oberfläche ihn zusammen mit den Einstellungen
	// liest und weil es dafür bereits Vorbilder gibt (Subscription-Prüfung).
	AdvisoryLastPollAt *time.Time `json:"advisory_last_poll_at"`
	// AdvisoryCacheTTLMinutes ist die Gültigkeit eines Paket-Befunds im
	// lokalen Zwischenspeicher. 0 = Zwischenspeicher aus (jeder Durchgang
	// fragt alles neu).
	//
	// Die Obergrenze (AdvisoryCacheTTLMax) ist bewusst niedrig: Ein Treffer
	// im Zwischenspeicher heißt, dass NICHT nachgesehen wurde - und zwar
	// genau in dem Zeitfenster, für das die Frühwarnung überhaupt existiert.
	// Die Untergrenze ist der Poll-Takt - darunter läuft jeder Eintrag vor
	// seiner ersten Verwendung ab (siehe AdvisoryCacheTTLMin).
	AdvisoryCacheTTLMinutes int `gorm:"default:20" json:"advisory_cache_ttl_minutes"`

	// CVEHighWeightPackages: kommagetrennte Liste von Paketen, deren CVEs
	// eine Schwere-Stufe HÖHER gewichtet werden (exponierte Dienste:
	// Webserver, Protokoll-Server, alles mit offenen Ports oder hohem
	// Systemzugriff). Leer = eingebaute Standardliste; ein einzelnes "-"
	// deaktiviert die Liste. Präfix-Match: "postgresql" trifft auch
	// "postgresql-14".
	CVEHighWeightPackages string `json:"cve_high_weight_packages"`

	// DNSServerPresets: gepflegte Vorgabe-Nameserver für die Server-Einstellung
	// „DNS setzen". Je Zeile ein Eintrag, optional als „Label = IP"
	// (z.B. "Cloudflare = 1.1.1.1"); ohne Label genügt die IP. Leer =
	// eingebaute Standardliste (DefaultDNSServerPresets).
	DNSServerPresets string `json:"dns_server_presets"`

	// NTPServerPresets: gepflegte Vorgabe-Zeitserver für die Server-Aktion
	// „NTP einrichten" (je Zeile „Label = Host"). Leer = eingebaute
	// Standardliste (DefaultNTPServerPresets).
	NTPServerPresets string `json:"ntp_server_presets"`
	// DefaultTimezone ist die Zeitzone, mit der die Aktion „Zeitzone setzen"
	// vorbelegt wird - in der Regel die des Betreibers. Leer = keine Vorgabe.
	DefaultTimezone string `json:"default_timezone"`
	// DNSTestDomains: Domains, deren Auflösbarkeit der DNS-Test auf dem Server
	// prüft (je Zeile eine). Leer = eingebaute Standardliste (DefaultDNSTestDomains).
	DNSTestDomains string `json:"dns_test_domains"`
	// AgentPackageSources sind die Hosts eigener Spiegel, aus denen ein
	// Agent-Update lcm-agent nehmen darf (je Zeile einer). Leer = allein
	// repo.techeve.de.
	AgentPackageSources string `json:"agent_package_sources"`

	// SessionTTLMinutes ist die Leerlauf-Frist einer Browser-Sitzung in
	// Minuten. 0 = Vorgabe aus der config.json (access_token_ttl_minutes).
	SessionTTLMinutes int `gorm:"default:0" json:"session_ttl_minutes"`

	// UpdatedToVersion ist die Version des letzten Updates. Nur sie hat
	// Hinweise für die Administratoren, eine Erstinstallation nicht.
	UpdatedToVersion string `gorm:"size:40" json:"-"`

	// BrowserSessionMode sagt, wie der Browser seine Anmeldung trägt:
	// BrowserSessionMemory (Sitzungswert nur im Arbeitsspeicher des Tabs) oder
	// BrowserSessionCookie (Sitzungs-Cookie, nur über HTTPS). Leer heißt
	// Arbeitsspeicher - so bleiben bestehende Installationen ohne Wert auf der
	// sichereren Variante. Kein gorm-Default: SessionMode macht die Vorgabe.
	BrowserSessionMode string `json:"browser_session_mode"`
	// BrowserSessionModeConfirmed: Ein Betreiber hat die Wahl bewusst getroffen
	// (Frage nach den Pflichtschritten). Solange sie fehlt, fragt die Oberfläche
	// bei der nächsten Anmeldung eines Berechtigten erneut. Keine Pflicht im Backend.
	BrowserSessionModeConfirmed bool `json:"browser_session_mode_confirmed"`

	// JobIdleTimeoutMinutes ist die erlaubte STILLE eines laufenden Jobs:
	// Solange von der Gegenseite Ausgabe kommt, arbeitet der Lauf und darf
	// beliebig lange dauern; kommt so lange gar nichts mehr, bricht der
	// Job-Watchdog ab und gibt die Server-Sperre wieder frei (z.B. apt, das
	// auf einen dpkg-Lock wartet). 0 = Watchdog aus.
	//
	// Eine Maximaldauer gibt es bewusst nicht mehr: Sie kann einen langsamen
	// Rechner nicht von einem hängenden Prozess unterscheiden und schnitt
	// große Upgrades auf schwacher Hardware mitten im Lauf ab.
	JobIdleTimeoutMinutes int `gorm:"default:5" json:"job_idle_timeout_minutes"`
	// JobIdleTimeoutSlowMinutes ist dieselbe Frist für schwache Hardware
	// (Raspberry Pi & Co., siehe Server.IsSlowHardware). Dort sind lange
	// stille Phasen normal - ein einzelner dpkg-Trigger wie update-initramfs
	// läuft auf einer SD-Karte minutenlang ohne eine Zeile Ausgabe.
	JobIdleTimeoutSlowMinutes int `gorm:"default:30" json:"job_idle_timeout_slow_minutes"`

	// Paketstand-Überwachung („Stillstand"): LCM ist handlungsunfähig, wenn die
	// Paketaktualisierung eines Servers stillsteht - der Zeitplan ist aus, ein
	// Lauf ist dauerhaft gesperrt oder hängt. Maßgeblich ist die letzte
	// ERFOLGREICHE Aktualisierung, nicht der letzte Versuch. Gelb ab
	// PackagesStaleWarnHours, rot ab PackagesStaleCriticalDays.
	PackagesStaleWarnHours    int `gorm:"default:48" json:"packages_stale_warn_hours"`
	PackagesStaleCriticalDays int `gorm:"default:7" json:"packages_stale_critical_days"`

	// TerminalEnabled gibt die Web-Konsole für diese Installation frei.
	//
	// Sie ist die eingriffsstärkste Funktion des Systems: Wer sie benutzen
	// darf, bekommt über LCMs Schlüssel eine Root-Shell auf jedem verwalteten
	// Server. Die Berechtigung (PermServersConsole) regelt, WER sie benutzen
	// darf; dieser Schalter entscheidet, ob es sie hier überhaupt gibt.
	//
	// Vorgabe an, aber ohne Wirkung für die meisten: Die Berechtigung liegt
	// im Auslieferungszustand allein bei admin. Ein Betreiber, der die
	// Fähigkeit gar nicht im Haus haben will, legt hier den Schalter um -
	// dann führt auch ein versehentlich vergebenes Recht zu nichts.
	TerminalEnabled bool `gorm:"default:true" json:"terminal_enabled"`

	// APT-Cache (apt-cacher-ng): Basis-URL des zentralen Paket-Caches,
	// z.B. http://192.168.1.10:3142. Leer = Feature aus. Server leiten ihre
	// APT-Anfragen über diesen Proxy, sobald die Aktion „APT-Cache verwenden"
	// bzw. die Gruppen-Regel apt-proxy greift.
	AptCacheURL string `json:"apt_cache_url"`

	// AptIncludePhased: gestaffelte Ubuntu-Updates (Phased-Update-Percentage)
	// sofort einspielen statt zu warten, bis der Server an der Reihe ist.
	// Aus = Ubuntus Vorgabe; die Staffelung schützt vor fehlerhaften Updates.
	// Gestaffelte Updates mit bekannter CVE zieht LCM unabhängig davon vor.
	AptIncludePhased bool `json:"apt_include_phased"`

	// Onboarding-SSH-Key: ein beim ersten Start erzeugtes Schlüsselpaar, das
	// als ALTERNATIVE zum Passwort für den initialen Login beim Join/Reconnect
	// dient. Der Public Key (OnboardingPubKey) wird in der UI angezeigt und
	// vom Betreiber auf neuen/gehärteten Servern in ~/.ssh/authorized_keys von
	// root hinterlegt; der Private Key liegt AES-GCM-verschlüsselt in
	// OnboardingKeyEnc und wird nie im Klartext ausgegeben.
	OnboardingKeyEnc string `json:"-"`
	OnboardingPubKey string `json:"onboarding_pub_key"`

	// SelfServerDisabled: Der LCM-Host wurde bewusst aus der Verwaltung
	// entfernt und darf sich nicht selbst wieder aufnehmen. Ohne dieses
	// Merkmal käme der Eintrag beim nächsten Paket-Update zurück - das
	// Installationsskript legt die Übergabedatei bei jedem Lauf neu an.
	SelfServerDisabled bool `gorm:"default:false" json:"self_server_disabled"`

	// 2FA-Enforcement: Rollen (kommagetrennt), für die TOTP zwingend ist.
	Require2FARoles string `json:"require_2fa_roles"` // z.B. "admin,manager"

	// PublicBaseURL ist die von außen erreichbare Basis-Adresse dieser
	// Installation (z.B. "https://lcm.example.com"). Sie ist die EINZIGE
	// Quelle für Links in versendeten Mails (Passwort-Reset, Einladung).
	//
	// SICHERHEIT: Früher wurde die Basis aus dem Host-Header des Requests
	// abgeleitet. Damit konnte ein Angreifer einen Passwort-Reset für ein
	// fremdes Konto mit gefälschtem Host-Header anstoßen - das Opfer bekam
	// eine echte LCM-Mail mit einem gültigen Token auf der Domain des
	// Angreifers (Kontoübernahme per Klick). Die Basis darf deshalb NIE aus
	// dem Request stammen. Leer = sicherer Rückfall auf die Adresse aus der
	// Konfiguration (siehe SettingsService.LinkBaseURL).
	PublicBaseURL string `json:"public_base_url"`

	// PublicAgentURL und PublicMCPURL sind die von außen erreichbaren
	// Adressen des Agent-Ports und der MCP-Schnittstelle, wenn ein Reverse
	// Proxy sie unter eigenen Namen veröffentlicht (z.B.
	// "https://agent.example.com"). Sie stehen nur in den Befehlen und
	// Beispielen der Oberfläche; leer = Host der Oberfläche mit dem
	// jeweiligen Port.
	PublicAgentURL string `json:"public_agent_url"`
	PublicMCPURL   string `json:"public_mcp_url"`

	// Adressmodus und Ports (siehe address.go). Die Ports der Dienste stehen
	// hier, damit sie in der Oberfläche einstellbar sind; nur eine
	// Umgebungsvariable (LCM_PORT, LCM_AGENT_PORT) gewinnt und sperrt das Feld
	// (siehe services.AddressConfig). Die config.json spiegelt sie. MCPPort steht
	// weiter oben bei den MCP-Feldern.
	// Kein gorm-Default auf einem bool, und die Zahlen-Vorgaben sind die der
	// config.json - bestehende Installationen behalten so ihre Ports.
	// AgentEnabled schaltet den Agent-Zugang (LCM Remote) an oder aus; aus heißt:
	// kein Listener, in Modus C keine Antwort am Namen, verbundene Agenten
	// getrennt. Vorgabe an. Bewusst kein gorm-Default (bei bool geht ein
	// ausdrückliches false verloren): Seed und Migration (migrateServiceSwitches)
	// setzen den Wert.
	AgentEnabled  bool   `json:"agent_enabled"`
	AddressMode   string `gorm:"default:'separate'" json:"address_mode"`
	PublicHost    string `json:"public_host"` // nur one_name: der eine Name, ohne Schema, Port, Pfad
	UIPort        int    `gorm:"default:9310" json:"ui_port"`
	AgentPort     int    `gorm:"default:9320" json:"agent_port"`
	SharedTLSPort int    `gorm:"default:443" json:"shared_tls_port"`
	// SetupStep: der Schritt des Einrichtungsassistenten, an dem der erste
	// Administrator steht (session, addresses, services, access,
	// certificate, onboarding, mail, retention, backup, subscription, intro), leer = erledigt. Zwischen session
	// und subscription geht er vor und zurück. Bewusst ohne gorm-Default: Bestehende Installationen bekommen
	// beim Update leer, also erledigt, und sehen den Assistenten nie. Die alte
	// Spalte address_setup bleibt ungenutzt in der Tabelle (siehe
	// storage.migrateSetupStep).
	SetupStep string `json:"setup_step"`

	// TrustProxyHeader und TrustedProxies: LCM glaubt der Client-Adresse aus
	// X-Forwarded-For nur dann, wenn die direkte Verbindung von einem der
	// TrustedProxies (IP-Adressen, CIDR-Bereiche oder die Wörter localhost und
	// private) kommt. Wirken ohne Neustart. Kein gorm-Default auf dem bool.
	TrustProxyHeader bool     `json:"trust_proxy_header"`
	TrustedProxies   []string `gorm:"-" json:"trusted_proxies"`
	// trustedProxiesStored ist die Spalte trusted_proxies: die Liste kommagetrennt
	// (BeforeSave, AfterFind). Kein gorm-Serializer: Die Schlüsselrotation hält
	// jeden Serializer für eine verschlüsselte Spalte.
	TrustedProxiesStored string `gorm:"column:trusted_proxies" json:"-"`

	// ConfigSynced ist der Stand der gespiegelten Werte, den die config.json
	// zuletzt nachweislich hatte (JSON, siehe cmd/app/config_sync.go). Daran
	// erkennt LCM beim Start, ob jemand die Datei von Hand geändert hat.
	ConfigSynced string `json:"-"`

	// ConfigSyncError steht nur in der Antwort auf ein Speichern: Die Werte sind
	// in der Datenbank, die config.json ließ sich aber nicht schreiben. Nie
	// gespeichert.
	ConfigSyncError string `gorm:"-" json:"config_sync_error,omitempty"`

	// Standard-E-Mail-Versand (System-Mailer): SMTP-Konfiguration für
	// transaktionale Mails - Passwort-Reset, Einladungs-/Aktivierungslinks
	// und Admin-Hinweise. Getrennt von den Benachrichtigungskanälen; kann
	// über den verwalteten Kanal (Typ system_email) zusätzlich als
	// Benachrichtigungskanal dienen. Das Passwort ist AES-GCM-verschlüsselt.
	MailEnabled     bool   `gorm:"default:false" json:"mail_enabled"`
	MailHost        string `json:"mail_host"`
	MailPort        int    `gorm:"default:587" json:"mail_port"`
	MailUsername    string `json:"mail_username"`
	MailPasswordEnc string `json:"-"` // AES-GCM
	MailFrom        string `json:"mail_from"`
	// MailSecurity ist die Verschlüsselung des Versands: tls (implizit, Port
	// 465), starttls (Pflicht, Port 587) oder none (Port 25). Leer bei
	// Installationen vor der Auswahl - dann gilt MailUseTLS (siehe
	// NormalizeMail). Bewusst ohne gorm-Default.
	MailSecurity string `json:"mail_security"`
	// MailUseTLS ist das alte Ja/Nein (true = starttls, false = none). Es
	// bleibt für ältere Clients erhalten und folgt MailSecurity.
	MailUseTLS bool `gorm:"default:true" json:"mail_use_tls"`
	// MailAdminRecipients: Empfänger für Admin-Hinweise (kommagetrennt).
	MailAdminRecipients string `json:"mail_admin_recipients"`

	// CrowdSec-Zugang für die Aktion „Sicherheit-Tools": entweder eine
	// self-hosted zentrale LAPI (URL + Maschinen-Login + Passwort) oder ein
	// CrowdSec-Console-Enrollment-Key. Passwort/Key AES-GCM-verschlüsselt; im
	// Formular je Installation wählbar (lokal/remote/console).
	CrowdSecLapiURL         string `json:"crowdsec_lapi_url"`
	CrowdSecLapiLogin       string `json:"crowdsec_lapi_login"`
	CrowdSecLapiPasswordEnc string `json:"-"` // AES-GCM
	CrowdSecConsoleKeyEnc   string `json:"-"` // AES-GCM

	// InstanceID ist die beim ersten Start erzeugte, dauerhafte Kennung
	// DIESER LCM-Installation (UUID). Sie liegt bewusst in der Datenbank
	// und wandert damit im Backup mit: Nach einem Server-Umzug aus dem
	// Backup bleibt es dieselbe Instanz - die Subscription folgt der
	// Installation, nicht dem Blech.
	InstanceID string `json:"instance_id"`

	// Enterprise-Subscription (Support + abgehangener Paketkanal):
	// Der Subscription-Key wird beim Anbieter-Dienst gegen einen
	// instanzgebundenen Repository-Zugangsschlüssel getauscht. Key und
	// Zugangsschlüssel AES-GCM-verschlüsselt; die übrigen Felder sind der
	// zuletzt vom Dienst gemeldete Stand (Anzeige, keine Durchsetzung -
	// Community und Enterprise sind funktional identisch).
	SubscriptionKeyEnc       string `json:"-"` // AES-GCM
	SubscriptionAccessKeyEnc string `json:"-"` // AES-GCM
	SubscriptionRepoURL      string `json:"subscription_repo_url"`
	SubscriptionCustomer     string `json:"subscription_customer"`
	SubscriptionKeyPrefix    string `json:"subscription_key_prefix"`
	// SubscriptionStatus: "" = keine Subscription hinterlegt; sonst
	// active/expired/revoked (vom Dienst) oder unreachable (letzte
	// Prüfung scheiterte am Transport - Aussage unbekannt, nicht schlecht).
	SubscriptionStatus      string     `json:"subscription_status"`
	SubscriptionExpiresAt   string     `json:"subscription_expires_at"` // YYYY-MM-DD, leer = unbefristet
	SubscriptionLastCheckAt *time.Time `json:"subscription_last_check_at"`
	SubscriptionLastError   string     `json:"subscription_last_error"`
	// SubscriptionIncludedServers: das vertraglich enthaltene Server-
	// Kontingent laut Dienst (0 = keins hinterlegt). Reine Anzeige - bei
	// Überschreitung gibt es einen Hinweis, nie eine Sperre.
	SubscriptionIncludedServers int `gorm:"default:0" json:"subscription_included_servers"`
	// SubscriptionAptChannel: der Paketkanal, auf dem der LCM-Host steht -
	// gesetzt nach erfolgreichem Umstell-Job, leer = Community. Nur der
	// Enterprise-Kanal hängt an der Subscription; Community und Beta sind
	// offen (siehe AptChannel*).
	SubscriptionAptChannel string `gorm:"default:'community'" json:"subscription_apt_channel"`
}

// Die Paketkanäle des LCM-Hosts. Community (jedes Release sofort) und Beta
// (Vorabversionen) sind offen; Enterprise (abgehangene Releases) verlangt
// eine aktive Subscription.
const (
	AptChannelCommunity  = "community"
	AptChannelBeta       = "beta"
	AptChannelEnterprise = "enterprise"
)

// ValidAptChannel meldet, ob c einer der drei Kanäle ist.
func ValidAptChannel(c string) bool {
	switch c {
	case AptChannelCommunity, AptChannelBeta, AptChannelEnterprise:
		return true
	}
	return false
}

// AptChannel liefert den gespeicherten Kanal; alles Unbekannte (auch der
// leere Altbestand) gilt als Community - das ist der Auslieferungszustand.
func (g *GlobalSettings) AptChannel() string {
	if ValidAptChannel(g.SubscriptionAptChannel) {
		return g.SubscriptionAptChannel
	}
	return AptChannelCommunity
}

// SubscriptionConfigured meldet, ob eine Subscription hinterlegt ist.
func (g *GlobalSettings) SubscriptionConfigured() bool {
	return g.SubscriptionAccessKeyEnc != ""
}

// CrowdSecLapiConfigured meldet, ob eine self-hosted LAPI hinterlegt ist
// (URL + Login + Passwort). Für die UI, ohne die Geheimnisse preiszugeben.
func (g *GlobalSettings) CrowdSecLapiConfigured() bool {
	return g.CrowdSecLapiURL != "" && g.CrowdSecLapiLogin != "" && g.CrowdSecLapiPasswordEnc != ""
}

// CrowdSecConsoleConfigured meldet, ob ein Console-Enrollment-Key hinterlegt ist.
func (g *GlobalSettings) CrowdSecConsoleConfigured() bool {
	return g.CrowdSecConsoleKeyEnc != ""
}

// Grenzen für die Aufbewahrung des Speicher-Verlaufs (Tage).
const (
	StorageHistoryRetentionMin = 90
	StorageHistoryRetentionMax = 365
)

// ClampStorageHistoryRetention begrenzt die Aufbewahrung des Speicher-Verlaufs
// auf den erlaubten Bereich (mindestens 90, höchstens 365 Tage). Der Zero-Wert
// (0, z.B. aus einem Alt-Bestand) wird auf den Mindestwert gehoben.
func ClampStorageHistoryRetention(days int) int {
	if days < StorageHistoryRetentionMin {
		return StorageHistoryRetentionMin
	}
	if days > StorageHistoryRetentionMax {
		return StorageHistoryRetentionMax
	}
	return days
}

// Grenzen der erlaubten Stille (Minuten). 0 bedeutet: Watchdog aus.
const (
	JobIdleTimeoutMin = 1
	JobIdleTimeoutMax = 24 * 60
)

// ClampJobIdleTimeout begrenzt die erlaubte Stille auf den zulässigen
// Bereich; 0 (Watchdog aus) bleibt erhalten.
func ClampJobIdleTimeout(minutes int) int {
	if minutes <= 0 {
		return 0
	}
	if minutes < JobIdleTimeoutMin {
		return JobIdleTimeoutMin
	}
	if minutes > JobIdleTimeoutMax {
		return JobIdleTimeoutMax
	}
	return minutes
}

// Grenzen und Vorgaben der Paketstand-Überwachung. Gelb (Stunden) und rot
// (Tage) gelten für die Zeit seit der letzten erfolgreichen Paketaktualisierung.
const (
	PackagesStaleWarnHoursMin    = 24
	PackagesStaleWarnHoursMax    = 720
	PackagesStaleWarnHoursDef    = 48
	PackagesStaleCriticalDaysMin = 2
	PackagesStaleCriticalDaysMax = 90
	PackagesStaleCriticalDaysDef = 7
)

// PackagesStaleWarnAfter liefert die Zeit, nach der ein Server gelb als
// „Paketstand veraltet" gilt. Ein Wert außerhalb der Grenzen (etwa 0 aus
// einem Altbestand) fällt auf die Vorgabe zurück.
func (g *GlobalSettings) PackagesStaleWarnAfter() time.Duration {
	h := g.PackagesStaleWarnHours
	if h < PackagesStaleWarnHoursMin || h > PackagesStaleWarnHoursMax {
		h = PackagesStaleWarnHoursDef
	}
	return time.Duration(h) * time.Hour
}

// PackagesStaleCriticalAfter liefert die Zeit, nach der ein Server rot als
// „Paketstand veraltet" gilt. Ein Wert außerhalb der Grenzen fällt auf die
// Vorgabe zurück.
func (g *GlobalSettings) PackagesStaleCriticalAfter() time.Duration {
	d := g.PackagesStaleCriticalDays
	if d < PackagesStaleCriticalDaysMin || d > PackagesStaleCriticalDaysMax {
		d = PackagesStaleCriticalDaysDef
	}
	return time.Duration(d) * 24 * time.Hour
}

// DefaultCVEHighWeightPackages ist die eingebaute Liste exponierter Pakete,
// deren CVEs höher gewichtet werden, solange der Betreiber keine eigene Liste
// hinterlegt: Webserver, Reverse-Proxies, SSH-/Mail-/DNS-/Datei-Server,
// Datenbanken und andere Dienste, die Ports öffnen oder weitreichenden
// Systemzugriff haben.
const DefaultCVEHighWeightPackages = "nginx, apache2, httpd, lighttpd, caddy, traefik, haproxy, " +
	"openssh-server, dropbear, vsftpd, proftpd, " +
	"postfix, exim4, dovecot, " +
	"bind9, dnsmasq, unbound, " +
	"samba, smbd, nfs-kernel-server, " +
	"mariadb-server, mysql-server, postgresql, redis, memcached, mongodb, " +
	"php-fpm, tomcat9, tomcat10"

// CVEHighWeightList liefert die effektive Hochgewichtungs-Liste als
// normalisierte (kleingeschriebene) Paketnamen. Leeres Feld = Standardliste,
// ein einzelnes "-" = bewusst deaktiviert.
func (g *GlobalSettings) CVEHighWeightList() []string {
	raw := strings.TrimSpace(g.CVEHighWeightPackages)
	if raw == "" {
		raw = DefaultCVEHighWeightPackages
	}
	if raw == "-" {
		return nil
	}
	var list []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t'
	}) {
		if p := strings.ToLower(strings.TrimSpace(part)); p != "" && p != "-" {
			list = append(list, p)
		}
	}
	return list
}

// DefaultDNSServerPresets sind die eingebauten Vorgabe-Nameserver, solange der
// Betreiber keine eigene Liste pflegt.
const DefaultDNSServerPresets = "Cloudflare = 1.1.1.1\n" +
	"Cloudflare (2) = 1.0.0.1\n" +
	"Google = 8.8.8.8\n" +
	"Google (2) = 8.8.4.4\n" +
	"Quad9 = 9.9.9.9"

// DefaultDNSTestDomains sind die eingebauten Test-Domains für den
// DNS-Verfügbarkeitstest, solange der Betreiber keine eigenen pflegt.
const DefaultDNSTestDomains = "deb.debian.org\ngithub.com\ncloudflare.com"

// Hinweis: das Parsen der Vorgabe-Nameserver („Label = IP" je Zeile) macht
// AUSSCHLIESSLICH die Oberfläche (parsePresets in ui/src/api/servers-settings.ts) -
// das Backend reicht DNSServerPresets nur als Rohtext durch.

// DefaultNTPServerPresets sind die eingebauten Vorgabe-Zeitserver. Der
// NTP-Pool ist bewusst die Vorgabe: er ist geografisch verteilt, ohne
// Anmeldung nutzbar und in jeder Distribution der Normalfall.
const DefaultNTPServerPresets = "NTP-Pool (1) = 0.pool.ntp.org\n" +
	"NTP-Pool (2) = 1.pool.ntp.org\n" +
	"NTP-Pool (3) = 2.pool.ntp.org\n" +
	"NTP-Pool (4) = 3.pool.ntp.org\n" +
	"Cloudflare = time.cloudflare.com\n" +
	"Google = time.google.com"

// NTPServerPresetsOrDefault liefert die gepflegten Vorgabe-Zeitserver, sonst
// die eingebaute Liste. Das Parsen der „Label = Host"-Zeilen macht wie bei
// den Nameservern das Frontend.
func (g *GlobalSettings) NTPServerPresetsOrDefault() string {
	if raw := strings.TrimSpace(g.NTPServerPresets); raw != "" {
		return raw
	}
	return DefaultNTPServerPresets
}

// DefaultBackupTime ist die Vorgabe-Uhrzeit des automatischen Backups -
// nachts, nach der üblichen Log-Bereinigung und vor dem Arbeitstag.
const DefaultBackupTime = "03:30"

// BackupTimeOrDefault liefert die Anker-Uhrzeit des Backup-Zeitplans (HH:MM);
// leeres Feld = DefaultBackupTime.
func (g *GlobalSettings) BackupTimeOrDefault() string {
	if t := strings.TrimSpace(g.BackupTime); t != "" {
		return t
	}
	return DefaultBackupTime
}

// DNSTestDomainList liefert die zu prüfenden Test-Domains. Leeres Feld =
// Standardliste.
func (g *GlobalSettings) DNSTestDomainList() []string {
	raw := strings.TrimSpace(g.DNSTestDomains)
	if raw == "" {
		raw = DefaultDNSTestDomains
	}
	return SplitDomainList(raw)
}

// SplitDomainList zerlegt eine Domainliste (getrennt durch Zeilenumbruch,
// Komma oder Leerzeichen) in ihre Einträge.
func SplitDomainList(raw string) []string {
	var list []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t'
	}) {
		if p := strings.TrimSpace(part); p != "" {
			list = append(list, p)
		}
	}
	return list
}

// Requires2FA prüft, ob für eine der übergebenen Rollen 2FA erzwungen wird.
func (g *GlobalSettings) Requires2FA(roleNames []string) bool {
	if g.Require2FARoles == "" {
		return false
	}
	required := map[string]bool{}
	for _, r := range strings.Split(g.Require2FARoles, ",") {
		required[strings.TrimSpace(r)] = true
	}
	for _, r := range roleNames {
		if required[r] {
			return true
		}
	}
	return false
}

// Backup ist ein erstelltes System-Backup (Datenbank + Konfiguration).
type Backup struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `json:"created_at"`

	FileName string `gorm:"not null" json:"file_name"`
	// Dir ist das Verzeichnis, in dem die Sicherung angelegt wurde - die
	// Einstellung kann sich später ändern. Leer bei Einträgen aus früheren
	// Versionen, deren Datei nicht gefunden wurde.
	Dir       string `json:"-"`
	SizeBytes int64  `json:"size_bytes"`
	Trigger   string `json:"trigger"` // "scheduler" oder Username
	// Encryption sagt, womit sich das Archiv öffnen lässt: mit der Passphrase
	// (BackupEncryptionPassphrase, auch bei älteren Zeilen ohne Wert) oder mit
	// dem privaten Schlüssel eines Empfängers (BackupEncryptionRecipients).
	Encryption string `json:"encryption"`
}

// Verschlüsselungsarten eines Backup-Archivs.
const (
	BackupEncryptionPassphrase = "passphrase"
	BackupEncryptionRecipients = "recipients"
)

// AdvisoryCacheTTL liefert die wirksame Cache-Gültigkeit der Frühwarnung in
// Minuten. 0 bleibt 0 (Zwischenspeicher aus); alles darüber wird auf den
// erlaubten Bereich begrenzt - auch ein per API gesetzter Fantasiewert kann
// die Frühwarnung damit nicht über AdvisoryCacheTTLMax hinaus blind machen.
func (g *GlobalSettings) AdvisoryCacheTTL() int {
	return ClampAdvisoryCacheTTL(g.AdvisoryCacheTTLMinutes)
}

// ClampAdvisoryCacheTTL begrenzt die Cache-Gültigkeit auf {0} ∪ [Min, Max].
//
// 0 bleibt 0 - „aus" ist eine gültige Entscheidung. Ein Wert dazwischen ist
// dagegen keine: Er schaltet den Zwischenspeicher ein, lässt ihn aber vor dem
// nächsten Durchgang ablaufen. Statt dieser wirkungslosen Einstellung gilt
// der kleinste Wert, der tatsächlich etwas bewirkt.
func ClampAdvisoryCacheTTL(minutes int) int {
	if minutes <= 0 {
		return 0
	}
	if minutes < AdvisoryCacheTTLMin {
		return AdvisoryCacheTTLMin
	}
	if minutes > AdvisoryCacheTTLMax {
		return AdvisoryCacheTTLMax
	}
	return minutes
}

// Verschlüsselungsmodi des SMTP-Versands (System-Mailer und E-Mail-Kanal).
const (
	MailSecurityTLS      = "tls"      // implizites TLS ab Verbindungsaufbau (SMTPS)
	MailSecurityStartTLS = "starttls" // STARTTLS ist Pflicht
	MailSecurityNone     = "none"     // unverschlüsselt
)

// ValidMailSecurity ist wahr für einen der drei Modi.
func ValidMailSecurity(v string) bool {
	return v == MailSecurityTLS || v == MailSecurityStartTLS || v == MailSecurityNone
}

// MailSecurityFromLegacy bildet das alte Ja/Nein ab: true = starttls,
// false = none.
func MailSecurityFromLegacy(useTLS bool) string {
	if useTLS {
		return MailSecurityStartTLS
	}
	return MailSecurityNone
}

// NormalizeMail macht MailSecurity und MailUseTLS zueinander stimmig: Ist die
// Auswahl leer (Installation vor der Auswahl), bestimmt MailUseTLS sie; sonst
// folgt MailUseTLS der Auswahl.
func (s *GlobalSettings) NormalizeMail() {
	if s.MailSecurity == "" {
		s.MailSecurity = MailSecurityFromLegacy(s.MailUseTLS)
	}
	s.MailUseTLS = s.MailSecurity != MailSecurityNone
}

// Wege, auf denen der Browser seine Anmeldung trägt (GlobalSettings.BrowserSessionMode).
const (
	BrowserSessionMemory = "memory"
	BrowserSessionCookie = "cookie"
)

// ValidBrowserSessionMode meldet, ob der Wert einer der beiden Wege ist.
func ValidBrowserSessionMode(mode string) bool {
	return mode == BrowserSessionMemory || mode == BrowserSessionCookie
}

// SessionMode liefert den wirksamen Weg: Alles außer "cookie" - auch der leere
// Wert - ist der Arbeitsspeicher.
func (s *GlobalSettings) SessionMode() string {
	if s.BrowserSessionMode == BrowserSessionCookie {
		return BrowserSessionCookie
	}
	return BrowserSessionMemory
}

// BeforeSave schreibt die Liste der Proxys in ihre Spalte.
func (g *GlobalSettings) BeforeSave(*gorm.DB) error {
	g.TrustedProxiesStored = strings.Join(g.TrustedProxies, ",")
	return nil
}

// AfterFind liest die Liste der Proxys aus ihrer Spalte; leer ergibt eine leere
// Liste, nie nil.
func (g *GlobalSettings) AfterFind(*gorm.DB) error {
	g.TrustedProxies = []string{}
	for _, entry := range strings.Split(g.TrustedProxiesStored, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			g.TrustedProxies = append(g.TrustedProxies, entry)
		}
	}
	return nil
}
