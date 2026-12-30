package services

import (
	"fmt"
	"regexp"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// LAPI-Server-Einrichtung auf dem LCM-Host: LCM installiert CrowdSec, öffnet
// die Local API auf allen Adressen, legt ein Maschinen-Konto für die
// verwalteten Server an und trägt dessen Zugangsdaten (URL/Login/Passwort)
// automatisch in die CrowdSec-Einstellungen ein. Danach können Server im
// Remote-Modus (Aktion „Sicherheit-Tools" → CrowdSec) sofort enrollen.

// crowdsecLapiMachine ist der Login des von LCM angelegten Maschinen-Kontos.
const crowdsecLapiMachine = "lcm-managed"

// crowdsecLapiListenPort ist der LAPI-Port (CrowdSec-Standard).
const crowdsecLapiListenPort = 8080

// crowdsecLapiMachineStep legt das Maschinen-Konto neu an (idempotent) und
// setzt $PW auf sein Passwort. cscli erzeugt das Passwort selbst und schreibt
// es in eine Datei, die nur root lesen kann - als Argument stünde es in der
// Prozessliste.
const crowdsecLapiMachineStep = `cscli machines delete ` + crowdsecLapiMachine + ` >/dev/null 2>&1 || true
LCM_DIR=$(mktemp -d)
cscli machines add ` + crowdsecLapiMachine + ` --auto -u http://127.0.0.1:8080 -f "$LCM_DIR/credentials.yaml" >/dev/null 2>&1 || true
PW=$(sed -n 's/^password: *//p' "$LCM_DIR/credentials.yaml" 2>/dev/null | tr -d "\"'")
rm -rf "$LCM_DIR"
[ -n "$PW" ] || { echo 'LCM: Das Maschinen-Konto ließ sich nicht anlegen'; exit 1; }`

// crowdsecLapiPlainNote weist nach der Einrichtung darauf hin, dass LCM die
// LAPI ohne TLS einrichtet.
const crowdsecLapiPlainNote = "\nLCM-WARNUNG: Die LAPI spricht http. Passwort und Meldungen gehen unverschlüsselt übers Netz; das passt nur in ein vertrauenswürdiges Netz oder VPN. Für https in CrowdSec ein Zertifikat einrichten und die Adresse unter Einstellungen → CrowdSec ändern."

// reLapiPwMarker parst das vom Skript ausgegebene erzeugte Passwort.
var reLapiPwMarker = regexp.MustCompile(`LCM-LAPI-PW:\s*(\S+)`)

// LapiInstallInput bündelt die Optionen der LAPI-Einrichtung.
type LapiInstallInput struct {
	Bouncer bool // lokalen Firewall-Bouncer auf dem LCM-Host mitinstallieren
}

// WithCrowdSecLapiSetter verdrahtet das Eintragen der erzeugten LAPI-Zugangs-
// daten in die globalen Einstellungen (Auto-Verdrahtung nach der Installation).
func (s *ServerService) WithCrowdSecLapiSetter(fn func(url, login, password string) error) *ServerService {
	s.setCrowdSecLapi = fn
	return s
}

// crowdsecLapiInstallScript baut das Einrichtungs-Skript (apt/Debian-Ubuntu,
// LCM-Host ist immer apt). Es installiert CrowdSec, öffnet die LAPI auf
// 0.0.0.0, erzeugt ein Maschinen-Passwort, legt das Maschinen-Konto an,
// optional den lokalen Firewall-Bouncer, startet den Dienst neu und gibt das
// erzeugte Passwort über einen Marker aus (der Job-Runner liest ihn zurück).
func crowdsecLapiInstallScript(bouncer bool) string {
	lines := []string{
		"set -e",
		"export DEBIAN_FRONTEND=noninteractive",
		"echo 'LCM: CrowdSec-LAPI wird eingerichtet …'",
		"apt-get install -y curl gnupg >/dev/null 2>&1 || true",
		"CS_REPO_SCRIPT=script.deb.sh",
		crowdsecRepoBody,
		crowdsecInstallCmd(pkgApt) + " crowdsec",
		"command -v cscli >/dev/null 2>&1 || { echo 'LCM: CrowdSec-Installation fehlgeschlagen'; exit 1; }",
		// LAPI auf allen Adressen lauschen lassen (config.yaml.local-Override).
		"install -d -m 755 /etc/crowdsec",
		fmt.Sprintf("printf 'api:\\n  server:\\n    listen_uri: 0.0.0.0:%d\\n' > /etc/crowdsec/config.yaml.local", crowdsecLapiListenPort),
		crowdsecRefreshBody,
		crowdsecLapiMachineStep,
		// Marker: der Job-Runner liest das Passwort zurück und trägt die
		// Zugangsdaten in die Einstellungen ein (Auto-Verdrahtung). Gleich nach
		// dem Anlegen: Ab hier gilt nur noch das neue, auch wenn ein späterer
		// Schritt scheitert.
		"echo \"LCM-LAPI-PW: $PW\"",
	}
	if bouncer {
		lines = append(lines,
			crowdsecBouncerPick,
			crowdsecInstallCmd(pkgApt)+` "$CSB" || `+crowdsecBouncerFailed,
		)
	}
	lines = append(lines,
		"systemctl enable --now crowdsec >/dev/null 2>&1 || true",
		"systemctl restart crowdsec >/dev/null 2>&1 || true",
		"cscli lapi status 2>/dev/null || true",
		crowdsecVerdict,
	)
	return strings.Join(lines, "\n")
}

// InstallCrowdSecLapi richtet den CrowdSec-LAPI-Server auf dem LCM-Host ein
// (optional mit Firewall-Bouncer) und trägt die erzeugten Zugangsdaten
// automatisch in die CrowdSec-Einstellungen ein. Nur für den LCM-Host, nur
// auf apt-Systemen. Asynchroner Job.
func (s *ServerService) InstallCrowdSecLapi(scope repositories.AccessScope, id uint, in LapiInstallInput, actor string) (*domain.Job, error) {
	server, err := s.requireLcmHostApt(scope, id)
	if err != nil {
		return nil, err
	}
	job, err := s.jobs.Start(&server.ID, nil, domain.RuleTypeScript, "CrowdSec-LAPI einrichten", actor)
	if err != nil {
		return nil, err
	}
	s.audit.Log(actor, "server.crowdsec-lapi", "server", id, server.Name)
	return startJob(s.jobs, "job:crowdsec-lapi", job, func() {
		s.runCrowdSecLapiJob(job, server, in, actor)
	}), nil
}

func (s *ServerService) runCrowdSecLapiJob(job *domain.Job, server *domain.Server, in LapiInstallInput, actor string) {
	if server.IsDemo {
		demoAddPackage(s.servers, server.ID, "crowdsec", "1.6.4")
		s.jobs.CompleteSkipped(job, "Demo-Server - CrowdSec-LAPI-Einrichtung simuliert (kein SSH-Kontakt).")
		return
	}
	conn, err := s.connectRec(server, "crowdsec-lapi", actor)
	if err != nil {
		s.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	defer conn.Close()

	script := crowdsecLapiHostScript(server, in.Bouncer)
	output, code, runErr := conn.Run(privRun(server, script))
	if runErr == nil && code != 0 {
		runErr = fmt.Errorf("einrichtung endete mit exit-code %d", code)
	}
	if runErr != nil {
		s.jobs.Complete(job, redactLapiPassword(output+s.adoptCrowdSecLapi(server, output, false)), ptrInt(code), runErr)
		return
	}

	// Paketbestand neu erfassen, damit CrowdSec im Inventar erscheint
	// (LcmHostStatus.CrowdSecLapiInstalled).
	rescanPackagesInto(s.servers, conn, server)

	// Die Zugangsdaten werden auch übernommen, wenn CrowdSec nicht läuft: Das
	// neue Passwort gilt auf dem Host schon, das bisherige nicht mehr.
	running := staysActive(conn, server, SecurityToolCrowdSec)
	log := redactLapiPassword(output + s.adoptCrowdSecLapi(server, output, running))
	if !running {
		messages, failed := notRunning(conn, server, SecurityToolCrowdSec)
		s.jobs.Complete(job, log+messages, ptrInt(code), failed)
		return
	}
	s.jobs.Complete(job, log, ptrInt(0), nil)
}

// redactLapiPassword: Das Passwort steht nie im Klartext im Job-Protokoll.
func redactLapiPassword(log string) string {
	return reLapiPwMarker.ReplaceAllString(log, "LCM-LAPI-PW: ********")
}

// adoptCrowdSecLapi liest das erzeugte Passwort aus der Ausgabe, trägt die
// LAPI-Zugangsdaten in die Einstellungen ein und liefert die Notiz für den
// Job. Die URL zeigt auf die erste Nicht-Loopback-IP des LCM-Hosts.
func (s *ServerService) adoptCrowdSecLapi(server *domain.Server, output string, running bool) string {
	m := reLapiPwMarker.FindStringSubmatch(output)
	host := firstNonLoopbackIP(server.IPAddresses)
	if m == nil || host == "" || s.setCrowdSecLapi == nil {
		return ""
	}
	url := fmt.Sprintf("http://%s:%d", bracketIPv6(host), crowdsecLapiListenPort)
	if err := s.setCrowdSecLapi(url, crowdsecLapiMachine, m[1]); err != nil {
		return "\n\nLCM-WARNUNG: Das Eintragen der LAPI-Zugangsdaten schlug fehl: " + err.Error()
	}
	note := "\n\nLCM: LAPI-Zugangsdaten in die Einstellungen eingetragen (" + url + ", Login " + crowdsecLapiMachine + ")."
	if running {
		note += " Verwaltete Server können jetzt im Remote-Modus enrollen."
	}
	return note + crowdsecLapiPlainNote
}
