package services

import (
	"cmp"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Job-Typen der reinen Daten-Neuerfassung (kein Upgrade, nur auslesen).
const (
	JobTypeHardwareRefresh = "hardware-refresh"
	JobTypeFullRefresh     = "full-refresh"
)

// Job-Typen der Paket-Reparaturen (ServerService.RepairPackages). Sie gehören
// zu keiner Kategorie der Betriebsfähigkeit (domain.CapabilityCategoryFor
// liefert ""): Eine Reparatur behebt die Ursache, belegt aber nicht, dass die
// fehlgeschlagene Aktion wieder läuft - das beweist erst deren Wiederholung.
const (
	JobTypeRepairDpkg = "repair-dpkg"
	JobTypeRepairDeps = "repair-deps"
)

// sshHardenedProbe meldet „yes" nur, wenn LCMs Härtungs-Drop-in liegt und die
// effektive sshd-Konfiguration die Passwort-Anmeldung abschaltet, auch in
// Match-Blöcken. `mkdir -p /run/sshd` wie in verifyPasswordAuthDisabled: ohne
// das Verzeichnis bricht `sshd -T` auf socket-aktiviertem sshd ab.
const sshHardenedProbe = sshdProbeFunctions + "\n" + sshHardenedBody

// sshHardenedBody läuft auch im Helper (ssh-hardened): `sshd -T` braucht root.
const sshHardenedBody = "if test -f " + sshHardeningDropin + " && " +
	"{ mkdir -p /run/sshd 2>/dev/null; sshd -T 2>/dev/null | grep -qi '^passwordauthentication no'; } && " +
	"[ -z \"$(lcm_sshd_password_open)\" ]; then echo yes; else echo no; fi"

func sshHardenedCmd(server *domain.Server) string {
	if server.RestrictedSudo {
		return helperCmd("ssh-hardened")
	}
	return sshHardenedProbe
}

// RefreshHardware liest Hardware-/OS-Fakten eines Servers neu ein (CPU, RAM,
// Festplatte, Kernel, Virtualisierung, IPs, Paketverwaltung, Docker-Flags) -
// OHNE Paket-/Docker-Bestände zu ersetzen und ohne etwas zu installieren.
func (s *ServerService) RefreshHardware(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	job, err := s.jobs.Start(&server.ID, nil, JobTypeHardwareRefresh, "Hardware aktualisieren @ "+server.Name, actor)
	if err != nil {
		return nil, err // u.a. ErrServerBusy → 409
	}
	s.audit.Log(actor, "server.refresh-hardware", "server", id, "")
	return startJob(s.jobs, "job:hardware-refresh", job, func() {
		s.runRefreshJob(job, server, actor, false)
	}), nil
}

// RefreshAll liest ALLE erfassbaren Daten neu ein: Hardware, Pakete, Snaps,
// Repos, Docker-Inventar, einen Speicher-Snapshot sowie den Firewall- und
// SSH-Härtungs-Status (live vom Server). Reine Datenerfassung, kein Upgrade.
func (s *ServerService) RefreshAll(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	job, err := s.jobs.Start(&server.ID, nil, JobTypeFullRefresh, "Alles aktualisieren @ "+server.Name, actor)
	if err != nil {
		return nil, err
	}
	s.audit.Log(actor, "server.refresh-all", "server", id, "")
	return startJob(s.jobs, "job:full-refresh", job, func() {
		s.runRefreshJob(job, server, actor, true)
	}), nil
}

// runRefreshJob führt den Scan über eine frische Verbindung aus und schreibt
// die Ergebnisse zurück. full=false: nur Hardware-Felder; full=true:
// zusätzlich Paket-/Snap-/Repo-/Docker-Bestände, Speicher-Sample und der
// Live-Status von Firewall/SSH-Härtung.
func (s *ServerService) runRefreshJob(job *domain.Job, server *domain.Server, actor string, full bool) {
	if server.IsDemo {
		s.jobs.CompleteSkipped(job, "demo-server: datenerfassung simuliert (kein ssh-kontakt)")
		return
	}
	// Synology DSM: eigener Erfassungspfad über die DSM-Web-API - es gibt
	// hier keine SSH-Verbindung und keine Shell (siehe dsm_service.go).
	if server.IsSynologyDSM() {
		out, err := s.refreshDSM(server)
		if err != nil {
			recordUnreachable(s.servers, server, err)
			s.jobs.Complete(job, "", nil, err)
			return
		}
		s.jobs.Complete(job, out, ptrInt(0), nil)
		return
	}
	conn, err := s.connect(server)
	if err != nil {
		recordUnreachable(s.servers, server, err)
		s.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = s.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: actor,
		Purpose: "refresh", Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	// MikroTik RouterOS: eigener Scan-Pfad (RouterOS-CLI statt POSIX-Shell,
	// keine Pakete/Docker/Firewall/Härtung). LCM erfasst nur Identität und
	// Versions-Aktualität.
	if server.IsRouterOS() {
		s.runRouterOSRefresh(job, server, conn)
		return
	}

	scan := scanServerMode(conn, server.ServiceUser, server.RestrictedSudo)
	if scan.Err != nil {
		s.failInterruptedRefresh(job, server, scan)
		return
	}
	fresh := *server
	applyScan(&fresh, scan)
	// Die Scan-Spalten kommen aus der gemeinsamen Quelle (siehe scanFields) -
	// hier kommt nur dazu, was diesen Weg ausmacht: Der Kontakt hat gerade
	// stattgefunden.
	fields := scanFields(&fresh)
	fields["reachable"] = true
	fields["last_seen_at"] = time.Now()
	fields["last_error"] = ""
	fields["failed_checks"] = 0

	// DNS gehört zur Grunderfassung: aktive Resolver + Auflösungstest der
	// gepflegten Test-Domains - rein lesend und sudo-frei, daher auch beim
	// reinen Hardware-Scan enthalten (nicht nur über die Aktion "DNS-Test").
	dnsFields := dnsScanFields(conn, sanitizeDNSDomains(s.dnsTestDomainList()))
	for k, v := range dnsFields {
		fields[k] = v
	}

	var log strings.Builder
	if full {
		_ = s.servers.ReplacePackages(server.ID, scan.Packages)
		_ = s.servers.ReplaceSnapPackages(server.ID, scan.Snaps)
		_ = s.servers.ReplaceRepositories(server.ID, scan.Repositories)
		s.updateHTTPSRevertURLs(conn, server, scan.Repositories)
		s.pruneHTTPSUnavailableURLs(server, scan.Repositories)
		s.rescanApps(conn, server)
		_ = s.servers.ReplaceDiskVolumes(server.ID, scan.DiskVolumes)
		_ = s.servers.ReplaceStorageHealth(server.ID, scan.StorageHealth)
		_ = s.servers.ReplaceServerUsers(server.ID, scan.Users)
		_ = s.servers.ReplaceServerUserLogins(server.ID, scan.UserLogins)
		_ = s.servers.ReplaceDockerContainers(server.ID, scan.DockerContainers)
		_ = s.servers.ReplaceDockerImages(server.ID, scan.DockerImages)
		// Speicher-Snapshot direkt festhalten (manuelle Aktion, nicht gedrosselt).
		if fresh.DiskTotalMB > 0 {
			now := time.Now()
			_ = s.servers.RecordStorageSample(server.ID, now.Format("2006-01-02"), fresh.DiskTotalMB, fresh.DiskUsedMB, now)
		}
		// Firewall- und SSH-Härtungs-Status live auslesen (read-only).
		for k, v := range readServerLiveStatus(conn, &fresh) {
			fields[k] = v
		}
		fmt.Fprintf(&log, "Alles aktualisiert: %d Pakete, %d Snaps, %d Container, %d Images, Disk %d%%\n",
			len(scan.Packages), len(scan.Snaps), len(scan.DockerContainers), len(scan.DockerImages), fresh.DiskUsagePercent())
	} else {
		fmt.Fprintf(&log, "Hardware aktualisiert: %s %s, CPU %s (%d Kerne), RAM %d MB, Disk %d%%\n",
			fresh.OSName, fresh.OSVersion, fresh.CPUModel, fresh.CPUCores, fresh.MemTotalMB, fresh.DiskUsagePercent())
	}
	_ = s.servers.UpdateFields(server.ID, fields)
	log.WriteString("\n### Scan-Ausgabe\n" + scan.Output)
	s.jobs.Complete(job, log.String(), ptrInt(0), nil)
}

// failInterruptedRefresh lässt den gespeicherten Bestand stehen: Ein leerer
// sähe aus wie ein Server ohne Pakete und ohne Sicherheitslücken.
func (s *ServerService) failInterruptedRefresh(job *domain.Job, server *domain.Server, scan *scanResult) {
	err := scanInterrupted(scan.Err)
	recordUnreachable(s.servers, server, err)
	s.jobs.Complete(job, scan.Output, nil, err)
}

// runRouterOSRefresh erfasst Identität und Versions-Aktualität eines
// MikroTik-RouterOS-Geräts über die RouterOS-CLI. Es gibt keine Pakete,
// Docker, Firewall- oder Härtungs-Erhebung - diese Bereiche sind auf RouterOS
// nicht anwendbar.
func (s *ServerService) runRouterOSRefresh(job *domain.Job, server *domain.Server, conn sshx.Conn) {
	scan := scanRouterOS(conn)
	if scan.Err != nil {
		s.failInterruptedRefresh(job, server, scan)
		return
	}
	fresh := *server
	applyScan(&fresh, scan)
	fields := map[string]any{
		"os_name": fresh.OSName, "os_version": fresh.OSVersion, "os_id": fresh.OSID,
		"kernel_version": fresh.KernelVersion, "cpu_model": fresh.CPUModel, "cpu_cores": fresh.CPUCores,
		"mem_total_mb": fresh.MemTotalMB, "mem_used_mb": fresh.MemUsedMB,
		"disk_total_mb": fresh.DiskTotalMB, "disk_used_mb": fresh.DiskUsedMB,
		"routerboard_model": fresh.RouterBoardModel, "routeros_channel": fresh.RouterOSChannel,
		"routeros_latest_version": fresh.RouterOSLatestVersion, "routeros_update_available": fresh.RouterOSUpdateAvailable,
		"reachable": true, "last_seen_at": time.Now(), "last_error": "", "failed_checks": 0,
	}
	_ = s.servers.UpdateFields(server.ID, fields)

	status := "aktuell"
	if fresh.RouterOSUpdateAvailable {
		status = "Update verfügbar: " + fresh.RouterOSLatestVersion
	}
	log := fmt.Sprintf("RouterOS aktualisiert: %s %s (%s), Board %s - %s\n\n### Scan-Ausgabe\n%s",
		fresh.OSName, fresh.OSVersion, fresh.RouterOSChannel, fresh.RouterBoardModel, status, scan.Output)
	s.jobs.Complete(job, log, ptrInt(0), nil)
}

// readServerLiveStatus liest den tatsächlichen Firewall- und SSH-Härtungs-
// Status vom Server (rein lesend) und liefert die zu aktualisierenden Felder.
// Fehler einzelner Prüfungen werden übersprungen (best effort) - so bleibt der
// gespeicherte Wert erhalten, statt fälschlich zurückgesetzt zu werden.
func readServerLiveStatus(conn sshx.Conn, server *domain.Server) map[string]any {
	fields := map[string]any{}

	// Firewall: installiertes Werkzeug erkennen (ufw/firewalld/nftables) und
	// den Aktiv-Status über das jeweilige Backend lesen. Ohne erkanntes
	// Werkzeug bleibt firewall_active unangetastet (best effort - z.B. im
	// eingeschränkten Modus ist die nft-Tabellen-Prüfung nicht möglich).
	if toolOut, code, err := conn.Run(privRun(server, firewallDetectCmd)); err == nil && code == 0 {
		tool := parseFirewallDetect(toolOut)
		fields["firewall_tool"] = tool
		fields["firewall_own_drop"] = false
		if tool == "" {
			// Kein Firewall-Werkzeug (mehr) vorhanden: Aktiv-Flag und
			// Portliste zurücksetzen, statt den letzten Stand zu behalten
			// (R2-013).
			fields["firewall_active"] = false
			fields["firewall_allowed_ports"] = ""
			fields["firewall_found"] = ""
			fields["firewall_foreign"] = ""
		}
		if tool != "" {
			be := firewallBackendOf(server, tool)
			if out, c, e := conn.Run(privRun(server, be.statusCmd)); e == nil && c == 0 {
				active := be.activeFrom(out)
				fields["firewall_active"] = active
				fields["firewall_foreign"] = firewallForeignValue(out)
				// Die Portliste beschreibt, was GERADE freigegeben ist. Ist
				// keine Firewall aktiv, lautet die Antwort „nichts" - nicht
				// „der Stand von neulich". Das gilt unabhängig vom Werkzeug:
				// nach `apt-get purge ufw` erkennt LCM auf Debian das
				// vorinstallierte nftables, der ufw-Zweig unten läuft dann
				// nicht mehr, und die alten ufw-Ports blieben ohne diese
				// Zeile für immer stehen (R2-013, zweite Hälfte).
				if !active {
					fields["firewall_allowed_ports"] = ""
					fields["firewall_found"] = ""
				}
				// nftables: alles, was eingehend freigegeben ist, auch ohne
				// LCM-Tabelle - das sperrte LCM beim Anwenden sonst aus.
				if tool == domain.FirewallToolNftables {
					fields["firewall_own_drop"] = nftOwnDrop(out)
					rules := parseNftRuleset(out, cmp.Or(server.SSHPort, 22))
					fields["firewall_allowed_ports"] = firewallRulesPortsCSV(rules)
					fields["firewall_found"] = firewallRulesJSON(rules)
				}
				// Nur ufw: die Legacy-Portliste aus dem Status rekonstruieren
				// (Freigaben ohne den immer offenen SSH-Port, als CSV). Ist ufw
				// nicht (mehr) aktiv, wird die Liste GELEERT - sonst zeigte LCM
				// nach einer ufw-Deinstallation weiter die alten Ports an
				// (R2-013).
				if tool == domain.FirewallToolUfw {
					var extra []string
					if active {
						for p := range ufwPortsFromStatus(out) {
							if p != strconv.Itoa(server.SSHPort) {
								extra = append(extra, p)
							}
						}
						sort.Slice(extra, func(i, j int) bool {
							a, _ := strconv.Atoi(extra[i])
							b, _ := strconv.Atoi(extra[j])
							return a < b
						})
					}
					fields["firewall_allowed_ports"] = strings.Join(extra, ",")
					ports := make([]int, 0, len(extra))
					for _, p := range extra {
						if n, err := strconv.Atoi(p); err == nil {
							ports = append(ports, n)
						}
					}
					fields["firewall_found"] = ""
					if active {
						fields["firewall_found"] = firewallRulesJSON(ufwFound(out, ports))
					}
				}
			}
		}
	}

	// SSH-Härtung: gehärtet ist ein Server nur, wenn LCMs Drop-in liegt UND
	// sshd die Passwort-Anmeldung effektiv als „no" meldet. Das Drop-in allein
	// belegt nichts: Bei sshd gewinnt der erste Treffer, und eine lexikalisch
	// frühere Datei - auf Ubuntu-Cloud-Images 50-cloud-init.conf mit
	// „PasswordAuthentication yes" - setzt es außer Kraft. LCM zeigte dann
	// „gehärtet", während die Passwort-Anmeldung offen war.
	// Kennt der Helper die Frage nicht (veraltet), bleibt der bisherige Stand.
	if out, _, err := conn.Run(privRun(server, sshHardenedCmd(server))); err == nil {
		if answer := firstLine(out); answer == "yes" || answer == "no" {
			fields["ssh_hardened"] = answer == "yes"
		}
	}

	// Stand des LCM-Helpers. Nur im eingeschränkten Modus relevant - dort ist
	// er der einzige Weg zu den privilegierten Aktionen, wird aber seit dem
	// Einschränken nicht mehr erneuert (B17). Ein leerer Wert heißt „nicht
	// ermittelbar" und damit: veraltet, denn das Unterkommando gibt es erst
	// seit dieser Fassung.
	if server.RestrictedSudo {
		version := ""
		if out, _, err := conn.Run(privRun(server, helperCmd("version"))); err == nil {
			version = parseHelperVersion(out)
		}
		fields["helper_version"] = version
	}

	// Registrierung bei Red Hat. Nur dort, wo es subscription-manager
	// überhaupt gibt - auf allem anderen bleibt das Feld leer und der Befund
	// aus. Der Aufruf braucht Root; im eingeschränkten Modus bleibt als
	// Ersatz das Consumer-Zertifikat, das nur bei Registrierung existiert.
	if out, _, err := conn.Run(privRun(server, rhsmStatusScript)); err == nil {
		fields["rhsm_status"] = parseRHSMStatus(out)
	}

	// APT-Cache-Anbindung: analog über das LCM-Drop-in unter /etc/apt.
	if out, _, err := conn.Run(privRun(server, aptProxyStatusCommand())); err == nil {
		fields["apt_proxy_active"], fields["apt_proxy_url"] = parseAptProxyDropin(out)
	}

	// Sicherheits-Tools aktiv? (nur wenn im Scan als vorhanden erkannt.)
	// WICHTIG: is-active druckt bei gestopptem Dienst "inactive" auf stdout -
	// deshalb nur der Exit-Code zählen (--quiet) und exakt vergleichen; ein
	// Contains("active") würde auch "inactive" matchen.
	if server.Fail2banInstalled {
		if out, _, err := conn.Run(privRun(server, serviceActiveCommand("fail2ban"))); err == nil {
			fields["fail2ban_active"] = firstLine(out) == "active"
		}
	} else {
		// Nicht (mehr) installiert: Aktiv-Flag zurücksetzen, sonst blieb es
		// nach einer Deinstallation dauerhaft true stehen (R2-080).
		fields["fail2ban_active"] = false
	}
	if server.CrowdSecInstalled {
		if out, _, err := conn.Run(privRun(server, serviceActiveCommand("crowdsec"))); err == nil {
			fields["crowdsec_active"] = firstLine(out) == "active"
		}
		// An welche LAPI meldet der Agent tatsächlich? (Credentials-Datei -
		// speist die „Angebundene Server"-Liste der CrowdSec-Seite.)
		for k, v := range crowdsecLapiURLFields(conn, server) {
			fields[k] = v
		}
	} else {
		// Nicht (mehr) installiert: Aktiv-Flag zurücksetzen (R2-080).
		fields["crowdsec_active"] = false
	}

	return fields
}
