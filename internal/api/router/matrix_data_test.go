package router_test

// Die Objekte eines Mandanten. Jeder Text darin trägt die Marke des Mandanten,
// damit sich in jeder Antwort erkennen lässt, wessen Daten sie enthält.

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// mandant sind die Kennungen der Objekte eines Mandanten.
type mandant struct {
	marke                                    string
	server, group, schedule, rule, pin, path uint
	linuxUser                                uint
	user                                     uint // Konto des Gruppenverwalters
	job, session, report, advisory, username string
}

// saat legt Zeilen an und bricht beim ersten Fehler ab.
func (m *matrixApp) saat(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := m.db.Create(row).Error; err != nil {
			t.Fatalf("Testdaten %T: %v", row, err)
		}
	}
}

// neuerMandant legt Server, Gruppe und alles daran an; verwalter sind die
// Konten, denen die Gruppe zugewiesen ist.
func (m *matrixApp) neuerMandant(t *testing.T, marke string, verwalter ...uint) mandant {
	t.Helper()
	md := mandant{marke: marke, username: "konto-" + marke}
	md.server = m.neuerServer(t, marke)
	md.group = m.neueGruppe(t, marke, md.server, verwalter)
	m.neueRegeln(t, &md)
	m.neueProtokolle(t, &md)
	m.neuerBestand(t, &md)
	m.neueBefunde(t, &md)
	return md
}

func (m *matrixApp) neuerServer(t *testing.T, marke string) uint {
	t.Helper()
	text := func(s string) string { return s + "-" + marke }
	seen := time.Now().Add(-time.Hour)
	zugang, err := m.cipher.EncryptString("kein echter schlüssel")
	if err != nil {
		t.Fatal(err)
	}
	server := &domain.Server{
		Name: text("server"), NameBIdx: text("server"), Ref: text("ref"), Host: text("host") + ".test",
		SSHPort: 22, ServiceUser: text("dienst"), HostKeyFingerprint: text("SHA256:"), PrivateKeyEnc: zugang,
		PublicKey: "ssh-ed25519 AAAA " + text("key"), PackageManager: "apt", Hostname: text("hostname"),
		OSName: text("os"), OSVersion: text("osversion"), KernelVersion: text("kernel"),
		IPAddresses: "198.51.100.77," + text("ip"), LastError: text("fehler"), HardwareModel: text("hardware"),
		CPUModel: text("cpu"), LastSeenAt: &seen, Reachable: true, HasDocker: true, HasCompose: true,
		HasSnap: true, FirewallAllowedPorts: text("ports"),
	}
	m.saat(t, server)
	// Der BeforeSave-Hook setzt Ref aus der ID; ohne Cipher ein fester Text.
	if err := m.db.Model(server).UpdateColumn("ref", repositories.ServerRef(server.ID)).Error; err != nil {
		t.Fatal(err)
	}
	return server.ID
}

func (m *matrixApp) neueGruppe(t *testing.T, marke string, server uint, verwalter []uint) uint {
	t.Helper()
	group := &domain.ServerGroup{Name: "gruppe-" + marke, Description: "beschreibung-" + marke,
		Servers: []domain.Server{{ID: server}}}
	for _, id := range verwalter {
		group.Managers = append(group.Managers, domain.User{ID: id})
	}
	if err := m.db.Omit("Servers.*", "Managers.*").Create(group).Error; err != nil {
		t.Fatal(err)
	}
	return group.ID
}

func (m *matrixApp) neueRegeln(t *testing.T, md *mandant) {
	t.Helper()
	schedule := &domain.Schedule{GroupID: md.group, Name: "zeitplan-" + md.marke, CronExpr: "0 3 * * *", Enabled: true}
	m.saat(t, schedule)
	rule := &domain.Rule{GroupID: md.group, ScheduleID: &schedule.ID, Name: "regel-" + md.marke,
		Type: domain.RuleTypeScript, Command: "echo kommando-" + md.marke, Enabled: true}
	m.saat(t, rule, &domain.AgentUpdatePolicy{GroupID: md.group, Mode: "off", CronExpr: "0 4 * * *",
		WindowMinutes: 60, LastResult: "lauf-" + md.marke})
	md.schedule, md.rule = schedule.ID, rule.ID
}

func (m *matrixApp) neueProtokolle(t *testing.T, md *mandant) {
	t.Helper()
	start := time.Now().Add(-time.Hour)
	job := &domain.Job{ServerID: &md.server, RuleID: &md.rule, Type: domain.RuleTypeScript,
		Name: "job-" + md.marke, Status: domain.JobStatusFailed, Output: "ausgabe-" + md.marke,
		TriggeredBy: "ausloeser-" + md.marke, StartedAt: &start, FinishedAt: &start}
	m.saat(t, job,
		&domain.Job{ServerID: &md.server, Type: domain.RuleTypeScript, Name: "laeuft-" + md.marke,
			Status: domain.JobStatusRunning, TriggeredBy: "ausloeser-" + md.marke, StartedAt: &start},
		&domain.ServerCapability{ServerID: md.server, Category: "packages", State: domain.CapabilityFailed,
			FailingSince: &start, ConsecutiveFailures: 3, LastErrorMessage: "stoerung-" + md.marke,
			LastJobName: "job-" + md.marke})
	session := &domain.SSHSession{ServerID: &md.server, JobID: &job.ID, Purpose: "zweck-" + md.marke,
		Actor: "akteur-" + md.marke, Host: "host-" + md.marke + ".test", User: "dienst-" + md.marke,
		OpenedAt: start, ClosedAt: &start, CommandCount: 1}
	m.saat(t, session)
	m.saat(t, &domain.SSHCommand{SSHSessionID: session.ID, Seq: 1, StartedAt: start,
		Command: "befehl-" + md.marke, Output: "antwort-" + md.marke},
		&domain.AlertEvent{ServerID: &md.server, RuleName: "alarm-" + md.marke, ServerName: "server-" + md.marke,
			GroupName: "gruppe-" + md.marke, Type: "offline", Severity: "critical", Code: "offline",
			Description: "meldung-" + md.marke})
	md.job, md.session = job.ID, session.ID
}

func (m *matrixApp) neuerBestand(t *testing.T, md *mandant) {
	t.Helper()
	text := func(s string) string { return s + "-" + md.marke }
	sid, ref, now := md.server, repositories.ServerRef(md.server), time.Now()
	pin := &domain.PackagePin{ServerID: sid, Name: text("pin"), NoRemove: true}
	path := &domain.HardenedPath{ServerID: sid, Path: "/srv/" + text("pfad"), PrevMode: "0755", Mode: "0750", Group: text("g")}
	m.saat(t, pin, path,
		&domain.Package{ServerRef: ref, Name: text("paket"), Version: "1.0-" + md.marke, CandidateVersion: "2.0-" + md.marke, Security: true},
		&domain.AptRepository{ServerID: sid, Line: "deb http://" + text("quelle") + ".test stable main", Insecure: true},
		&domain.SnapPackage{ServerID: sid, Name: text("snap"), Version: "1", Publisher: text("herausgeber"), CandidateVersion: "2"},
		&domain.DockerContainer{ServerID: sid, ContainerID: text("cid"), Name: text("container"), Image: text("image") + ":1",
			ImageID: text("sha"), State: "running", ComposeProject: text("projekt")},
		&domain.DockerImage{ServerID: sid, Repository: text("image"), Tag: "1", ImageID: text("sha")},
		&domain.ServerUser{ServerID: sid, Username: md.username, UID: 1001, Shell: "/bin/bash", PasswordStatus: domain.PasswordStatusSet},
		&domain.ServerUserLogin{ServerID: sid, Username: md.username, UsernameBIdx: md.username, FromHost: text("herkunft"), StartedAt: now},
		&domain.PendingUserSync{ServerID: sid, Username: text("wartend"), UsernameBIdx: text("wartend"), LastError: text("sync")},
		&domain.DiskVolume{ServerID: sid, Mountpoint: "/" + text("mount"), Device: text("device"), Fstype: "ext4", TotalMB: 100, UsedMB: 99},
		&domain.StorageHealth{ServerID: sid, Kind: "zfs", Name: text("pool"), State: "degraded", Message: text("speicher")},
		&domain.DetectedApp{ServerID: sid, Slug: text("app"), Name: text("anwendung"), Path: "/opt/" + text("app"), Marker: "path"},
		&domain.UnknownApp{ServerID: sid, Unit: text("unit") + ".service", ExecPath: "/opt/" + text("exec")},
	)
	md.pin, md.path = pin.ID, path.ID
	m.neuerLinuxBenutzer(t, md)
}

// neuerLinuxBenutzer gehört zum globalen Katalog und ist der Gruppe freigegeben.
func (m *matrixApp) neuerLinuxBenutzer(t *testing.T, md *mandant) {
	t.Helper()
	name := "linux-" + md.marke
	user := &domain.LinuxUser{Username: name, UsernameBIdx: name, FullName: "voll-" + md.marke,
		Email: name + "@example.test", Shell: "/bin/bash", Active: true,
		Servers: []domain.Server{{ID: md.server}}, Groups: []domain.ServerGroup{{ID: md.group}}}
	if err := m.db.Omit("Servers.*", "Groups.*").Create(user).Error; err != nil {
		t.Fatal(err)
	}
	md.linuxUser = user.ID
}

func (m *matrixApp) neueBefunde(t *testing.T, md *mandant) {
	t.Helper()
	text := func(s string) string { return s + "-" + md.marke }
	ref := repositories.ServerRef(md.server)
	report := &domain.DeepScanReport{ServerID: md.server, Warnings: 1}
	m.saat(t, report)
	advisory := &domain.AdvisoryFinding{ServerRef: ref, Source: "osv", AdvisoryID: "CVE-2000-" + md.marke,
		Kind: "cve", PackageName: text("paket"), InstalledVersion: "1.0-" + md.marke}
	m.saat(t, advisory,
		&domain.DeepScanFinding{ServerID: md.server, ReportID: report.ID, Category: "misconfig", Severity: "warning",
			Title: text("befund"), Detail: text("detail")},
		&domain.Vulnerability{ServerRef: ref, CVEID: "CVE-2001-" + md.marke, PackageName: text("paket"),
			InstalledVersion: "1.0-" + md.marke, Severity: "critical"},
		&domain.PortScan{ServerID: md.server, ScannedAt: time.Now(), JobID: md.job, Result: `{"targets":[{"address":"` + text("adresse") + `","family":"v4","open":[22]}]}`},
	)
	md.report, md.advisory = report.ID, advisory.ID
}

func id(n uint) string { return strconv.FormatUint(uint64(n), 10) }

// unbekannt steht für Kennungen, die es nicht gibt.
func unbekannt() mandant {
	const n, s = 999999, "00000000-0000-4000-8000-000000000000"
	return mandant{marke: "nirgends", server: n, group: n, schedule: n, rule: n, pin: n, path: n,
		linuxUser: n, user: n, job: s, session: s, report: s, advisory: s, username: "konto-nirgends"}
}

func (md mandant) String() string { return fmt.Sprintf("%s(server %d)", md.marke, md.server) }
