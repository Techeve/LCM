package services_test

import (
	"errors"
	"slices"
	"testing"

	"LCM/internal/core/agentcaps"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// schalteKonsole legt den globalen Schalter der Web-Konsole um.
func schalteKonsole(t *testing.T, env *testEnv, an bool) {
	t.Helper()
	if err := env.DB().Model(&domain.GlobalSettings{}).Where("id = 1").
		Update("terminal_enabled", an).Error; err != nil {
		t.Fatalf("Konsolen-Schalter: %v", err)
	}
}

// TestKonsoleFolgtDemGlobalenSchalter: Der Betreiber muss die Fähigkeit ganz
// aus dem Haus nehmen können - dann führt auch ein versehentlich vergebenes
// Recht zu nichts.
func TestKonsoleFolgtDemGlobalenSchalter(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")

	schalteKonsole(t, env, false)
	if _, err := env.Servers.OpenTerminal(repositories.ScopeAll(), id, "admin", "", 80, 24); !errors.Is(err, services.ErrTerminalDisabled) {
		t.Errorf("bei abgeschalteter Konsole erwartet ErrTerminalDisabled, bekam %v", err)
	}
}

// TestKonsoleJeServerAbschaltbar: Der globale Schalter nimmt die Fähigkeit
// aus dem ganzen Haus, die Berechtigung regelt WER sie benutzt - hier geht es
// um einzelne Maschinen, auf denen ein Shell-Zugriff aus der Oberfläche nicht
// erwünscht ist.
func TestKonsoleJeServerAbschaltbar(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	schalteKonsole(t, env, true)

	// Vorbedingung: ohne Sperre geht es (der Fake-Server nimmt die Sitzung
	// nicht an, aber die Prüfung davor muss durchlaufen).
	if _, err := env.Servers.OpenTerminal(repositories.ScopeAll(), id, "admin", "", 80, 24); errors.Is(err, services.ErrTerminalNotPossible) {
		t.Fatal("Vorbedingung: die Konsole ist schon ohne Sperre nicht möglich")
	}

	if err := env.Servers.SetConsoleDisabled(repositories.ScopeAll(), id, true, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Servers.OpenTerminal(repositories.ScopeAll(), id, "admin", "", 80, 24); !errors.Is(err, services.ErrTerminalNotPossible) {
		t.Errorf("bei gesperrter Konsole erwartet ErrTerminalNotPossible, bekam %v", err)
	}

	// Und wieder freischalten.
	if err := env.Servers.SetConsoleDisabled(repositories.ScopeAll(), id, false, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Servers.OpenTerminal(repositories.ScopeAll(), id, "admin", "", 80, 24); errors.Is(err, services.ErrTerminalNotPossible) {
		t.Error("nach dem Freischalten bleibt die Konsole gesperrt")
	}
}

// TestKonsoleNichtAufJedemServertyp: Wo es keine Shell gibt, soll eine klare
// Absage kommen statt eines Verbindungsversuchs, der ins Leere läuft.
func TestKonsoleNichtAufJedemServertyp(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	schalteKonsole(t, env, true)

	faelle := []struct {
		name string
		feld string
		wert any
	}{
		{"Demo-Server", "is_demo", true},
		{"Synology DSM", "os_id", domain.OSIDSynologyDSM},
		{"in Wartung", "maintenance", true},
	}
	for _, f := range faelle {
		if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).
			Update(f.feld, f.wert).Error; err != nil {
			t.Fatal(err)
		}
		_, err := env.Servers.OpenTerminal(repositories.ScopeAll(), id, "admin", "", 80, 24)
		if !errors.Is(err, services.ErrTerminalNotPossible) {
			t.Errorf("%s: erwartet ErrTerminalNotPossible, bekam %v", f.name, err)
		}
		// Zurücksetzen für den nächsten Fall.
		if err := env.DB().Model(&domain.Server{}).Where("id = ?", id).
			Update(f.feld, map[string]any{"is_demo": false, "maintenance": false, "os_id": "debian"}[f.feld]).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// TestFahrkarteGiltNurEinmal: Sie ist der Nachweis anstelle des Anmelde-Tokens,
// den der WebSocket nicht mitschicken kann. Ein zweites Einlösen muss
// scheitern - sonst wäre sie ein Dauerschlüssel, sobald sie einmal in einem
// Protokoll steht.
func TestFahrkarteGiltNurEinmal(t *testing.T) {
	tickets := services.NewTerminalTickets()

	login := services.ConsoleLogin{UserID: 3, Credential: "sitzung"}
	token, err := tickets.Issue(login, 7, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := tickets.Redeem(token, 7, ""); !ok || got != login {
		t.Fatalf("erstes Einlösen fehlgeschlagen: login=%+v ok=%v", got, ok)
	}
	if _, ok := tickets.Redeem(token, 7, ""); ok {
		t.Error("die Fahrkarte wurde ein zweites Mal angenommen")
	}
}

// TestFahrkarteGiltNurFuerIhrenServer: Ohne die Bindung könnte man sich mit
// der Fahrkarte für einen unwichtigen Server eine Shell auf einem wichtigen
// holen.
func TestFahrkarteGiltNurFuerIhrenServer(t *testing.T) {
	tickets := services.NewTerminalTickets()

	token, err := tickets.Issue(services.ConsoleLogin{UserID: 1}, 7, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tickets.Redeem(token, 8, ""); ok {
		t.Error("die Fahrkarte galt für einen fremden Server")
	}
	// Und sie ist dadurch nicht verbraucht - der richtige Server geht noch.
	if _, ok := tickets.Redeem(token, 7, ""); !ok {
		t.Error("ein Fehlversuch auf einem fremden Server hat die Fahrkarte entwertet")
	}
}

// TestUnbekannteFahrkarteWirdAbgewiesen: die Gegenprobe zum Raten.
func TestUnbekannteFahrkarteWirdAbgewiesen(t *testing.T) {
	tickets := services.NewTerminalTickets()
	if _, ok := tickets.Redeem("ausgedacht", 1, ""); ok {
		t.Error("eine erfundene Fahrkarte wurde angenommen")
	}
}

// TestKonsolenRechtIstNichtImVerwalterRecht: Wer Server konfigurieren darf,
// bekommt damit NICHT automatisch eine Root-Shell auf allen.
func TestKonsolenRechtIstNichtImVerwalterRecht(t *testing.T) {
	for _, p := range domain.ManagerPermissions() {
		if p == domain.PermServersConsole {
			t.Fatal("servers:console steckt in den Verwalter-Rechten - es gehört allein zu admin")
		}
	}
}

// TestFahrkarteMitCookieVerlangtDieselbeSitzung: Eine mitgelesene Fahrkarte
// (Proxy-Log, Schulterblick) nützt ohne die Sitzung nichts. Ohne Cookie kann der
// Browser beim Verbinden keine Sitzung zeigen, dort zählt die Fahrkarte allein.
func TestFahrkarteMitCookieVerlangtDieselbeSitzung(t *testing.T) {
	tickets := services.NewTerminalTickets()
	login := services.ConsoleLogin{UserID: 1, Credential: "sitzung-a"}
	issue := func(viaCookie bool) string {
		token, err := tickets.Issue(login, 7, viaCookie)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	token := issue(true)
	for _, session := range []string{"", "sitzung-b"} {
		if _, ok := tickets.Redeem(token, 7, session); ok {
			t.Errorf("mit Sitzung %q angenommen", session)
		}
	}
	if _, ok := tickets.Redeem(token, 7, "sitzung-a"); !ok {
		t.Error("die eigene Sitzung muss gelten")
	}
	if _, ok := tickets.Redeem(issue(false), 7, ""); !ok {
		t.Error("ohne Cookie muss die Fahrkarte allein gelten")
	}
}

// TestKonsoleAgentNachFaehigkeit: Ein Agent-Server bekommt die Konsole nur,
// wenn sein Agent sie meldet. Ein älterer Agent bekäme Rahmen, die er nicht
// kennt; hat der Betreiber sie auf dem Server abgeschaltet, sagt LCM genau das.
func TestKonsoleAgentNachFaehigkeit(t *testing.T) {
	env := newTestEnv(t)
	schalteKonsole(t, env, true)
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	faelle := []struct {
		faehigkeiten string
		want         error
	}{
		{"", services.ErrTerminalAgentOutdated},
		{"tty-off", services.ErrTerminalAgentDisabled},
	}
	for _, f := range faelle {
		if err := env.DB().Model(&domain.Server{}).Where("id = ?", server.ID).
			Update("agent_capabilities", f.faehigkeiten).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := env.Servers.OpenTerminal(repositories.ScopeAll(), server.ID, "admin", "", 80, 24); !errors.Is(err, f.want) {
			t.Errorf("fähigkeiten %q: erwartet %v, bekam %v", f.faehigkeiten, f.want, err)
		}
	}
	// Mit der Fähigkeit scheitert es erst am (hier fehlenden) Agent, nicht an der Prüfung.
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", server.ID).
		Update("agent_capabilities", "tty").Error; err != nil {
		t.Fatal(err)
	}
	_, err = env.Servers.OpenTerminal(repositories.ScopeAll(), server.ID, "admin", "", 80, 24)
	if errors.Is(err, services.ErrTerminalAgentOutdated) || errors.Is(err, services.ErrTerminalAgentDisabled) || errors.Is(err, services.ErrTerminalNotPossible) {
		t.Errorf("mit fähigkeit trotzdem abgewiesen: %v", err)
	}
}

// TestKonsoleAgentUnterMindestversion: Unter der Mindestversion bietet LCM nichts
// mehr an, auch wenn der Agent die Fähigkeit meldet.
func TestKonsoleAgentUnterMindestversion(t *testing.T) {
	env := newTestEnv(t)
	schalteKonsole(t, env, true)
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", server.ID).
		Updates(map[string]any{"agent_version": "1.48.1", "agent_capabilities": "tty"}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := env.Servers.OpenTerminal(repositories.ScopeAll(), server.ID, "admin", "", 80, 24); !errors.Is(err, services.ErrTerminalAgentOutdated) {
		t.Errorf("erwartet ErrTerminalAgentOutdated, bekam %v", err)
	}
}

// TestServerTraegtDieEinordnungDesAgents: Die API liefert zu einem Agent-Server,
// was der Agent kann und wie er zu diesem LCM passt (SSH-Server: nichts).
func TestServerTraegtDieEinordnungDesAgents(t *testing.T) {
	env := newTestEnv(t)
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", server.ID).
		Updates(map[string]any{"agent_version": "2.0.0", "agent_protocol": 1}).Error; err != nil {
		t.Fatal(err)
	}
	got, err := env.Servers.Get(repositories.ScopeAll(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	support := got.AgentSupport
	if support == nil || support.AgentVersion != "2.0.0" || support.MinVersion != agentcaps.MinAgentVersion {
		t.Fatalf("Einordnung: %+v", support)
	}
	if support.Features[agentcaps.FeatureConsole].Supported {
		t.Error("ein Agent 2.0.0 hat keine Konsole")
	}
}

// TestVerbindungsbilanzFaerbtDiePille: Reißt die Verbindung des Agents oft ab,
// trägt der Server die Bilanz, und die EINE Pille bekommt den Befund (SSH-Server
// haben beides nicht).
func TestVerbindungsbilanzFaerbtDiePille(t *testing.T) {
	env := newTestEnv(t)
	hub := &fakeHub{links: map[string]domain.AgentLink{}}
	env.Servers.WithAgentHub(hub)
	server, _, err := env.Servers.CreateAgentServer(repositories.ScopeAll(), "agent01", "tester", "lcm.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB().Model(&domain.Server{}).Where("id = ?", server.ID).Update("reachable", true).Error; err != nil {
		t.Fatal(err)
	}
	// Ohne Paketbestand wäre der Server nicht bewertbar und die Ampel endete dort.
	if err := repositories.NewServerRepository(env.DB()).ReplacePackages(server.ID, []domain.Package{{Name: "bash", Version: "5.2"}}); err != nil {
		t.Fatal(err)
	}
	insightKeys := func() []string {
		_, insights, _, err := env.Servers.Status(repositories.ScopeAll(), server.ID)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, in := range insights {
			keys = append(keys, in.Key)
		}
		return keys
	}

	hub.links[server.AgentID] = domain.AgentLink{Connects: 6, Disconnects: 5, UnintendedLastHour: 5}
	if slices.Contains(insightKeys(), "agentLinkUnstable") {
		t.Fatal("fünf Abbrüche dürfen noch keinen Befund geben")
	}

	env.Servers.ForgetStatus(nil)
	hub.links[server.AgentID] = domain.AgentLink{Connects: 8, Disconnects: 7, UnintendedLastHour: 7, LastCause: domain.DropNetwork}
	if !slices.Contains(insightKeys(), "agentLinkUnstable") {
		t.Fatalf("sieben Abbrüche müssen den Befund geben: %v", insightKeys())
	}
	got, err := env.Servers.Get(repositories.ScopeAll(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AgentLink == nil || got.AgentLink.UnintendedLastHour != 7 || got.AgentLink.LastCause != domain.DropNetwork {
		t.Fatalf("Bilanz am Server: %+v", got.AgentLink)
	}

	ssh := seedSSHServer(t, env, "ssh01")
	got, err = env.Servers.Get(repositories.ScopeAll(), ssh.ID)
	if err != nil || got.AgentLink != nil {
		t.Fatalf("SSH-Server: Bilanz %+v, Fehler %v", got.AgentLink, err)
	}
}
