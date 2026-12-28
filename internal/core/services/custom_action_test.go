package services_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

func TestCustomActionCRUDAndValidation(t *testing.T) {
	env := newTestEnv(t)
	// Frisch angelegt bringt LCM schon die Aktionen der mitgelieferten
	// Anwendungen mit (AdGuard Home: sichern, aktualisieren).
	mitgeliefert, _ := env.CustomActions.List()

	// Name Pflicht.
	if _, err := env.CustomActions.Create("", "", "echo hi", "admin"); !errors.Is(err, services.ErrCustomActionNameRequired) {
		t.Errorf("leerer name nicht abgelehnt: %v", err)
	}
	// Mindestens ein Kommando.
	if _, err := env.CustomActions.Create("Leer", "", "\n  \n# nur kommentar\n", "admin"); !errors.Is(err, services.ErrCustomActionEmpty) {
		t.Errorf("kommandolose aktion nicht abgelehnt: %v", err)
	}
	// Gültig anlegen.
	act, err := env.CustomActions.Create("Neustart-Check", "prüft dienste", "systemctl is-active nginx\nuptime", "admin")
	if err != nil {
		t.Fatalf("gültige aktion abgelehnt: %v", err)
	}
	if act.ID == 0 {
		t.Fatal("aktion nicht angelegt")
	}

	// Liste + Update.
	list, _ := env.CustomActions.List()
	if len(list) != len(mitgeliefert)+1 {
		t.Fatalf("erwartet %d aktionen, bekam %d", len(mitgeliefert)+1, len(list))
	}
	if _, err := env.CustomActions.Update(act.ID, "Neustart-Check", "neu", "uptime", "admin"); err != nil {
		t.Fatalf("update: %v", err)
	}
}

// TestCustomActionDeleteBlockedWhileUsed prüft, dass eine von einer Rule
// referenzierte Custom-Aktion nicht gelöscht werden kann.
func TestCustomActionDeleteBlockedWhileUsed(t *testing.T) {
	env := newTestEnv(t)
	act, err := env.CustomActions.Create("Aufräumen", "", "rm -f /tmp/x\ntrue", "admin")
	if err != nil {
		t.Fatal(err)
	}
	group, _ := env.Groups.Create("Ops", "", nil, "admin")
	sched, _ := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "Nacht", "0 3 * * *", 0, "admin")
	// Custom-Rule verweist per Command auf die Action-ID.
	if _, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "cleanup", domain.RuleTypeCustom,
		strconv.FormatUint(uint64(act.ID), 10), &sched.ID, false, "admin"); err != nil {
		t.Fatalf("custom-rule definieren: %v", err)
	}

	// Löschen ist blockiert, solange die Rule existiert.
	if err := env.CustomActions.Delete(act.ID, "admin"); !errors.Is(err, services.ErrCustomActionInUse) {
		t.Errorf("löschen einer benutzten aktion sollte blockiert sein: %v", err)
	}

	// Nicht existierende Action-ID in einer Custom-Rule wird abgelehnt.
	if _, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "bad", domain.RuleTypeCustom,
		"99999", &sched.ID, false, "admin"); !errors.Is(err, services.ErrCustomActionNotSelected) {
		t.Errorf("unbekannte custom-aktion nicht abgelehnt: %v", err)
	}
}

// TestCustomRuleIDWirdKanonischGespeichert: Die Rule trägt die Aktions-ID als
// Zahl - auch wenn sie mit führender Null oder Leerzeichen eingegeben wurde.
// Der Löschschutz greift in jeder dieser Formen.
func TestCustomRuleIDWirdKanonischGespeichert(t *testing.T) {
	env := newTestEnv(t)
	act, err := env.CustomActions.Create("Aufräumen", "", "true", "admin")
	if err != nil {
		t.Fatal(err)
	}
	group, err := env.Groups.Create("webserver", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sched, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "Nacht", "0 3 * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	want := strconv.FormatUint(uint64(act.ID), 10)

	for _, input := range []string{"0" + want, " " + want + " "} {
		rule, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "cleanup "+input, domain.RuleTypeCustom,
			input, &sched.ID, false, "admin")
		if err != nil {
			t.Fatalf("%q: %v", input, err)
		}
		if rule.Command != want {
			t.Errorf("%q beim Anlegen gespeichert als %q, erwartet %q", input, rule.Command, want)
		}
		updated, err := env.Groups.UpdateRule(repositories.ScopeAll(), rule.ID, "", input, "admin")
		if err != nil {
			t.Fatalf("%q ändern: %v", input, err)
		}
		if updated.Command != want {
			t.Errorf("%q beim Ändern gespeichert als %q, erwartet %q", input, updated.Command, want)
		}
		if _, err := env.Groups.UpdateRule(repositories.ScopeAll(), rule.ID, "", "99999", "admin"); !errors.Is(err, services.ErrCustomActionNotSelected) {
			t.Errorf("unbekannte aktion beim Ändern angenommen: %v", err)
		}
	}
	if err := env.CustomActions.Delete(act.ID, "admin"); !errors.Is(err, services.ErrCustomActionInUse) {
		t.Errorf("löschen einer benutzten aktion sollte blockiert sein: %v", err)
	}
}

// TestCustomRuleRunsCommandsSequentially prüft die Ausführung: alle
// Kommandos der Aktion laufen in Reihenfolge auf dem Server.
func TestCustomRuleRunsCommandsSequentially(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	act, err := env.CustomActions.Create("Wartung", "", "echo eins\necho zwei\necho drei", "admin")
	if err != nil {
		t.Fatal(err)
	}
	group, _ := env.Groups.Create("Ops", "", nil, "admin")
	if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, id, "admin"); err != nil {
		t.Fatal(err)
	}
	sched, _ := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "Nacht", "0 3 * * *", 0, "admin")
	rule, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "wartung", domain.RuleTypeCustom,
		strconv.FormatUint(uint64(act.ID), 10), &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}

	env.Dialer.Commands = nil
	env.Executor.RunRule(rule, "admin")

	all := strings.Join(env.Dialer.Commands, "\n")
	for _, want := range []string{"echo eins", "echo zwei", "echo drei"} {
		if !strings.Contains(all, want) {
			t.Errorf("kommando %q nicht ausgeführt:\n%s", want, all)
		}
	}
	// Die Kommandos laufen als root (sudo), damit z.B. apt/systemctl geht.
	if !strings.Contains(all, "sudo sh -c") {
		t.Errorf("custom-kommandos sollten als root (sudo) laufen:\n%s", all)
	}
}

func TestCustomActionNameMustBeUnique(t *testing.T) {
	env := newTestEnv(t)
	first, err := env.CustomActions.Create("Wartung", "", "echo hi", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.CustomActions.Create("wartung", "", "echo hi", "admin"); !errors.Is(err, services.ErrCustomActionNameTaken) {
		t.Errorf("doppelter name beim anlegen: %v", err)
	}
	other, err := env.CustomActions.Create("Backup", "", "echo hi", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.CustomActions.Update(other.ID, "Wartung", "", "echo hi", "admin"); !errors.Is(err, services.ErrCustomActionNameTaken) {
		t.Errorf("umbenennen auf vorhandenen namen: %v", err)
	}
	if _, err := env.CustomActions.Update(first.ID, "Wartung", "neu", "echo hi", "admin"); err != nil {
		t.Errorf("eigener name bleibt erlaubt: %v", err)
	}
}
