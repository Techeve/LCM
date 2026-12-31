package services_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// addInventory ergänzt den erfassten Paketbestand eines Servers.
func addInventory(t *testing.T, env *testEnv, id uint, names ...string) {
	t.Helper()
	for _, name := range names {
		pkg := domain.Package{ServerRef: repositories.ServerRef(id), Name: name, Version: "1.0"}
		if err := env.DB().Create(&pkg).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// addPin legt einen Pin für den Server an.
func addPin(t *testing.T, env *testEnv, id uint, pin services.PackagePinInput) {
	t.Helper()
	if _, err := env.Servers.CreatePackagePin(repositories.ScopeAll(), id, pin, "admin"); err != nil {
		t.Fatal(err)
	}
}

// TestPackageActionsOnlyTakeInventoryNames: Was nicht genau so im Bestand steht,
// würde die Paketverwaltung umdeuten (Suffix, Muster, name.arch, name-version).
func TestPackageActionsOnlyTakeInventoryNames(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	addInventory(t, env, id, "openssh-server", "sudo")
	scope := repositories.ScopeAll()

	cases := []struct {
		name string
		want error
	}{
		{"openssh-server-", services.ErrInvalidPackage},
		{"sudo-", services.ErrInvalidPackage},
		{"nginx-", services.ErrInvalidPackage},
		{"telnetd+", services.ErrPackageNotInstalled},
		{"openssh.server", services.ErrPackageNotInstalled},
		{"openssh-server.x86_64", services.ErrPackageNotInstalled},
		{"nginx-1.22.1", services.ErrPackageNotInstalled},
		{"NGINX", services.ErrPackageNotInstalled},
		{"nginx:i386", services.ErrInvalidPackage},
	}
	env.Dialer.Commands = nil
	for _, c := range cases {
		calls := map[string]func() error{
			"entfernen": func() error {
				_, err := env.Servers.RemovePackages(scope, id, []string{c.name}, "admin")
				return err
			},
			"aktualisieren": func() error {
				_, err := env.Servers.UpdatePackages(scope, id, []string{c.name}, "", "admin")
				return err
			},
			"version": func() error {
				_, err := env.Servers.UpdatePackages(scope, id, []string{c.name}, "1.0", "admin")
				return err
			},
		}
		for action, call := range calls {
			if err := call(); !errors.Is(err, c.want) {
				t.Errorf("%s %q: %v, erwartet %v", action, c.name, err, c.want)
			}
		}
	}
	if len(env.Dialer.Commands) != 0 {
		t.Errorf("abgelehnte Namen dürfen nichts ausführen: %v", env.Dialer.Commands)
	}
}

// TestPackageActionsKeepRealPlusNames: g++ und memtest86+ sind echte Pakete.
func TestPackageActionsKeepRealPlusNames(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	addInventory(t, env, id, "g++", "memtest86+")

	env.Dialer.Commands = nil
	if _, err := env.Servers.RemovePackages(repositories.ScopeAll(), id, []string{"g++", "memtest86+"}, "admin"); err != nil {
		t.Fatal(err)
	}
	waitServerJob(t, env, id, domain.RuleTypeAutoremove)
	if !strings.Contains(strings.Join(env.Dialer.Commands, "\n"), "remove g++ memtest86+") {
		t.Errorf("nicht entfernt: %v", env.Dialer.Commands)
	}
}

// TestPackageActionsNeedInventory: Ohne erfassten Bestand sagt die Meldung, was
// zu tun ist.
func TestPackageActionsNeedInventory(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	if err := env.DB().Where("1 = 1").Delete(&domain.Package{}).Error; err != nil {
		t.Fatal(err)
	}
	_, err := env.Servers.RemovePackages(repositories.ScopeAll(), id, []string{"nginx"}, "admin")
	if !errors.Is(err, services.ErrNoPackageInventory) {
		t.Errorf("entfernen: %v", err)
	}
	_, err = env.Servers.UpdatePackages(repositories.ScopeAll(), id, []string{"nginx"}, "", "admin")
	if !errors.Is(err, services.ErrNoPackageInventory) {
		t.Errorf("aktualisieren: %v", err)
	}
}

// TestPinEffectsPerAction: Hold sperrt das Aktualisieren, „nicht entfernen" das
// Entfernen - und die Schutzliste gilt nur fürs Entfernen.
func TestPinEffectsPerAction(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	addInventory(t, env, id, "sudo")
	addPin(t, env, id, services.PackagePinInput{Name: "nginx", Hold: true})
	addPin(t, env, id, services.PackagePinInput{Name: "openssl", NoRemove: true})
	scope := repositories.ScopeAll()

	for _, version := range []string{"", "1.24.0-1"} {
		_, err := env.Servers.UpdatePackages(scope, id, []string{"nginx"}, version, "admin")
		if !errors.Is(err, services.ErrHeldPackage) {
			t.Errorf("Hold (Version %q): %v", version, err)
		}
	}
	if _, err := env.Servers.RemovePackages(scope, id, []string{"openssl"}, "admin"); !errors.Is(err, services.ErrPinnedPackage) {
		t.Errorf("nicht entfernen: %v", err)
	}
	if _, err := env.Servers.UpdatePackages(scope, id, []string{"openssl", "sudo"}, "", "admin"); err != nil {
		t.Errorf("Aktualisieren trotz Entfernsperre und Schutzliste: %v", err)
	}
	waitServerJob(t, env, id, domain.RuleTypePackages)
}

// TestPackagesRuleSkipsUnknownAndHeld: Eine Regel aktualisiert je Server nur
// erfasste, nicht eingefrorene Pakete.
func TestPackagesRuleSkipsUnknownAndHeld(t *testing.T) {
	env := newTestEnv(t)
	id, group, sched, _ := skriptZeitplan(t, env)
	addPin(t, env, id, services.PackagePinInput{Name: "nginx", Hold: true})
	scope := repositories.ScopeAll()

	_, err := env.Groups.DefineRule(scope, group.ID, "weg", domain.RuleTypePackages, "nginx-", &sched.ID, false, "admin")
	if !errors.Is(err, services.ErrInvalidPackage) {
		t.Errorf("Schluss-Minus in der Regel: %v", err)
	}
	rule, err := env.Groups.DefineRule(scope, group.ID, "pakete", domain.RuleTypePackages, "openssl, nginx, telnetd+", &sched.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	env.Dialer.Commands = nil
	env.Executor.RunRule(rule, "admin")

	lines := strings.Split(strings.Join(env.Dialer.Commands, "\n"), "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "pkgs=") })
	if i < 0 {
		t.Fatalf("keine Aktualisierung: %v", env.Dialer.Commands)
	}
	if !strings.Contains(lines[i], "openssl") || strings.Contains(lines[i], "nginx") {
		t.Errorf("nur openssl erwartet: %s", lines[i])
	}
}
