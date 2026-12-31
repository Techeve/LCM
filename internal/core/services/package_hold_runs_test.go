package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// runPackageRule legt eine Zeitplan-Regel an und führt sie aus.
func runPackageRule(t *testing.T, env *testEnv, id uint, ruleType, command string) {
	t.Helper()
	group, err := env.Groups.Create("Webserver", "", nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Groups.AssignServer(repositories.ScopeAll(), group.ID, id, "admin"); err != nil {
		t.Fatal(err)
	}
	schedule, err := env.Groups.DefineSchedule(repositories.ScopeAll(), group.ID, "nachts", "0 3 * * *", 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	rule, err := env.Groups.DefineRule(repositories.ScopeAll(), group.ID, "updates", ruleType, command, &schedule.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	env.Executor.RunRule(rule, "admin")
}

// TestHoldPinsAreSetBeforeEveryUpdate: Jeder Weg, der Pakete anhebt, setzt die
// Versions-Pins vorher auf dem Server.
func TestHoldPinsAreSetBeforeEveryUpdate(t *testing.T) {
	const (
		upgradeAll = "--with-new-pkgs upgrade"
		security   = "install --only-upgrade -y $pkgs"
	)
	scope := repositories.ScopeAll()
	cases := []struct {
		name, jobType, upgrade string
		run                    func(t *testing.T, env *testEnv, id uint)
	}{
		{"alle pakete", domain.RuleTypeUpdate, upgradeAll, func(t *testing.T, env *testEnv, id uint) {
			if _, err := env.Servers.UpgradeAllPackages(scope, id, "admin"); err != nil {
				t.Fatal(err)
			}
		}},
		{"security", domain.RuleTypeSecurity, security, func(t *testing.T, env *testEnv, id uint) {
			if _, err := env.Servers.UpgradeSecurityPackages(scope, id, "admin"); err != nil {
				t.Fatal(err)
			}
		}},
		{"sammel-update", domain.RuleTypeSecurity, security, func(t *testing.T, env *testEnv, _ uint) {
			if _, err := env.Servers.StartBulkUpdate(scope, "admin"); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return !env.Servers.BulkUpdateStatus().Running })
		}},
		{"einzelnes paket", domain.RuleTypePackages, security, func(t *testing.T, env *testEnv, id uint) {
			if _, err := env.Servers.UpdatePackages(scope, id, []string{"openssl"}, "", "admin"); err != nil {
				t.Fatal(err)
			}
		}},
		{"regel update", domain.RuleTypeUpdate, upgradeAll, func(t *testing.T, env *testEnv, id uint) {
			runPackageRule(t, env, id, domain.RuleTypeUpdate, "")
		}},
		{"regel security", domain.RuleTypeSecurity, security, func(t *testing.T, env *testEnv, id uint) {
			runPackageRule(t, env, id, domain.RuleTypeSecurity, "")
		}},
		{"regel pakete", domain.RuleTypePackages, security, func(t *testing.T, env *testEnv, id uint) {
			runPackageRule(t, env, id, domain.RuleTypePackages, "openssl")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			id := joinTestServer(t, env, "web01")
			if err := env.DB().Create(&domain.PackagePin{Name: "nginx", Hold: true}).Error; err != nil {
				t.Fatal(err)
			}
			env.Dialer.Commands = nil

			tc.run(t, env, id)
			waitServerJob(t, env, id, tc.jobType)

			all := strings.Join(env.Dialer.Commands, "\n")
			hold, upgrade := strings.Index(all, "pin_hold() { apt-mark hold"), strings.Index(all, tc.upgrade)
			if upgrade < 0 || hold < 0 || hold > upgrade {
				t.Errorf("hold muss vor %q stehen (hold=%d, update=%d):\n%s", tc.upgrade, hold, upgrade, all)
			}
		})
	}
}

// TestUpgradePreviewLeavesOutFrozenPackages: Die Vorschau verspricht für ein
// eingefrorenes Paket kein Update.
func TestUpgradePreviewLeavesOutFrozenPackages(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	if err := env.DB().Create(&domain.PackagePin{Name: "openssl", Hold: true}).Error; err != nil {
		t.Fatal(err)
	}

	preview, err := env.Servers.PreviewAction(repositories.ScopeAll(), id, services.PreviewUpgradeAll, services.PreviewArgs{})
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range preview.Packages {
		if pkg.Name == "openssl" {
			t.Errorf("eingefrorenes paket in der vorschau: %+v", preview.Packages)
		}
	}
	noted := false
	for _, note := range preview.Notes {
		noted = noted || note.Code == "preview.frozen_skipped"
	}
	if !noted {
		t.Errorf("hinweis fehlt: %+v", preview.Notes)
	}
}
