package services_test

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"LCM/internal/config"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage"
	"LCM/internal/storage/repositories"
)

// TestBausteinUpdateNimmtAlteRechteZurueck: Die mitgelieferten Bausteine
// werden beim Start neu geschrieben, der nächste Abgleich nimmt auf dem Server
// zurück, was dabei weggefallen ist.
func TestBausteinUpdateNimmtAlteRechteZurueck(t *testing.T) {
	cases := []struct {
		slug, mgr string
		// old ist die Variante, wie eine frühere Fassung sie angelegt hat.
		old domain.ProfileBlockVariant
		// paths sind die Verzeichnisrechte, die verschwinden müssen, rules
		// Teilstücke der sudo-Regeln, die nicht mehr geschrieben werden dürfen.
		paths, rules []string
	}{
		{
			slug: "bind-verwalten", mgr: "apt",
			old: domain.ProfileBlockVariant{
				Family: "apt", EditPaths: "/etc/bind/named.conf.local", PathRules: "readwrite /etc/bind",
			},
			paths: []string{"/etc/bind"}, rules: []string{"/etc/bind/named.conf.local"},
		},
		{
			slug: "bind-verwalten", mgr: "dnf",
			old:   domain.ProfileBlockVariant{Family: "all", PathRules: "readwrite /var/named"},
			paths: []string{"/var/named"},
		},
		{
			slug: "prometheus-verwalten", mgr: "apt",
			old: domain.ProfileBlockVariant{
				Family: "all", SudoCommands: "/usr/bin/promtool check config /etc/prometheus/prometheus.yml",
			},
			rules: []string{"promtool"},
		},
		{
			slug: "postgresql-verwalten", mgr: "apt",
			old:   domain.ProfileBlockVariant{Family: "apt", PathRules: "readwrite /etc/postgresql"},
			paths: []string{"/etc/postgresql"},
		},
		{
			slug: "redis-betreiben", mgr: "apt",
			old:   domain.ProfileBlockVariant{Family: "apt", EditPaths: "/etc/redis/redis.conf"},
			rules: []string{"/etc/redis/redis.conf"},
		},
		{
			slug: "redis-betreiben", mgr: "apk",
			old:   domain.ProfileBlockVariant{Family: "all", EditPaths: "/etc/redis.conf"},
			rules: []string{"/etc/redis.conf"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.slug+"/"+tc.mgr, func(t *testing.T) {
			env, server := oldBlockSetup(t, tc.mgr, tc.slug, tc.old)
			_, before := syncCommands(t, env, server)
			before = withDecodedFiles(before)
			assertContains(t, "vor dem Update", before, append(tc.paths, tc.rules...), true)

			// Neustart der neuen Fassung.
			if err := storage.Seed(env.DB(), &config.Config{AccessTokenTTLMinutes: 60}); err != nil {
				t.Fatal(err)
			}
			_, after := syncCommands(t, env, server)
			after = withDecodedFiles(after)
			assertContains(t, "nach dem Update", after, tc.rules, false)
			applied, err := repositories.NewPrivilegeProfileRepository(env.DB()).AppliedPathsForServer(server.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range tc.paths {
				if !strings.Contains(after, "lcm_path_acl lcm-prof-altrecht remove ") {
					t.Errorf("verzeichnisrecht auf %s nicht zurückgenommen:\n%s", path, after)
				}
				for _, row := range applied {
					if row.Path == path {
						t.Errorf("%s gilt weiter als gesetzt", path)
					}
				}
			}
		})
	}
}

// oldBlockSetup: ein Server, dessen Benutzer über ein Profil den Baustein
// in seiner früheren Fassung trägt.
func oldBlockSetup(t *testing.T, mgr, slug string, old domain.ProfileBlockVariant) (*testEnv, *domain.Server) {
	t.Helper()
	env, server, user := profileSyncSetup(t, false, services.ProfileInput{Name: "Alt", Slug: "altrecht"})
	var block domain.ProfileBlock
	if err := env.DB().Where("slug = ?", slug).First(&block).Error; err != nil {
		t.Fatal(err)
	}
	if err := env.DB().Where("block_id = ?", block.ID).Delete(&domain.ProfileBlockVariant{}).Error; err != nil {
		t.Fatal(err)
	}
	old.BlockID = block.ID
	if err := env.DB().Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	profile := profileBySlug(t, env, "altrecht")
	if _, err := env.Profiles.Update(profile.ID, services.ProfileInput{
		Name: "Alt", BlockUses: []domain.ProfileBlockUse{{BlockID: block.ID}},
	}, "admin"); err != nil {
		t.Fatalf("profil %s: %v", user.Username, err)
	}
	setServerFields(t, env, server.ID, map[string]any{"package_manager": mgr})
	env.settle() // sonst nähme der Abgleich im Hintergrund den Entzug vorweg
	current, err := env.Servers.Get(repositories.ScopeAll(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	return env, current
}

var reBase64 = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

// withDecodedFiles hängt an, was die Kommandos base64-kodiert schreiben - so
// stehen die sudoers-Regeln im Klartext da.
func withDecodedFiles(commands string) string {
	out := commands
	for _, chunk := range reBase64.FindAllString(commands, -1) {
		if raw, err := base64.StdEncoding.DecodeString(chunk); err == nil {
			out += "\n" + string(raw)
		}
	}
	return out
}

func assertContains(t *testing.T, when, commands string, parts []string, want bool) {
	t.Helper()
	for _, part := range parts {
		if strings.Contains(commands, part) != want {
			t.Errorf("%s: %q enthalten = %v, erwartet %v:\n%s", when, part, !want, want, commands)
		}
	}
}
