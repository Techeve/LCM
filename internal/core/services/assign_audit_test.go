package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// TestZuweisungNenntDenLinuxBenutzer: Wer welches Konto auf welchen Server
// gebracht oder entzogen hat, steht im Audit-Log.
func TestZuweisungNenntDenLinuxBenutzer(t *testing.T) {
	env, serverID, user := lockTestSetup(t)
	server, err := env.Servers.Get(repositories.ScopeAll(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Prov.RemoveLinuxUserFromServer(server, user.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"server.assign-user", "server.remove-user"} {
		var entry domain.AuditLog
		if err := env.DB().Where("action = ?", action).First(&entry).Error; err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if !strings.Contains(entry.Details, "r2ops") {
			t.Errorf("%s: details %q nennen den benutzer nicht", action, entry.Details)
		}
	}
}
