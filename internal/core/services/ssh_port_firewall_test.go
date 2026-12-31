package services

import (
	"errors"
	"testing"

	"LCM/internal/core/domain"
)

// Lassen sich die Allowlists nicht auflösen, entsteht kein Regelsatz: Ohne die
// Quellen stünde SSH für alle offen, und die übrigen Regeln fehlten.
func TestSSHPortwechselOhneAllowlistsBautKeinenRegelsatz(t *testing.T) {
	server := &domain.Server{SSHPort: 22, FirewallActive: true, FirewallSSHSources: `{"allowlist_ids":[1]}`}
	plan := sshPortPlan{oldPort: 22, newPort: 2222, firewallActive: true}
	broken := errors.New("datenbank gesperrt")

	script, _, err := plan.firewallNarrow(server, func([]uint) ([]string, error) { return nil, broken }, nil)
	if !errors.Is(err, broken) || script != "" {
		t.Errorf("skript %q, fehler %v", script, err)
	}
}
