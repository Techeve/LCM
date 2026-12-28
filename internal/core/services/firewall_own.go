package services

import (
	"fmt"
	"slices"
	"strings"

	"LCM/internal/core/domain"
)

// ownRuleNote beginnt die Bemerkung der Freigaben, die LCM für sich selbst setzt.
// Beim Auslesen fallen sie weg, sonst stünden sie als eigene Regel des Betreibers
// da und blieben auch nach dem Abschalten eines Dienstes offen.
const ownRuleNote = "LCM selbst"

var ownRoleNames = map[string]string{
	domain.LcmRoleUI: "GUI", domain.LcmRoleAgent: "Agent", domain.LcmRoleMCP: "MCP", domain.LcmRoleACME: "ACME",
}

// withOwnPorts ergänzt die Regeln des LCM-Hosts um die Ports, auf denen LCM
// gerade lauscht. Ohne sie sperrte das Anwenden die Oberfläche aus. Hat der
// Betreiber für einen Port eine eigene Regel, etwa nur aus seinem Netz, gilt die.
// Die Ergänzung wird nicht gespeichert, sie folgt den Einstellungen.
// configured sind die Regeln des Betreibers, applied die, die angewendet werden.
func withOwnPorts(server *domain.Server, configured, applied []domain.FirewallRule, own func() ([]domain.ListeningPort, error)) ([]domain.FirewallRule, error) {
	if own == nil || !server.IsLcmHost() {
		return applied, nil
	}
	listeners, err := own()
	if err != nil {
		return nil, fmt.Errorf("eigene ports ermitteln: %w", err)
	}
	out := slices.Clone(applied)
	for _, l := range listeners {
		covered := slices.ContainsFunc(configured, func(r domain.FirewallRule) bool { return r.Port == l.Port && r.Proto == l.Proto })
		if covered {
			continue
		}
		names := make([]string, 0, len(l.LcmRoles))
		for _, role := range l.LcmRoles {
			names = append(names, ownRoleNames[role])
		}
		out = append(out, domain.FirewallRule{
			Port: l.Port, Proto: l.Proto, IPVersion: "any", Comment: ownRuleNote + ": " + strings.Join(names, ", "),
		})
	}
	return out, nil
}

// expandServerRules löst die Allowlists auf und ergänzt die eigenen Ports von
// LCM. Das Ergebnis ist der Satz, der auf dem Server angewendet wird.
func expandServerRules(server *domain.Server, rules []domain.FirewallRule, expand func([]uint) ([]string, error), own func() ([]domain.ListeningPort, error)) (ssh domain.FirewallRule, applied []domain.FirewallRule, warnings []string, err error) {
	ssh, applied, warnings, err = expandSSHAndRules(serverSSHRule(server), rules, expand)
	if err != nil {
		return ssh, nil, warnings, err
	}
	applied, err = withOwnPorts(server, rules, applied, own)
	return ssh, applied, warnings, err
}
