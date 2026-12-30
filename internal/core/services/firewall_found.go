package services

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"LCM/internal/core/domain"
)

// Auslesen eines nftables-Regelwerks (`nft list ruleset`): Welche Ports sind
// eingehend freigegeben? LCM legt eine eigene Tabelle mit Vorgabe „sperren“
// daneben; ohne dieses Wissen sperrte sie Dienste aus, die der Betreiber in
// seinen Tabellen freigegeben hat. Bedingungen wie die Schnittstelle übergeht
// das Auslesen: Die fremde Tabelle gilt weiter, weiter offen wird dadurch nichts.

var (
	reNftDport   = regexp.MustCompile(`\b(tcp|udp) dport (\{[^}]*\}|[^ ]+)`)
	reNftSaddr   = regexp.MustCompile(`\bip6? saddr (\{[^}]*\}|[^ ]+)`)
	reNftComment = regexp.MustCompile(` comment "([^"]*)"$`)
	reNftDropAll = regexp.MustCompile(`^(?:counter (?:packets \d+ bytes \d+ )?)?(?:drop|reject)\b`)
	reNftJump    = regexp.MustCompile(`\b(?:jump|goto) ([^ ]+)`)
)

// nftMaxRange begrenzt, wie viele Ports ein Bereich einzeln ergibt.
const nftMaxRange = 32

// nftChains liefert die Zeilen jeder Kette und die Ketten am input-Hook,
// jeweils unter "Tabelle/Kette".
func nftChains(out string) (chains map[string][]string, inputs []string) {
	chains = map[string][]string{}
	table, chain := "", ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "table "):
			table = strings.TrimSuffix(strings.TrimPrefix(line, "table "), " {")
		case strings.HasPrefix(line, "chain "):
			chain = table + "/" + strings.TrimSuffix(strings.TrimPrefix(line, "chain "), " {")
		case line == "}":
			chain = ""
		case chain == "" || line == "":
		case strings.HasPrefix(line, "type "):
			if strings.Contains(line, " hook input ") {
				inputs = append(inputs, chain)
			}
		default:
			chains[chain] = append(chains[chain], line)
		}
	}
	return chains, inputs
}

// nftOwnDrop meldet, ob eine Tabelle des Betreibers eingehend sperrt, was sie
// nicht freigibt: per Vorgabe der Kette oder mit einer letzten Regel ohne
// Bedingung. Nur für IPv6 genügt nicht, und LCMs eigene Tabelle zählt hier
// nicht (nftablesActiveFromOutput).
func nftOwnDrop(out string) bool {
	table, last := "", ""
	input := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "table "):
			table = strings.TrimSuffix(strings.TrimPrefix(line, "table "), " {")
		case strings.HasPrefix(line, "type filter "):
			input = strings.Contains(line, " hook input ") && table != "inet lcm" && !strings.HasPrefix(table, "ip6 ")
			if input && strings.Contains(line, "policy drop;") {
				return true
			}
		case line == "}":
			if input && reNftDropAll.MatchString(last) {
				return true
			}
			input, last = false, ""
		default:
			last = line
		}
	}
	return false
}

// nftInputLines sammelt die Regeln, die eingehende Pakete durchlaufen: die
// Ketten am input-Hook und alles, wohin sie springen. Je Zeile die Tabelle.
func nftInputLines(out string) (lines [][2]string) {
	chains, todo := nftChains(out)
	seen := map[string]bool{}
	for len(todo) > 0 {
		chain := todo[0]
		todo = todo[1:]
		if seen[chain] {
			continue
		}
		seen[chain] = true
		table, _, _ := strings.Cut(chain, "/")
		for _, line := range chains[chain] {
			lines = append(lines, [2]string{table, line})
			if m := reNftJump.FindStringSubmatch(line); m != nil {
				todo = append(todo, table+"/"+m[1])
			}
		}
	}
	return lines
}

// nftList zerlegt `80` oder `{ 80, 443 }`.
func nftList(s string) []string {
	s = strings.Trim(s, "{}")
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// nftPorts macht aus Werten und Bereichen ("9000-9002") einzelne Ports.
func nftPorts(values []string) []int {
	var out []int
	for _, v := range values {
		from, to, isRange := strings.Cut(v, "-")
		first, err := strconv.Atoi(from)
		last := first
		if isRange && err == nil {
			last, err = strconv.Atoi(to)
		}
		if err != nil || first < 1 || last > 65535 || last-first >= nftMaxRange {
			continue
		}
		for p := first; p <= last; p++ {
			out = append(out, p)
		}
	}
	return out
}

// nftLineRules liest die Freigaben einer accept-Zeile.
func nftLineRules(table, line string) []domain.FirewallRule {
	comment := ""
	if m := reNftComment.FindStringSubmatch(line); m != nil {
		comment, line = m[1], strings.TrimSuffix(line, m[0])
	}
	port := reNftDport.FindStringSubmatch(line)
	if port == nil || !strings.HasSuffix(line, " accept") || port[2] == "!=" {
		return nil
	}
	version := "any"
	switch {
	case strings.Contains(line, "nfproto ipv4"), strings.HasPrefix(table, "ip "):
		version = "v4"
	case strings.Contains(line, "nfproto ipv6"), strings.HasPrefix(table, "ip6 "):
		version = "v6"
	}
	var sources []string
	if m := reNftSaddr.FindStringSubmatch(line); m != nil {
		// Verneinungen und benannte Sets ergeben keine Quellen.
		sources, _ = normalizeSourceIPs(nftList(m[1]))
	}
	var out []domain.FirewallRule
	for _, p := range nftPorts(nftList(port[2])) {
		out = append(out, domain.FirewallRule{Port: p, Proto: port[1], IPVersion: version, SourceIPs: sources, Comment: comment})
	}
	return out
}

// mergeFound fasst zwei Freigaben desselben Ports zusammen: Ist eine ohne
// Quell-Einschränkung, ist es der Port auch.
func mergeFound(a, b domain.FirewallRule) domain.FirewallRule {
	if len(a.SourceIPs) == 0 || len(b.SourceIPs) == 0 {
		a.SourceIPs = nil
	} else {
		a.SourceIPs = slices.Compact(slices.Sorted(slices.Values(append(a.SourceIPs, b.SourceIPs...))))
	}
	if a.IPVersion != b.IPVersion {
		a.IPVersion = "any"
	}
	if a.Comment == "" {
		a.Comment = b.Comment
	}
	return a
}

// parseNftRuleset liefert die eingehend freigegebenen Ports ohne SSH, das immer
// frei ist, je Port und Protokoll eine Regel.
func parseNftRuleset(out string, sshPort int) []domain.FirewallRule {
	found := map[string]domain.FirewallRule{}
	for _, l := range nftInputLines(out) {
		for _, r := range nftLineRules(l[0], l[1]) {
			if r.Port == sshPort && r.Proto == "tcp" {
				continue
			}
			key := r.Proto + "/" + strconv.Itoa(r.Port)
			if old, ok := found[key]; ok {
				r = mergeFound(old, r)
			}
			found[key] = r
		}
	}
	rules := make([]domain.FirewallRule, 0, len(found))
	for _, r := range found {
		rules = append(rules, r)
	}
	slices.SortFunc(rules, func(a, b domain.FirewallRule) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Proto, b.Proto)
	})
	return rules[:min(len(rules), firewallMaxRules)]
}

// operatorRules sind die ausgelesenen Regeln ohne die, die LCM für sich setzt.
func operatorRules(found []domain.FirewallRule) []domain.FirewallRule {
	return slices.DeleteFunc(slices.Clone(found), func(r domain.FirewallRule) bool { return strings.HasPrefix(r.Comment, ownRuleNote) })
}

// ufwFound macht aus den bei ufw ausgelesenen Ports Regeln wie bei nftables und
// kennzeichnet die, die LCM für sich gesetzt hat.
func ufwFound(status string, ports []int) []domain.FirewallRule {
	own := map[int]bool{}
	for _, line := range strings.Split(status, "\n") {
		rule, note, found := strings.Cut(line, "#")
		if !found || !strings.Contains(note, ownRuleNote) {
			continue
		}
		if m := reUfwAllow.FindStringSubmatch(strings.TrimSpace(rule)); m != nil {
			port, _ := strconv.Atoi(m[1])
			own[port] = true
		}
	}
	rules := make([]domain.FirewallRule, 0, len(ports))
	for _, port := range ports {
		r := domain.FirewallRule{Port: port, Proto: "tcp"}
		if own[port] {
			r.Comment = ownRuleNote
		}
		rules = append(rules, r)
	}
	return rules
}
