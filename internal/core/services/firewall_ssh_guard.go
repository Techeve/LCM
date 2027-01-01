package services

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
)

// Schutz beim Entfernen fremder Freigaben: Manche können die einzige sein, über
// die LCM hineinkommt. Sie bleiben, solange der SSH-Port nicht eigens
// freigegeben ist. Im Zweifel wird nicht entfernt.

var errFirewallSSHAccess = errors.New("der SSH-Port ist nicht eigens freigegeben, deshalb blieben Freigaben stehen, über die SSH laufen kann")

// carriesSSH: das ganze Protokoll TCP (Nummer 6), ein TCP-Quell-Port oder das
// Ziel ACCEPT.
func carriesSSH(o domain.FirewallOpening) bool {
	switch o.Kind {
	case domain.FirewallProtocol:
		return strings.EqualFold(o.Entry, "tcp") || o.Entry == "6"
	case domain.FirewallSourcePort:
		return strings.HasSuffix(o.Entry, "/tcp")
	case domain.FirewallTarget:
		return true
	}
	return false
}

// holdSSHCarriers trennt von den bestätigten Einträgen die ab, die bleiben
// müssen. status ist der Laufzeit-Stand vor dem Entfernen.
func holdSSHCarriers(conn sshx.Conn, server *domain.Server, openings []domain.FirewallOpening, status string) (remove, held []domain.FirewallOpening) {
	present := firewalldOpenings(status)
	atRisk := func(o domain.FirewallOpening) bool { return carriesSSH(o) && slices.Contains(present, o) }
	if !slices.ContainsFunc(openings, atRisk) || sshStaysOpen(conn, server, status) {
		return openings, nil
	}
	for _, o := range openings {
		if atRisk(o) {
			held = append(held, o)
		} else {
			remove = append(remove, o)
		}
	}
	return remove, held
}

// heldNote sagt je Eintrag, warum er bleibt und was zu tun ist.
func heldNote(server *domain.Server, held []domain.FirewallOpening) string {
	var note strings.Builder
	for _, o := range held {
		fmt.Fprintf(&note, "LCM: nicht entfernt - %s %s: Der SSH-Port %d ist nicht eigens freigegeben, der Eintrag kann der einzige Zugang sein. Erst die Firewall-Regeln anwenden, dann erneut entfernen.\n",
			o.Kind, o.Entry, serverSSHRule(server).Port)
	}
	return note.String()
}

// sshStaysOpen: Der SSH-Port ist jetzt und nach einem Neustart eigens
// freigegeben.
func sshStaysOpen(conn sshx.Conn, server *domain.Server, runtime string) bool {
	permanent, err := readFirewalld(conn, server, firewalldPermanentCmd(server))
	if err != nil {
		return false
	}
	// Ohne lesbare Adresse bleibt lcm ungültig: Dann zählt keine Rich-Rule, die
	// nach Quelle oder Familie unterscheidet.
	lcm, _ := netip.ParseAddr(readLCMSourceIP(conn, server))
	port := serverSSHRule(server).Port
	return sshReleased(runtime, port, lcm) && sshReleased(permanent, port, lcm)
}

func firewalldPermanentCmd(server *domain.Server) string {
	if server.RestrictedSudo {
		return helperCmd("firewall-status", "firewalld-permanent")
	}
	return firewalldPermanentStatusCmd
}

// sshReleased liest aus einer Status-Ausgabe, ob der Port als Port bzw.
// Portbereich, Rich-Rule oder Dienst ssh freigegeben ist.
func sshReleased(status string, port int, lcm netip.Addr) bool {
	for _, line := range strings.Split(status, "\n") {
		line = strings.TrimSpace(line)
		if services, ok := strings.CutPrefix(line, "LCM-SERVICES:"); ok {
			if port == 22 && slices.Contains(strings.Fields(services), "ssh") {
				return true
			}
			continue
		}
		if strings.HasPrefix(line, "rule ") {
			if richRuleReleases(line, port, lcm) {
				return true
			}
			continue
		}
		// Die übrigen LCM-Zeilen nennen fremde Freigaben, keine Ports.
		if !strings.HasPrefix(line, "LCM") && slices.ContainsFunc(strings.Fields(line), func(f string) bool { return tcpPortsCover(f, port) }) {
			return true
		}
	}
	return false
}

// tcpPortsCover prüft ein Token aus --list-ports ("22/tcp", "20-30/tcp").
func tcpPortsCover(token string, port int) bool {
	ports, ok := strings.CutSuffix(token, "/tcp")
	if !ok {
		return false
	}
	first, last, isRange := strings.Cut(ports, "-")
	if !isRange {
		last = first
	}
	from, errFrom := strconv.Atoi(first)
	to, errTo := strconv.Atoi(last)
	return errFrom == nil && errTo == nil && port >= from && port <= to
}

// reAcceptRule matcht nur schlichte Freigaben. Alles andere (Ziel-Adresse,
// Verneinung, Limit, drop) zählt nicht.
var reAcceptRule = regexp.MustCompile(`^rule(?: family="(ipv4|ipv6)")?(?: source address="([^"]+)")? (?:port port="([0-9-]+)" protocol="tcp"|service name="(ssh)") accept$`)

func richRuleReleases(rule string, port int, lcm netip.Addr) bool {
	m := reAcceptRule.FindStringSubmatch(rule)
	if m == nil {
		return false
	}
	family, source, ports, service := m[1], m[2], m[3], m[4]
	if service != "" && port != 22 || service == "" && !tcpPortsCover(ports+"/tcp", port) {
		return false
	}
	return familyCovers(family, lcm) && sourceCovers(source, lcm)
}

func familyCovers(family string, lcm netip.Addr) bool {
	switch family {
	case "":
		return true
	case "ipv4":
		return lcm.Unmap().Is4()
	}
	return lcm.Is6() && !lcm.Is4In6()
}

// sourceCovers: ohne Quelle offen für alle, sonst muss LCMs Adresse darin liegen.
func sourceCovers(source string, lcm netip.Addr) bool {
	if source == "" {
		return true
	}
	if addr, err := netip.ParseAddr(source); err == nil {
		return addr == lcm.Unmap()
	}
	prefix, err := netip.ParsePrefix(source)
	return err == nil && prefix.Contains(lcm.Unmap())
}
