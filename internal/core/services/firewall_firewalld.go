package services

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"LCM/internal/core/domain"
)

// firewalld-Backend (RHEL/Rocky/Alma, Fedora, CentOS Stream, openSUSE/SLES).
// Eigenheiten: LCM verwaltet die Default-Zone DEKLARATIV - Ports, Rich-Rules
// und Zonen-Dienste werden neu gesetzt (gleiche Semantik wie der ufw-Reset).
// Die vorbelegten Zonen-Dienste der Distribution werden dabei entfernt -
// sie ließen sonst mehr offen als konfiguriert (etwa Cockpit auf RHEL).
// Port-Weiterleitungen, Quell-Ports und Protokolle bleiben stehen: Sie können
// einen laufenden Dienst tragen, LCM meldet sie und entfernt sie nur auf
// Bestätigung (firewall_openings.go). Ebenso ein Zonen-Ziel ACCEPT. Einfache Freigaben laufen über
// --add-port, Familie oder Bind-Adresse über Rich-Rules.

// firewalldRichRules rendert eine Regel als eine oder mehrere Rich-Rules -
// exakt in der kanonischen Attributreihenfolge, in der firewalld sie bei
// --list-rich-rules zurückgibt (Grundlage des In-Sync-Set-Vergleichs;
// source ist als IP/CIDR validiert, die Einbettung daher injektionssicher).
// Reihenfolge der Attribute: family, source, port, protocol, accept. Mit
// Quell-Allowlist entsteht je Quelle (nach Familie) eine eigene Rich-Rule.
func firewalldRichRules(r domain.FirewallRule) []string {
	build := func(family, source string) string {
		src := ""
		if source != "" {
			src = fmt.Sprintf(` source address="%s"`, source)
		}
		return fmt.Sprintf(`rule family="%s"%s port port="%d" protocol="%s" accept`, family, src, r.Port, r.Proto)
	}
	if len(r.Sources) == 0 {
		family := "ipv4"
		if r.IPVersion == "v6" {
			family = "ipv6"
		}
		return []string{build(family, "")}
	}
	v4, v6 := sourcesByFamily(r.Sources)
	var out []string
	for _, s := range v4 {
		out = append(out, build("ipv4", s))
	}
	for _, s := range v6 {
		out = append(out, build("ipv6", s))
	}
	return out
}

// firewalldRuleIsSimple: Regeln ohne Familien-Einschränkung UND ohne
// Quell-Allowlist brauchen keine Rich-Rule - --add-port gilt für beide
// Familien und alle Quellen.
func firewalldRuleIsSimple(r domain.FirewallRule) bool {
	return (r.IPVersion == "" || r.IPVersion == "any") && len(r.Sources) == 0
}

// firewalldEnableScript setzt die Default-Zone deklarativ neu: Dienst
// aktivieren, vorhandene Freigaben der Zone entfernen, SSH und die
// Regeln freigeben, ein einziges --reload macht alles zugleich wirksam
// (die bestehende SSH-Sitzung überlebt als etablierte Verbindung).
//
// Die Freigaben stehen als firewall-cmd-Argumente in $@ (firewalldApplyArgs):
// im Voll-Modus setzt `set --` sie vor den Rumpf, im eingeschränkten Modus
// übergibt LCM sie dem Helper (firewall-apply), der jedes einzelne gegen die
// zwei erzeugten Formen prüft und denselben Rumpf ausführt.
func firewalldEnableScript(ssh domain.FirewallRule, rules []domain.FirewallRule) string {
	args := firewalldApplyArgs(ssh, rules)
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	return "set -- " + strings.Join(quoted, " ") + "\n" + firewalldApplyBody()
}

// firewalldApplyArgs rendert SSH-Freigabe und Regeln als firewall-cmd-Argumente
// (--add-port=… bzw. --add-rich-rule=…) über denselben Renderer.
func firewalldApplyArgs(ssh domain.FirewallRule, rules []domain.FirewallRule) []string {
	var args []string
	for _, r := range append([]domain.FirewallRule{ssh}, rules...) {
		if firewalldRuleIsSimple(r) {
			args = append(args, fmt.Sprintf("--add-port=%d/%s", r.Port, r.Proto))
			continue
		}
		for _, rr := range firewalldRichRules(r) {
			args = append(args, "--add-rich-rule="+rr)
		}
	}
	return args
}

// firewalldRemovedPrefix beginnt die Ausgabezeilen der Zonen-Dienste, die LCM
// beim Anwenden entfernt hat.
const firewalldRemovedPrefix = "LCM: entfernt - "

// firewalldDropServices entfernt die Zonen-Dienste und nennt jeden.
const firewalldDropServices = `for s in $(firewall-cmd --permanent --zone="$Z" --list-services); do
    if firewall-cmd --permanent --zone="$Z" "--remove-service=$s" >/dev/null; then echo "` + firewalldRemovedPrefix + `service $s"; else echo "LCM: nicht entfernt - service $s"; fi
done`

// firewalldReportOpenings nennt, was LCM in der Zone nicht selbst setzt. Es
// bleibt offen, bis jemand das Entfernen bestätigt.
const firewalldReportOpenings = `for f in $(firewall-cmd --zone="$Z" --list-forward-ports); do echo "LCM: offen - forward-port $f"; done
for s in $(firewall-cmd --zone="$Z" --list-source-ports); do echo "LCM: offen - source-port $s"; done
for s in $(firewall-cmd --zone="$Z" --list-protocols); do echo "LCM: offen - protocol $s"; done
[ "` + firewalldZoneTarget + `" != ACCEPT ] || echo "LCM: offen - target ACCEPT (alle Ports sind offen, die Regeln begrenzen nichts)"`

// firewalldRemovedNote fasst die entfernten Freigaben eines Laufs zusammen.
func firewalldRemovedNote(output string) string {
	var removed []string
	for _, line := range strings.Split(output, "\n") {
		if entry, ok := strings.CutPrefix(strings.TrimSpace(line), firewalldRemovedPrefix); ok {
			removed = append(removed, entry)
		}
	}
	if len(removed) == 0 {
		return ""
	}
	return " - entfernt: " + strings.Join(removed, ", ")
}

// firewalldApplyBody erwartet die Freigaben als Argumente ($@).
func firewalldApplyBody() string {
	return strings.Join([]string{
		"set -e",
		"command -v firewall-cmd >/dev/null 2>&1 || { echo '" + firewallToolMissingMarker(domain.FirewallToolFirewalld) + "'; exit 1; }",
		"systemctl enable --now firewalld >/dev/null 2>&1 || true",
		"firewall-cmd --state >/dev/null 2>&1 || { echo 'LCM-FEHLER: firewalld laeuft nicht'; exit 1; }",
		`Z=$(firewall-cmd --get-default-zone)`,
		`for p in $(firewall-cmd --permanent --zone="$Z" --list-ports); do firewall-cmd --permanent --zone="$Z" --remove-port="$p" >/dev/null || true; done`,
		`firewall-cmd --permanent --zone="$Z" --list-rich-rules | while IFS= read -r r; do [ -n "$r" ] && firewall-cmd --permanent --zone="$Z" --remove-rich-rule="$r" >/dev/null || true; done`,
		// Auch die Zonen-Dienste entfernen - sie ließen mehr offen als
		// konfiguriert. Die Default-Zone bringt je nach Distribution vorbelegte
		// Dienste mit (RHEL: ssh, dhcpv6-client, cockpit); ohne diesen Schritt
		// blieb Cockpit (9090/tcp) erreichbar, obwohl nur SSH konfiguriert war.
		// SSH bleibt offen: der explizite Port wird unten VOR dem einen
		// --reload wieder freigegeben.
		firewalldDropServices,
		`for a in "$@"; do firewall-cmd --permanent --zone="$Z" "$a" >/dev/null; done`,
		"firewall-cmd --reload >/dev/null",
		`echo "LCM-ZONE: $Z"`,
		"firewall-cmd --state",
		`firewall-cmd --zone="$Z" --list-ports`,
		`firewall-cmd --zone="$Z" --list-rich-rules`,
		`echo "LCM-SERVICES: $(firewall-cmd --zone="$Z" --list-services)"`,
		firewalldReportOpenings,
	}, "\n")
}

// firewalldDisableScript stoppt und deaktiviert den firewalld-Dienst.
func firewalldDisableScript() string {
	return strings.Join([]string{
		"command -v firewall-cmd >/dev/null 2>&1 || { echo '" + firewallToolMissingMarker(domain.FirewallToolFirewalld) + "'; exit 1; }",
		"systemctl disable --now firewalld >/dev/null 2>&1 || true",
		"echo 'LCM: firewalld deaktiviert'",
		"firewall-cmd --state 2>/dev/null || true",
	}, "\n")
}

// firewalldZoneTarget ist das Ziel der Zone $Z. --get-target kennt nur den
// dauerhaften Stand, deshalb aus --list-all.
const firewalldZoneTarget = `$(firewall-cmd --zone="$Z" --list-all 2>/dev/null | sed -n 's/^ *target: *//p')`

// firewalldZoneStatus liest Laufstatus, Freigaben und Ziel der Default-Zone.
const firewalldZoneStatus = `firewall-cmd --state 2>/dev/null; Z=$(firewall-cmd --get-default-zone 2>/dev/null); firewall-cmd --zone="$Z" --list-ports 2>/dev/null; firewall-cmd --zone="$Z" --list-rich-rules 2>/dev/null; echo "LCM-SERVICES: $(firewall-cmd --zone="$Z" --list-services 2>/dev/null)"; echo "LCM-SOURCE-PORTS: $(firewall-cmd --zone="$Z" --list-source-ports 2>/dev/null)"; echo "LCM-PROTOCOLS: $(firewall-cmd --zone="$Z" --list-protocols 2>/dev/null)"; for f in $(firewall-cmd --zone="$Z" --list-forward-ports 2>/dev/null); do echo "LCM-FORWARD-PORT: $f"; done; echo "LCM-TARGET: ` + firewalldZoneTarget + `"`

// firewalldStatusCmd liest den Ist-Zustand, dazu das dauerhafte Ziel: Es gilt
// nach dem nächsten Neuladen.
const firewalldStatusCmd = firewalldZoneStatus + `; echo "LCM-TARGET-PERMANENT: $(firewall-cmd --permanent --zone="$Z" --get-target 2>/dev/null)"; true`

// firewalldPermanentStatusCmd liest dieselben Freigaben aus dem dauerhaften
// Stand, der nach einem Neustart gilt.
var firewalldPermanentStatusCmd = strings.ReplaceAll(firewalldZoneStatus, "--zone=", "--permanent --zone=") + "; true"

// firewalldActiveFromOutput: firewalld meldet "running" bzw. "not running" -
// der Substring-Test muss die Verneinung ausschließen (zeilenweise Prüfung).
func firewalldActiveFromOutput(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "running" {
			return true
		}
	}
	return false
}

// reFirewalldPort matcht Port/Proto-Token aus --list-ports ("22/tcp 443/udp").
var reFirewalldPort = regexp.MustCompile(`\b(\d+)/(tcp|udp)\b`)

// firewalldInSync vergleicht den Ist-Zustand mit dem Soll: aktiv, die
// Zonen-Ports EXAKT SSH + einfache Regeln, die Rich-Rules EXAKT die
// gerenderten Familien-/Bind-Regeln. Ein Rendering-Unterschied führt
// schlimmstenfalls zu einem harmlosen Neu-Anwenden.
func firewalldInSync(statusOutput string, ssh domain.FirewallRule, rules []domain.FirewallRule) bool {
	if !firewalldActiveFromOutput(statusOutput) {
		return false
	}
	wantPorts := map[string]bool{}
	wantRich := map[string]bool{}
	for _, r := range append([]domain.FirewallRule{ssh}, rules...) {
		if firewalldRuleIsSimple(r) {
			wantPorts[fmt.Sprintf("%d/%s", r.Port, r.Proto)] = true
		} else {
			for _, rr := range firewalldRichRules(r) {
				wantRich[rr] = true
			}
		}
	}
	gotPorts := map[string]bool{}
	gotRich := map[string]bool{}
	for _, line := range strings.Split(statusOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "rule ") {
			gotRich[trimmed] = true
			continue
		}
		// Verbliebene Zonen-Dienste sind immer Drift: LCM rendert den
		// Soll-Zustand ausschließlich als Ports/Rich-Rules.
		if rest, ok := strings.CutPrefix(trimmed, "LCM-SERVICES:"); ok {
			if strings.TrimSpace(rest) != "" {
				return false
			}
			continue
		}
		// Fremde Freigaben sind keine Drift: Das Anwenden lässt sie stehen.
		if _, _, ok := firewalldOpeningLine(trimmed); ok {
			continue
		}
		if trimmed == "running" || strings.HasPrefix(trimmed, "LCM-ZONE:") {
			continue
		}
		for _, m := range reFirewalldPort.FindAllStringSubmatch(trimmed, -1) {
			gotPorts[m[1]+"/"+m[2]] = true
		}
	}
	if len(gotPorts) != len(wantPorts) || len(gotRich) != len(wantRich) {
		return false
	}
	for p := range wantPorts {
		if !gotPorts[p] {
			return false
		}
	}
	for r := range wantRich {
		if !gotRich[r] {
			return false
		}
	}
	return true
}

// firewalldAllowPortCmd/firewalldRemovePortCmd: Laufzeit-Einzelfreigabe für
// den SSH-Portwechsel; die abschließende Voll-Anwendung persistiert.
func firewalldAllowPortCmd(port int) string {
	return "PORT=" + strconv.Itoa(port) + "\n" + firewalldAllowPortBody
}

func firewalldRemovePortCmd(port int) string {
	return "PORT=" + strconv.Itoa(port) + "\n" + firewalldRemovePortBody
}

// Rümpfe der Einzelfreigabe; sie erwarten $PORT (Helper: firewall-port).
const (
	firewalldAllowPortBody  = `command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --add-port="$PORT"/tcp >/dev/null 2>&1 || true`
	firewalldRemovePortBody = `! command -v firewall-cmd >/dev/null 2>&1 || firewall-cmd --remove-port="$PORT"/tcp`
)

// firewalldCloseBody entfernt die Freigabe $KIND $ENTRY aus Laufzeit und
// dauerhaftem Stand der Default-Zone und prüft danach beide (Helper:
// firewall-close).
const firewalldCloseBody = `firewall-cmd --state >/dev/null 2>&1 || { echo 'LCM-FEHLER: firewalld laeuft nicht'; exit 1; }
Z=$(firewall-cmd --get-default-zone)
firewall-cmd --zone="$Z" "--remove-$KIND=$ENTRY" >/dev/null 2>&1 || true
firewall-cmd --permanent --zone="$Z" "--remove-$KIND=$ENTRY" >/dev/null 2>&1 || true
now=$(firewall-cmd --zone="$Z" "--list-${KIND}s") && saved=$(firewall-cmd --permanent --zone="$Z" "--list-${KIND}s") || { echo "LCM-FEHLER: Ergebnis nicht lesbar - $KIND $ENTRY"; exit 1; }
for e in $now $saved; do [ "$e" != "$ENTRY" ] || { echo "LCM: nicht entfernt - $KIND $ENTRY"; exit 1; }; done
echo "LCM: entfernt - $KIND $ENTRY"`

// firewalldTargetBody setzt das Ziel der Default-Zone auf $TARGET. Ein Ziel
// gibt es nur dauerhaft, erst das Neuladen macht es wirksam (Helper:
// firewall-target).
const firewalldTargetBody = `firewall-cmd --state >/dev/null 2>&1 || { echo 'LCM-FEHLER: firewalld laeuft nicht'; exit 1; }
Z=$(firewall-cmd --get-default-zone)
firewall-cmd --permanent --zone="$Z" "--set-target=$TARGET" >/dev/null && firewall-cmd --reload >/dev/null || { echo "LCM-FEHLER: Ziel der Zone nicht gesetzt - $TARGET"; exit 1; }
echo "LCM: Ziel der Zone $Z steht auf $TARGET"`

func firewalldTargetCmd(server *domain.Server, target string) string {
	if server.RestrictedSudo {
		return helperCmd("firewall-target", target)
	}
	return "TARGET=" + shellQuote(target) + "\n" + firewalldTargetBody
}

// firewalldCloseCmd nimmt eine Freigabe zurück; beim Ziel der Zone heißt das:
// zurück auf default.
func firewalldCloseCmd(server *domain.Server, o domain.FirewallOpening) string {
	if o.Kind == domain.FirewallTarget {
		return firewalldTargetCmd(server, "default")
	}
	if server.RestrictedSudo {
		return helperCmd("firewall-close", o.Kind, o.Entry)
	}
	return "KIND=" + shellQuote(o.Kind) + "\nENTRY=" + shellQuote(o.Entry) + "\n" + firewalldCloseBody
}
