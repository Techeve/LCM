package services

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
)

// fakeFirewallCmd führt die Default-Zone als eine Datei je Art (ports,
// rich-rules, services, forward-ports, source-ports, protocols): dauerhaft in
// @DIR@, zur Laufzeit in @DIR@/run. --reload macht den dauerhaften Stand zur
// Laufzeit. Liegt @DIR@/stuck da, lässt sich nichts aus der Laufzeit entfernen.
const fakeFirewallCmd = `d=@DIR@
s=$d/run
for a; do [ "$a" = --permanent ] && s=$d; done
list() { [ -f "$s/$1" ] && cat "$s/$1"; return 0; }
for a; do
    case "$a" in
        --permanent|--zone=*) ;;
        --reload) for f in "$d"/*s; do cat "$f" > "$d/run/${f##*/}"; done
            if [ -f "$d/target" ]; then cat "$d/target" > "$d/run/target"; fi ;;
        --get-target) cat "$s/target" 2>/dev/null || echo default ;;
        --list-all) echo "public (active)"; echo "  target: $(cat "$s/target" 2>/dev/null || echo default)" ;;
        --set-target=*) [ "$s" = "$d" ] || exit 2
            echo "${a#*=}" > "$s/target" ;;
        --state) echo running ;;
        --get-default-zone) echo public ;;
        --list-rich-rules|--list-forward-ports) list "${a#--list-}" ;;
        --list-*) list "${a#--list-}" | { while read -r x; do printf '%s ' "$x"; done; echo; } ;;
        --add-port=*) echo "${a#*=}" >> "$s/ports" ;;
        --add-rich-rule=*) echo "${a#*=}" >> "$s/rich-rules" ;;
        --remove-*)
            [ -e "$d/stuck" ] && [ "$s" = "$d/run" ] && continue
            kind=${a%%=*}; kind=${kind#--remove-}
            grep -vxF -- "${a#*=}" "$s/${kind}s" > "$s/tmp"
            mv "$s/tmp" "$s/${kind}s" ;;
    esac
done
`

const (
	sshForward     = "port=2222:proto=tcp:toport=22:toaddr="
	foreignForward = "port=8080:proto=tcp:toport=3306:toaddr=127.0.0.1"
)

// newFirewalldBox ist ein Server, dessen Zone fremde Freigaben jeder Art trägt.
func newFirewalldBox(t *testing.T) *scriptBox {
	box := newScriptBox(t, "runuser")
	box.fake("systemctl", "")
	box.fake("firewall-cmd", strings.Replace(fakeFirewallCmd, "@DIR@", box.path("fw"), 1))
	for kind, content := range map[string]string{
		"ports":         "9999/tcp\n",
		"rich-rules":    "rule family=\"ipv4\" port port=\"1\" protocol=\"tcp\" drop\n",
		"services":      "cockpit\n",
		"forward-ports": foreignForward + "\n" + sshForward + "\n",
		"source-ports":  "53/udp\n",
		"protocols":     "gre\n",
	} {
		box.write("fw/"+kind, content, 0o644)
		box.write("fw/run/"+kind, content, 0o644)
	}
	return box
}

// TestFirewalldAnwendenLaesstFremdeFreigabenStehen: In beiden Modi setzt das
// Anwenden Ports und Rich-Rules neu und entfernt Zonen-Dienste. Weiterleitungen,
// Quell-Ports und Protokolle bleiben, die Ausgabe nennt sie als offen.
func TestFirewalldAnwendenLaesstFremdeFreigabenStehen(t *testing.T) {
	rules := []domain.FirewallRule{{Port: 443, Proto: "tcp", IPVersion: "any"}}
	sshRules := map[string]domain.FirewallRule{
		"ssh offen":          sshFirewallRule(2222, domain.FirewallSSHSources{}),
		"ssh eingeschraenkt": {Port: 2222, Proto: "tcp", IPVersion: "any", Sources: []string{"10.0.0.0/24"}},
	}
	kept := map[string]string{
		"forward-ports": foreignForward + "\n" + sshForward + "\n",
		"source-ports":  "53/udp\n",
		"protocols":     "gre\n",
	}
	for name, ssh := range sshRules {
		quoted := make([]string, 0, 4)
		for _, a := range firewalldApplyArgs(ssh, rules) {
			quoted = append(quoted, shellQuote(a))
		}
		modes := map[string][2]string{
			"voll":   {firewalldEnableScript(ssh, rules), firewalldStatusCmd},
			"helper": {helperCall("firewall_apply firewalld " + strings.Join(quoted, " ")), helperCall("firewall_status firewalld")},
		}
		for mode, scripts := range modes {
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				box := newFirewalldBox(t)
				code, out := box.run(scripts[0], "")
				if code != 0 {
					t.Fatalf("exit %d: %s", code, out)
				}
				if got := box.read("fw/run/services"); got != "" {
					t.Errorf("dienste bleiben offen: %q", got)
				}
				for kind, want := range kept {
					if got := box.read("fw/" + kind); got != want {
						t.Errorf("%s: %q, erwartet %q", kind, got, want)
					}
				}
				for _, open := range []string{"forward-port " + foreignForward, "forward-port " + sshForward, "source-port 53/udp", "protocol gre"} {
					if !strings.Contains(out, "LCM: offen - "+open+"\n") {
						t.Errorf("ausgabe nennt %q nicht als offen", open)
					}
				}
				if !strings.Contains(out, "LCM: entfernt - service cockpit") {
					t.Error("ausgabe nennt den entfernten dienst nicht")
				}
				_, status := box.run(scripts[1], "")
				if !firewalldInSync(status, ssh, rules) {
					t.Errorf("fremde freigaben zählen als abweichung:\n%s", status)
				}
			})
		}
	}
}

// TestFirewalldInSyncZaehltNurDienste: Ein Zonen-Dienst ist eine Abweichung,
// eine fremde Freigabe nicht - sonst wendete die Gruppen-Regel bei jedem Lauf
// neu an.
func TestFirewalldInSyncZaehltNurDienste(t *testing.T) {
	ssh := sshFirewallRule(2222, domain.FirewallSSHSources{})
	const base = "running\n2222/tcp\n"
	for line, want := range map[string]bool{
		"LCM-SERVICES: cockpit":                  false,
		"LCM-SERVICES: ":                         true,
		"LCM-FORWARD-PORT: " + foreignForward:    true,
		"LCM-SOURCE-PORTS: 53/udp 1000-2000/tcp": true,
		"LCM-PROTOCOLS: gre":                     true,
	} {
		if got := firewalldInSync(base+line+"\n", ssh, nil); got != want {
			t.Errorf("%q: in sync = %v, erwartet %v", line, got, want)
		}
	}
}

// closeScripts entfernt eine Freigabe, je Modus.
func closeScripts(o domain.FirewallOpening) map[string]string {
	return map[string]string{
		"voll":   firewalldCloseCmd(&domain.Server{}, o),
		"helper": helperCall("firewall_close " + shellQuote(o.Kind) + " " + shellQuote(o.Entry)),
	}
}

// TestFirewalldEntfernenNurDenEintrag: Der bestätigte Eintrag verschwindet aus
// Laufzeit und dauerhaftem Stand, alles andere bleibt.
func TestFirewalldEntfernenNurDenEintrag(t *testing.T) {
	for kind, c := range map[string]struct{ entry, left string }{
		domain.FirewallForwardPort: {foreignForward, sshForward + "\n"},
		domain.FirewallSourcePort:  {"53/udp", ""},
		domain.FirewallProtocol:    {"gre", ""},
	} {
		for mode, script := range closeScripts(domain.FirewallOpening{Kind: kind, Entry: c.entry}) {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				box := newFirewalldBox(t)
				code, out := box.run(script, "")
				if code != 0 || !strings.Contains(out, "LCM: entfernt - "+kind+" "+c.entry) {
					t.Fatalf("exit %d: %s", code, out)
				}
				for _, file := range []string{"fw/" + kind + "s", "fw/run/" + kind + "s"} {
					if got := box.read(file); got != c.left {
						t.Errorf("%s: %q, erwartet %q", file, got, c.left)
					}
				}
				if box.read("fw/run/services") != "cockpit\n" || box.read("fw/run/ports") != "9999/tcp\n" {
					t.Error("anderes als der eintrag wurde geändert")
				}
			})
		}
	}
}

// TestFirewalldEntfernenMeldetVerbliebenes: Bleibt der Eintrag stehen, sagt die
// Ausgabe das, und der Schritt scheitert.
func TestFirewalldEntfernenMeldetVerbliebenes(t *testing.T) {
	for mode, script := range closeScripts(domain.FirewallOpening{Kind: domain.FirewallProtocol, Entry: "gre"}) {
		t.Run(mode, func(t *testing.T) {
			box := newFirewalldBox(t)
			box.write("fw/stuck", "", 0o644)
			code, out := box.run(script, "")
			if code == 0 || !strings.Contains(out, "LCM: nicht entfernt - protocol gre") {
				t.Errorf("exit %d: %s", code, out)
			}
		})
	}
}

// TestHelperFirewallCloseNurFirewallCmdFormen: Der Helper nimmt nur Arten und
// Einträge an, wie firewall-cmd sie ausgibt.
func TestHelperFirewallCloseNurFirewallCmdFormen(t *testing.T) {
	cases := []struct {
		kind, entry string
		ok          bool
	}{
		{"forward-port", "port=80:proto=tcp:toport=8080:toaddr=", true},
		{"forward-port", "port=8000-8010:proto=udp:toport=:toaddr=fd00::1", true},
		{"source-port", "1000-2000/tcp", true},
		{"protocol", "ipv6-icmp", true},
		{"service", "ssh", false},
		{"port", "22/tcp", false},
		{"forward-port", "port=80:proto=tcp:toport=8080:toaddr= --remove-service=ssh", false},
		{"forward-port", "port=80:proto=tcp", false},
		{"source-port", "53/udp\n--reload", false},
		{"source-port", "--reload", false},
		{"protocol", "--panic-on", false},
		{"protocol", "gre esp", false},
		{"protocol", "", false},
	}
	for _, c := range cases {
		box := newFirewalldBox(t)
		code, out := box.run(helperCall("firewall_close "+shellQuote(c.kind)+" "+shellQuote(c.entry)), "")
		rejected := code != 0 && strings.Contains(out, "lcm-helper: ")
		if rejected == c.ok {
			t.Errorf("%s %q: exit %d, erlaubt erwartet %v: %s", c.kind, c.entry, code, c.ok, out)
		}
		if got := validFirewallOpening(domain.FirewallOpening{Kind: c.kind, Entry: c.entry}); got != c.ok {
			t.Errorf("%s %q: LCM prüft %v, der Helper %v", c.kind, c.entry, got, c.ok)
		}
	}
}

// boxConn führt die Kommandos eines Laufs in der scriptBox aus. Gesucht wird nur
// dort: Ein ufw des Rechners, auf dem der Test läuft, bliebe sonst sichtbar.
type boxConn struct {
	sshx.Conn
	box *scriptBox
}

// newBoxConn ergänzt die Werkzeuge, die die Hülle um jeden Lauf braucht.
func newBoxConn(t *testing.T, box *scriptBox) boxConn {
	t.Helper()
	real, err := exec.LookPath("wc")
	if err != nil {
		t.Skip("kein wc")
	}
	if err := os.Symlink(real, box.path("bin/wc")); err != nil {
		t.Fatal(err)
	}
	return boxConn{box: box}
}

func (c boxConn) Run(cmd string) (string, int, error) {
	code, out := c.box.run(strings.ReplaceAll(cmd, restrictedSecurePath, c.box.path("bin")), "")
	return out, code, nil
}

var firewalldServer = &domain.Server{ServiceUser: "root", OSID: "rocky", SSHPort: 2222, FirewallTool: "firewalld"}

func TestFirewalldStandWirdAusgelesen(t *testing.T) {
	box := newFirewalldBox(t)
	fields := readServerLiveStatus(newBoxConn(t, box), firewalldServer)
	server := *firewalldServer
	server.FirewallForeign, _ = fields["firewall_foreign"].(string)
	want := []domain.FirewallOpening{
		{Kind: domain.FirewallSourcePort, Entry: "53/udp"},
		{Kind: domain.FirewallProtocol, Entry: "gre"},
		{Kind: domain.FirewallForwardPort, Entry: foreignForward},
		{Kind: domain.FirewallForwardPort, Entry: sshForward, SSH: true},
	}
	if got := server.FirewallOpenings(); !slices.Equal(got, want) {
		t.Errorf("ausgelesen: %+v", got)
	}
}

// TestFirewalldEntfernenMeldetDasErgebnis: Entfernt wird, was bestätigt ist und
// noch da ist. Gemeldet wird der Stand danach.
func TestFirewalldEntfernenMeldetDasErgebnis(t *testing.T) {
	forward := domain.FirewallOpening{Kind: domain.FirewallForwardPort, Entry: foreignForward}
	absent := domain.FirewallOpening{Kind: domain.FirewallProtocol, Entry: "esp"}
	for name, stuck := range map[string]bool{"entfernt": false, "bleibt stehen": true} {
		t.Run(name, func(t *testing.T) {
			box := newFirewalldBox(t)
			if stuck {
				box.write("fw/stuck", "", 0o644)
			}
			output, after, err := closeAndReread(newBoxConn(t, box), firewalldServer, []domain.FirewallOpening{forward, absent}, nil)
			if (err != nil) != stuck {
				t.Fatalf("fehler %v: %s", err, output)
			}
			if !strings.Contains(output, "LCM: nicht vorhanden - protocol esp") {
				t.Errorf("ausgabe nennt den fehlenden eintrag nicht: %s", output)
			}
			if got := slices.Contains(firewalldOpenings(after), forward); got != stuck {
				t.Errorf("weiterleitung noch offen: %v\n%s", got, output)
			}
			if !slices.Contains(firewalldOpenings(after), domain.FirewallOpening{Kind: domain.FirewallProtocol, Entry: "gre"}) {
				t.Error("nicht bestätigter eintrag fehlt danach")
			}
		})
	}
}
