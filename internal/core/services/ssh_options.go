package services

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Per-Server-SSH-Optionen (Root-Login sperren, eigener Port). Beide werden
// über EIN gemeinsames Drop-in erzwungen. Bewusst niedrig nummeriert
// (10-…): sshd nimmt für jede Direktive den ZUERST gefundenen Wert - ein
// früh geladenes Drop-in setzt sich damit gegen andere Drop-ins und die
// Härtung (60-lcm-hardening.conf) durch.
const sshOptionsDropinPath = "/etc/ssh/sshd_config.d/10-lcm-ssh.conf"

// sshdReloadStep prüft die Konfiguration und lädt sshd neu. Der Reload
// selbst kommt aus sshdReloadScript (server_service.go) - inklusive der
// OpenRC-Fallbacks für Alpine (BUG-027); eine eigene Kurzfassung ohne
// rc-service hatte den Alpine-Fix hier still ausgelassen.
const sshdReloadStep = "{ mkdir -p /run/sshd 2>/dev/null; sshd -t; } && (" + sshdReloadScript + ")"

// sshOptionsBody baut die Direktiven-Zeilen des per-Server-Drop-ins aus dem
// Soll-Zustand: die Ports und optional PermitRootLogin no. Leeres Ergebnis
// ("") bedeutet: das Drop-in wird entfernt.
//
// Ein EINZELNER Port 22 braucht keine Zeile - das ist die Vorgabe. Sobald
// aber mehrere Ports gewünscht sind (die Übergangsphase des Portwechsels),
// muss auch die 22 dastehen: Debian und Ubuntu leiten die Ports der
// Socket-Unit per sshd-socket-generator AUS dieser Datei ab, und der
// Generator schreibt eine vollständige Liste. Fehlte die 22 dort, öffnete
// der Übergang nur den neuen Port - und der Wechsel wäre kein Übergang mehr,
// sondern ein Sprung ohne Rückweg.
func sshOptionsBody(disableRoot bool, ports []int) string {
	var wanted []int
	for _, p := range ports {
		if p > 0 {
			wanted = append(wanted, p)
		}
	}
	var b strings.Builder
	if !(len(wanted) == 1 && wanted[0] == 22) {
		for _, p := range wanted {
			fmt.Fprintf(&b, "Port %d\n", p)
		}
	}
	if disableRoot {
		b.WriteString("PermitRootLogin no\n")
	}
	return b.String()
}

// sshSocketDropinPath ist das Drop-in der Socket-Unit (Pfad ohne Unit-Namen).
const sshSocketDropinName = "10-lcm-port.conf"

// applySSHSocketPortsScript zieht einen Portwechsel bei socket-aktiviertem
// sshd nach - dort lauscht `ssh.socket`, nicht der sshd.
//
// Genau daran scheiterte der Wechsel: LCM schrieb sein sshd-Drop-in und ließ
// den Reload bewusst aus (bei Socket-Aktivierung ist er weder nötig noch
// harmlos), der Socket lauschte aber unverändert weiter auf dem alten Port.
// Die Verifikation schlug fehl, der Wechsel wurde zurückgerollt.
//
// Zwei Wege führen zum Ziel, und beide werden gegangen:
//
//  1. Debian und Ubuntu erzeugen die Ports der Socket-Unit per
//     `sshd-socket-generator` AUS sshd_config. Dort ist `systemctl
//     daemon-reload` der entscheidende Schritt - er lässt den Generator neu
//     laufen -, gefolgt vom Neustart der Socket-Unit. Sein Ergebnis
//     (/run/systemd/generator/…/addresses.conf) beginnt mit einem
//     zurücksetzenden `ListenStream=` und schlägt damit jedes eigene Drop-in.
//  2. Wo es keinen solchen Generator gibt, kommen die Ports aus der Unit
//     selbst. Dafür schreibt LCM ein eigenes Drop-in mit derselben Liste.
//
// Der Neustart der Socket-Unit trennt bestehende Sitzungen NICHT: sshd läuft
// pro Verbindung als eigener Prozess und hängt nicht am Socket.
//
// Der Dienst muss dafür aber stehen: Läuft ssh.service (nach der ersten
// Verbindung immer), verweigert systemd der Socket-Unit den Start („already
// active, refusing“) und lässt sie im Fehlerzustand. sshd lauschte dann nur
// noch über den geerbten Socket und beendete sich beim nächsten SIGHUP mit
// „Cannot bind any address“ - danach war der Server per SSH nicht mehr
// erreichbar. Die nächste Verbindung startet den Dienst wieder.
//
// Neu gestartet wird nur, wenn sich die Ports geändert haben: Jeder Start
// zählt gegen das Startlimit von ssh.service (5 in 10 s). Wird es erreicht,
// fällt auch die Socket-Unit aus und niemand kommt mehr auf den Server.
// `reset-failed` setzt den Zähler zurück.
//
// Kommt die Socket-Unit nicht hoch, etwa weil der neue Port belegt ist, lauscht
// niemand mehr, auch nicht auf dem alten. Dann geht es nur mit dem ersten Port
// weiter, und der Schritt gilt als gescheitert.
func applySSHSocketPortsScript(ports []int) string {
	var lines []string
	for _, p := range ports {
		if p > 0 {
			lines = append(lines, fmt.Sprintf("ListenStream=%d", p))
		}
	}
	// Nur Port 22 (oder nichts) = Vorgabe der Distribution, kein Drop-in.
	desired := ""
	if len(lines) > 0 && !(len(lines) == 1 && lines[0] == "ListenStream=22") {
		desired = "# LCM - SSH-Port der Socket-Unit (von LCM verwaltet).\n[Socket]\nListenStream=\n" +
			strings.Join(lines, "\n") + "\n"
	}
	return fmt.Sprintf(`u=""; for c in ssh.socket sshd.socket; do { systemctl is-active --quiet "$c" || systemctl is-failed --quiet "$c"; } 2>/dev/null && { u="$c"; break; }; done
if [ -n "$u" ]; then
  d=/etc/systemd/system/$u.d; f=$d/%s; want=%s; s="${u%%.socket}.service"; before=$(systemctl show -p Listen --value "$u")
  if [ -z "$want" ]; then rm -f "$f"; else install -d -m 755 "$d" && printf '%%s' "$want" > "$f"; fi
  # daemon-reload lässt den sshd-socket-generator neu laufen (Debian/Ubuntu);
  # erst der Neustart der Unit legt die neuen Ports auf.
  systemctl daemon-reload || exit 1
  if [ "$(systemctl show -p Listen --value "$u")" != "$before" ]; then
    systemctl stop "$s" 2>/dev/null; systemctl reset-failed "$s" 2>/dev/null
    systemctl restart "$u" || { %s; exit 1; }
  fi
fi`, sshSocketDropinName, shellQuote(desired), sshSocketFirstPortScript)
}

// sshSocketFirstPortScript lässt die Socket-Unit $u nur noch auf dem ersten Port
// ihres Drop-ins $f lauschen. Beim Wechsel ist das der bisherige.
const sshSocketFirstPortScript = `p=$(sed -n 's/^ListenStream=//p' "$f" 2>/dev/null | grep -m 1 .); ` +
	`[ -z "$p" ] || { sed -i "/^ListenStream=./{/=$p\$/!d;}" "$f"; sed -i "/^Port /{/ $p\$/!d;}" ` + sshOptionsDropinPath + `; }; ` +
	`systemctl daemon-reload; systemctl reset-failed "$u" 2>/dev/null; systemctl restart "$u"`

// applySSHOptionsScript schreibt (oder entfernt) das Drop-in sicher: der
// bisherige Stand wird gesichert, der neue geschrieben und `sshd -t` geprüft;
// scheitert die Prüfung, wird der alte Stand zurückgerollt - es bleibt nie
// eine kaputte sshd-Konfiguration zurück.
func applySSHOptionsScript(body string) string {
	path := sshOptionsDropinPath
	bak := path + ".lcmbak"
	backup := fmt.Sprintf("cp -a %s %s 2>/dev/null || true", path, bak)
	restore := fmt.Sprintf("(mv %s %s 2>/dev/null || rm -f %s)", bak, path, path)
	cleanup := fmt.Sprintf("rm -f %s", bak)
	var write string
	if body == "" {
		write = fmt.Sprintf("rm -f %s", path)
	} else {
		header := "# LCM - per-Server SSH-Optionen (von LCM verwaltet, nicht von Hand ändern).\n"
		write = fmt.Sprintf("install -d -m 755 /etc/ssh/sshd_config.d && printf '%%s' %s > %s",
			shellQuote(header+body), path)
	}
	// backup → write → (test+reload OK: cleanup) ODER (fehler: restore, reload, exit 1)
	return fmt.Sprintf("%s; %s && %s && %s || { %s; %s; exit 1; }",
		backup, write, sshdReloadStep, cleanup, restore, sshdReloadStep)
}

// sshdMainConfigPath ist die Hauptdatei. Sie wird den Skripten als Parameter
// durchgereicht, damit sie in einer Sandbox gegen eine echte Datei geprüft
// werden können (Muster wie bei den apt-Skripten).
const sshdMainConfigPath = "/etc/ssh/sshd_config"

// rootLoginMarker kennzeichnet eine Zeile, die LCM in der HAUPTdatei
// stillgelegt hat. Die Markierung ist der einzige Grund, warum das rückgängig
// gemacht werden kann: Ohne sie wäre nicht mehr zu unterscheiden, was LCM
// auskommentiert hat und was schon vorher auskommentiert war.
const rootLoginMarker = "#LCM-STILLGELEGT# "

// neutralizeRootLoginScript legt die PermitRootLogin-Zeilen der HAUPTdatei
// stumm - mit Sicherung, sshd-Prüfung und Rollback.
//
// Nötig ist das, weil sshd bei mehrfacher Definition die ERSTE nimmt: Steht
// in /etc/ssh/sshd_config ein PermitRootLogin VOR dem Include der Drop-ins,
// bleibt LCMs Drop-in wirkungslos. Viele Cloud- und Hoster-Images liefern
// genau diese Zeile mit. Nur die Hauptdatei wird angefasst; die Drop-ins
// gehören LCM ohnehin oder sind bewusst gesetzt.
//
// Angewandt wird das NUR, wenn die Prüfung vorher ergeben hat, dass die
// Sperre nicht greift - steht die Zeile hinter dem Include, ist sie
// wirkungslos und wird in Ruhe gelassen.
func neutralizeRootLoginScript() string { return neutralizeRootLoginScriptIn(sshdMainConfigPath) }

func neutralizeRootLoginScriptIn(cfg string) string {
	return `CFG=` + cfg + `
[ -f "$CFG" ] || { echo 'keine sshd_config gefunden'; exit 1; }
cp -a "$CFG" "$CFG.lcmbak"
# Umweg über eine Zwischendatei statt "sed -i": Das Ergebnis wird per cat in
# die BESTEHENDE Datei zurückgeschrieben, sodass Besitzer, Rechte und
# Sicherheitskontext der sshd_config unangetastet bleiben. Nebenbei ist es das
# einzige Vorgehen, das mit BSD- und GNU-sed gleichermaßen funktioniert.
if ! sed 's/^\([[:space:]]*PermitRootLogin[[:space:]]\)/` + rootLoginMarker + `\1/' "$CFG.lcmbak" > "$CFG.lcmneu"; then
  rm -f "$CFG.lcmneu" "$CFG.lcmbak"
  echo 'die sshd_config konnte nicht bearbeitet werden.'
  exit 1
fi
cat "$CFG.lcmneu" > "$CFG"
rm -f "$CFG.lcmneu"
# Gegenprobe VOR dem Reload: Hat die Ersetzung nichts bewirkt, war die Annahme
# falsch - dann wird zurückgerollt, statt einen Erfolg zu melden, den niemand
# geprüft hat.
if ! grep -q '^` + rootLoginMarker + `' "$CFG"; then
  mv "$CFG.lcmbak" "$CFG"
  echo 'keine aktive PermitRootLogin-Zeile in der sshd_config gefunden - nichts stillgelegt.'
  exit 1
fi
if ` + sshdReloadStep + `; then
  echo "Vorrangige PermitRootLogin-Zeilen in $CFG stillgelegt:"
  grep -n '^` + rootLoginMarker + `' "$CFG" || true
  rm -f "$CFG.lcmbak"
else
  cat "$CFG.lcmbak" > "$CFG"
  rm -f "$CFG.lcmbak"
  echo 'sshd lehnte die geänderte sshd_config ab - zurückgerollt.'
  exit 1
fi`
}

// restoreRootLoginScript nimmt die Stilllegung zurück. Beim Freigeben des
// Root-Logins muss das passieren: Sonst hinterließe LCM eine dauerhafte
// Änderung an einer fremden Datei für einen Zustand, den es gerade wieder
// aufhebt.
func restoreRootLoginScript() string { return restoreRootLoginScriptIn(sshdMainConfigPath) }

func restoreRootLoginScriptIn(cfg string) string {
	return `CFG=` + cfg + `
if [ -f "$CFG" ] && grep -q '^` + rootLoginMarker + `' "$CFG"; then
  cp -a "$CFG" "$CFG.lcmbak"
  # Wie beim Stilllegen: über eine Zwischendatei, damit Besitzer und Rechte
  # der sshd_config erhalten bleiben und BSD- wie GNU-sed mitspielen.
  if ! sed 's/^` + rootLoginMarker + `//' "$CFG.lcmbak" > "$CFG.lcmneu"; then
    rm -f "$CFG.lcmneu" "$CFG.lcmbak"
    echo 'die sshd_config konnte nicht bearbeitet werden.'
    exit 1
  fi
  cat "$CFG.lcmneu" > "$CFG"
  rm -f "$CFG.lcmneu"
  if ` + sshdReloadStep + `; then
    echo "Zuvor stillgelegte PermitRootLogin-Zeilen in $CFG wiederhergestellt."
    rm -f "$CFG.lcmbak"
  else
    cat "$CFG.lcmbak" > "$CFG"
    rm -f "$CFG.lcmbak"
    echo 'Wiederherstellung von sshd abgelehnt - zurückgerollt.'
    exit 1
  fi
fi`
}

// sshRootLoginVerifyScript liest den TATSÄCHLICH wirksamen Wert von
// PermitRootLogin (`sshd -T` gibt die effektive Konfiguration aus, nicht den
// Dateiinhalt) und dazu alle Fundstellen der Direktive.
//
// Die Fundstellen sind der Kern: sshd nimmt bei mehrfacher Definition die
// ERSTE - anders als fast jede andere Konfiguration. Steht in
// /etc/ssh/sshd_config ein `PermitRootLogin yes` VOR dem Include-Eintrag,
// bleibt das LCM-Drop-in wirkungslos, obwohl es fehlerfrei geschrieben und
// von `sshd -t` abgenommen wurde. Ohne diese Ausgabe sucht man den Grund in
// LCM statt in der Datei, die ihn enthält.
//
// Dazu kommt, was ein Match-Block wieder öffnet (sshdProbeFunctions).
const sshRootLoginVerifyScript = `mkdir -p /run/sshd 2>/dev/null
echo "LCMEFFECTIVE=$(sshd -T 2>/dev/null | sed -n 's/^[Pp]ermit[Rr]oot[Ll]ogin[[:space:]]\+//p' | head -1)"
` + sshdProbeFunctions + `
lcm_sshd_root_values permitrootlogin
lcm_sshd_match_lines permitrootlogin 1
echo "LCMSOURCES"
grep -rniE '^[[:space:]]*PermitRootLogin' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null || true`

// parseRootLoginVerification liest die Ausgabe von sshRootLoginVerifyScript:
// den effektiven Wert (leer = nicht ermittelbar) und die Fundstellen.
func parseRootLoginVerification(out string) (effective string, sources []string) {
	inSources := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "LCMEFFECTIVE="):
			effective = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "LCMEFFECTIVE=")))
		case line == "LCMSOURCES":
			inSources = true
		case inSources && line != "":
			sources = append(sources, line)
		}
	}
	return effective, sources
}

// rootLoginMismatch prüft, ob der gewünschte Zustand wirklich greift, und
// baut andernfalls eine Meldung, die den Grund benennt. Ein leerer effektiver
// Wert heißt „nicht ermittelbar" (z. B. `sshd -T` ohne die nötigen Rechte) -
// das ist kein Widerspruch und wird nicht als Fehlschlag gewertet.
func rootLoginMismatch(disabled bool, effective string, sources []string) error {
	if effective == "" {
		return nil
	}
	// „no" sperrt vollständig, „prohibit-password"/„without-password" lassen
	// nur noch den Schlüssel zu. Gefordert ist hier die vollständige Sperre.
	if disabled && effective == "no" {
		return nil
	}
	if !disabled && effective != "no" {
		return nil
	}
	want := "no"
	if !disabled {
		want = "yes bzw. prohibit-password"
	}
	msg := fmt.Sprintf("die Einstellung greift nicht: sshd meldet weiterhin PermitRootLogin %s (erwartet: %s)", effective, want)
	if len(sources) > 0 {
		msg += ". sshd nimmt bei mehrfacher Definition die ERSTE - vermutlich steht eine davon vor dem Include der Drop-ins: " +
			strings.Join(sources, " | ")
	}
	return errors.New(msg)
}

// errOrCode liefert den Fehler, oder - wenn keiner vorliegt - einen aus dem
// Exit-Code gebildeten. Damit steht in beiden Fällen etwas Aussagekräftiges
// in der Meldung.
func errOrCode(err error, code int) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("exit-code %d", code)
}

// rootLoginPlan sind die Skripte von SetSSHRootLogin. Lauf und
// Befehlsvorschau bauen sie mit planSSHRootLogin.
type rootLoginPlan struct {
	restore    string // nur beim Freigeben: eine frühere Stilllegung zurücknehmen
	apply      string // Drop-in schreiben, sshd prüfen und neu laden
	verify     string // wirksamen Wert lesen (vor und ggf. nach dem Stilllegen)
	neutralize string // nur beim Sperren und nur, wenn die Prüfung zeigt, dass die Sperre nicht greift
}

// planSSHRootLogin prüft den Server und baut die Skripte. Nicht auf RouterOS:
// dort gibt es kein sshd_config-Drop-in. Bei Agent-Servern ohne bekannten
// SSH-Port (0) schreibt das Drop-in keine Port-Zeile, der Port bleibt also,
// wie er ist.
func planSSHRootLogin(server *domain.Server, disabled bool) (rootLoginPlan, error) {
	if err := ensureNotRouterOS(server); err != nil {
		return rootLoginPlan{}, err
	}
	plan := rootLoginPlan{
		apply:  sshOptionsApplyCmd(server, disabled, []int{server.SSHPort}),
		verify: sshRootLoginVerifyScript,
	}
	if disabled {
		plan.neutralize = neutralizeRootLoginScript()
	} else {
		plan.restore = restoreRootLoginScript()
	}
	return plan, nil
}

// SetSSHRootLogin schaltet das direkte SSH-Login von root für einen Server an
// oder aus (PermitRootLogin no). Ein bereits gesetzter eigener Port bleibt
// erhalten. Risikolos für LCM selbst - der Management-Benutzer meldet sich per
// Zertifikat an, nicht als root.
func (s *ServerService) SetSSHRootLogin(scope repositories.AccessScope, id uint, disabled bool, actor string) (string, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return "", err
	}
	plan, err := planSSHRootLogin(server, disabled)
	if err != nil {
		return "", err
	}
	conn, err := s.connectRec(server, "ssh-root-login", actor)
	if err != nil {
		return "", fmt.Errorf("verbindung: %w", err)
	}
	defer conn.Close()

	// Beim Freigeben ZUERST eine frühere Stilllegung zurücknehmen: Sonst
	// bliebe die Zeile der Hauptdatei stumm, obwohl der Zustand, für den LCM
	// sie stillgelegt hat, gerade aufgehoben wird.
	var out string
	if plan.restore != "" {
		restoreOut, _, restoreErr := conn.Run(privRun(server, plan.restore))
		out += restoreOut
		if restoreErr != nil {
			out += "\nHinweis: Die Wiederherstellung der sshd_config schlug fehl (" + restoreErr.Error() + ")."
		}
	}

	applyOut, code, runErr := conn.Run(privRun(server, plan.apply))
	out += applyOut
	if runErr != nil {
		return out, runErr
	}
	if code != 0 {
		return out, fmt.Errorf("root-login-einstellung fehlgeschlagen (exit %d) - sshd-Konfiguration unverändert", code)
	}

	// Nachweis statt Annahme: Dass das Drop-in geschrieben wurde und `sshd -t`
	// es abgenommen hat, heißt nicht, dass es auch WIRKT. Ohne diese Prüfung
	// meldete LCM „gesperrt" und merkte sich das, während der Deep Scan
	// (der `sshd -T` liest) unverändert „Root-Login erlaubt" fand - zwei
	// Ansichten desselben Servers, von denen nur eine stimmte.
	verifyOut, _, verifyErr := conn.Run(privRun(server, plan.verify))
	if verifyErr != nil {
		// Die Prüfung selbst ist fehlgeschlagen - der gesetzte Zustand bleibt
		// bestehen, aber unbestätigt. Das wird gesagt, nicht verschwiegen.
		out += "\nHinweis: Die Wirkung konnte nicht überprüft werden (" + verifyErr.Error() + ")."
	} else {
		out += "\n" + verifyOut
		effective, sources := parseRootLoginVerification(verifyOut)
		// Im eingeschränkten Modus misst nur der Helper (als root); ohne
		// Rechte liefert die Prüfung nichts.
		if effective == "" && server.RestrictedSudo {
			effective, _ = parseRootLoginVerification(applyOut)
		}
		mismatch := rootLoginMismatch(disabled, effective, sources)

		// Greift die Sperre nicht, liegt es an einer vorrangigen Zeile in der
		// Hauptdatei. Die wird jetzt stillgelegt und erneut geprüft - erst
		// dieser zweite Anlauf entscheidet. Angefasst wird sie also nur, wenn
		// sie nachweislich im Weg steht; eine Zeile hinter dem Include ist
		// wirkungslos und bleibt unberührt.
		if mismatch != nil && disabled && !server.RestrictedSudo {
			out += "\n" + mismatch.Error()
			fixOut, fixCode, fixErr := conn.Run(privRun(server, plan.neutralize))
			out += "\n" + fixOut
			if fixErr != nil || fixCode != 0 {
				return out, fmt.Errorf("die vorrangige PermitRootLogin-Zeile konnte nicht stillgelegt werden: %w", errOrCode(fixErr, fixCode))
			}
			verifyOut, _, verifyErr = conn.Run(privRun(server, plan.verify))
			if verifyErr != nil {
				return out, fmt.Errorf("nach dem Stilllegen war die Wirkung nicht mehr überprüfbar: %w", verifyErr)
			}
			out += "\n" + verifyOut
			effective, sources = parseRootLoginVerification(verifyOut)
			mismatch = rootLoginMismatch(disabled, effective, sources)
		}

		// Global gesperrt heißt noch nicht gesperrt: Ein Match-Block kann den
		// Login wieder öffnen. Solche Blöcke ändert LCM nicht, es meldet sie.
		// Im eingeschränkten Modus steht der Befund in der Ausgabe des Helpers.
		probed := applyOut + "\n" + verifyOut
		if mismatch == nil && disabled {
			if opening := sshdOpeningError("PermitRootLogin", probed); opening != nil {
				mismatch = fmt.Errorf("die Sperre greift nicht für jede Anmeldung: %w", opening)
			}
		}

		if mismatch != nil {
			// Der DB-Stand bleibt unverändert: Er soll den Server beschreiben,
			// nicht die Absicht.
			return out, mismatch
		}
		if effective == "" {
			out += "\nHinweis: `sshd -T` lieferte keinen Wert - die Wirkung ist auf diesem Server nicht überprüfbar."
		} else if disabled && !strings.Contains(probed, "LCMROOT=") {
			out += "\nHinweis: Match-Blöcke ließen sich nicht prüfen (im eingeschränkten Modus: LCM-Helper veraltet, Server neu verbinden)."
		}
	}

	_ = s.servers.UpdateFields(id, map[string]any{"ssh_root_login_disabled": disabled})
	verb := "erlaubt"
	if disabled {
		verb = "gesperrt"
	}
	s.audit.Log(actor, "server.ssh-root-login", "server", id, server.Name+": root-SSH "+verb)
	return out, nil
}

// ChangeSSHPort stellt den SSH-Port eines Servers sicher um - mit
// „erst verifizieren, dann übernehmen", damit man sich nie aussperrt:
//
//  1. Firewall (falls aktiv) für den NEUEN Port öffnen, alten Port noch offen.
//  2. sshd auf BEIDE Ports legen (alt + neu), Konfig prüfen, neu laden.
//  3. Testverbindung auf dem NEUEN Port aufbauen.
//  4. Erst nach erfolgreicher Verifikation: Port in der DB speichern, sshd
//     endgültig auf den neuen Port legen und die Firewall darauf verengen.
//
// Gespeichert wird, solange sshd noch auf beiden Ports lauscht: Endet LCM
// mittendrin, passt der gespeicherte Port immer zu einem, der antwortet.
//
// Scheitert ein Schritt vor dem Verengen, stellt LCM sshd, Firewall und den
// gespeicherten Port zurück, und der alte Port bleibt aktiv (abort).
func (s *ServerService) ChangeSSHPort(scope repositories.AccessScope, id uint, newPort int, actor string) (string, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return "", err
	}
	plan, err := planSSHPort(server, newPort)
	if err != nil {
		return "", err
	}
	oldPort := plan.oldPort
	if !server.IsAgent() && plan.unchanged() {
		return fmt.Sprintf("SSH-Port ist bereits %d - keine Änderung nötig.", newPort), nil
	}

	conn, err := s.connectRec(server, "ssh-port-change", actor)
	if err != nil {
		return "", fmt.Errorf("verbindung: %w", err)
	}
	defer conn.Close()

	// Agent-Server: Der gespeicherte Port ist nur die Vorgabe der Spalte (22),
	// LCM hat sich dort nie per SSH angemeldet. Es gilt, worauf sshd wirklich
	// lauscht - ein angenommener Port 22 öffnete im Übergang womöglich einen
	// Port, der vorher zu war. Und der neue Port muss frei sein: Sonst
	// bestünde die spätere Prüfung „lauscht dort etwas?" mit einem fremden
	// Dienst.
	if server.IsAgent() {
		if server.SSHPort, err = currentSSHPort(conn, server); err != nil {
			return "", err
		}
		if plan, err = planSSHPort(server, newPort); err != nil {
			return "", err
		}
		oldPort = plan.oldPort
		if plan.unchanged() {
			if err := s.servers.UpdateFields(id, map[string]any{"ssh_port": newPort}); err != nil {
				return "", err
			}
			return fmt.Sprintf("SSH-Port ist bereits %d - keine Änderung nötig.", newPort), nil
		}
		if err := ensurePortFree(conn, server, newPort); err != nil {
			return "", err
		}
		if err := ensureNoForeignPortLines(conn, server); err != nil {
			return "", err
		}
	}

	// Die Firewall-Skripte vor der ersten Änderung bauen: Scheiterte das erst am
	// Ende, bliebe der neue Port für alle offen.
	narrow, fwWarnings, err := plan.firewallNarrow(server, s.ipAllowlistExpand, s.lcmListeners)
	if err != nil {
		return "", fmt.Errorf("portwechsel abgebrochen, am server wurde nichts geändert: %w", err)
	}
	closePort, err := plan.firewallClose(server, s.ipAllowlistExpand, s.lcmListeners)
	if err != nil {
		return "", fmt.Errorf("portwechsel abgebrochen, am server wurde nichts geändert: %w", err)
	}
	if !server.IsAgent() {
		if err := s.ensurePortSwitchable(conn, server, plan); err != nil {
			return "", err
		}
	}
	change := &sshPortChange{s: s, server: server, actor: actor, plan: plan, closePort: closePort, conn: conn}
	defer func() { _ = change.conn.Close() }() // nach einem Abriss eine andere als conn

	// 1. Neuen Port in der Firewall öffnen (alter bleibt vorerst offen).
	if err := change.step("Firewall: neuen Port öffnen", plan.firewallOpen); err != nil {
		return change.abort(fmt.Errorf("firewall (neuer port): %w", err))
	}
	// 2. sshd auf beide Ports legen (Übergang), Root-Login-Zustand erhalten.
	if err := change.step("sshd: Übergang (alt+neu)", plan.transition); err != nil {
		return change.abort(change.explainSELinux(fmt.Errorf("sshd-übergangskonfiguration: %w", err)))
	}
	// 3. Verifizieren: erreicht LCM den Server auf dem neuen Port? Beim Agent
	// gibt es keine SSH-Verbindung von LCM - dort zählt, dass sshd auf dem
	// Server selbst auf dem neuen Port lauscht.
	if err := s.verifySSHPortFor(conn, server, newPort); err != nil {
		return change.abort(change.explainSELinux(fmt.Errorf("der neue Port %d ist nicht erreichbar: %w", newPort, err)))
	}
	// 4. Übernehmen: DB aktualisieren, dann sshd endgültig auf den neuen Port.
	if err := change.savePort(); err != nil {
		return change.abort(fmt.Errorf("neuen Port speichern: %w", err))
	}
	if err := change.step("sshd: endgültig auf neuen Port", plan.final); err != nil {
		return change.abort(fmt.Errorf("sshd-endkonfiguration: %w", err))
	}
	s.audit.Log(actor, "server.ssh-port", "server", id, fmt.Sprintf("%s: SSH-Port %d → %d", server.Name, oldPort, newPort))
	// Firewall auf den neuen Port verengen (alten Port schließen) - volle
	// Neu-Anwendung des Regelsatzes mit dem neuen SSH-Port.
	for _, w := range fwWarnings {
		fmt.Fprintf(&change.log, "%s\n", w)
	}
	if err := change.insist("Firewall: auf neuen Port verengen", narrow); err != nil {
		return change.log.String(), fmt.Errorf("SSH läuft jetzt auf Port %d, aber die Firewall ließ sich nicht anpassen. "+
			"Womöglich ist sie aus, oder die Ports %d und %d sind für alle offen. Wende die Firewall-Regeln des Servers erneut an: %w", newPort, oldPort, newPort, err)
	}
	fmt.Fprintf(&change.log, "\nSSH-Port erfolgreich auf %d umgestellt.\n", newPort)
	return change.log.String(), nil
}

// sshPortChange führt die Schritte eines Portwechsels aus und sammelt ihre
// Ausgabe.
type sshPortChange struct {
	s         *ServerService
	server    *domain.Server
	actor     string
	plan      sshPortPlan
	closePort string // siehe firewallClose
	conn      sshx.Conn
	saved     bool // der neue Port steht schon in der DB
	log       strings.Builder
}

// savePort speichert den neuen Port.
func (c *sshPortChange) savePort() error {
	moved := onSSHPort(c.server, c.plan.newPort)
	err := c.s.servers.UpdateFields(c.server.ID, map[string]any{"ssh_port": c.plan.newPort, "own_host": moved.OwnHost && !c.s.inContainer()})
	c.saved = err == nil
	return err
}

// unsavePort speichert wieder den alten Port.
func (c *sshPortChange) unsavePort() error {
	if !c.saved {
		return nil
	}
	return c.s.servers.UpdateFields(c.server.ID, map[string]any{"ssh_port": c.plan.oldPort, "own_host": c.server.OwnHost})
}

// step führt einen Schritt aus. Ein leerer entfällt.
func (c *sshPortChange) step(label, cmd string) error {
	if cmd == "" {
		return nil
	}
	out, code, err := c.conn.Run(privRun(c.server, cmd))
	fmt.Fprintf(&c.log, "### %s\n%s\n", label, out)
	if err != nil || code != 0 {
		return errOrCode(err, code)
	}
	return nil
}

// insist ist step für Schritte, die nicht ausfallen dürfen: Scheitert einer,
// folgt ein zweiter Versuch. Ist die Verbindung beim Wechsel abgerissen, läuft
// er über eine neue. Die Schritte setzen einen Zielzustand, doppelt schaden sie
// nicht.
func (c *sshPortChange) insist(label, cmd string) error {
	err := c.step(label, cmd)
	if err == nil {
		return nil
	}
	if _, _, lost := c.conn.Run("true"); lost != nil {
		if dialErr := c.redial(); dialErr != nil {
			return fmt.Errorf("%w (neue Verbindung: %w)", err, dialErr)
		}
	}
	return c.step(label+" (zweiter Versuch)", cmd)
}

// redial verbindet neu. Welcher Port gerade gilt, ist mitten im Wechsel offen.
// Der Platz der ersten Verbindung bleibt belegt, damit kein Job dazwischenkommt.
func (c *sshPortChange) redial() error {
	var errs []error
	for _, port := range []int{c.plan.oldPort, c.plan.newPort} {
		at := *c.server
		at.SSHPort = port
		conn, err := c.s.dial(&at)
		if err == nil {
			c.conn = c.s.recorder.Record(conn, SessionContext{
				ServerID: at.ID, Actor: c.actor, Purpose: "ssh-port-change", Host: at.Host, User: at.ServiceUser,
			})
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// abort nimmt einen gescheiterten Wechsel zurück und sagt, was dabei offen
// blieb.
func (c *sshPortChange) abort(cause error) (string, error) {
	state := fmt.Sprintf("der alte Port %d bleibt aktiv", c.plan.oldPort)
	// Zuerst der gespeicherte Port: Noch lauscht sshd auf beiden.
	unsaved := c.unsavePort()
	err := c.insist("sshd: Rollback auf alten Port", c.plan.rollback)
	if err != nil && !c.onlyOldPort() {
		// Die Freigabe des neuen Ports bleibt: sshd lauscht womöglich nur noch dort.
		state = fmt.Sprintf("sshd ließ sich nicht auf Port %d zurückstellen, prüfe die SSH-Einstellungen am Server", c.plan.oldPort)
	} else {
		err = c.insist("Firewall: neuen Port wieder schließen", c.closePort)
	}
	if err != nil {
		if c.closePort != "" {
			state += fmt.Sprintf(". Port %d ist womöglich noch für alle offen, wende die Firewall-Regeln des Servers erneut an", c.plan.newPort)
		}
		state += fmt.Sprintf(" (%v)", err)
	}
	if unsaved != nil {
		state += fmt.Sprintf(". In LCM steht noch Port %d, trage dort %d ein (%v)", c.plan.newPort, c.plan.oldPort, unsaved)
	}
	return c.log.String(), fmt.Errorf("portwechsel abgebrochen, %s: %w", state, cause)
}

// onlyOldPort: Der Rückbau meldet einen Fehler, sshd lauscht aber wie vor dem
// Wechsel, etwa weil schon der erste Schritt nichts geändert hat.
func (c *sshPortChange) onlyOldPort() bool {
	oldUp, err := listensOn(c.conn, c.server, c.plan.oldPort)
	if err != nil || !oldUp {
		return false
	}
	newUp, err := listensOn(c.conn, c.server, c.plan.newPort)
	return err == nil && !newUp
}

// sshPortPlan sind die Schritte von ChangeSSHPort. Lauf und Befehlsvorschau
// bauen sie mit planSSHPort. Die Firewall-Schritte sind leer, wenn auf dem
// Server keine (von LCM verwaltbare) Firewall aktiv ist.
type sshPortPlan struct {
	oldPort, newPort int
	firewallActive   bool
	firewallOpen     string // 1. neuen Port öffnen; leer, wenn er schon für alle offen ist
	transition       string // 2. sshd auf alt+neu
	rollback         string // nur wenn ein Schritt scheitert: sshd zurück auf alt
	final            string // 4. sshd nur noch auf neu
}

func (p sshPortPlan) unchanged() bool { return p.newPort == p.oldPort }

// onSSHPort ist der Eintrag nach dem Wechsel auf port. Es bleibt dieselbe
// Maschine, der LCM-Host also der LCM-Host.
func onSSHPort(server *domain.Server, port int) domain.Server {
	moved := *server
	moved.OwnHost = server.IsLcmHost()
	moved.SSHPort = port
	return moved
}

// firewallNarrow baut die Neu-Anwendung des Regelsatzes mit dem neuen
// SSH-Port und den aufgelösten Allowlists. Auf dem LCM-Host bleiben dabei
// dessen eigene Ports offen.
func (p sshPortPlan) firewallNarrow(server *domain.Server, expand func([]uint) ([]string, error), own func() ([]domain.ListeningPort, error)) (string, []string, error) {
	return p.firewallAt(server, p.newPort, expand, own)
}

// firewallClose nimmt die Freigabe aus Schritt 1 zurück, wenn der Wechsel
// scheitert. Bei ufw und firewalld fällt nur der eine Eintrag weg. Hat der Port
// dort schon eine eigene Regel, ginge sie mit verloren; dann kommt der ganze
// Satz mit dem alten Port neu, ebenso bei nftables, wo die Tabelle LCM gehört.
func (p sshPortPlan) firewallClose(server *domain.Server, expand func([]uint) ([]string, error), own func() ([]domain.ListeningPort, error)) (string, error) {
	if p.firewallOpen == "" {
		return "", nil
	}
	rules, err := withOwnPorts(server, firewallRulesFromServer(server), firewallRulesFromServer(server), own)
	if err != nil {
		return "", err
	}
	ruled := slices.ContainsFunc(rules, func(r domain.FirewallRule) bool { return r.Port == p.newPort && r.Proto == "tcp" })
	if fw := firewallBackendOf(server, firewallBackendFor(server)); fw.removePortCmd != nil && !ruled {
		return fw.removePortCmd(p.newPort), nil
	}
	script, _, err := p.firewallAt(server, p.oldPort, expand, own)
	return script, err
}

// firewallAt baut den ganzen Regelsatz mit SSH auf port.
func (p sshPortPlan) firewallAt(server *domain.Server, port int, expand func([]uint) ([]string, error), own func() ([]domain.ListeningPort, error)) (string, []string, error) {
	if !p.firewallActive {
		return "", nil, nil
	}
	moved := onSSHPort(server, port)
	sshRule, applied, warnings, err := expandServerRules(&moved, firewallRulesFromServer(server), expand, own)
	if err != nil {
		return "", nil, fmt.Errorf("allowlists auflösen: %w", err)
	}
	return firewallBackendOf(server, firewallBackendFor(server)).enableScript(sshRule, applied), warnings, nil
}

// planSSHPort prüft Server und Port und baut die Skripte des Wechsels.
// Nicht auf RouterOS (siehe planSSHRootLogin).
func planSSHPort(server *domain.Server, newPort int) (sshPortPlan, error) {
	if err := ensureNotRouterOS(server); err != nil {
		return sshPortPlan{}, err
	}
	if newPort < 1 || newPort > 65535 {
		return sshPortPlan{}, fmt.Errorf("ungültiger SSH-Port %d (erlaubt: 1-65535)", newPort)
	}
	oldPort := server.SSHPort
	if oldPort == 0 {
		oldPort = 22
	}
	plan := sshPortPlan{oldPort: oldPort, newPort: newPort}
	if newPort == oldPort {
		return plan, nil
	}
	root := server.SSHRootLoginDisabled
	plan.transition = sshOptionsApplyCmd(server, root, []int{oldPort, newPort})
	plan.rollback = sshOptionsApplyCmd(server, root, []int{oldPort})
	plan.final = sshOptionsApplyCmd(server, root, []int{newPort})
	plan.firewallActive = server.FirewallActive && !server.IsProxmox()
	if plan.firewallActive && !openForAll(firewallRulesFromServer(server), newPort) {
		// Firewall-Backend des Servers (ufw/firewalld/nftables) - die Kommandos
		// je Backend sind gegen ein fehlendes Werkzeug abgesichert.
		plan.firewallOpen = firewallBackendOf(server, firewallBackendFor(server)).allowPortCmd(newPort)
	}
	return plan, nil
}

// openForAll: Eine Regel gibt den TCP-Port schon ohne Einschränkung frei. Ihn
// noch einmal zu öffnen und nach einem Abbruch zu schließen, nähme sie weg.
func openForAll(rules []domain.FirewallRule, port int) bool {
	return slices.ContainsFunc(rules, func(r domain.FirewallRule) bool {
		return r.Port == port && r.Proto == "tcp" && r.IPVersion == "any" && len(r.AllowlistIDs) == 0 && len(r.SourceIPs) == 0
	})
}

func (s *ServerService) verifySSHPortFor(conn sshx.Conn, server *domain.Server, port int) error {
	if server.IsAgent() {
		return verifySSHPortListening(conn, server, port)
	}
	return s.verifySSHPort(server, port)
}

// currentSSHPort liest den Port, auf dem sshd laut wirksamer Konfiguration
// lauscht (`sshd -T`). Mehrere Ports kann LCM nicht sicher umstellen.
func currentSSHPort(conn sshx.Conn, server *domain.Server) (int, error) {
	out, err := sshdPorts(conn, server)
	if err != nil {
		return 0, err
	}
	return singleSSHPort(out)
}

// sshdPorts liest die Port-Zeilen der wirksamen sshd-Konfiguration. Die
// Fehlerausgabe von `sshd -T` bleibt drin: Ohne Port-Zeile ist sie die
// einzige Auskunft, woran es lag.
func sshdPorts(conn sshx.Conn, server *domain.Server) (string, error) {
	out, _, err := conn.Run(privRun(server, "mkdir -p /run/sshd 2>/dev/null; sshd -T 2>&1"))
	if err != nil {
		return "", fmt.Errorf("ssh-port lesen: %w", err)
	}
	return out, nil
}

// parseSSHPorts holt die Ports aus der Ausgabe von `sshd -T`.
func parseSSHPorts(out string) []int {
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !strings.EqualFold(fields[0], "port") {
			continue
		}
		if p, err := strconv.Atoi(fields[1]); err == nil {
			ports = append(ports, p)
		}
	}
	return ports
}

func singleSSHPort(out string) (int, error) {
	ports := parseSSHPorts(out)
	switch len(ports) {
	case 0:
		return 0, fmt.Errorf("ssh-port nicht ermittelbar, `sshd -T` nennt keinen Port - ist ein SSH-Dienst installiert? Ausgabe: %s", strings.TrimSpace(firstLine(out)))
	case 1:
		return ports[0], nil
	default:
		return 0, fmt.Errorf("sshd lauscht auf mehreren Ports %v - LCM stellt nur einen einzelnen Port um", ports)
	}
}

// verifySSHPortListening prüft auf dem Server selbst, ob auf dem Port ein
// Dienst lauscht (bis zu fünf Sekunden, der Neustart braucht einen Moment).
// Ob der Port von außen erreichbar ist (Firewall vor dem Server, NAT), kann
// LCM über den Agent nicht sehen.
//
// Dass es sshd ist, belegt zweierlei: Der Port war vor dem Wechsel frei
// (ensurePortFree), und die wirksame sshd-Konfiguration nennt ihn.
func verifySSHPortListening(conn sshx.Conn, server *domain.Server, port int) error {
	script := fmt.Sprintf("for i in 1 2 3 4 5; do %s && exit 0; sleep 1; done; exit 1", listensOnScript(port))
	if _, code, err := conn.Run(privRun(server, script)); err != nil || code != 0 {
		return fmt.Errorf("auf dem Server lauscht nichts auf Port %d (exit %d): %w", port, code, err)
	}
	out, err := sshdPorts(conn, server)
	if err != nil {
		return err
	}
	if !slices.Contains(parseSSHPorts(out), port) {
		return fmt.Errorf("sshd nennt Port %d nicht in seiner wirksamen Konfiguration", port)
	}
	return nil
}

// ensurePortSwitchable prüft vor der ersten Änderung, was einen Wechsel per SSH
// zur Aussperrung machte: Hinter einer Weiterleitung kennt LCM den Port von sshd
// nicht und schriebe den falschen zurück. Ist der neue Port belegt, startet die
// Socket-Unit nicht mehr, auch nicht auf dem alten.
func (s *ServerService) ensurePortSwitchable(conn sshx.Conn, server *domain.Server, plan sshPortPlan) error {
	up, err := listensOn(conn, server, plan.oldPort)
	if err != nil {
		return err
	}
	if !up {
		return fmt.Errorf("auf dem Server lauscht nichts auf Port %d, LCM erreicht ihn wohl über eine Portweiterleitung - "+
			"stelle den SSH-Port am Server selbst um und trage ihn danach in LCM ein", plan.oldPort)
	}
	taken := ensurePortFree(conn, server, plan.newPort)
	if taken != nil && s.verifySSHPort(server, plan.newPort) == nil {
		return nil // dort lauscht schon sshd, von einem abgebrochenen Wechsel
	}
	return taken
}

// ensurePortFree weist einen Port ab, auf dem schon ein Dienst lauscht.
func ensurePortFree(conn sshx.Conn, server *domain.Server, port int) error {
	taken, err := listensOn(conn, server, port)
	if err == nil && taken {
		return fmt.Errorf("auf Port %d lauscht auf dem Server bereits ein anderer Dienst - wähle einen freien Port", port)
	}
	return err
}

// listensOn meldet, ob auf dem Server etwas auf dem TCP-Port lauscht.
func listensOn(conn sshx.Conn, server *domain.Server, port int) (bool, error) {
	out, code, err := conn.Run(privRun(server, listensOnScript(port)))
	if err != nil {
		return false, fmt.Errorf("port %d prüfen: %w", port, err)
	}
	if code != 0 && code != 1 {
		return false, fmt.Errorf("lauschende Ports auf dem Server nicht prüfbar: %s", strings.TrimSpace(out))
	}
	return code == 0, nil
}

// listensOnScript endet mit 0, wenn auf dem Server ein TCP-Socket auf dem Port
// lauscht, mit 1, wenn nicht, und mit 2, wenn weder ss noch netstat da ist -
// ohne Werkzeug wäre jeder Port „frei". `[:.]` vor und Leerraum nach der
// Zahl: 22 trifft nicht 2222. Ohne `-H`: ältere ss kennen es nicht, und die
// Kopfzeile trifft das Muster nicht.
func listensOnScript(port int) string {
	return fmt.Sprintf("{ if command -v ss >/dev/null 2>&1; then L=$(ss -ltn); "+
		"elif command -v netstat >/dev/null 2>&1; then L=$(netstat -ltn); "+
		"else echo 'weder ss noch netstat vorhanden' >&2; exit 2; fi; "+
		"printf '%%s\\n' \"$L\" | grep -qE '[:.]%d[[:space:]]'; }", port)
}

// ensureNoForeignPortLines weist den Portwechsel ab, wenn ein Port außerhalb
// des LCM-Drop-ins steht (Hauptdatei oder fremdes Drop-in). Port-Zeilen
// summieren sich in sshd: Der alte Port bliebe neben dem neuen offen, und LCM
// schlösse ihn in der Firewall, während sshd dort weiter lauscht.
func ensureNoForeignPortLines(conn sshx.Conn, server *domain.Server) error {
	script := fmt.Sprintf("for f in /etc/ssh/sshd_config /usr/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do "+
		"[ \"$f\" = %s ] && continue; [ -f \"$f\" ] && grep -HiE '^[[:space:]]*Port[[:space:]]' \"$f\"; done; true", sshOptionsDropinPath)
	out, _, err := conn.Run(privRun(server, script))
	if err != nil {
		return fmt.Errorf("sshd-konfiguration lesen: %w", err)
	}
	if lines := strings.TrimSpace(out); lines != "" {
		return fmt.Errorf("der SSH-Port steht auch außerhalb von LCM (%s) - sshd lauschte sonst weiter auf dem alten Port. "+
			"Zeile dort entfernen oder auskommentieren, dann erneut umstellen", strings.ReplaceAll(lines, "\n", "; "))
	}
	return nil
}

// verifySSHPort baut eine kurze Test-Key-Verbindung auf dem angegebenen Port
// auf (striktes Host-Key-Checking) und führt ein harmloses Kommando aus - der
// Beweis, dass sich LCM nach dem Portwechsel weiter anmelden kann.
func (s *ServerService) verifySSHPort(server *domain.Server, port int) error {
	privPEM, err := s.cipher.DecryptString(server.PrivateKeyEnc)
	if err != nil {
		return fmt.Errorf("private key entschlüsseln: %w", err)
	}
	conn, err := s.dialer.DialKey(server.Host, port, server.ServiceUser, privPEM, server.HostKeyFingerprint)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, code, err := conn.Run("true"); err != nil || code != 0 {
		return fmt.Errorf("testkommando fehlgeschlagen (exit %d): %w", code, err)
	}
	return nil
}
