package services

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// ErrNoAptCacheURL: Anbindung angefordert, aber in den globalen Einstellungen
// ist keine APT-Cache-URL hinterlegt.
var ErrNoAptCacheURL = errors.New("kein APT-Cache gewählt oder hinterlegt - bitte unter Einstellungen → APT-Cache anlegen")

// ErrAptCacheNotChosen: Mehrere Caches, aber keiner gewählt - geraten wird nicht.
var ErrAptCacheNotChosen = errors.New("mehrere APT-Caches, wähle in der Regel oder Aktion einen aus")

// aptProxyDropin ist das von LCM verwaltete apt-Drop-in, das APT-Anfragen über
// den zentralen Cache leitet.
//
// HTTPS ist dabei NICHT selbstverständlich: apt-cacher-ng lässt CONNECT-Tunnel
// nur zu, wenn `PassThroughPattern` gesetzt ist - in der Standardkonfiguration
// ist die Direktive auskommentiert. Bis hierher setzte LCM trotzdem beide
// Richtungen, und jede HTTPS-Paketquelle starb an „403 CONNECT denied": auf
// den angebundenen Systemen fielen Docker, Trivy und sogar LCMs eigenes Repo
// stillschweigend aus Inventar, Update- und CVE-Sicht (R2-038). Deshalb wird
// die Fähigkeit jetzt gemessen statt vorausgesetzt.
const aptProxyDropin = "/etc/apt/apt.conf.d/02lcm-apt-cache"

// aptProxyDropinBody baut den Drop-in-Inhalt. Ohne CONNECT-Tunnel bleibt HTTPS
// bewusst am Proxy vorbei (DIRECT) - lieber ungecacht als unerreichbar.
//
// Doppelte Anführungszeichen wörtlich (das printf-Format steht im Skript in
// einfachen Quotes) - ein \" würde dash-printf literal ausgeben und apt sähe
// "Unsupported proxy \http://…" (Live-Befund).
func aptProxyDropinBody(cacheURL string, https bool) string {
	if https {
		return fmt.Sprintf(`Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n`, cacheURL, cacheURL)
	}
	return fmt.Sprintf(`Acquire::http::Proxy "%s";\nAcquire::https::Proxy "DIRECT";\n`, cacheURL)
}

// aptProxyEnableScript schreibt das Drop-in und belegt seine Tauglichkeit mit
// einem echten apt-Update. Kann der Cache keine HTTPS-Tunnel, fällt LCM auf
// „nur HTTP" zurück und sagt das; bleiben danach Quellen kaputt, wird das
// Drop-in entfernt - der Server bleibt arbeitsfähig.
//
// Entscheidend ist die Auswertung der AUSGABE: `apt-get update` endet auch
// dann mit exit 0, wenn einzelne Quellen mit „Err:" scheitern. Genau daran lag
// es, dass LCM eine halb kaputte Anbindung als Erfolg meldete (R2-038).
//
// Der Funktionstest am Ende verlangt zusätzlich, dass überhaupt eine
// Paketquelle über den Cache geladen wurde (Hit/Get) - ein Update, das nichts
// lädt, belegt keinen funktionierenden Cache. Ausgewertet wird mit LC_ALL=C:
// Auf einem deutschen System schreibt apt „Fehl:" und „OK:", und die Prüfung
// liefe ins Leere.
func aptProxyEnableScript(cacheURL string) string {
	return strings.Join([]string{
		fmt.Sprintf("printf '%s' > %s", aptProxyDropinBody(cacheURL, true), aptProxyDropin),
		"LCM_OUT=$(LC_ALL=C apt-get update 2>&1)",
		"LCM_MODE='HTTP und HTTPS'",
		// Erkennt der Cache CONNECT nicht, meldet er 403 - dann HTTPS direkt.
		`if printf '%s' "$LCM_OUT" | grep -qiE 'CONNECT denied|Invalid response from proxy'; then`,
		fmt.Sprintf("  printf '%s' > %s", aptProxyDropinBody(cacheURL, false), aptProxyDropin),
		"  LCM_OUT=$(LC_ALL=C apt-get update 2>&1)",
		"  LCM_MODE='nur HTTP - der Cache erlaubt keine HTTPS-Tunnel (PassThroughPattern nicht gesetzt), HTTPS-Quellen laufen daher ungecacht direkt'",
		"fi",
		// Jetzt zählt die Ausgabe, nicht der Exit-Code.
		`if printf '%s' "$LCM_OUT" | grep -qE '^(Err|E):'; then`,
		fmt.Sprintf("  rm -f %s", aptProxyDropin),
		"  apt-get update >/dev/null 2>&1 || true",
		`  printf '%s\n' "$LCM_OUT" | grep -E '^(Err|E|W): ' | head -n 10`,
		"  echo 'LCM: apt-update ueber den cache meldete fehlerhafte paketquellen - drop-in wieder entfernt'",
		"  exit 1",
		"fi",
		`LCM_SRC=$(printf '%s\n' "$LCM_OUT" | grep -cE '^(Hit|Get):')`,
		`if [ "$LCM_SRC" -eq 0 ]; then`,
		fmt.Sprintf("  rm -f %s", aptProxyDropin),
		"  apt-get update >/dev/null 2>&1 || true",
		"  echo 'LCM: funktionstest fehlgeschlagen - keine paketquelle ueber den cache geladen; drop-in wieder entfernt'",
		"  exit 1",
		"fi",
		`echo "LCM: funktionstest bestanden - $LCM_SRC paketquelle(n) ueber den cache geladen"`,
		fmt.Sprintf(`echo "LCM: apt-anfragen laufen jetzt ueber den cache %s ($LCM_MODE)"`, cacheURL),
	}, "\n")
}

// aptProxyDisableScript entfernt das Drop-in - APT spricht wieder direkt.
func aptProxyDisableScript() string {
	return fmt.Sprintf("rm -f %s && echo 'LCM: apt-cache-anbindung entfernt'", aptProxyDropin)
}

// aptProxyStatusCommand gibt das Drop-in aus (leer = nicht angebunden).
func aptProxyStatusCommand() string {
	return "cat " + aptProxyDropin + " 2>/dev/null || true"
}

// reAptProxyURL liest die Cache-Adresse aus dem Drop-in.
var reAptProxyURL = regexp.MustCompile(`Acquire::http::Proxy "([^"]+)"`)

// parseAptProxyDropin meldet, ob das Drop-in besteht, und auf welchen Cache
// es zeigt.
func parseAptProxyDropin(out string) (active bool, cacheURL string) {
	if m := reAptProxyURL.FindStringSubmatch(out); m != nil {
		return true, m[1]
	}
	return strings.TrimSpace(out) != "", ""
}

// ConfigureAptProxy bindet einen Server an den zentralen APT-Cache an
// (enable) oder löst ihn davon (disable). Synchrone Aktion mit Output,
// Muster ConfigureFirewall/HardenSSH.
//
// cacheID wählt den Cache aus Einstellungen → APT-Cache (0 = der einzige,
// wenn es genau einen gibt).
func (s *ServerService) ConfigureAptProxy(scope repositories.AccessScope, id uint, enable bool, cacheID uint, actor string) (string, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return "", err
	}
	script, cacheURL, err := s.planAptProxy(server, enable, cacheID)
	if err != nil {
		return "", err
	}

	conn, err := s.connectRec(server, "apt-proxy", actor)
	if err != nil {
		return "", fmt.Errorf("verbindung: %w", err)
	}
	defer conn.Close()

	output, code, runErr := conn.Run(privRun(server, script))
	output = redactSecrets(hideCacheLogin(output, cacheURL))
	if runErr != nil {
		return output, runErr
	}
	if code != 0 {
		return output, fmt.Errorf("apt-cache-anbindung fehlgeschlagen (exit %d): %s", code, summarize(output))
	}
	_ = s.servers.UpdateFields(id, map[string]any{"apt_proxy_active": enable, "apt_proxy_url": cacheURL})
	verb := "getrennt"
	if enable {
		verb = "angebunden"
	}
	if !enable {
		if hint := s.aptProxyEnforceHint(id); hint != "" {
			output += hint
		}
	}
	s.audit.Log(actor, "server.apt-proxy", "server", id, server.Name+": "+verb)
	return output, nil
}

// planAptProxy wählt den Cache und baut das Skript der Anbindung bzw.
// Trennung - für den Lauf und die Befehlsvorschau gleich. Der zweite
// Rückgabewert ist die Adresse des Caches (leer beim Trennen).
func (s *ServerService) planAptProxy(server *domain.Server, enable bool, cacheID uint) (string, string, error) {
	if err := ensureNotRouterOS(server); err != nil {
		return "", "", err
	}
	if !enable {
		return rootStep(server.RestrictedSudo, aptProxyDisableScript(), "apt-proxy", "off"), "", nil
	}
	if s.aptCacheURL == nil {
		return "", "", ErrNoAptCacheURL
	}
	cacheURL, err := s.aptCacheURL(cacheID)
	if err != nil {
		return "", "", err
	}
	return aptProxyEnableCmd(server, cacheURL), cacheURL, nil
}

// aptProxyEnableCmd bindet den Server an den Cache an. Im eingeschränkten Modus
// schreibt das Drop-in der LCM-Helper (validiert die URL, gleiche
// apt-update-Probe mit Rollback) - Aktion, Gruppen-Regel und Durchsetzung
// gehen alle diesen Weg.
func aptProxyEnableCmd(server *domain.Server, cacheURL string) string {
	return rootStep(server.RestrictedSudo, aptProxyEnableScript(cacheURL), "apt-proxy", cacheURL)
}

// hideCacheLogin nimmt die Zugangsdaten des Caches aus einer Ausgabe: das
// Skript und der Helper nennen die Adresse, die ganz auf dem Server landet.
func hideCacheLogin(output, cacheURL string) string {
	if cacheURL == "" {
		return output
	}
	return strings.ReplaceAll(output, cacheURL, domain.WithoutUserinfo(cacheURL))
}

// aptProxyEnforceHint warnt beim Trennen, wenn eine aktive apt-proxy-
// Grundsatz-Regel den Server beim nächsten Health-Check wieder an den Cache
// anbinden würde - sonst wirkte die Trennung „unerklärlich" nur ein paar
// Minuten. Rein informativ; die Trennung selbst wird nicht verhindert.
func (s *ServerService) aptProxyEnforceHint(id uint) string {
	if s.groups == nil {
		return ""
	}
	rules, err := s.groups.FindEnforceRulesForServer(id)
	if err != nil {
		return ""
	}
	var hints []string
	for i := range rules {
		if rules[i].Type == domain.RuleTypeAptProxy {
			hints = append(hints, fmt.Sprintf(
				"\nLCM: ACHTUNG - die Grundsatz-Regel %q bindet diesen Server beim nächsten Health-Check wieder an den APT-Cache an. Für eine dauerhafte Trennung die Regel in der Gruppe deaktivieren oder löschen.",
				rules[i].Name))
		}
	}
	return strings.Join(hints, "")
}
