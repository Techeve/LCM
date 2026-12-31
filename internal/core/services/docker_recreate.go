package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

// Standalone-Container neu erstellen (Regel docker-container-update). Docker
// kennt dafür kein eigenes Kommando. Die Konfiguration kommt deshalb aus
// `docker inspect` und geht als Create-Anfrage an die Engine-API - so bleiben
// Ports, Volumes, Umgebung, Netz, Neustart-Regel und Rechte erhalten, ohne dass
// eine Auswahl von docker-run-Flags nachgebaut werden müsste.

// inspectedContainer ist der Teil von `docker inspect` (ein Eintrag des
// JSON-Arrays), den die Neuerstellung braucht. Config und HostConfig bleiben
// roh, damit alle Felder unverändert übernommen werden.
type inspectedContainer struct {
	ID         string                     `json:"Id"`
	Config     map[string]json.RawMessage `json:"Config"`
	HostConfig map[string]json.RawMessage `json:"HostConfig"`
	Mounts     []inspectedMount           `json:"Mounts"`
	Networks   struct {
		Networks map[string]struct {
			Aliases []string `json:"Aliases"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

type inspectedMount struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

// inspectImageRef liefert den Image-Namen, mit dem der Container erstellt
// wurde (Config.Image, leer, wenn er nur eine Image-ID trägt), und ob Docker
// den Container beim Anhalten löscht (--rm).
func inspectImageRef(inspectOut string) (ref string, autoRemove bool, err error) {
	var list []struct {
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
		HostConfig struct {
			AutoRemove bool `json:"AutoRemove"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal([]byte(inspectOut), &list); err != nil {
		return "", false, fmt.Errorf("docker inspect nicht lesbar: %w", err)
	}
	if len(list) != 1 {
		return "", false, fmt.Errorf("docker inspect lieferte %d container statt 1", len(list))
	}
	return list[0].Config.Image, list[0].HostConfig.AutoRemove, nil
}

// recreateBody baut den Create-Request (POST /containers/create) aus dem
// inspect-Stand eines Containers. ref ist das neue Image, auf dem der Container
// laufen soll. Anonyme Volumes (aus dem Image) werden mit ihrem vorhandenen
// Namen übernommen, damit ihre Daten am Container hängen bleiben.
func recreateBody(inspectOut, ref string) ([]byte, error) {
	var list []inspectedContainer
	if err := json.Unmarshal([]byte(inspectOut), &list); err != nil {
		return nil, fmt.Errorf("docker inspect nicht lesbar: %w", err)
	}
	if len(list) != 1 {
		return nil, fmt.Errorf("docker inspect lieferte %d container statt 1", len(list))
	}
	c := list[0]

	hostConfig := c.HostConfig
	mounts, err := recreateMounts(hostConfig, c.Mounts)
	if err != nil {
		return nil, err
	}
	if len(mounts) > 0 {
		raw, err := rawJSON(mounts)
		if err != nil {
			return nil, err
		}
		hostConfig["Mounts"] = raw
	}

	// Die Container-ID wird bei der Neuerstellung neu vergeben; ihr Kurzname
	// als Netz-Alias würde nicht mehr passen und wird deshalb weggelassen.
	shortID := c.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	endpoints := map[string]map[string]any{}
	for net, ep := range c.Networks.Networks {
		aliases := []string{}
		for _, a := range ep.Aliases {
			if a != shortID {
				aliases = append(aliases, a)
			}
		}
		endpoints[net] = map[string]any{"Aliases": aliases}
	}

	body := make(map[string]json.RawMessage, len(c.Config)+3)
	for k, v := range c.Config {
		body[k] = v
	}
	fields := map[string]any{
		"Image":            ref,
		"HostConfig":       hostConfig,
		"NetworkingConfig": map[string]any{"EndpointsConfig": endpoints},
	}
	for k, v := range fields {
		raw, err := rawJSON(v)
		if err != nil {
			return nil, err
		}
		body[k] = raw
	}
	return json.Marshal(body)
}

// recreateMounts liefert HostConfig.Mounts der neuen Anfrage. Die Einträge aus
// --mount bleiben unverändert; nur ein Volume ohne Source bekommt den
// vorhandenen Namen, sonst legte Docker ein leeres an. Ergänzt werden die
// Volumes, die nirgends im HostConfig stehen (anonyme aus dem Image, aus
// --volumes-from), damit ihre Daten am Container bleiben.
func recreateMounts(hostConfig map[string]json.RawMessage, current []inspectedMount) ([]any, error) {
	var declared []map[string]json.RawMessage
	var targets []struct{ Type, Source, Target string }
	if raw, ok := hostConfig["Mounts"]; ok {
		if err := errors.Join(json.Unmarshal(raw, &declared), json.Unmarshal(raw, &targets)); err != nil {
			return nil, fmt.Errorf("mounts nicht lesbar: %w", err)
		}
	}
	volumes := map[string]inspectedMount{}
	for _, m := range current {
		if m.Type == "volume" && m.Name != "" {
			volumes[path.Clean(m.Destination)] = m
		}
	}
	covered := bindAndTmpfsTargets(hostConfig)
	var out []any
	for i, m := range declared {
		target := path.Clean(targets[i].Target)
		if v, ok := volumes[target]; ok && targets[i].Type == "volume" && targets[i].Source == "" {
			name, err := rawJSON(v.Name)
			if err != nil {
				return nil, err
			}
			m["Source"] = name
		}
		covered[target] = true
		out = append(out, m)
	}
	for _, m := range current {
		if m.Type == "volume" && m.Name != "" && !covered[path.Clean(m.Destination)] {
			out = append(out, map[string]any{"Type": "volume", "Source": m.Name, "Target": m.Destination, "ReadOnly": !m.RW})
		}
	}
	return out, nil
}

// bindAndTmpfsTargets sind die Ziele, die -v (Binds) und --tmpfs belegen.
func bindAndTmpfsTargets(hostConfig map[string]json.RawMessage) map[string]bool {
	var binds []string
	var tmpfs map[string]string
	_ = json.Unmarshal(hostConfig["Binds"], &binds)
	_ = json.Unmarshal(hostConfig["Tmpfs"], &tmpfs)
	targets := map[string]bool{}
	for _, b := range binds {
		if parts := strings.Split(b, ":"); len(parts) >= 2 {
			targets[path.Clean(parts[1])] = true
		}
	}
	for target := range tmpfs {
		targets[path.Clean(target)] = true
	}
	return targets
}

// recreateScript baut den Umbau eines Containers als eine Shell-Zeile. Der
// alte Container wird nur umbenannt (NAME.lcm-old); erst wenn der neue läuft,
// wird er entfernt. Scheitert ein Schritt, kommt der alte zurück und läuft
// wieder. Liegt NAME.lcm-old noch von früher da, bricht das Skript vor dem
// Stoppen ab. Das überholte Image löscht `docker image rm` ohne -f: Ist es noch
// von einem anderen Container genutzt oder noch getaggt, bleibt es stehen.
//
// Die Create-Anfrage liest das Skript von stdin: Sie enthält die Umgebung des
// Containers, und die gehört in keine Befehlszeile. Die Schritte davor lesen
// deshalb aus /dev/null.
//
// Das Create geht per curl an den Docker-Socket. Das braucht Root-Zugriff auf den
// Socket und läuft deshalb nicht im eingeschränkten Modus: curl steht dort nicht
// auf der sudo-Whitelist (siehe restrictedAllowsRule). `docker system dial-stdio`
// als Ersatz taugt nicht: Schließt stdin nach der Anfrage, bricht der Daemon sie
// ab (HTTP 500 ohne Inhalt), und der Kanal müsste bis zur Antwort offen bleiben.
func recreateScript(name, ref, oldImageID string) string {
	n := shellQuote(name)
	old := shellQuote(name + ".lcm-old")
	create := "curl -sS --fail --unix-socket /var/run/docker.sock -H 'Content-Type: application/json' " +
		"-X POST --data-binary @- " + shellQuote("http://localhost/containers/create?name="+name) + " >/dev/null"
	cleanup := "docker rm " + old + " >/dev/null"
	if oldImageID != "" {
		cleanup += "; docker image rm " + shellQuote(oldImageID) + " >/dev/null 2>&1 || true"
	}
	leftover := shellQuote("LCM-FEHLER: Container " + name + ".lcm-old ist schon vorhanden (Rest eines früheren Laufs?) - " +
		name + " bleibt unverändert. Den Rest prüfen und entfernen, dann erneut aktualisieren.")
	restarted := shellQuote("LCM-FEHLER: " + name + " ließ sich nicht anhalten und umbenennen - der Container läuft wieder wie vorher.")
	stopped := shellQuote("LCM-FEHLER: " + name + " ließ sich nicht umbenennen und nicht wieder starten - bitte von Hand starten.")
	return strings.Join([]string{
		"if docker container inspect " + old + " >/dev/null 2>&1 </dev/null; then echo " + leftover + "; exit 1; fi",
		"docker pull " + shellQuote(ref) + " >/dev/null </dev/null || exit 1",
		"docker stop " + n + " >/dev/null </dev/null && docker rename " + n + " " + old + " </dev/null || " +
			"{ if docker start " + n + " >/dev/null </dev/null; then echo " + restarted + "; else echo " + stopped + "; fi; exit 1; }",
		"if " + create + " && docker start " + n + " >/dev/null; then " + cleanup + ";" +
			" else docker rm -f " + n + " >/dev/null 2>&1; docker rename " + old + " " + n + " >/dev/null;" +
			" docker start " + n + " >/dev/null 2>&1; exit 1; fi",
	}, "; ")
}

// rawJSON kodiert einen Wert als rohes JSON-Feld.
func rawJSON(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("create-anfrage kodieren: %w", err)
	}
	return b, nil
}
