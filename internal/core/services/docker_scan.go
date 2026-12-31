package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Docker-Inventar-Kommandos. `--format '{{json .}}'` liefert eine
// JSON-Zeile pro Eintrag (stabil seit Docker 17.06, geprüft bis 27.x).
// Podman ist bewusst außen vor - dessen JSON-Ausgabe weicht ab.
const (
	// dockerPSCmd listet ALLE Container (auch gestoppte) mit voller ID.
	dockerPSCmd = `docker ps -a --no-trunc --format '{{json .}}' 2>/dev/null`
	// dockerInspectCmd liefert Compose-Labels + Image-ID je Container als
	// Tab-Zeile. `docker ps` selbst gibt Labels nur komma-separiert aus -
	// bei config_files (selbst kommagetrennt!) nicht sicher parsebar,
	// daher der Umweg über inspect mit festem Template. `index` toleriert
	// fehlende Labels (leerer String statt Fehler), xargs -r toleriert
	// null Container. "|| true": Verschwindet ein Container zwischen den beiden
	// Befehlen, endet inspect mit 1, die übrigen Zeilen stimmen trotzdem.
	dockerInspectCmd = `docker ps -aq | xargs -r docker inspect --format '{{.Id}}{{"\t"}}{{index .Config.Labels "com.docker.compose.project"}}{{"\t"}}{{index .Config.Labels "com.docker.compose.service"}}{{"\t"}}{{index .Config.Labels "com.docker.compose.project.working_dir"}}{{"\t"}}{{index .Config.Labels "com.docker.compose.project.config_files"}}{{"\t"}}{{.Image}}{{"\t"}}{{.Config.Image}}' 2>/dev/null || true`
	// dockerImagesCmd listet Images mit Manifest-Digest - die
	// Vergleichsbasis für den zentralen Registry-Update-Check.
	dockerImagesCmd = `docker images --no-trunc --digests --format '{{json .}}' 2>/dev/null`
	// dockerUntaggedCmd liefert je Image ohne Tag ID, Größe und früheren
	// RepoDigest - daraus ergibt sich das Repository ("nginx@sha256:…" →
	// "nginx"). Ein Pull mit neuem Digest entzieht dem alten Image seinen Tag.
	// Je nach Docker steht es dann als "<none>" oder unter dem Repo-Namen ohne
	// Tag in `docker images` - oder fehlt dort ganz (Docker 29 mit containerd-
	// Image-Speicher); der Dangling-Filter kennt es immer. `range` statt `join`:
	// Docker liefert dort []interface{}.
	dockerUntaggedCmd = `docker images -qf dangling=true --no-trunc | xargs -r docker image inspect --format '{{.Id}}{{"\t"}}{{.Size}}{{"\t"}}{{range .RepoDigests}}{{.}} {{end}}' 2>/dev/null || true`
)

// errDockerNoAnswer: Die Listen eines gestoppten Dienstes sind leer und sähen
// aus wie ein Server ohne Container und ohne Sicherheitslücken.
var errDockerNoAnswer = errors.New("docker ließ sich nicht auslesen (läuft der docker-dienst?)")

var errDockerUnreadable = fmt.Errorf("%w, der bisherige stand bleibt", errDockerNoAnswer)

// dockerWarning ist die Protokollzeile zu einem Bestand, der nicht neu
// eingelesen werden konnte; ohne Fehler ist sie leer.
func dockerWarning(err error) string {
	if err == nil {
		return ""
	}
	return "Warnung: " + err.Error() + "\n"
}

// scanDocker erfasst das Docker-Inventar (Container + Images) über eine
// bestehende SSH-Verbindung. Docker-Kommandos brauchen root - sie laufen
// via wrapSudo unter dem Login-User. Fehlt Docker, bleibt alles leer;
// einzelne fehlschlagende Kommandos brechen den Scan nicht ab, markieren den
// Bestand aber als unlesbar (res.DockerUnreadable). Ist Docker dabei auf Dauer
// weg, zählt es als nicht vorhanden (res.DockerGone).
func scanDocker(res *scanResult, loginUser string, restricted bool, run func(label, cmd string) (string, bool)) {
	read := func(label, cmd string) string {
		out, ok := run(label, cmd)
		res.DockerUnreadable = res.DockerUnreadable || !ok
		return out
	}
	res.HasDocker = firstLine(read("has-docker", "command -v docker 2>/dev/null || true")) != ""
	if !res.HasDocker {
		return
	}
	sudo := func(cmd string) string { return wrapSudo(loginUser, restricted, cmd) }
	// Compose v2 ist ein CLI-Plugin ("docker compose"); v1 (docker-compose)
	// ist EOL und außen vor - ohne Plugin gibt es keine Projekt-Updates.
	res.HasCompose = strings.TrimSpace(read("compose", sudo("docker compose version --short 2>/dev/null || true"))) != ""
	res.DockerContainers = parseDockerPS(read("docker-ps", sudo(dockerPSCmd)))
	applyComposeLabels(res.DockerContainers, read("docker-inspect", sudo(dockerInspectCmd)))
	listed := len(res.DockerContainers)
	res.DockerContainers = slices.DeleteFunc(res.DockerContainers, vanishedContainer)
	if listed > 0 && len(res.DockerContainers) == 0 {
		res.DockerUnreadable = true // keine einzige Antwort: der Dienst ist weg
	}
	untagged := parseUntaggedImages(read("docker-untagged", sudo(dockerUntaggedCmd)))
	res.DockerImages = parseDockerImages(read("docker-images", sudo(dockerImagesCmd)), untagged)
	markImagesInUse(res.DockerImages, res.DockerContainers)
	if res.DockerUnreadable {
		dropGoneDocker(res, run)
	}
}

// dropGoneDocker behandelt auf Dauer entferntes Docker wie deinstalliertes:
// Ein übrig gebliebener Client allein ist kein Docker mehr.
func dropGoneDocker(res *scanResult, run func(label, cmd string) (string, bool)) {
	out, ok := run("docker-gone", dockerGoneCmd)
	if !ok || firstLine(out) != dockerGone {
		return
	}
	res.DockerGone, res.DockerUnreadable = true, false
	res.HasDocker, res.HasCompose = false, false
	res.DockerContainers, res.DockerImages = nil, nil
}

// parseDockerPS parst die JSON-Zeilen von `docker ps -a --format '{{json .}}'`.
// Nicht parsebare Zeilen werden übersprungen (fehlertolerant wie parseSnapList).
func parseDockerPS(out string) []domain.DockerContainer {
	var containers []domain.DockerContainer
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			ID     string `json:"ID"`
			Names  string `json:"Names"`
			Image  string `json:"Image"`
			State  string `json:"State"`
			Status string `json:"Status"`
			Ports  string `json:"Ports"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.ID == "" {
			continue
		}
		containers = append(containers, domain.DockerContainer{
			ContainerID: row.ID,
			// Bei verlinkten Containern listet Names mehrere Einträge -
			// der erste ist der eigentliche Container-Name.
			Name:   strings.SplitN(row.Names, ",", 2)[0],
			Image:  row.Image,
			State:  row.State,
			Status: row.Status,
			Ports:  row.Ports,
		})
	}
	return containers
}

// applyComposeLabels ergänzt Compose-Labels und Image-ID aus den
// Tab-Zeilen von dockerInspectCmd (Zuordnung über die volle Container-ID).
func applyComposeLabels(containers []domain.DockerContainer, out string) {
	byID := make(map[string]*domain.DockerContainer, len(containers))
	for i := range containers {
		byID[containers[i].ContainerID] = &containers[i]
	}
	for _, line := range strings.Split(out, "\n") {
		cols := strings.Split(line, "\t")
		if len(cols) < 6 {
			continue
		}
		c, ok := byID[strings.TrimSpace(cols[0])]
		if !ok {
			continue
		}
		c.ComposeProject = cleanTemplateValue(cols[1])
		c.ComposeService = cleanTemplateValue(cols[2])
		c.ComposeWorkingDir = cleanTemplateValue(cols[3])
		c.ComposeConfigFiles = cleanTemplateValue(cols[4])
		c.ImageID = strings.TrimSpace(cols[5])
		// `docker ps` nennt nur noch die ID, sobald der Tag weitergezogen ist.
		// Die Konfiguration behält den Namen, unter dem der Container startete.
		if len(cols) > 6 && strings.TrimSpace(cols[6]) != "" {
			c.Image = strings.TrimSpace(cols[6])
		}
	}
}

// vanishedContainer meldet einen Container, den inspect nicht mehr kannte: Er
// verschwand während des Auslesens. Ohne seine Labels sähe ein Compose-Container
// wie ein einzelner aus.
func vanishedContainer(c domain.DockerContainer) bool { return c.ImageID == "" }

// cleanTemplateValue normalisiert eine Go-Template-Ausgabe: Container ganz
// OHNE Labels haben eine nil-Map, und `index` auf nil liefert den String
// "<no value>" statt eines leeren Strings (im Live-Test auf Ubuntu 24.04
// bei Standalone-Containern aufgefallen).
func cleanTemplateValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "<no value>" {
		return ""
	}
	return s
}

// parseDockerImages parst die JSON-Zeilen von `docker images --digests`.
// Images ohne Tag sind überholte Fassungen (Superseded): Ein Pull mit neuem
// Digest hat ihnen den Tag entzogen. Ihr Repository steht in der Liste
// (mit Digest) oder fehlt ("<none>"); dann liefert untagged den früheren Namen,
// sonst bleibt es leer. Untagged Images, die die Liste gar nicht führt, kommen
// aus untagged dazu. Images ohne Registry-Digest (lokal gebaut oder ohne Tag)
// sind nicht gegen die Registry prüfbar → CheckStatus "local".
func parseDockerImages(out string, untagged map[string]untaggedImage) []domain.DockerImage {
	var images []domain.DockerImage
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			Repository string `json:"Repository"`
			Tag        string `json:"Tag"`
			ID         string `json:"ID"`
			Digest     string `json:"Digest"`
			Size       string `json:"Size"`
			CreatedAt  string `json:"CreatedAt"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.Repository == "" {
			continue
		}
		img := domain.DockerImage{
			Repository: row.Repository, ImageID: row.ID, SizeText: row.Size, BuiltAt: parseDockerTime(row.CreatedAt),
		}
		if row.Repository == "<none>" {
			img.Repository = untagged[row.ID].Repository
		}
		if row.Tag != "" && row.Tag != "<none>" {
			img.Tag = row.Tag
		} else {
			img.Superseded = true
		}
		if row.Digest != "" && row.Digest != "<none>" {
			img.RepoDigest = row.Digest
		} else if img.Tag == "" {
			img.RepoDigest = untagged[row.ID].Digest
		}
		if img.RepoDigest == "" || img.Tag == "" {
			img.CheckStatus = domain.DockerCheckLocal
		}
		// Ein Image mit mehreren RepoDigests steht mehrfach in der Liste.
		if key := img.Repository + "|" + img.Tag + "|" + img.ImageID; !seen[key] {
			seen[key] = true
			images = append(images, img)
		}
	}
	return append(images, unlistedUntagged(images, untagged)...)
}

// unlistedUntagged liefert die untagged Images, die `docker images` nicht
// führt (Docker 29 mit containerd-Image-Speicher), in stabiler Reihenfolge.
func unlistedUntagged(listed []domain.DockerImage, untagged map[string]untaggedImage) []domain.DockerImage {
	known := map[string]bool{}
	for i := range listed {
		known[listed[i].ImageID] = true
	}
	var ids []string
	for id := range untagged {
		if !known[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := make([]domain.DockerImage, 0, len(ids))
	for _, id := range ids {
		out = append(out, domain.DockerImage{
			Repository: untagged[id].Repository, RepoDigest: untagged[id].Digest, ImageID: id,
			SizeText: dockerSize(untagged[id].Bytes), Superseded: true, CheckStatus: domain.DockerCheckLocal,
		})
	}
	return out
}

// untaggedImage ist, was `dockerUntaggedCmd` über ein Image ohne Tag weiß.
type untaggedImage struct {
	Repository string
	Digest     string
	Bytes      int64
}

// parseDockerTime liest das CreatedAt von `docker images`; nil, wenn Docker
// es anders schreibt. Das Baudatum entscheidet nur, welches ungenutzte Image
// gescannt wird, und ohne Datum wird eher zu viel als zu wenig geprüft.
func parseDockerTime(value string) *time.Time {
	t, err := time.Parse("2006-01-02 15:04:05 -0700 MST", strings.TrimSpace(value))
	if err != nil {
		return nil
	}
	return &t
}

// parseUntaggedImages liest "<image-id>\t<bytes>\t<repodigest> …" je Zeile.
// Das Repository stammt aus dem ersten RepoDigest und bleibt ohne ihn leer.
func parseUntaggedImages(out string) map[string]untaggedImage {
	images := map[string]untaggedImage{}
	for _, line := range strings.Split(out, "\n") {
		cols := strings.SplitN(line, "\t", 3)
		if len(cols) < 3 || strings.TrimSpace(cols[0]) == "" {
			continue
		}
		img := untaggedImage{}
		img.Bytes, _ = strconv.ParseInt(strings.TrimSpace(cols[1]), 10, 64)
		if digests := strings.Fields(cols[2]); len(digests) > 0 {
			img.Repository, img.Digest, _ = strings.Cut(digests[0], "@")
		}
		images[strings.TrimSpace(cols[0])] = img
	}
	return images
}

// dockerSize formatiert Bytes wie `docker images` (dezimal: "41.1MB").
func dockerSize(b int64) string {
	switch {
	case b >= 1_000_000_000:
		return fmt.Sprintf("%.3gGB", float64(b)/1e9)
	case b >= 1_000_000:
		return fmt.Sprintf("%.3gMB", float64(b)/1e6)
	case b >= 1_000:
		return fmt.Sprintf("%.3gkB", float64(b)/1e3)
	}
	return fmt.Sprintf("%dB", b)
}

// markImagesInUse markiert die Images, mit denen Container wirklich laufen.
// Es zählt die Image-ID aus inspect: Der Name zeigt nach einem Pull schon auf
// das neue Image, der Container läuft aber bis zum Neuerstellen mit dem alten.
// Nur wenn inspect keine ID lieferte, bleibt der Name als Notbehelf; er gilt
// nicht für überholte Fassungen, deren Ref nur der Repo-Name ist.
func markImagesInUse(images []domain.DockerImage, containers []domain.DockerContainer) {
	usedID := make(map[string]bool, len(containers))
	usedRef := make(map[string]bool, len(containers))
	startedAs := make(map[string][]string, len(containers))
	for _, c := range containers {
		if c.ImageID == "" {
			usedRef[c.Image] = c.Image != ""
			continue
		}
		usedID[c.ImageID] = true
		ref := withDefaultTag(c.Image)
		startedAs[ref] = append(startedAs[ref], c.ImageID)
	}
	for i := range images {
		img := &images[i]
		img.InUse = usedID[img.ImageID] || (!img.Superseded && usedRef[img.Ref()])
		img.RestartPending = !img.Superseded && slices.ContainsFunc(startedAs[img.Ref()], func(id string) bool {
			return id != img.ImageID
		})
	}
}

// withDefaultTag ergänzt das „latest", das Docker bei einer Referenz ohne Tag
// annimmt. Ein Doppelpunkt zählt nur nach dem letzten Schrägstrich, davor
// gehört er zum Port der Registry.
func withDefaultTag(ref string) string {
	name := ref[strings.LastIndexByte(ref, '/')+1:]
	if ref == "" || strings.ContainsAny(name, ":@") {
		return ref
	}
	return ref + ":latest"
}

// storeDockerInventory ersetzt Container und Images durch das Ergebnis eines
// Scans. Ließ sich Docker nicht auslesen, bleibt der Bestand stehen; ohne
// Docker gehen auch die CVE-Funde.
func storeDockerInventory(servers *repositories.ServerRepository, serverID uint, scan *scanResult) {
	if scan.DockerUnreadable {
		return
	}
	replaceDockerInventory(servers, serverID, scan)
	if !scan.HasDocker {
		_ = servers.DeleteDockerVulnerabilitiesExcept(serverID, nil)
	}
}

func replaceDockerInventory(servers *repositories.ServerRepository, serverID uint, scan *scanResult) {
	_ = servers.ReplaceDockerContainers(serverID, scan.DockerContainers)
	_ = servers.ReplaceDockerImages(serverID, scan.DockerImages)
}

// storeReconnectDocker übernimmt den Bestand nach dem Neuverbinden und liefert
// die Zeile dazu. Hinter einem neuen Host-Key steht eine andere Maschine: Dann
// bleibt vom alten Bestand samt Funden nichts, auch wenn Docker dort schweigt.
func storeReconnectDocker(servers *repositories.ServerRepository, serverID uint, scan *scanResult, otherMachine bool) string {
	if otherMachine {
		replaceDockerInventory(servers, serverID, scan)
		_ = servers.DeleteDockerVulnerabilitiesExcept(serverID, nil)
		return ""
	}
	storeDockerInventory(servers, serverID, scan)
	if scan.DockerUnreadable {
		return dockerWarning(errDockerUnreadable)
	}
	return ""
}

// dockerCounts nennt den Docker-Bestand für die Zusammenfassung eines Scans.
func dockerCounts(scan *scanResult) string {
	if scan.DockerUnreadable {
		return "Docker nicht lesbar (bisheriger Stand bleibt)"
	}
	return fmt.Sprintf("%d Container, %d Images", len(scan.DockerContainers), len(scan.DockerImages))
}

// rescanDockerInto liest das Docker-Inventar eines Servers über eine
// bestehende Verbindung neu ein und ersetzt Container + Images in der DB
// (nach Docker-Aktionen - Pendant zu rescanPackagesInto). Bei einem Fehler
// bleiben Bestand und CVE-Funde, wie sie sind.
func rescanDockerInto(servers *repositories.ServerRepository, conn sshx.Conn, server *domain.Server) error {
	res := &scanResult{}
	run := func(_, cmd string) (string, bool) {
		out, code, err := conn.Run(cmd)
		if err != nil {
			res.Err = err
		}
		return out, err == nil && code == 0
	}
	scanDocker(res, server.ServiceUser, server.RestrictedSudo, run)
	if res.Err != nil {
		return scanInterrupted(res.Err)
	}
	// has_docker/has_compose IMMER mitschreiben - auch wenn Docker gerade
	// nicht (mehr) vorhanden ist. Der dedizierte Docker-Refresh ließ die
	// Flags sonst auf dem alten Stand, sodass er isoliert genutzt
	// unvollständig wirkte (R2-006); erst der volle Scan zog nach.
	_ = servers.UpdateFields(server.ID, map[string]any{
		"has_docker": res.HasDocker, "has_compose": res.HasCompose,
	})
	server.HasDocker = res.HasDocker
	if res.DockerUnreadable {
		return errDockerUnreadable
	}
	storeDockerInventory(servers, server.ID, res)
	// CVE-Funde von Images, die der Scan nicht mehr prüft (ersetzt, entfernt,
	// Container gestoppt), sofort abräumen - nicht erst beim nächsten
	// täglichen Docker-Check.
	var scanned []string
	for _, img := range imagesToScan(res.DockerImages) {
		scanned = append(scanned, img.VulnRef())
	}
	_ = servers.DeleteDockerVulnerabilitiesExcept(server.ID, scanned)
	return nil
}
