package services

import (
	"fmt"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/safego"
	"LCM/internal/storage/repositories"
)

// DockerImageView ist ein Image samt CVE-Zählern für die UI.
type DockerImageView struct {
	domain.DockerImage
	CriticalVulns int `json:"critical_vulns"`
	HighVulns     int `json:"high_vulns"`
	// OlderCopies zählt die überholten Fassungen des Repositorys dieses Images
	// (nach einem Pull mit neuem Digest liegen sie noch auf dem Server).
	OlderCopies int `json:"older_copies"`
}

// DockerReport ist das Read-Modell des Docker-Tabs eines Servers.
type DockerReport struct {
	HasDocker  bool                     `json:"has_docker"`
	HasCompose bool                     `json:"has_compose"`
	Containers []domain.DockerContainer `json:"containers"`
	Images     []DockerImageView        `json:"images"`
}

// Docker liefert Container, Images und CVE-Zähler eines Servers.
func (s *ServerService) Docker(scope repositories.AccessScope, id uint) (*DockerReport, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	containers, err := s.servers.FindDockerContainers(id)
	if err != nil {
		return nil, err
	}
	images, err := s.servers.FindDockerImages(id)
	if err != nil {
		return nil, err
	}
	vulns, err := s.servers.FindVulnerabilities(id)
	if err != nil {
		return nil, err
	}
	crit := map[string]int{}
	high := map[string]int{}
	for _, v := range vulns {
		if v.Source != domain.VulnSourceDocker {
			continue
		}
		switch v.Severity {
		case domain.SeverityCritical:
			crit[v.ImageRef]++
		case domain.SeverityHigh:
			high[v.ImageRef]++
		}
	}
	older := map[string]int{}
	for _, img := range images {
		if img.Superseded {
			older[img.Repository]++
		}
	}
	report := &DockerReport{
		HasDocker:  server.HasDocker,
		HasCompose: server.HasCompose,
		Containers: containers,
		Images:     make([]DockerImageView, 0, len(images)),
	}
	for _, img := range images {
		view := DockerImageView{DockerImage: img}
		view.CriticalVulns = crit[img.VulnRef()]
		view.HighVulns = high[img.VulnRef()]
		if !img.Superseded {
			view.OlderCopies = older[img.Repository]
		}
		report.Images = append(report.Images, view)
	}
	return report, nil
}

// UpdateComposeProject aktualisiert ein Compose-Projekt (optional einen
// einzelnen Service): `docker compose pull && up -d` am Ort des Projekts.
// Projekt/Service werden gegen das gespeicherte Inventar validiert -
// nur dort bekannte Projekte sind ausführbar.
func (s *ServerService) UpdateComposeProject(scope repositories.AccessScope, id uint, project, service, actor string) (*domain.Job, error) {
	if !reComposeName.MatchString(project) {
		return nil, ErrInvalidComposeName
	}
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	plan, err := s.planComposeUpdate(server, project, service)
	if err != nil {
		return nil, err
	}
	return s.startDockerJob(server, plan, actor)
}

// dockerPlan beschreibt, was eine Docker-Aktion auf dem Server ausführt. Lauf
// und Befehlsvorschau bauen ihn mit demselben planX-Schritt.
type dockerPlan struct {
	name       string // Anzeigename des Jobs (ohne " @ Server")
	script     string // leer = nur Inventar-Rescan
	rescanCVEs bool   // nach dem Lauf den zentralen Docker-Check anstoßen
}

// planComposeUpdate prüft Projekt und Service gegen das gespeicherte Inventar
// und baut `docker compose pull && up -d` am Ort des Projekts.
func (s *ServerService) planComposeUpdate(server *domain.Server, project, service string) (dockerPlan, error) {
	if !reComposeName.MatchString(project) {
		return dockerPlan{}, ErrInvalidComposeName
	}
	if !server.HasCompose && !server.IsDemo {
		return dockerPlan{}, ErrComposeUnavailable
	}
	if server.DockerUpdatesDisabled {
		return dockerPlan{}, ErrDockerUpdatesDisabled
	}
	containers, err := s.servers.FindDockerContainers(server.ID)
	if err != nil {
		return dockerPlan{}, err
	}
	var match *domain.DockerContainer
	for i := range containers {
		c := &containers[i]
		if c.ComposeProject != project {
			continue
		}
		if service != "" && c.ComposeService != service {
			continue
		}
		match = c
		break
	}
	if match == nil {
		return dockerPlan{}, ErrComposeProjectUnknown
	}
	script, err := composeUpdateScript(match.ComposeWorkingDir, match.ComposeConfigFiles, service, server.RestrictedSudo)
	if err != nil {
		return dockerPlan{}, err
	}
	name := "Compose-Update " + project
	if service != "" {
		name += "/" + service
	}
	return dockerPlan{name: name, script: script, rescanCVEs: true}, nil
}

// PullDockerImage zieht die neueste Version eines Image-Tags auf den
// Server. Der laufende Container wird NICHT neu erstellt (Standalone -
// das Neuerstellen übernimmt der Betreiber bzw. compose up).
func (s *ServerService) PullDockerImage(scope repositories.AccessScope, id uint, image, actor string) (*domain.Job, error) {
	if !reDockerImageRef.MatchString(image) {
		return nil, ErrInvalidDockerRef
	}
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	plan, err := s.planPullImage(server, image)
	if err != nil {
		return nil, err
	}
	return s.startDockerJob(server, plan, actor)
}

// planPullImage: nur Images aus dem gespeicherten Inventar sind ausführbar.
func (s *ServerService) planPullImage(server *domain.Server, image string) (dockerPlan, error) {
	if !reDockerImageRef.MatchString(image) {
		return dockerPlan{}, ErrInvalidDockerRef
	}
	if server.DockerUpdatesDisabled {
		return dockerPlan{}, ErrDockerUpdatesDisabled
	}
	images, err := s.servers.FindDockerImages(server.ID)
	if err != nil {
		return dockerPlan{}, err
	}
	known := false
	for i := range images {
		if !images[i].Superseded && images[i].Ref() == image {
			known = true
			break
		}
	}
	if !known {
		return dockerPlan{}, ErrDockerImageUnknown
	}
	return dockerPlan{name: "Image aktualisieren: " + image, script: dockerPullScript(image), rescanCVEs: true}, nil
}

// PullAllDockerImages zieht die neueste Version ALLER genutzten, getaggten
// Registry-Images des Servers (docker pull je Image, ein Job). Container
// werden - wie beim Einzel-Pull - nicht neu erstellt; lokal gebaute Images
// (ohne RepoDigest) bleiben außen vor.
func (s *ServerService) PullAllDockerImages(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	plan, _, err := s.planPullAllImages(server)
	if err != nil {
		return nil, err
	}
	return s.startDockerJob(server, plan, actor)
}

// planPullAllImages wählt die genutzten, getaggten Registry-Images. Der zweite
// Rückgabewert sind ihre Referenzen.
func (s *ServerService) planPullAllImages(server *domain.Server) (dockerPlan, []string, error) {
	if !server.HasDocker && !server.IsDemo {
		return dockerPlan{}, nil, ErrDockerUnavailable
	}
	if server.DockerUpdatesDisabled {
		return dockerPlan{}, nil, ErrDockerUpdatesDisabled
	}
	images, err := s.servers.FindDockerImages(server.ID)
	if err != nil {
		return dockerPlan{}, nil, err
	}
	var refs []string
	for i := range images {
		img := &images[i]
		if img.InUse && img.Tag != "" && img.RepoDigest != "" {
			refs = append(refs, img.Ref())
		}
	}
	if len(refs) == 0 {
		return dockerPlan{}, nil, ErrNoImagesToUpdate
	}
	name := fmt.Sprintf("Alle Images aktualisieren (%d)", len(refs))
	return dockerPlan{name: name, script: dockerPullAllScript(refs), rescanCVEs: true}, refs, nil
}

// SetContainerCVERelevance markiert einen Container als CVE-relevant - seine
// Image-CVEs fließen dann mit voller Schwere in die Status-Bewertung ein -
// oder nimmt die Markierung zurück. Die Auswahl hängt am Container-NAMEN
// (Server.CVERelevantContainers) und übersteht damit Image-Updates und
// Inventar-Rescans.
func (s *ServerService) SetContainerCVERelevance(scope repositories.AccessScope, id uint, containerName string, relevant bool, actor string) (*domain.Server, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	containers, err := s.servers.FindDockerContainers(id)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(strings.TrimSpace(containerName))
	known := false
	for i := range containers {
		if strings.ToLower(containers[i].Name) == lower {
			known = true
			break
		}
	}
	if !known {
		return nil, ErrDockerContainerUnknown
	}
	// CSV neu aufbauen: bestehende Auswahl ohne den Container, bei
	// relevant=true wieder anhängen (dedupliziert, case-insensitiv).
	next := make([]string, 0, 4)
	for _, n := range splitCSVList(server.CVERelevantContainers) {
		if n != lower {
			next = append(next, n)
		}
	}
	if relevant {
		next = append(next, lower)
	}
	csv := strings.Join(next, ",")
	if err := s.servers.UpdateFields(id, map[string]any{"cve_relevant_containers": csv}); err != nil {
		return nil, err
	}
	server.CVERelevantContainers = csv
	verb := "nicht CVE-relevant"
	if relevant {
		verb = "CVE-relevant"
	}
	s.audit.Log(actor, "server.docker-cve-relevance", "server", id, server.Name+": "+containerName+" → "+verb)
	return server, nil
}

// DeleteDockerImage löscht ein UNGENUTZTES Image (docker rmi). Nur Images,
// die von keinem Container referenziert werden, sind löschbar - laufende
// Container werden so nie beschädigt.
func (s *ServerService) DeleteDockerImage(scope repositories.AccessScope, id uint, image, actor string) (*domain.Job, error) {
	if !reDockerImageRef.MatchString(image) {
		return nil, ErrInvalidDockerRef
	}
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	plan, err := s.planDeleteImage(server, image)
	if err != nil {
		return nil, err
	}
	return s.startDockerJob(server, plan, actor)
}

// planDeleteImage: nur ungenutzte Images aus dem Inventar sind löschbar.
func (s *ServerService) planDeleteImage(server *domain.Server, image string) (dockerPlan, error) {
	if !reDockerImageRef.MatchString(image) {
		return dockerPlan{}, ErrInvalidDockerRef
	}
	images, err := s.servers.FindDockerImages(server.ID)
	if err != nil {
		return dockerPlan{}, err
	}
	var match *domain.DockerImage
	for i := range images {
		if !images[i].Superseded && images[i].Ref() == image {
			match = &images[i]
			break
		}
	}
	if match == nil {
		return dockerPlan{}, ErrDockerImageUnknown
	}
	if match.InUse || match.RestartPending {
		return dockerPlan{}, ErrDockerImageInUse
	}
	return dockerPlan{name: "Image löschen: " + image, script: dockerRemoveImageScript(image)}, nil
}

// PruneDockerImages entfernt ungenutzte Images auf einen Schlag, je nach
// Variante nur die namenlosen Reste oder alle (dockerPruneScript). Bequemer als
// das einzelne Löschen, wenn viele Altbestände anfallen.
func (s *ServerService) PruneDockerImages(scope repositories.AccessScope, id uint, variant, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	plan, err := planPruneImages(server, variant)
	if err != nil {
		return nil, err
	}
	return s.startDockerJob(server, plan, actor)
}

func planPruneImages(server *domain.Server, variant string) (dockerPlan, error) {
	if !validPruneVariant(variant) {
		return dockerPlan{}, ErrInvalidPruneVariant
	}
	if !server.HasDocker && !server.IsDemo {
		return dockerPlan{}, ErrDockerUnavailable
	}
	name := "Ungenutzte Images aufräumen"
	if variant == DockerPruneDangling {
		name = "Namenlose Image-Reste aufräumen"
	}
	return dockerPlan{name: name, script: dockerPruneScript(variant)}, nil
}

// RefreshDocker liest das Docker-Inventar eines Servers neu ein (reiner
// Scan, ändert nichts am Server).
func (s *ServerService) RefreshDocker(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	return s.startDockerJob(server, dockerPlan{name: "Docker-Inventar aktualisieren"}, actor)
}

// startDockerJob legt den Job an (Concurrency-Lock pro Server) und führt
// die Docker-Aktion asynchron aus (Muster startPackageJob). rescanCVEs stößt
// nach erfolgreichem Lauf den zentralen Docker-Check an (Update-Aktionen:
// Pull/Compose - die CVE-Bewertung soll dem neuen Stand sofort folgen).
func (s *ServerService) startDockerJob(server *domain.Server, plan dockerPlan, actor string) (*domain.Job, error) {
	job, err := s.jobs.Start(&server.ID, nil, domain.RuleTypeDockerUpdate, plan.name+" @ "+server.Name, actor)
	if err != nil {
		return nil, err // u.a. ErrServerBusy → der Controller mappt auf 409
	}
	s.audit.Log(actor, "server.docker-update", "server", server.ID, plan.name)
	return startJob(s.jobs, "job:docker", job, func() {
		s.runDockerJob(job, server, plan.script, actor, plan.rescanCVEs)
	}), nil
}

// runDockerJob führt das Docker-Skript auf dem Server aus (protokolliert,
// mit dem Job verknüpft) und liest danach das Docker-Inventar neu ein.
// Ein leeres Skript bedeutet: nur Inventar-Rescan.
func (s *ServerService) runDockerJob(job *domain.Job, server *domain.Server, script, actor string, rescanCVEs bool) {
	if server.IsDemo {
		output := "demo-server: docker-inventar aktualisiert (kein ssh-kontakt)"
		if script != "" {
			output = demoSimulateDockerUpdate(s.servers, server)
		}
		s.jobs.Complete(job, output, ptrInt(0), nil)
		return
	}
	conn, err := s.connect(server)
	if err != nil {
		recordUnreachable(s.servers, server, err)
		s.jobs.Complete(job, "", nil, fmt.Errorf("verbindung: %w", err))
		return
	}
	conn = s.recorder.Record(conn, SessionContext{
		ServerID: server.ID, JobID: &job.ID, Actor: actor,
		Purpose: "docker-update", Host: server.Host, User: server.ServiceUser,
	})
	defer conn.Close()

	output, code := "", 0
	var runErr error
	if script != "" {
		output, code, runErr = conn.Run(privRun(server, script))
		if runErr == nil && code != 0 {
			runErr = fmt.Errorf("docker-aktion endete mit exit-code %d", code)
		}
	}
	if runErr == nil {
		inventoryErr := rescanDockerInto(s.servers, conn, server)
		_ = s.servers.UpdateFields(server.ID, map[string]any{
			"reachable": true, "last_seen_at": time.Now(), "last_error": "", "failed_checks": 0,
		})
		// Eine gelungene Aktion bleibt gelungen; der reine Rescan hat nichts
		// anderes zu liefern als den Bestand.
		switch {
		case script != "":
			output += dockerWarning(inventoryErr)
		case inventoryErr != nil:
			runErr = inventoryErr
		default:
			output = "Docker-Inventar neu eingelesen."
			if !server.HasDocker {
				output = "Kein Docker auf diesem Server, Container und Images sind entfernt."
			}
		}
		// Nach Update-Aktionen die CVE-Bewertung sofort auffrischen: der
		// zentrale Docker-Check gleicht Digests ab und scannt die genutzten
		// Images neu (asynchron, eigener System-Job - best effort).
		if rescanCVEs && s.dockerCheckTrigger != nil {
			output += "\n\nDocker-Check (Registry & Image-CVEs) angestoßen."
			safego.Go("docker-check-trigger", func() { s.dockerCheckTrigger(actor) })
		}
	}
	s.jobs.Complete(job, output, ptrInt(code), runErr)
}
