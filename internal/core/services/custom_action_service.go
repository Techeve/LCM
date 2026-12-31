package services

import (
	"errors"
	"strconv"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

var (
	ErrCustomActionNameRequired = errors.New("name der custom-aktion ist erforderlich")
	ErrCustomActionEmpty        = errors.New("die custom-aktion enthält kein einziges kommando")
	ErrCustomActionNameTaken    = errors.New("eine custom-aktion mit diesem namen existiert bereits")
	ErrCustomActionInUse        = errors.New("die custom-aktion wird von einer rule oder anwendung verwendet und kann nicht gelöscht werden")
)

// CustomActionService verwaltet die benutzerdefinierten Aktionen
// (wiederverwendbare Command-Listen für Gruppen-Rules).
type CustomActionService struct {
	repo  *repositories.CustomActionRepository
	audit *AuditService
}

func NewCustomActionService(repo *repositories.CustomActionRepository, audit *AuditService) *CustomActionService {
	return &CustomActionService{repo: repo, audit: audit}
}

// auditCommandSummary fasst die Kommandos einer Custom Action fürs Audit-Log
// zusammen - bei mehreren als „cmd1 | cmd2 | …", insgesamt gedeckelt, damit
// der Eintrag lesbar bleibt. Das Audit-Log ist die manipulationssichere
// Kette; die Kommandos gehören dort hinein, nicht nur in jobs.output, das
// der Aufbewahrungsfrist unterliegt (R2-064). Geheimnisse werden wie im
// Job-Output verdeckt, und zwar vor dem Kürzen.
func auditCommandSummary(commands string) string {
	joined := redactSecrets(strings.Join(parseActionCommands(commands), " | "))
	const maxLen = 300
	if len(joined) > maxLen {
		joined = joined[:maxLen] + " …"
	}
	return joined
}

// parseActionCommands zerlegt den Command-Text in einzelne Kommandos:
// ein Kommando pro Zeile, ohne Leerzeilen und ohne '#'-Kommentarzeilen.
func parseActionCommands(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		cmd := strings.TrimSpace(line)
		if cmd == "" || strings.HasPrefix(cmd, "#") {
			continue
		}
		out = append(out, cmd)
	}
	return out
}

// parseCustomActionID liest die ID der Custom-Aktion aus dem Command-Feld einer
// Regel vom Typ custom.
func parseCustomActionID(command string) (uint, error) {
	id, err := strconv.ParseUint(strings.TrimSpace(command), 10, 64)
	return uint(id), err
}

func (s *CustomActionService) List() ([]domain.CustomAction, error) {
	return s.repo.FindAll()
}

func (s *CustomActionService) Create(name, description, commands, actor string) (*domain.CustomAction, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrCustomActionNameRequired
	}
	if len(parseActionCommands(commands)) == 0 {
		return nil, ErrCustomActionEmpty
	}
	if taken, err := s.repo.NameTaken(name, 0); err != nil {
		return nil, err
	} else if taken {
		return nil, ErrCustomActionNameTaken
	}
	action := &domain.CustomAction{Name: name, Description: description, Commands: commands}
	if err := s.repo.Create(action); err != nil {
		return nil, err
	}
	s.audit.Log(actor, "custom-action.create", "custom-action", action.ID,
		name+" - Kommandos: "+auditCommandSummary(commands))
	return action, nil
}

func (s *CustomActionService) Update(id uint, name, description, commands, actor string) (*domain.CustomAction, error) {
	action, err := s.repo.FindByID(id)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrCustomActionNameRequired
	}
	if len(parseActionCommands(commands)) == 0 {
		return nil, ErrCustomActionEmpty
	}
	if taken, err := s.repo.NameTaken(name, id); err != nil {
		return nil, err
	} else if taken {
		return nil, ErrCustomActionNameTaken
	}
	oldCommands := action.Commands
	action.Name = name
	action.Description = description
	action.Commands = commands
	if err := s.repo.Update(action); err != nil {
		return nil, err
	}
	details := name
	if oldCommands != commands {
		details += " - Kommandos vorher: [" + auditCommandSummary(oldCommands) +
			"] nachher: [" + auditCommandSummary(commands) + "]"
	}
	s.audit.Log(actor, "custom-action.update", "custom-action", id, details)
	return action, nil
}

// ensureUnused verhindert das Löschen, solange eine Regel oder eine Anwendung
// die Aktion referenziert. Eine gelöschte Sicherungs-Aktion ließe das Update
// der Anwendung sonst ohne Sicherung zurück.
func (s *CustomActionService) ensureUnused(id uint) error {
	for _, count := range []func(uint) (int64, error){s.repo.CountRulesUsing, s.repo.CountAppsUsing} {
		n, err := count(id)
		if err != nil {
			return err
		}
		if n > 0 {
			return ErrCustomActionInUse
		}
	}
	return nil
}

func (s *CustomActionService) Delete(id uint, actor string) error {
	action, err := s.repo.FindByID(id)
	if err != nil {
		return err
	}
	if err := s.ensureUnused(id); err != nil {
		return err
	}
	if err := s.repo.Delete(id); err != nil {
		return err
	}
	s.audit.Log(actor, "custom-action.delete", "custom-action", id, action.Name)
	return nil
}
