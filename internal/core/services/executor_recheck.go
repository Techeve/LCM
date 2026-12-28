package services

import (
	"errors"
	"fmt"
	"log/slog"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Zwischen dem Auslösen eines Zeitplan-Laufs und seiner Ausführung können
// Stunden liegen: Zeitfenster, Warteschlange, belegte Plätze. Was inzwischen
// gelöscht, abgeschaltet, herausgenommen oder in Wartung genommen wurde, läuft
// nicht mehr; eine geänderte Regel läuft in ihrer heutigen Fassung.

// activeRule liefert den heutigen Stand der Regel, wenn sie auf dem Server
// noch läuft - nil, wenn sie gelöscht oder abgeschaltet ist, ihr Zeitplan ruht
// oder der Server die Gruppe verlassen hat.
func activeRule(groups *repositories.GroupRepository, rule *domain.Rule, serverID uint) (*domain.Rule, error) {
	rules, err := groups.FindActiveRulesOfTypesForServer(serverID, []string{rule.Type})
	if err != nil {
		return nil, err
	}
	for i := range rules {
		if rules[i].ID == rule.ID {
			return &rules[i], nil
		}
	}
	return nil, nil
}

// stillDue liest Server und Regel unmittelbar vor der Ausführung neu. Steht
// der Lauf nicht mehr an, schließt es den Job ab und liefert false.
func (e *Executor) stillDue(job *domain.Job, server *domain.Server, rule *domain.Rule) (*domain.Server, *domain.Rule, bool) {
	current, err := e.servers.FindByIDUnscoped(server.ID)
	switch {
	case errors.Is(err, repositories.ErrNotFound):
		e.jobs.CompleteSkipped(job, "übersprungen: der server wurde entfernt")
		return nil, nil, false
	case err != nil:
		e.jobs.Complete(job, "", nil, fmt.Errorf("stand des servers nicht lesbar: %w", err))
		return nil, nil, false
	case current.InMaintenance():
		e.jobs.CompleteSkipped(job, "übersprungen: der server ist in wartung")
		return nil, nil, false
	}
	fresh, err := activeRule(e.groups, rule, server.ID)
	switch {
	case err != nil:
		e.jobs.Complete(job, "", nil, fmt.Errorf("stand der regel nicht lesbar: %w", err))
		return nil, nil, false
	case fresh == nil:
		e.jobs.CompleteSkipped(job, "übersprungen: die regel wurde inzwischen abgeschaltet oder gilt für diesen server nicht mehr")
		return nil, nil, false
	}
	return current, fresh, true
}

// centralRuleDue ist dieselbe Prüfung für die Regeln, die einmal je Lauf auf
// dem LCM-Host laufen und an keinem Server hängen.
func (e *Executor) centralRuleDue(rule *domain.Rule) bool {
	current, err := e.groups.FindRule(repositories.ScopeAll(), rule.ID)
	if err != nil {
		slog.Info("scheduled rule skipped: not loadable", "rule", rule.Name, "error", err)
		return false
	}
	if !current.Enabled || current.ScheduleID == nil {
		return false
	}
	sched, err := e.groups.FindSchedule(repositories.ScopeAll(), *current.ScheduleID)
	return err == nil && sched.Enabled
}
