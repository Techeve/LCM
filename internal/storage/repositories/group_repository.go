package repositories

import (
	"gorm.io/gorm"

	"LCM/internal/core/domain"
)

// GroupRepository verwaltet Servergruppen samt Zuordnungen und Rules.
type GroupRepository struct {
	db *gorm.DB
}

func NewGroupRepository(db *gorm.DB) *GroupRepository {
	return &GroupRepository{db: db}
}

func (r *GroupRepository) Create(group *domain.ServerGroup) error {
	return r.db.Create(group).Error
}

func (r *GroupRepository) Update(group *domain.ServerGroup) error {
	return r.db.Save(group).Error
}

func (r *GroupRepository) FindByID(scope AccessScope, id uint) (*domain.ServerGroup, error) {
	var group domain.ServerGroup
	q := scope.scopeGroups(r.db.Preload("Servers").Preload("Managers").Preload("LinuxUsers").Preload("Rules", orderRules))
	if err := q.First(&group, id).Error; err != nil {
		return nil, translate(err)
	}
	countACLCapable(&group)
	return &group, nil
}

func (r *GroupRepository) FindByName(name string) (*domain.ServerGroup, error) {
	var group domain.ServerGroup
	if err := r.db.Preload("Servers").Preload("Rules", orderRules).Where("name = ?", name).First(&group).Error; err != nil {
		return nil, translate(err)
	}
	return &group, nil
}

func (r *GroupRepository) FindAll(scope AccessScope) ([]domain.ServerGroup, error) {
	return r.FindMatching(scope, "")
}

// FindMatching liefert die sichtbaren Gruppen, deren Name den Suchtext enthält
// (leer = alle), nach Namen sortiert.
func (r *GroupRepository) FindMatching(scope AccessScope, text string) ([]domain.ServerGroup, error) {
	var groups []domain.ServerGroup
	q := scope.scopeGroups(r.db.Preload("Servers")).Order("server_groups.name")
	if text != "" {
		q = q.Where("server_groups.name LIKE ? ESCAPE '\\'", likeContains(text))
	}
	if err := q.Find(&groups).Error; err != nil {
		return nil, err
	}
	for i := range groups {
		countACLCapable(&groups[i])
	}
	return groups, nil
}

// countACLCapable zählt, wie viele Mitglieds-Server ACLs tragen - die
// Grundlage der Kennzeichnung „voll ACL-fähig" bei der Zuweisung.
func countACLCapable(group *domain.ServerGroup) {
	group.ACLServers = len(group.Servers)
	group.ACLCapable = 0
	for i := range group.Servers {
		if group.Servers[i].ACLUsable {
			group.ACLCapable++
		}
	}
}

// Disband löst eine Gruppe auf (Zuordnungen + Rules mit). Alarmregeln bleiben
// bestehen und verlieren nur diese Gruppe (siehe detachAlertRules).
func (r *GroupRepository) Disband(id uint) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		group := domain.ServerGroup{ID: id}
		for _, assoc := range []string{"Servers", "Managers", "LinuxUsers"} {
			if err := tx.Model(&group).Association(assoc).Clear(); err != nil {
				return err
			}
		}
		if err := detachAlertRules(tx, id); err != nil {
			return err
		}
		if err := tx.Where("group_id = ?", id).Delete(&domain.Rule{}).Error; err != nil {
			return err
		}
		if err := tx.Where("group_id = ?", id).Delete(&domain.Schedule{}).Error; err != nil {
			return err
		}
		if err := tx.Where("group_id = ?", id).Delete(&domain.AgentUpdatePolicy{}).Error; err != nil {
			return err
		}
		res := tx.Delete(&domain.ServerGroup{}, id)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// detachAlertRules nimmt die Gruppe aus allen Alarmregeln. Eine Regel ohne
// Gruppe gilt für alle Server - verliert sie hier ihre letzte Gruppe, wird
// sie deshalb abgeschaltet statt still auf die ganze Flotte ausgeweitet.
func detachAlertRules(tx *gorm.DB, groupID uint) error {
	var ruleIDs []uint
	if err := tx.Table("alert_rule_groups").Where("server_group_id = ?", groupID).
		Pluck("alert_rule_id", &ruleIDs).Error; err != nil {
		return err
	}
	if len(ruleIDs) == 0 {
		return nil
	}
	if err := tx.Exec("DELETE FROM alert_rule_groups WHERE server_group_id = ?", groupID).Error; err != nil {
		return err
	}
	return tx.Model(&domain.AlertRule{}).
		Where("id IN ? AND id NOT IN (SELECT alert_rule_id FROM alert_rule_groups)", ruleIDs).
		Update("enabled", false).Error
}

// ---- Zuordnungen -------------------------------------------------------------

// AddServer fügt einen Server zur Gruppe hinzu. Der zusammengesetzte
// Primärschlüssel der Join-Tabelle (server_group_id, server_id) stellt
// sicher, dass ein Server pro Gruppe nur EINMAL vorkommt; ein bereits
// vorhandener Server wird hier daher übersprungen (kein Fehler, idempotent).
func (r *GroupRepository) AddServer(group *domain.ServerGroup, server *domain.Server) error {
	count := r.db.Model(group).Where("id = ?", server.ID).Association("Servers").Count()
	if count > 0 {
		return nil // bereits Mitglied
	}
	return r.db.Model(group).Association("Servers").Append(server)
}

func (r *GroupRepository) RemoveServer(group *domain.ServerGroup, server *domain.Server) error {
	return r.db.Model(group).Association("Servers").Delete(server)
}

// AddManager / RemoveManager verwalten, welche Benutzer eine Gruppe betreuen.
//
// Die Beziehung ServerGroup.Managers steuert die Mandantentrennung: für einen
// Benutzer der Manager-Rolle filtert ScopeManager jede Abfrage auf die
// Gruppen, in denen er als Manager eingetragen ist. Bislang wurde sie
// ausschließlich GELESEN - es gab keinen Weg, sie zu beschreiben, weshalb
// jeder Manager dauerhaft eine leere Server-Liste sah und die im README
// beworbene Rolle unbenutzbar war (BUG-018).
func (r *GroupRepository) AddManager(group *domain.ServerGroup, user *domain.User) error {
	count := r.db.Model(group).Where("id = ?", user.ID).Association("Managers").Count()
	if count > 0 {
		return nil // bereits Manager dieser Gruppe
	}
	return r.db.Model(group).Association("Managers").Append(user)
}

func (r *GroupRepository) RemoveManager(group *domain.ServerGroup, user *domain.User) error {
	return r.db.Model(group).Association("Managers").Delete(user)
}

// ---- Rules -------------------------------------------------------------------

func (r *GroupRepository) CreateRule(rule *domain.Rule) error {
	return r.db.Create(rule).Error
}

// NextRulePosition liefert die Position hinter der letzten Regel desselben
// Auslösers - ein Zeitplan, oder (scheduleID nil) die Grundsatz-Regeln der
// Gruppe.
// orderRules sortiert mitgeladene Regeln in Ausführungsreihenfolge.
func orderRules(db *gorm.DB) *gorm.DB { return db.Order("rules.position, rules.id") }

func (r *GroupRepository) NextRulePosition(groupID uint, scheduleID *uint) (int, error) {
	q := r.db.Model(&domain.Rule{}).Where("group_id = ?", groupID)
	if scheduleID != nil {
		q = q.Where("schedule_id = ?", *scheduleID)
	} else {
		q = q.Where("schedule_id IS NULL")
	}
	var maxPos *int
	if err := q.Select("MAX(position)").Scan(&maxPos).Error; err != nil {
		return 0, err
	}
	if maxPos == nil {
		return 0, nil
	}
	return *maxPos + 1, nil
}

// SetRulePositions legt die Reihenfolge fest: Die Regel an Index i bekommt
// Position i.
func (r *GroupRepository) SetRulePositions(ruleIDs []uint) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		for i, id := range ruleIDs {
			if err := tx.Model(&domain.Rule{}).Where("id = ?", id).Update("position", i).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *GroupRepository) UpdateRule(rule *domain.Rule) error {
	return r.db.Save(rule).Error
}

func (r *GroupRepository) DeleteRule(id uint) error {
	res := r.db.Delete(&domain.Rule{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// FindRule lädt eine Rule; der Scope wird über die Gruppe geprüft.
func (r *GroupRepository) FindRule(scope AccessScope, id uint) (*domain.Rule, error) {
	var rule domain.Rule
	q := r.db.Preload("Group")
	if !scope.All {
		q = q.Where("rules.group_id IN (SELECT server_group_id FROM server_group_managers WHERE user_id = ?)",
			scope.UserID)
	}
	if err := q.First(&rule, id).Error; err != nil {
		return nil, translate(err)
	}
	return &rule, nil
}

// FindAllRules liefert die Regeln ALLER sichtbaren Gruppen (inkl. Gruppe) -
// die globale Regel-Sicht. Vorher gab es Regeln nur je Gruppe; wer wissen
// wollte, was flottenweit definiert ist, musste jede Gruppe einzeln
// abklappern (R2-085). Manager sehen nur die Regeln ihrer Gruppen.
func (r *GroupRepository) FindAllRules(scope AccessScope) ([]domain.Rule, error) {
	var rules []domain.Rule
	q := r.db.Preload("Group")
	if !scope.All {
		q = q.Where("rules.group_id IN (SELECT server_group_id FROM server_group_managers WHERE user_id = ?)",
			scope.UserID)
	}
	if err := q.Order("group_id, position, id").Find(&rules).Error; err != nil {
		return nil, err
	}
	return rules, nil
}

func (r *GroupRepository) FindRulesForGroup(groupID uint) ([]domain.Rule, error) {
	var rules []domain.Rule
	if err := r.db.Where("group_id = ?", groupID).Order("position, id").Find(&rules).Error; err != nil {
		return nil, err
	}
	return rules, nil
}

// FindEnforceRulesForServer liefert die aktiven Grundsatz-Regeln, die für
// einen Server gelten: die seiner Gruppen plus die der System-Gruppe
// (deren Regeln gelten für ALLE Server).
//
// Die Gruppe wird mitgeladen: Über ihren Vorrang entscheidet sich, welche
// Regel sich durchsetzt, wenn zwei Gruppen dasselbe regeln (siehe
// resolveEnforceRules).
func (r *GroupRepository) FindEnforceRulesForServer(serverID uint) ([]domain.Rule, error) {
	var rules []domain.Rule
	err := r.db.Preload("Group").Where(`enforce = ? AND enabled = ? AND (
		group_id IN (SELECT server_group_id FROM server_group_servers WHERE server_id = ?)
		OR group_id IN (SELECT id FROM server_groups WHERE is_system = ?))`,
		true, true, serverID, true).
		Order("position, id").Find(&rules).Error
	if err != nil {
		return nil, err
	}
	return rules, nil
}

// FindActiveRulesOfTypesForServer liefert die Regeln der genannten Typen, die
// auf dem Server tatsächlich laufen: aktive Grundsatz-Regeln und aktive Regeln
// an einem aktiven Zeitplan, aus allen Gruppen des Servers und der
// System-Gruppe. Eine Regel an einem abgeschalteten Zeitplan läuft nie und
// zählt deshalb nicht mit.
//
// Die Gruppe wird mitgeladen - an ihrem Vorrang entscheidet sich, welche
// Gruppe einen Typ mit Soll-Zustand auf dem Server führt (ruleOwners).
func (r *GroupRepository) FindActiveRulesOfTypesForServer(serverID uint, types []string) ([]domain.Rule, error) {
	var rules []domain.Rule
	err := r.db.Preload("Group").Where(`type IN ? AND enabled = ?
		AND (enforce = ? OR schedule_id IN (SELECT id FROM schedules WHERE enabled = ?))
		AND (group_id IN (SELECT server_group_id FROM server_group_servers WHERE server_id = ?)
			OR group_id IN (SELECT id FROM server_groups WHERE is_system = ?))`,
		types, true, true, true, serverID, true).
		Order("id").Find(&rules).Error
	if err != nil {
		return nil, err
	}
	return rules, nil
}

// ScheduleStates liefert je Zeitplan, ob er aktiv ist - für die Regel-Sicht,
// die zeigt, welche Gruppe auf einem Server Vorrang hat. Eine Regel an einem
// abgeschalteten Zeitplan läuft nie und verdrängt deshalb auch keine andere.
func (r *GroupRepository) ScheduleStates() (map[uint]bool, error) {
	var rows []struct {
		ID      uint
		Enabled bool
	}
	if err := r.db.Model(&domain.Schedule{}).Select("id, enabled").Find(&rows).Error; err != nil {
		return nil, err
	}
	states := make(map[uint]bool, len(rows))
	for _, row := range rows {
		states[row.ID] = row.Enabled
	}
	return states, nil
}

// HasUnmanagedGroup meldet, ob der Server in einer Gruppe liegt, die der
// Sichtbereich nicht verwaltet. Die System-Gruppe zählt nicht: Ihr wird jeder
// Server beim Aufnehmen zugeordnet.
func (r *GroupRepository) HasUnmanagedGroup(scope AccessScope, serverID uint) (bool, error) {
	if scope.All {
		return false, nil
	}
	var n int64
	err := r.db.Table("server_group_servers sgs").
		Joins("JOIN server_groups g ON g.id = sgs.server_group_id").
		Where("sgs.server_id = ? AND g.is_system = ?", serverID, false).
		Where("sgs.server_group_id NOT IN (SELECT server_group_id FROM server_group_managers WHERE user_id = ?)", scope.UserID).
		Count(&n).Error
	return n > 0, err
}

// ServersOfGroup liefert die Mitglieds-Server einer Gruppe.
func (r *GroupRepository) ServersOfGroup(groupID uint) ([]domain.Server, error) {
	var group domain.ServerGroup
	if err := r.db.Preload("Servers").First(&group, groupID).Error; err != nil {
		return nil, translate(err)
	}
	return group.Servers, nil
}

// GroupByID lädt eine Gruppe ohne Scope-Prüfung und ohne Preloads
// (interne Nutzung, z.B. Executor).
func (r *GroupRepository) GroupByID(id uint) (*domain.ServerGroup, error) {
	var group domain.ServerGroup
	if err := r.db.First(&group, id).Error; err != nil {
		return nil, translate(err)
	}
	return &group, nil
}

// ---- Schedules ---------------------------------------------------------------

func (r *GroupRepository) CreateSchedule(s *domain.Schedule) error {
	return r.db.Create(s).Error
}

func (r *GroupRepository) UpdateSchedule(s *domain.Schedule) error {
	return r.db.Omit("Rules").Save(s).Error
}

// DeleteSchedule löscht einen Schedule samt seiner Rules.
func (r *GroupRepository) DeleteSchedule(id uint) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("schedule_id = ?", id).Delete(&domain.Rule{}).Error; err != nil {
			return err
		}
		res := tx.Delete(&domain.Schedule{}, id)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// FindSchedule lädt einen Schedule samt Rules; der Scope wird über die
// Gruppe geprüft (Manager sehen nur Schedules ihrer Gruppen).
func (r *GroupRepository) FindSchedule(scope AccessScope, id uint) (*domain.Schedule, error) {
	var sched domain.Schedule
	q := r.db.Preload("Rules", orderRules)
	if !scope.All {
		q = q.Where("schedules.group_id IN (SELECT server_group_id FROM server_group_managers WHERE user_id = ?)",
			scope.UserID)
	}
	if err := q.First(&sched, id).Error; err != nil {
		return nil, translate(err)
	}
	return &sched, nil
}

func (r *GroupRepository) FindSchedulesForGroup(groupID uint) ([]domain.Schedule, error) {
	var schedules []domain.Schedule
	err := r.db.Preload("Rules", orderRules).
		Where("group_id = ?", groupID).Order("id").Find(&schedules).Error
	if err != nil {
		return nil, err
	}
	return schedules, nil
}

// FindSchedulesForScope liefert die Schedules der sichtbaren Gruppen samt Regeln
// und Gruppe - für die Vorschau der nächsten Läufe im Dashboard.
func (r *GroupRepository) FindSchedulesForScope(scope AccessScope) ([]domain.Schedule, error) {
	q := r.db.Preload("Rules", orderRules).Preload("Group")
	if !scope.All {
		q = q.Where("schedules.group_id IN (SELECT server_group_id FROM server_group_managers WHERE user_id = ?)",
			scope.UserID)
	}
	var schedules []domain.Schedule
	if err := q.Order("schedules.id").Find(&schedules).Error; err != nil {
		return nil, err
	}
	return schedules, nil
}

// FindAllSchedules liefert alle Schedules samt Rules (Scheduler + Übersicht).
func (r *GroupRepository) FindAllSchedules() ([]domain.Schedule, error) {
	var schedules []domain.Schedule
	err := r.db.Preload("Rules", orderRules).
		Order("id").Find(&schedules).Error
	if err != nil {
		return nil, err
	}
	return schedules, nil
}
