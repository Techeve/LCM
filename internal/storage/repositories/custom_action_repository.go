package repositories

import (
	"strconv"
	"strings"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
)

// CustomActionRepository verwaltet die benutzerdefinierten Aktionen
// (wiederverwendbare Command-Listen für Gruppen-Rules).
type CustomActionRepository struct {
	db *gorm.DB
}

func NewCustomActionRepository(db *gorm.DB) *CustomActionRepository {
	return &CustomActionRepository{db: db}
}

func (r *CustomActionRepository) Create(a *domain.CustomAction) error {
	return r.db.Create(a).Error
}

func (r *CustomActionRepository) Update(a *domain.CustomAction) error {
	return r.db.Save(a).Error
}

func (r *CustomActionRepository) Delete(id uint) error {
	res := r.db.Delete(&domain.CustomAction{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *CustomActionRepository) FindByID(id uint) (*domain.CustomAction, error) {
	var a domain.CustomAction
	if err := r.db.First(&a, id).Error; err != nil {
		return nil, translate(err)
	}
	return &a, nil
}

func (r *CustomActionRepository) FindAll() ([]domain.CustomAction, error) {
	var actions []domain.CustomAction
	if err := r.db.Order("name").Find(&actions).Error; err != nil {
		return nil, err
	}
	return actions, nil
}

// CountRulesUsing zählt Gruppen-Rules, die eine bestimmte Custom-Aktion
// referenzieren (Command trägt die Action-ID) - für den Löschschutz. Die ID
// wird als Zahl gelesen: Ältere Rules tragen sie so, wie sie eingegeben wurde
// („05").
func (r *CustomActionRepository) CountRulesUsing(id uint) (int64, error) {
	var commands []string
	if err := r.db.Model(&domain.Rule{}).
		Where("type = ?", domain.RuleTypeCustom).
		Pluck("command", &commands).Error; err != nil {
		return 0, err
	}
	var n int64
	for _, command := range commands {
		ref, err := strconv.ParseUint(strings.TrimSpace(command), 10, 64)
		if err == nil && ref == uint64(id) {
			n++
		}
	}
	return n, nil
}

// CountAppsUsing zählt Katalogeinträge, die die Aktion als Sicherung oder
// Update eintragen - für den Löschschutz.
func (r *CustomActionRepository) CountAppsUsing(id uint) (int64, error) {
	var n int64
	err := r.db.Model(&domain.AppCatalogEntry{}).
		Where("backup_action_id = ? OR update_action_id = ?", id, id).
		Count(&n).Error
	return n, err
}
