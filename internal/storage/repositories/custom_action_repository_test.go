package repositories_test

import (
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// TestCountRulesUsingLiestDieIDAlsZahl: Ältere Rules tragen die Aktions-ID
// so, wie sie eingegeben wurde. Sie zählen trotzdem - sonst ließe sich eine
// benutzte Aktion löschen.
func TestCountRulesUsingLiestDieIDAlsZahl(t *testing.T) {
	db := migrierteDB(t)
	group := domain.ServerGroup{Name: "webserver"}
	if err := db.Create(&group).Error; err != nil {
		t.Fatal(err)
	}
	for _, rule := range []domain.Rule{
		{Type: domain.RuleTypeCustom, Command: "5"},
		{Type: domain.RuleTypeCustom, Command: "05"},
		{Type: domain.RuleTypeCustom, Command: " 5 "},
		{Type: domain.RuleTypeCustom, Command: "50"},
		{Type: domain.RuleTypeCustom, Command: "kaputt"},
		{Type: domain.RuleTypeScript, Command: "5"},
	} {
		rule.GroupID, rule.Name = group.ID, "cleanup"
		if err := db.Create(&rule).Error; err != nil {
			t.Fatal(err)
		}
	}
	n, err := repositories.NewCustomActionRepository(db).CountRulesUsing(5)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("%d Rules gezählt, erwartet 3", n)
	}
}
