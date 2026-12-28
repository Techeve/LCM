package storage

import (
	"log"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"

	"gorm.io/gorm"
)

// repairUserEmailIndex gleicht den Suchindex der E-Mail-Adressen mit den
// Adressen ab. Ältere Stände ließen ihn stehen, wenn sich eine Adresse
// änderte. Ändert bei richtigem Bestand nichts.
func repairUserEmailIndex(db *gorm.DB) error {
	var users []domain.User
	if err := db.Select("id", "email", "email_bidx").Order("id").Find(&users).Error; err != nil {
		return err
	}
	var stale []domain.User
	for _, u := range users {
		if u.EmailBIdx != repositories.EmailIndex(u.Email) {
			stale = append(stale, u)
		}
	}
	return db.Transaction(func(tx *gorm.DB) error {
		// Erst alle leeren: Ein veralteter Index kann die Adresse belegen, die
		// gleich einem anderen Konto gehört.
		for _, u := range stale {
			if err := setEmailIndex(tx, u.ID, ""); err != nil {
				return err
			}
		}
		for _, u := range stale {
			if err := claimEmailIndex(tx, u); err != nil {
				return err
			}
		}
		return nil
	})
}

// claimEmailIndex trägt den Index ein, sofern die Adresse noch frei ist. Teilen
// sich Konten eine Adresse, behält sie das erste; das weitere braucht eine neue.
func claimEmailIndex(tx *gorm.DB, u domain.User) error {
	index := repositories.EmailIndex(u.Email)
	if index == "" {
		return nil
	}
	var taken int64
	if err := tx.Model(&domain.User{}).Where("email_bidx = ?", index).Count(&taken).Error; err != nil {
		return err
	}
	if taken > 0 {
		log.Printf("users: Konto %d hat dieselbe E-Mail-Adresse wie ein anderes Konto - bitte eine eigene Adresse eintragen", u.ID)
		return nil
	}
	return setEmailIndex(tx, u.ID, index)
}

func setEmailIndex(tx *gorm.DB, userID uint, index string) error {
	return tx.Model(&domain.User{}).Where("id = ?", userID).UpdateColumn("email_bidx", index).Error
}
