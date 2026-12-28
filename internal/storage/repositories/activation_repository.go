package repositories

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
)

// ErrLinkSpent: Der Link ist verbraucht, zurückgezogen oder passt nicht mehr
// zum Konto.
var ErrLinkSpent = errors.New("link ist nicht mehr einlösbar")

// claim setzt den Verbrauchszeitpunkt eines noch offenen Links. Prüfen und
// Verbrauchen sind EIN Schreibvorgang - so gewinnt von zwei gleichzeitigen
// Einlösungen nur eine.
func claim(tx *gorm.DB, model any, id uint) error {
	res := tx.Model(model).Where("id = ? AND consumed_at IS NULL", id).Update("consumed_at", time.Now())
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrLinkSpent
	}
	return nil
}

// revokeOpenLinks zieht alle noch nicht eingelösten Links eines Kontos zurück.
func revokeOpenLinks(tx *gorm.DB, userID uint) error {
	return tx.Where("user_id = ? AND consumed_at IS NULL", userID).Delete(&domain.ActivationLink{}).Error
}

// ActivationRepository verwaltet die zeitlich begrenzten Aktivierungslinks.
type ActivationRepository struct {
	db *gorm.DB
}

func NewActivationRepository(db *gorm.DB) *ActivationRepository {
	return &ActivationRepository{db: db}
}

// CreateUnlessFlooded legt einen weiteren Link an, solange das Konto seit
// since weniger als limit offene bekommen hat. Frühere Links bleiben gültig.
func (r *ActivationRepository) CreateUnlessFlooded(link *domain.ActivationLink, since time.Time, limit int64) (created bool, err error) {
	err = r.db.Transaction(func(tx *gorm.DB) error {
		var open int64
		if err := tx.Model(&domain.ActivationLink{}).
			Where("user_id = ? AND consumed_at IS NULL AND created_at > ?", link.UserID, since).
			Count(&open).Error; err != nil {
			return err
		}
		if open >= limit {
			return nil
		}
		created = true
		return tx.Create(link).Error
	})
	return created && err == nil, err
}

// FindByTokenHash liefert einen Link anhand des Token-Hashes.
func (r *ActivationRepository) FindByTokenHash(hash string) (*domain.ActivationLink, error) {
	var link domain.ActivationLink
	if err := r.db.Where("token_hash = ?", hash).First(&link).Error; err != nil {
		return nil, translate(err)
	}
	return &link, nil
}

// Reissue legt einen neuen Link an und zieht die offenen des Kontos zurück.
func (r *ActivationRepository) Reissue(link *domain.ActivationLink) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if err := revokeOpenLinks(tx, link.UserID); err != nil {
			return err
		}
		return tx.Create(link).Error
	})
}

// Redeem beansprucht den Link und schreibt das Konto in EINER Transaktion;
// scheitert das Schreiben, bleibt der Link offen. Das Konto wird darin neu
// gelesen: Eine Sperre oder ein Passwortwechsel seit der ersten Prüfung gilt.
func (r *ActivationRepository) Redeem(link *domain.ActivationLink, account map[string]any) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if err := claim(tx, &domain.ActivationLink{}, link.ID); err != nil {
			return err
		}
		var user domain.User
		if err := tx.First(&user, link.UserID).Error; err != nil {
			return translate(err)
		}
		if !link.Opens(&user) {
			return ErrLinkSpent
		}
		return tx.Model(&domain.User{}).Where("id = ?", link.UserID).Updates(account).Error
	})
}
