package services_test

import (
	"testing"
	"time"

	"LCM/internal/core/domain"
)

// Wer die Adresse kennt, soll das Postfach nicht mit Reset-Mails füllen. Nach
// außen bleibt die Antwort gleich, die schon verschickten Links gelten weiter.
func TestResetMailsJeKontoBegrenzt(t *testing.T) {
	k := neuesLinkKonto(t)
	request := func() {
		t.Helper()
		if err := k.env.Activation.RequestPasswordReset("gast@example.org"); err != nil {
			t.Fatal(err)
		}
	}
	first := k.anfordern(t)
	for range 5 {
		request()
	}
	// Die Einladung aus der Vorbereitung zählt mit.
	if got := len(k.mails.bodies); got != 2 {
		t.Errorf("%d reset-mails, erwartet 2", got)
	}

	// Eine Stunde später gibt es wieder eine.
	earlier := time.Now().Add(-61 * time.Minute)
	if err := k.env.DB().Model(&domain.ActivationLink{}).Where("user_id = ?", k.id).Update("created_at", earlier).Error; err != nil {
		t.Fatal(err)
	}
	before := len(k.mails.bodies)
	request()
	if len(k.mails.bodies) != before+1 {
		t.Error("nach einer stunde muss wieder eine mail kommen")
	}
	if err := k.einloesen(first); err != nil {
		t.Errorf("früherer link: %v", err)
	}
}
