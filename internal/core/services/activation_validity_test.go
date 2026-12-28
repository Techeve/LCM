package services_test

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

const linkPassword = "Kompass3-Seegras!Pfad"

// linkKonto ist ein eingeladenes Konto samt offenem Link und Postfach.
type linkKonto struct {
	env   *testEnv
	mails *mailRecorder
	id    uint
	token string
}

func neuesLinkKonto(t *testing.T) *linkKonto {
	t.Helper()
	env := newTestEnv(t)
	mails := &mailRecorder{}
	env.Activation.WithMailer(mails.send).SendSync()
	user, err := env.Users.CreateInvitedUser("gast", "gast@example.org", "Ga", "St", []string{domain.RoleManager}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	k := &linkKonto{env: env, mails: mails, id: user.ID}
	k.token = k.ausstellen(t)
	return k
}

// ausstellen erzeugt einen Link, wie es ein Administrator tut.
func (k *linkKonto) ausstellen(t *testing.T) string {
	t.Helper()
	token, _, err := k.env.Activation.Generate(k.id, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// anfordern geht den öffentlichen Weg „Passwort vergessen" und liest den
// Link aus der Mail.
func (k *linkKonto) anfordern(t *testing.T) string {
	t.Helper()
	before := len(k.mails.bodies)
	if err := k.env.Activation.RequestPasswordReset("gast@example.org"); err != nil {
		t.Fatal(err)
	}
	if len(k.mails.bodies) != before+1 {
		t.Fatal("keine reset-mail")
	}
	_, rest, found := strings.Cut(k.mails.bodies[before], "?token=")
	if !found {
		t.Fatalf("reset-link fehlt:\n%s", k.mails.bodies[before])
	}
	return strings.Fields(rest)[0]
}

func (k *linkKonto) einloesen(token string) error {
	_, err := k.env.Activation.Consume(token, linkPassword)
	return err
}

func (k *linkKonto) lesen(t *testing.T) *domain.User {
	t.Helper()
	user, err := k.env.Users.GetUser(k.id)
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func (k *linkKonto) sperren(t *testing.T, active bool) {
	t.Helper()
	if _, err := k.env.Users.SetActive(k.id, active, "admin"); err != nil {
		t.Fatal(err)
	}
}

func (k *linkKonto) passwortSetzen(t *testing.T, selfService bool) {
	t.Helper()
	if err := k.env.Users.ResetPassword(k.id, "Anderes7-Leuchtfeuer!Kai", selfService, "admin"); err != nil {
		t.Fatal(err)
	}
}

func (k *linkKonto) profil(t *testing.T, email, firstName string) {
	t.Helper()
	if _, err := k.env.Users.UpdateProfile(k.id, email, firstName, "St", "admin"); err != nil {
		t.Fatal(err)
	}
}

// toterLink: Für den Aufrufer sieht ein entwerteter Link aus wie ein
// ungültiger oder abgelaufener.
func toterLink(err error) bool {
	return errors.Is(err, services.ErrActivationExpired) || errors.Is(err, services.ErrActivationInvalid)
}

// aenderungen sind die Ereignisse, nach denen ein früher ausgegebener Link
// das Konto nicht mehr öffnen darf.
func aenderungen() []struct {
	name   string
	ändere func(t *testing.T, k *linkKonto)
} {
	return []struct {
		name   string
		ändere func(t *testing.T, k *linkKonto)
	}{
		{"Konto gesperrt", func(t *testing.T, k *linkKonto) { k.sperren(t, false) }},
		{"gesperrt und wieder entsperrt", func(t *testing.T, k *linkKonto) { k.sperren(t, false); k.sperren(t, true) }},
		{"nur das Sperrkennzeichen gesetzt", func(t *testing.T, k *linkKonto) {
			if err := k.env.DB().Model(&domain.User{}).Where("id = ?", k.id).Update("active", false).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"Passwort selbst geändert", func(t *testing.T, k *linkKonto) { k.passwortSetzen(t, true) }},
		{"Passwort durch Administrator gesetzt", func(t *testing.T, k *linkKonto) { k.passwortSetzen(t, false) }},
		{"anderer Link eingelöst", func(t *testing.T, k *linkKonto) {
			if _, err := k.env.Activation.Consume(k.anfordern(t), "Anderes7-Leuchtfeuer!Kai"); err != nil {
				t.Fatal(err)
			}
		}},
		{"E-Mail-Adresse geändert", func(t *testing.T, k *linkKonto) { k.profil(t, "neu@example.org", "Ga") }},
		{"neu ausgestellt", func(t *testing.T, k *linkKonto) { k.ausstellen(t) }},
	}
}

func TestAktivierungslinkVerfaellt(t *testing.T) {
	for _, tc := range aenderungen() {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinkKonto(t)
			tc.ändere(t, k)
			before := k.lesen(t)

			if err := k.einloesen(k.token); !toterLink(err) {
				t.Errorf("alter link: %v", err)
			}
			after := k.lesen(t)
			if after.PasswordHash != before.PasswordHash || after.Active != before.Active {
				t.Error("der alte link hat das konto verändert")
			}
		})
	}
}

// Zwischen Prüfung und Schreiben rechnet argon2id. Was in dieser Zeit am Konto
// geschieht, gilt trotzdem.
func TestAktivierungslinkVerfaelltWaehrendDesEinloesens(t *testing.T) {
	for _, tc := range aenderungen() {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinkKonto(t)
			var before *domain.User
			nachErsterKontoabfrage(t, k.env.DB(), func() {
				tc.ändere(t, k)
				before = k.lesen(t)
			})

			if err := k.einloesen(k.token); !toterLink(err) {
				t.Errorf("alter link: %v", err)
			}
			after := k.lesen(t)
			if after.PasswordHash != before.PasswordHash || after.Active != before.Active {
				t.Error("der alte link hat das konto verändert")
			}
		})
	}
}

// nachErsterKontoabfrage führt ändere einmal aus, sobald das Einlösen das
// Konto zum ersten Mal gelesen hat.
func nachErsterKontoabfrage(t *testing.T, db *gorm.DB, ändere func()) {
	t.Helper()
	nachErsterAbfrage(t, db, "users", ändere)
}

// nachErsterAbfrage führt ändere einmal aus, sobald die Tabelle zum ersten Mal
// gelesen wurde.
func nachErsterAbfrage(t *testing.T, db *gorm.DB, table string, ändere func()) {
	t.Helper()
	done := false
	err := db.Callback().Query().After("gorm:after_query").Register("test:zwischenfall", func(tx *gorm.DB) {
		if done || tx.Statement.Table != table {
			return
		}
		done = true
		ändere()
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAktivierungslinkSystemkonto(t *testing.T) {
	k := neuesLinkKonto(t)
	system, err := k.env.Auth.VerifyPassword("admin", "test-admin-passwort")
	if err != nil {
		t.Fatal(err)
	}
	k.id = system.ID
	token := k.ausstellen(t)
	if err := k.env.DB().Model(&domain.User{}).Where("id = ?", system.ID).Update("is_system", true).Error; err != nil {
		t.Fatal(err)
	}

	if err := k.einloesen(token); !toterLink(err) {
		t.Errorf("link eines systemkontos: %v", err)
	}
}

func TestAktivierungslinkBleibtGueltig(t *testing.T) {
	cases := []struct {
		name string
		// link liefert den Link, der sich einlösen lassen muss.
		link func(t *testing.T, k *linkKonto) string
	}{
		{"Einladung für ein neues Konto", func(t *testing.T, k *linkKonto) string { return k.token }},
		{"Einladung trotz öffentlicher Reset-Anforderung", func(t *testing.T, k *linkKonto) string {
			k.anfordern(t)
			return k.token
		}},
		{"Reset-Link für ein aktives Konto", func(t *testing.T, k *linkKonto) string {
			k.passwortSetzen(t, true)
			return k.anfordern(t)
		}},
		{"neue Einladung nach Passwort-Reset", func(t *testing.T, k *linkKonto) string {
			k.passwortSetzen(t, false)
			return k.ausstellen(t)
		}},
		{"neue Einladung nach Entsperren", func(t *testing.T, k *linkKonto) string {
			k.sperren(t, false)
			k.sperren(t, true)
			return k.ausstellen(t)
		}},
		{"Name geändert", func(t *testing.T, k *linkKonto) string {
			k.profil(t, "gast@example.org", "Gustav")
			return k.token
		}},
		{"nur die Schreibweise der E-Mail geändert", func(t *testing.T, k *linkKonto) string {
			k.profil(t, "Gast@Example.org", "Ga")
			return k.token
		}},
		{"zu schwaches Passwort zuvor", func(t *testing.T, k *linkKonto) string {
			if _, err := k.env.Activation.Consume(k.token, "kurz"); !errors.Is(err, services.ErrWeakPassword) {
				t.Fatalf("schwaches passwort: %v", err)
			}
			return k.token
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinkKonto(t)
			if err := k.einloesen(tc.link(t, k)); err != nil {
				t.Fatalf("einlösen: %v", err)
			}
			if _, err := k.env.Auth.VerifyPassword("gast", linkPassword); err != nil {
				t.Errorf("anmeldung mit dem neuen passwort: %v", err)
			}
		})
	}
}

// gleichzeitigEingeloest ruft alle Einlösungen parallel auf und zählt die
// Erfolge; die übrigen müssen wie ein toter Link scheitern.
func gleichzeitigEingeloest(t *testing.T, einloesungen ...func() error) int {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan error, len(einloesungen))
	start := make(chan struct{})
	for _, einloesen := range einloesungen {
		wg.Go(func() {
			<-start
			results <- einloesen()
		})
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else if !toterLink(err) {
			t.Errorf("einlösen: %v", err)
		}
	}
	return successes
}

func TestAktivierungslinkGleichzeitig(t *testing.T) {
	cases := []struct {
		name   string
		tokens func(t *testing.T, k *linkKonto) (string, string)
	}{
		{"derselbe Link", func(t *testing.T, k *linkKonto) (string, string) { return k.token, k.token }},
		{"Einladung und Reset-Link", func(t *testing.T, k *linkKonto) (string, string) { return k.token, k.anfordern(t) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := neuesLinkKonto(t)
			first, second := tc.tokens(t, k)
			got := gleichzeitigEingeloest(t,
				func() error { return k.einloesen(first) },
				func() error { return k.einloesen(second) })
			if got != 1 {
				t.Errorf("%d von 2 einlösungen gelingen, erwartet 1", got)
			}
		})
	}
}

// Scheitert das Speichern, bleibt alles beim Alten und der Link offen - sonst
// stünde der Benutzer ohne Zugang und ohne Link da.
func TestEinloesenScheitertOhneVerbrauch(t *testing.T) {
	k := neuesLinkKonto(t)
	mitDefekt(t, k.env.DB(), "BEFORE UPDATE ON users", func() {
		if err := k.einloesen(k.token); err == nil {
			t.Fatal("einlösen trotz defekt gelungen")
		}
	})
	if err := k.einloesen(k.token); err != nil {
		t.Errorf("link nach dem fehler verbraucht: %v", err)
	}
}

// mitDefekt lässt die Datenbank das genannte Schreiben ablehnen, solange
// run läuft.
func mitDefekt(t *testing.T, db *gorm.DB, event string, run func()) {
	t.Helper()
	if err := db.Exec("CREATE TRIGGER defekt " + event + " BEGIN SELECT RAISE(ABORT, 'defekt'); END").Error; err != nil {
		t.Fatal(err)
	}
	run()
	if err := db.Exec("DROP TRIGGER defekt").Error; err != nil {
		t.Fatal(err)
	}
}
