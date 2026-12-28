package services_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"

	"gorm.io/gorm"
)

// zweiAdmins sperrt das geseedete Konto und lässt zwei andere Administratoren
// als einzige aktive zurück.
func zweiAdmins(t *testing.T) (env *testEnv, first, second uint) {
	t.Helper()
	env = newTestEnv(t)
	create := func(name string) uint {
		u, err := env.Users.CreateUser(name, "", "Wolke7-Nordlicht!Kx", "", "", []string{domain.RoleAdmin}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	first, second = create("ops"), create("dev")
	seeded, err := env.Auth.VerifyPassword("admin", "test-admin-passwort")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Users.SetActive(seeded.ID, false, "ops"); err != nil {
		t.Fatal(err)
	}
	return env, first, second
}

// adminWege sind die Änderungen, die einem Konto den Administrator-Zugang nehmen.
var adminWege = map[string]func(*testEnv, uint) error{
	"sperren": func(env *testEnv, id uint) error {
		_, err := env.Users.SetActive(id, false, "admin")
		return err
	},
	"Rolle entziehen": func(env *testEnv, id uint) error {
		_, err := env.Users.UpdateUserRoles(id, []string{domain.RoleManager}, "admin")
		return err
	},
	"löschen": func(env *testEnv, id uint) error { return env.Users.DeleteUser(id, "admin") },
}

func TestLetzterAdminBleibt(t *testing.T) {
	for name, weg := range adminWege {
		t.Run(name, func(t *testing.T) {
			env, first, second := zweiAdmins(t)
			if err := weg(env, first); err != nil {
				t.Fatalf("erster von zweien: %v", err)
			}
			if err := weg(env, second); !errors.Is(err, services.ErrLastAdmin) {
				t.Errorf("letzter: %v", err)
			}
		})
	}
}

// Zwei gleichzeitige Änderungen dürfen nicht beide den jeweils anderen als
// verbleibenden Administrator sehen.
func TestLetzterAdminGleichzeitig(t *testing.T) {
	for name, weg := range adminWege {
		t.Run(name, func(t *testing.T) {
			env, first, second := zweiAdmins(t)
			aufeinanderWarten(t, env.DB())
			var wg sync.WaitGroup
			results := make([]error, 2)
			for i, id := range []uint{first, second} {
				wg.Go(func() { results[i] = weg(env, id) })
			}
			wg.Wait()
			if (results[0] == nil) == (results[1] == nil) {
				t.Errorf("genau eine änderung darf gelingen: %v / %v", results[0], results[1])
			}
		})
	}
}

// aufeinanderWarten hält jeden, der die Kontenliste gelesen hat, kurz auf, bis
// auch der zweite sie gelesen hat.
func aufeinanderWarten(t *testing.T, db *gorm.DB) {
	t.Helper()
	var mu sync.Mutex
	seen := 0
	both := make(chan struct{})
	err := db.Callback().Query().After("gorm:after_query").Register("test:warten", func(tx *gorm.DB) {
		if _, list := tx.Statement.Dest.(*[]domain.User); !list {
			return
		}
		mu.Lock()
		if seen++; seen == 2 {
			close(both)
		}
		mu.Unlock()
		select {
		case <-both:
		case <-time.After(200 * time.Millisecond):
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
