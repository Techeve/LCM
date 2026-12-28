package storage

import (
	"testing"

	"LCM/internal/core/domain"
)

// Ein stehengebliebener Suchindex wird beim Start richtiggestellt. Haben zwei
// Konten dieselbe Adresse, behält sie der erste; der Start scheitert daran nicht.
func TestMigrationRichtetEMailIndex(t *testing.T) {
	db, _ := setupEncDB(t)
	users := []*domain.User{
		{Username: "eins", Email: "eins@example.org"},
		{Username: "zwei", Email: "zwei@example.org"},
		{Username: "drei", Email: "drei@example.org"},
		{Username: "ohne"},
	}
	for _, u := range users {
		if err := db.Create(u).Error; err != nil {
			t.Fatal(err)
		}
	}
	// So sah es nach spaltenweisen Änderungen aus: Adresse neu, Index alt.
	// „eins" und „zwei" haben getauscht, „drei" hat jetzt die Adresse von „eins".
	for _, change := range []struct {
		user  *domain.User
		email string
	}{
		{users[0], "zwei@example.org"}, {users[1], "eins@example.org"}, {users[2], "zwei@example.org"},
	} {
		enc, err := encField(change.email)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("UPDATE users SET email = ? WHERE id = ?", enc, change.user.ID).Error; err != nil {
			t.Fatal(err)
		}
	}

	want := []string{
		domain.UserBlindIndex("zwei@example.org"), domain.UserBlindIndex("eins@example.org"), "", "",
	}
	for run := range 2 {
		if err := Migrate(db); err != nil {
			t.Fatalf("lauf %d: %v", run, err)
		}
		for i, u := range users {
			if got := rawCol(t, db, "users", "email_bidx", u.ID); got != want[i] {
				t.Errorf("lauf %d, %s: index %q, erwartet %q", run, u.Username, got, want[i])
			}
		}
	}
}
