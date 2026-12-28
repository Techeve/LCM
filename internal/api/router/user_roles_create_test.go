package router_test

import (
	"net/http"
	"testing"

	"LCM/internal/core/domain"
)

// Rollen vergibt nur, wer roles:write hat - auch beim Anlegen eines Kontos.
func TestAnlegenMitRollenBrauchtRollenrecht(t *testing.T) {
	m := baueMatrixApp(t)
	clerk := m.neuesKonto(t, "pflege", m.neueRolle(t, "benutzerpflege", []string{domain.PermUsersWrite}))
	create := func(body string) antwort {
		return m.rufe(t, clerk.key, "POST", "/api/v1/users", body)
	}

	for _, body := range []string{
		`{"username":"neu-a","password":"Regen9-Amsel!Turmfalk","roles":["admin"]}`,
		`{"username":"neu-b","invite":true,"roles":["manager"]}`,
	} {
		if got := create(body); got.status != http.StatusForbidden || got.code != "auth.forbidden" {
			t.Errorf("%s: %d %s", body, got.status, got.rumpf)
		}
	}
	if got := create(`{"username":"neu-c","password":"Regen9-Amsel!Turmfalk"}`); got.status != http.StatusCreated {
		t.Errorf("ohne rollen: %d %s", got.status, got.rumpf)
	}
}
