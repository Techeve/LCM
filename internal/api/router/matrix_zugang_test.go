package router_test

// Anmeldung und Rechte je Route. Alle Anfragen hier werden abgewiesen, bevor
// ein Handler läuft - deshalb reicht ein Aufbau ohne Testdaten.

import (
	"regexp"
	"slices"
	"testing"

	"LCM/internal/core/domain"
)

var parameter = regexp.MustCompile(`\{[^}]+\}`)

func pruefeZugang(t *testing.T) {
	t.Parallel()
	m := baueMatrixApp(t)
	var rechte []string
	if err := m.db.Model(&domain.Permission{}).Order("code").Pluck("code", &rechte).Error; err != nil {
		t.Fatal(err)
	}
	ohne := m.neuesKonto(t, "ohne-rechte", m.neueRolle(t, "leer", nil))
	manager := m.neuesKonto(t, "verwalter", m.rolle(t, domain.RoleManager))
	lesend := m.schluessel(t, m.adminKonto(t).id, domain.APIKeyScopeRead)
	// Je Recht ein Konto, dem genau dieses fehlt: Nur so zeigt sich, dass die
	// Route das eingeordnete Recht verlangt und nicht irgendeines.
	alleAusser := map[string]konto{}
	for _, recht := range rechte {
		rest := slices.DeleteFunc(slices.Clone(rechte), func(r string) bool { return r == recht })
		alleAusser[recht] = m.neuesKonto(t, "ohne "+recht, m.neueRolle(t, "ohne "+recht, rest))
	}

	for _, r := range matrixRouten(t, m.app) {
		if r.klasse == oeffentlich {
			continue
		}
		path := r.url(parameter.ReplaceAllString(r.path, "999999"))
		body := ""
		if r.aendert() {
			body = "{}"
		}
		pruefeOhneAnmeldung(t, m, r, path, body)
		if r.aendert() {
			if got := m.rufe(t, lesend, r.method, path, body); got.code != "auth.key_read_only" {
				t.Errorf("%s: ein Lese-Schlüssel wird nicht abgewiesen (%s)", r, got)
			}
		}
		if r.klasse == angemeldet || r.klasse == eigenerWeg {
			continue
		}
		konten := []konto{ohne, alleAusser[r.klasse]}
		if !slices.Contains(domain.ManagerPermissions(), r.klasse) {
			konten = append(konten, manager)
		}
		for _, k := range konten {
			if got := m.rufe(t, k.key, r.method, path, body); got.code != "auth.forbidden" {
				t.Errorf("%s verlangt %s, lässt aber %q durch (%s)", r, r.klasse, k.name, got)
			}
		}
	}
}

func pruefeOhneAnmeldung(t *testing.T, m *matrixApp, r route, path, body string) {
	t.Helper()
	got := m.rufe(t, "", r.method, path, body)
	if got.status != 401 {
		t.Errorf("%s: ohne Anmeldung %s statt 401", r, got)
	}
}
