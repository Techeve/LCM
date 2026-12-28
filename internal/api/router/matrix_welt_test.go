package router_test

// Zwei Mandanten in einer App: A greift an, B darf davon nichts merken.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"LCM/internal/api/router"
	"LCM/internal/core/domain"
)

type welt struct {
	*matrixApp
	admin      konto
	verwalterA konto // Rolle manager
	vollA      konto // alle Rechte, aber nicht admin: sieht nur Gruppe A
	verwalterB konto
	a, b       mandant
	tabellen   []string
}

func baueWelt(t *testing.T, opts ...func(*router.Deps)) *welt {
	t.Helper()
	m := baueMatrixApp(t, opts...)
	var rechte []string
	if err := m.db.Model(&domain.Permission{}).Pluck("code", &rechte).Error; err != nil {
		t.Fatal(err)
	}
	managerRolle := m.rolle(t, domain.RoleManager)
	w := &welt{matrixApp: m, admin: m.adminKonto(t),
		verwalterA: m.neuesKonto(t, "verwalter-alfa", managerRolle),
		verwalterB: m.neuesKonto(t, "verwalter-bravo", managerRolle),
		vollA:      m.neuesKonto(t, "voll-alfa", m.neueRolle(t, "alle-rechte", rechte))}
	w.a = w.mandantFuerA(t, "alfa")
	w.b = m.neuerMandant(t, "bravo", w.verwalterB.id)
	w.b.user = w.verwalterB.id
	return w
}

// mandantFuerA legt einen weiteren Satz Objekte an, die A gehören.
func (w *welt) mandantFuerA(t *testing.T, marke string) mandant {
	t.Helper()
	md := w.neuerMandant(t, marke, w.verwalterA.id, w.vollA.id)
	md.user = w.verwalterA.id
	return md
}

// fuer wählt das Konto, mit dem A eine Route dieser Klasse erreicht.
func (w *welt) fuer(klasse string) konto {
	if klasse == angemeldet || slices.Contains(domain.ManagerPermissions(), klasse) {
		return w.verwalterA
	}
	return w.vollA
}

// protokollTabellen ändern sich durch jede Anfrage und sind keine Daten eines
// Mandanten.
var protokollTabellen = []string{"audit_logs", "api_keys", "sqlite_sequence"}

// abbild ist der Inhalt aller Datentabellen.
func (w *welt) abbild(t *testing.T) map[string]string {
	t.Helper()
	if w.tabellen == nil {
		alle, err := w.db.Migrator().GetTables()
		if err != nil {
			t.Fatal(err)
		}
		w.tabellen = slices.DeleteFunc(alle, func(n string) bool { return slices.Contains(protokollTabellen, n) })
	}
	out := map[string]string{}
	for _, table := range w.tabellen {
		var rows []map[string]any
		if err := w.db.Table(table).Find(&rows).Error; err != nil {
			t.Fatalf("Tabelle %s: %v", table, err)
		}
		lines := make([]string, len(rows))
		for i, row := range rows {
			lines[i] = fmt.Sprint(row)
		}
		slices.Sort(lines)
		out[table] = strings.Join(lines, "\n")
	}
	return out
}

// wirkung ist, was eine Anfrage auf eigenen Objekten auslösen darf.
type wirkung struct {
	host     string // eigener Server, zu dem eine Verbindung erlaubt ist
	tabellen []string
}

// unberuehrt prüft, dass eine abgewiesene Anfrage weder Daten geändert noch
// eine Verbindung versucht hat, und führt den Vergleichsstand fort.
func (w *welt) unberuehrt(t *testing.T, was string, stand *map[string]string, versuche *int, darf wirkung) {
	t.Helper()
	neu := w.abbild(t)
	for table, inhalt := range neu {
		if inhalt != (*stand)[table] && !slices.Contains(darf.tabellen, table) {
			t.Errorf("%s: Tabelle %s wurde geändert", was, table)
		}
	}
	*stand = neu
	netz := w.netz.stand()
	for _, ziel := range netz[*versuche:] {
		if darf.host == "" || !strings.Contains(ziel, darf.host) {
			t.Errorf("%s: Verbindungsversuch %s", was, ziel)
		}
	}
	*versuche = len(netz)
}

// eigenerHost ist die Adresse des Servers eines Mandanten.
func eigenerHost(md mandant) string { return "host-" + md.marke + ".test" }
