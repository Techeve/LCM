package router_test

// Listen und Übersichten: Keine GET-Antwort an A enthält die Marke von B. Damit
// das etwas beweist, muss der Administrator die Marke auf derselben Route sehen.

import (
	"slices"
	"strings"
	"testing"
)

// ohneMarke sind die Mandanten-Routen, auf denen auch der Administrator keinen
// Text aus den Objekten von B sieht (Zahlen, Schalter, abgeleitete Zustände).
var ohneMarke = map[string]bool{
	// Zähler und Schalter der Installation.
	"GET /security/caches": true, "GET /security/scanner": true, "GET /security/advisories/status": true,
	"GET /servers/known-repos": true, "GET /servers/{id}/lcm-host/status": true,
	// Braucht einen Agent-Server, den LCM-Host, eine Verbindung oder eine
	// offene Konsole.
	"GET /servers/{id}/agent-update": true, "GET /servers/{id}/apt-cache/detail": true,
	"GET /servers/{id}/packages/{name}/versions": true, "GET /servers/{id}/security-tool/bans": true,
	"GET /servers/consoles": true,
	// Befehlsvorschau und Vorschläge nennen Befehle, keine Objekttexte.
	"GET /servers/{id}/actions/{action}/preview": true, "GET /servers/{id}/harden-suggestions": true,
	// Nennt nur Benutzer der System-Gruppe, die auf eine Freigabe warten.
	"GET /servers/{id}/system-users": true,
}

// listenRouten sind die GET-Routen, die A aufrufen darf, mit dem Konto dafür.
// Außerhalb der Mandanten-Bereiche zählt nur der echte Gruppenverwalter: Die
// Kataloge der Installation darf ein Konto mit den passenden Rechten ganz sehen.
func (w *welt) listenRouten(t *testing.T) map[route][]konto {
	t.Helper()
	out := map[route][]konto{}
	for _, r := range matrixRouten(t, w.app) {
		if r.method != "GET" || r.klasse == eigenerWeg {
			continue
		}
		if k := w.fuer(r.klasse); k == w.verwalterA {
			out[r] = append(out[r], w.verwalterA)
		}
		if r.mandant {
			out[r] = append(out[r], w.vollA)
		}
	}
	return out
}

// abfragen sind die Varianten einer Liste: ungefiltert, groß und mit der Marke
// von B als Suchwort.
func abfragen(r route, path, marke string) []string {
	if strings.Contains(r.path, "{") {
		return []string{path}
	}
	return []string{path, path + "?limit=500", path + "?q=" + marke + "&limit=500"}
}

func pruefeListen(t *testing.T) {
	t.Parallel()
	w := baueWelt(t)
	// Der Stand einer Sammelaktion über alle Server gehört auch zu den Listen.
	if got := w.rufe(t, w.admin.key, "POST", "/api/v1/security/update-all", "{}"); got.status != 202 {
		t.Fatalf("Sammelaktion: %s", got)
	}
	geprueft, belegt := 0, 0
	for r, konten := range w.listenRouten(t) {
		sichtbar := false
		for _, path := range abfragen(r, pfadOderRoh(r, w.b), w.b.marke) {
			sichtbar = sichtbar || zeigtMarke(w.rufe(t, w.admin.key, "GET", path, ""), path, w.b.marke)
		}
		pruefeAussage(t, r, sichtbar)
		if sichtbar {
			belegt++
		}
		for _, k := range konten {
			for _, path := range abfragen(r, pfadOderRoh(r, w.a), w.b.marke) {
				if got := w.rufe(t, k.key, "GET", path, ""); zeigtMarke(got, path, w.b.marke) {
					t.Errorf("%s: %s sieht Daten von B unter %s: %s", r, k.name, path, fundstelle(got.rumpf, w.b.marke))
				}
			}
		}
		geprueft++
	}
	t.Logf("%d GET-Routen geprüft, auf %d sieht der Administrator die Marke von B", geprueft, belegt)
}

func pruefeAussage(t *testing.T, r route, sichtbar bool) {
	t.Helper()
	if !r.mandant {
		return
	}
	switch {
	case !sichtbar && !ohneMarke[r.String()]:
		t.Errorf("%s: auch der Administrator sieht nichts von B - Testdaten in matrix_data_test.go "+
			"ergänzen oder die Route in ohneMarke nennen", r)
	case sichtbar && ohneMarke[r.String()]:
		t.Errorf("ohneMarke nennt %s, die Marke ist dort aber zu sehen - Eintrag entfernen", r)
	}
}

// pfadOderRoh füllt Objekt-Parameter mit md; Kataloge-Parameter bleiben Zahlen.
func pfadOderRoh(r route, md mandant) string {
	path, _, ok := fuellen(r.path, md, md)
	if !ok || slices.ContainsFunc(globaleRouten, func(p string) bool { return strings.HasPrefix(r.path, p) }) {
		path = parameter.ReplaceAllString(r.path, id(md.linuxUser))
	}
	return r.url(path)
}

// zeigtMarke: Die Antwort nennt die Marke, ohne dass sie nur die Anfrage
// wiederholt.
func zeigtMarke(got antwort, path, marke string) bool {
	if got.status != 200 {
		return false
	}
	rumpf := strings.ToLower(got.rumpf)
	if strings.Contains(path, "q="+marke) {
		rumpf = strings.ReplaceAll(rumpf, `"q":"`+marke+`"`, "")
	}
	return strings.Contains(rumpf, marke)
}

func fundstelle(rumpf, marke string) string {
	i := strings.Index(strings.ToLower(rumpf), marke)
	return "…" + rumpf[max(0, i-120):min(len(rumpf), i+60)] + "…"
}
