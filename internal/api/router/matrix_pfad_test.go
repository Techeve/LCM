package router_test

// Mandanten über den Pfad: Jede Route mit Objektbezug antwortet auf ein Objekt
// von B genau wie auf eine unbekannte Kennung. Die Gegenprobe mit dem eigenen
// Objekt zeigt, dass die Anfrage überhaupt bis zur Objektsuche kommt.

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// globaleRouten haben Parameter, die auf keinen Mandanten zeigen (Kataloge und
// Einstellungen der ganzen Installation).
var globaleRouten = []string{
	"/agent/download/", "/alert-rules/", "/apikeys/", "/apps/", "/custom-actions/", "/docs/", "/linux-users/",
	"/notification-channels/", "/privilege-profiles/", "/profile-blocks/", "/settings/", "/system/", "/users/",
}

// eigenesKonto sind die Routen unter /users, die auch ohne users:-Recht offen
// sind - für das eigene Konto. Dort ist das fremde Konto ein fremdes Objekt.
var eigenesKonto = []string{"PATCH /users/{id}/profile", "POST /users/{id}/reset-password"}

// fuellen setzt die Parameter eines Pfades ein. eltern liefert das Objekt
// selbst (Server, Gruppe, ...), kind das Unterobjekt darunter.
func fuellen(path string, eltern, kind mandant) (filled string, hatKind, ok bool) {
	parts := strings.Split(path, "/")
	for i := 2; i < len(parts); i++ {
		if !strings.HasPrefix(parts[i], "{") {
			continue
		}
		top := i == 2
		switch {
		case top && parts[1] == "servers":
			parts[i] = id(eltern.server)
		case top && parts[1] == "server-groups":
			parts[i] = id(eltern.group)
		case top && parts[1] == "rules":
			parts[i] = id(eltern.rule)
		case top && parts[1] == "schedules":
			parts[i] = id(eltern.schedule)
		case top && parts[1] == "jobs":
			parts[i] = eltern.job
		case top && parts[1] == "ssh-sessions":
			parts[i] = eltern.session
		case top && parts[1] == "users":
			parts[i] = id(eltern.user)
		case parts[i-1] == "advisories":
			parts[i] = eltern.advisory
		default:
			value, found := kindWert(parts[i-1], parts[i], kind)
			if !found {
				return "", false, false
			}
			parts[i], hatKind = value, true
		}
	}
	return strings.Join(parts, "/"), hatKind, true
}

// kindWert füllt die Parameter unterhalb eines Objekts.
func kindWert(davor, name string, md mandant) (string, bool) {
	switch {
	case davor == "pins":
		return id(md.pin), true
	case davor == "hardened-paths":
		return id(md.path), true
	case davor == "reports":
		return md.report, true
	case davor == "users":
		return md.username, true
	case davor == "apps":
		return "app-" + md.marke, true
	case davor == "packages":
		return "paket-" + md.marke, true
	case name == "{action}" && davor == "actions":
		return "reboot", true
	case name == "{action}":
		return "update", true
	case davor == "capabilities":
		return "packages", true
	}
	return "", false
}

// mandantenRouten sind die Routen, deren Pfad auf ein Objekt eines Mandanten
// zeigt.
func (w *welt) mandantenRouten(t *testing.T) []route {
	t.Helper()
	var out []route
	for _, r := range matrixRouten(t, w.app) {
		switch {
		case !strings.Contains(r.path, "{") || r.klasse == eigenerWeg:
		case r.mandant || slices.Contains(eigenesKonto, r.String()):
			out = append(out, r)
		case !slices.ContainsFunc(globaleRouten, func(p string) bool { return strings.HasPrefix(r.path, p) }):
			t.Errorf("%s: Pfadparameter ohne Objektart - in matrix_pfad_test.go eintragen", r)
		}
	}
	return out
}

// pfad baut die Anfrage-Adresse; ein unbekannter Parameter macht den Test rot.
func pfad(t *testing.T, r route, eltern, kind mandant) string {
	t.Helper()
	path, _, ok := fuellen(r.path, eltern, kind)
	if !ok {
		t.Fatalf("%s: unbekannter Pfadparameter - in matrix_pfad_test.go (fuellen/kindWert) eintragen", r)
	}
	return r.url(path)
}

func pruefeMandantenPfad(t *testing.T) {
	t.Parallel()
	w := baueWelt(t)
	routen := w.mandantenRouten(t)
	stand, versuche := w.abbild(t), 0
	nirgends := unbekannt()
	for _, r := range routen {
		k, body := w.fuer(r.klasse), rumpfFuer(r, w.a)
		fremd := func(eltern, kind, unbekanntEltern mandant, darf wirkung) {
			want := w.rufe(t, k.key, r.method, pfad(t, r, unbekanntEltern, nirgends), body)
			path := pfad(t, r, eltern, kind)
			if got := w.rufe(t, k.key, r.method, path, body); !got.gleich(want) {
				t.Errorf("%s: %s bekommt für %s „%s“, für eine unbekannte Kennung „%s“", r, k.name, path, got, want)
			}
			w.unberuehrt(t, r.String()+" mit "+path, &stand, &versuche, darf)
		}
		fremd(w.b, w.b, nirgends, wirkung{})
		if _, hatKind, _ := fuellen(r.path, w.a, w.b); hatKind {
			// Eigenes Objekt, fremdes Unterobjekt: Den eigenen Server darf die
			// Route dabei ansprechen.
			fremd(w.a, w.b, w.a, wirkung{host: eigenerHost(w.a)})
		}
	}
	w.gegenprobePfad(t, routen)
	t.Logf("%d Routen mit Objektbezug geprüft", len(routen))
}

// gegenprobePfad ruft jede Route auf ein eigenes Objekt. Ändernde Routen
// bekommen je einen frischen Satz, weil sie ihn verbrauchen können.
func (w *welt) gegenprobePfad(t *testing.T, routen []route) {
	t.Helper()
	blind := map[string]bool{}
	for i, r := range routen {
		md := w.a
		if r.aendert() {
			md = w.mandantFuerA(t, fmt.Sprintf("alfa%d", i))
		}
		k, body := w.fuer(r.klasse), rumpfFuer(r, md)
		nirgends := unbekannt()
		want := w.rufe(t, k.key, r.method, pfad(t, r, nirgends, nirgends), body)
		got := w.rufe(t, k.key, r.method, pfad(t, r, md, md), body)
		if got.status == 404 || got.gleich(want) {
			blind[r.String()] = true
			if _, erlaubt := ohneGegenprobe[r.String()]; !erlaubt {
				t.Errorf("%s: Gegenprobe greift nicht - eigenes Objekt „%s“, unbekannt „%s“. Gültigen Rumpf in "+
					"matrix_rumpf_test.go eintragen", r, got, want)
			}
		}
	}
	for key := range ohneGegenprobe {
		if !blind[key] {
			t.Errorf("ohneGegenprobe nennt %s, die Gegenprobe greift dort aber - Eintrag entfernen", key)
		}
	}
}
