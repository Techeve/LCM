package router_test

// Entzug: Nach Sperre, Abmeldung, Passwortwechsel, Rollen- oder Gruppenentzug,
// Widerruf oder Löschung darf über keinen Zugang mehr etwas gehen.

import (
	"net/http"
	"slices"
	"testing"
)

// entzug nimmt dem Opfer etwas weg, über die API wie im Betrieb.
type entzug struct {
	name string
	tue  func(t *testing.T, b *buehne, o *opfer) antwort
}

const (
	// ohneEntzug ist die Gegenprobe: Ohne Entzug muss jeder Zugang gehen, sonst
	// bewiese eine Ablehnung nachher nichts.
	ohneEntzug  = "ohne Entzug"
	abgemeldet  = "abgemeldet"
	gruppeWeg   = "Gruppe entzogen"
	rolleWeg    = "Rolle entzogen"
	schluesselW = "Schlüssel widerrufen"
)

const neuesPasswort = "Neu-" + tenantPassword

var entzuege = []entzug{
	{ohneEntzug, func(*testing.T, *buehne, *opfer) antwort { return antwort{status: 200} }},
	{"Konto gesperrt", func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.rufe(t, b.admin.key, "PATCH", "/api/v1/users/"+id(o.id)+"/active", `{"active":false}`)
	}},
	{abgemeldet, func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.sitzung(t, o.sitzungsWert, "POST", "/auth/logout", "")
	}},
	{"Passwort geändert", func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.sitzung(t, o.sitzungsWert, "POST", "/users/"+id(o.id)+"/reset-password",
			`{"current_password":"`+tenantPassword+`","password":"`+neuesPasswort+`"}`)
	}},
	{"Passwort zurückgesetzt", func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.rufe(t, b.admin.key, "POST", "/api/v1/users/"+id(o.id)+"/reset-password",
			`{"password":"`+neuesPasswort+`"}`)
	}},
	{rolleWeg, func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.rufe(t, b.admin.key, "PUT", "/api/v1/users/"+id(o.id)+"/roles", `{"roles":["leer"]}`)
	}},
	{gruppeWeg, func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.rufe(t, b.admin.key, "POST", "/api/v1/server-groups/"+id(b.a.group)+"/remove-manager",
			`{"user_id":`+id(o.id)+`}`)
	}},
	{schluesselW, func(t *testing.T, b *buehne, o *opfer) antwort {
		admin := loginToken(t, b.app, "admin", adminPassword)
		b.sitzung(t, admin, "DELETE", "/apikeys/"+id(o.mcpID), "")
		return b.sitzung(t, admin, "DELETE", "/apikeys/"+id(o.schluesselID), "")
	}},
	{"Konto gelöscht", func(t *testing.T, b *buehne, o *opfer) antwort {
		return b.rufe(t, b.admin.key, "DELETE", "/api/v1/users/"+id(o.id), "")
	}},
}

// zugang ist ein Weg zu den Daten. offen meldet, ob er noch etwas liefert.
type zugang struct {
	name string
	// ohneSinn nennt die Entzüge, die diesen Zugang nicht betreffen.
	ohneSinn []string
	offen    func(t *testing.T, b *buehne, o *opfer, e string) bool
}

var zugaenge = []zugang{
	{"Sitzung", []string{schluesselW}, func(t *testing.T, b *buehne, o *opfer, _ string) bool {
		return b.sitzung(t, o.sitzungsWert, "GET", "/servers/"+id(b.a.server), "").status == 200
	}},
	{"API-Schlüssel", []string{abgemeldet}, func(t *testing.T, b *buehne, o *opfer, _ string) bool {
		return b.rufe(t, o.key, "GET", "/api/v1/servers/"+id(b.a.server), "").status == 200
	}},
	{"Ereignis-Fahrkarte", []string{schluesselW}, func(t *testing.T, b *buehne, o *opfer, e string) bool {
		s := b.oeffne(t, "/api/v1/events?ticket="+o.ticket, http.Header{"Origin": {"http://" + b.host}})
		if s == nil || e != gruppeWeg {
			return s != nil
		}
		if err := s.conn.WriteJSON(map[string]any{"type": "subscribe", "topics": []string{"servers"}}); err != nil {
			return false
		}
		s.warteAuf(t, `"type":"subscribed"`)
		return b.liefert(s, b.a.server, "nach-"+o.name)
	}},
	{"offener Ereigniskanal", []string{schluesselW}, func(_ *testing.T, b *buehne, o *opfer, e string) bool {
		return b.stromOffen(o.strom, e, o.name+"-sitzung")
	}},
	// Den Widerruf eines Schlüssels bemerkt der offene Kanal mit der nächsten
	// Prüfung im Takt (60 s, siehe controllers/events_hub_test.go).
	{"Ereigniskanal per Schlüssel", []string{abgemeldet, schluesselW}, func(_ *testing.T, b *buehne, o *opfer, e string) bool {
		return b.stromOffen(o.schluesselWeg, e, o.name+"-schluessel")
	}},
	// Abmelden widerruft keinen Schlüssel.
	{"MCP-Schlüssel", []string{abgemeldet}, func(t *testing.T, b *buehne, o *opfer, _ string) bool {
		return b.mcpGeht(t, o.mcpKey)
	}},
	{"Konsolen-Fahrkarte", []string{schluesselW}, func(t *testing.T, b *buehne, o *opfer, _ string) bool {
		return b.oeffne(t, b.konsolenPfad(o.konsolenTicket), nil) != nil
	}},
	{"offene Konsole", []string{schluesselW}, func(_ *testing.T, _ *buehne, o *opfer, _ string) bool {
		return !o.konsole.endet()
	}},
	// Zuletzt: Das Einlösen setzt ein Passwort und beendet damit alles andere.
	{"Aktivierungslink", []string{abgemeldet, rolleWeg, gruppeWeg, schluesselW},
		func(t *testing.T, b *buehne, o *opfer, _ string) bool {
			return b.rufe(t, "", "POST", "/api/v1/users/activation-links/consume",
				`{"token":"`+o.link+`","password":"Link-`+tenantPassword+`"}`).status == 200
		}},
}

// stromOffen: Nach dem Gruppenentzug bleibt der Kanal, liefert den Server aber
// nicht mehr. Jeder andere Entzug beendet ihn.
func (b *buehne) stromOffen(s *strom, e, marke string) bool {
	if e == gruppeWeg || e == ohneEntzug {
		return b.liefert(s, b.a.server, "nach-"+marke)
	}
	return !s.endet()
}

// vorEntzug ist die Gegenprobe: Ohne sie wäre „abgewiesen" wertlos.
func vorEntzug(t *testing.T, b *buehne, o *opfer) {
	t.Helper()
	path := "/servers/" + id(b.a.server)
	if got := b.sitzung(t, o.sitzungsWert, "GET", path, ""); got.status != 200 {
		t.Fatalf("Sitzung vor dem Entzug: %d %s", got.status, got.rumpf)
	}
	if got := b.rufe(t, o.key, "GET", "/api/v1"+path, ""); got.status != 200 {
		t.Fatalf("Schlüssel vor dem Entzug: %d %s", got.status, got.rumpf)
	}
	for name, s := range map[string]*strom{"Sitzung": o.strom, "Schlüssel": o.schluesselWeg} {
		if !b.liefert(s, b.a.server, "vor-"+o.name+name) {
			t.Fatalf("Ereigniskanal (%s) liefert schon vor dem Entzug nichts", name)
		}
	}
}

func pruefeEntzug(t *testing.T) {
	b := baueBuehne(t)
	b.neueRolle(t, "leer", nil)
	for _, e := range entzuege {
		t.Run(e.name, func(t *testing.T) {
			o := b.neuesOpfer(t, "opfer "+e.name)
			vorEntzug(t, b, o)
			if got := e.tue(t, b, o); got.status >= 300 {
				t.Fatalf("Entzug schlägt fehl: %d %s", got.status, got.rumpf)
			}
			pruefeZugaenge(t, b, o, e.name)
		})
	}
}

func pruefeZugaenge(t *testing.T, b *buehne, o *opfer, e string) {
	t.Helper()
	for _, z := range zugaenge {
		if slices.Contains(z.ohneSinn, e) {
			continue
		}
		offen := z.offen(t, b, o, e)
		switch {
		case e == ohneEntzug && !offen:
			t.Errorf("%s: geht schon ohne Entzug nicht - die Prüfung wäre blind", z.name)
		case e != ohneEntzug && offen:
			t.Errorf("%s × %s: der Zugang geht noch", z.name, e)
		}
	}
}
