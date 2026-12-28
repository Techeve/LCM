package router_test

// Mandanten über Rumpf und Filter: A nennt auf eigenen Wegen Kennungen von B.
// Die Antwort gleicht der für eine unbekannte Kennung, und B bleibt, wie er war.

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"LCM/internal/core/domain"
)

// fremdfall ist eine Anfrage mit einer Kennung im Rumpf oder in der Query.
// eigen liefert die Objekte im Pfad, ziel die genannte Kennung.
type fremdfall struct {
	method, path string
	body         string
	klasse       string // Recht, das das Konto für die Route braucht
	// ohneProbe: Die Erreichbarkeit zeigt schon ein anderer Fall derselben Route.
	ohneProbe bool
	// darf nennt, was die Route auf dem eigenen Objekt auslöst, auch bei einer
	// unbekannten Kennung.
	darf []string
}

type fremdBau func(eigen, ziel mandant) fremdfall

func post(path, body, klasse string) fremdfall {
	return fremdfall{method: "POST", path: path, body: body, klasse: klasse}
}

func get(path, klasse string) fremdfall { return fremdfall{method: "GET", path: path, klasse: klasse} }

var fremdFaelle = []fremdBau{
	func(a, z mandant) fremdfall {
		return post("/server-groups/"+id(a.group)+"/assign-server", `{"server_id":`+id(z.server)+`}`, "groups:write")
	},
	func(a, z mandant) fremdfall {
		return post("/server-groups/"+id(a.group)+"/remove-server", `{"server_id":`+id(z.server)+`}`, "groups:write")
	},
	func(a, z mandant) fremdfall {
		return post("/server-groups/"+id(a.group)+"/rules/define",
			`{"name":"neu","type":"update","schedule_id":`+id(z.schedule)+`}`, "rules:manage")
	},
	func(a, z mandant) fremdfall {
		return fremdfall{method: "PUT", path: "/server-groups/" + id(a.group) + "/rules/order",
			body: `{"rule_ids":[` + id(z.rule) + `]}`, klasse: "rules:manage"}
	},
	func(a, z mandant) fremdfall {
		return fremdfall{method: "PUT", path: "/server-groups/" + id(a.group) + "/rules/order",
			body: `{"rule_ids":[` + id(a.rule) + `,` + id(z.rule) + `]}`, klasse: "rules:manage", ohneProbe: true}
	},
	func(a, z mandant) fremdfall {
		return post("/servers/"+id(a.server)+"/assign-user", `{"linux_user_id":`+id(z.linuxUser)+`}`, "servers:write")
	},
	func(a, z mandant) fremdfall {
		f := post("/servers/"+id(a.server)+"/remove-user", `{"linux_user_id":`+id(z.linuxUser)+`}`, "servers:write")
		f.darf = []string{"pending_user_syncs"} // Abgleich des eigenen Servers steht aus
		return f
	},
	func(a, z mandant) fremdfall {
		return post("/linux-users/"+id(a.linuxUser)+"/assign-group", `{"group_id":`+id(z.group)+`}`, "linuxusers:write")
	},
	func(a, z mandant) fremdfall {
		return post("/linux-users/"+id(a.linuxUser)+"/group-profile", `{"group_id":`+id(z.group)+`}`, "linuxusers:write")
	},
	func(a, z mandant) fremdfall {
		return post("/linux-users/"+id(a.linuxUser)+"/remove-group", `{"group_id":`+id(z.group)+`}`, "linuxusers:write")
	},
	func(a, z mandant) fremdfall {
		return get("/servers/"+id(a.server)+"/actions/path-restore/preview?path_id="+id(z.path), "servers:read")
	},
	func(_, z mandant) fremdfall { return get("/jobs?server_id="+id(z.server), "jobs:read") },
	func(_, z mandant) fremdfall { return get("/jobs/history?server_id="+id(z.server), "jobs:read") },
	func(_, z mandant) fremdfall { return get("/jobs/filter-options?server_id="+id(z.server), "jobs:read") },
	func(_, z mandant) fremdfall { return get("/alert-events?server_id="+id(z.server), "alerts:manage") },
	func(_, z mandant) fremdfall { return get("/servers?group_id="+id(z.group), "servers:read") },
	func(_, z mandant) fremdfall { return get("/servers?ids="+id(z.server), "servers:read") },
}

// selbeAntwort: Bei abgefragten Listen zählt auch der Inhalt.
func selbeAntwort(f fremdfall, x, y antwort) bool {
	return x.gleich(y) && (f.method != "GET" || x.rumpf == y.rumpf)
}

func (w *welt) sende(t *testing.T, f fremdfall) antwort {
	t.Helper()
	return w.rufe(t, w.fuer(f.klasse).key, f.method, "/api/v1"+f.path, f.body)
}

func pruefeMandantenRumpf(t *testing.T) {
	t.Parallel()
	w := baueWelt(t)
	stand, versuche := w.abbild(t), 0
	for _, bau := range fremdFaelle {
		f, ohne := bau(w.a, w.b), bau(w.a, unbekannt())
		was := f.method + " " + f.path + " " + f.body
		want := w.sende(t, ohne)
		got := w.sende(t, f)
		if !selbeAntwort(f, got, want) {
			t.Errorf("%s: %s bekommt „%s“, für eine unbekannte Kennung „%s“ (%s)",
				was, w.fuer(f.klasse).name, got, want, kurz(got.rumpf))
		}
		if strings.Contains(got.rumpf, w.b.marke) {
			t.Errorf("%s: Antwort nennt Daten von B: %s", was, kurz(got.rumpf))
		}
		w.unberuehrt(t, was, &stand, &versuche, wirkung{host: eigenerHost(w.a), tabellen: f.darf})
	}
	w.gegenprobeRumpf(t)
}

func (w *welt) gegenprobeRumpf(t *testing.T) {
	t.Helper()
	for i, bau := range fremdFaelle {
		md := w.mandantFuerA(t, fmt.Sprintf("alfa%d", i))
		f := bau(md, md)
		if f.ohneProbe {
			continue
		}
		want := w.sende(t, bau(md, unbekannt()))
		// Antwortet die Route auf alles gleich (Entzug ist wiederholbar), zeigt
		// die geänderte Datenbank, dass die eigene Kennung ankommt.
		vorher := w.abbild(t)
		got := w.sende(t, f)
		if got.status == 404 || (selbeAntwort(f, got, want) && maps.Equal(vorher, w.abbild(t))) {
			t.Errorf("%s %s %s: Gegenprobe greift nicht - eigene Kennung „%s“, unbekannte „%s“",
				f.method, f.path, f.body, got, want)
		}
	}
}

func kurz(s string) string { return s[:min(len(s), 200)] }

// pruefeSammelaktion: „Alle aktualisieren" erfasst nur die Server von A.
func pruefeSammelaktion(t *testing.T) {
	t.Parallel()
	w := baueWelt(t)
	// Ein Server mit laufendem Job würde übersprungen.
	if err := w.db.Exec("UPDATE jobs SET status = ?", domain.JobStatusSuccess).Error; err != nil {
		t.Fatal(err)
	}
	jobsVonB := func() (n int64) {
		w.db.Table("jobs").Where("server_id = ?", w.b.server).Count(&n)
		return n
	}
	vorher := jobsVonB()
	start := w.rufe(t, w.verwalterA.key, "POST", "/api/v1/security/update-all", "{}")
	if start.status != 202 {
		t.Fatalf("Sammelaktion: %s %s", start, start.rumpf)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := w.rufe(t, w.verwalterA.key, "GET", "/api/v1/security/update-all", "")
		if strings.Contains(got.rumpf, w.b.marke) {
			t.Errorf("Stand der Sammelaktion nennt B: %s", kurz(got.rumpf))
		}
		if strings.Contains(got.rumpf, `"running":false`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Sammelaktion endet nicht: %s", kurz(got.rumpf))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(w.netz.stand()) == 0 {
		t.Error("Sammelaktion erreicht keinen Server - der Test beweist so nichts")
	}
	for _, ziel := range w.netz.stand() {
		if strings.Contains(ziel, w.b.marke) {
			t.Errorf("Sammelaktion von A verbindet zu B: %s", ziel)
		}
	}
	if nachher := jobsVonB(); nachher != vorher {
		t.Errorf("Sammelaktion von A legt Jobs für B an (%d statt %d)", nachher, vorher)
	}
}
