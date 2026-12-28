package router_test

// Die Cookie-Sitzung ist ein eigener Sitzungsweg und gilt für die ganze
// Installation, deshalb ein eigener Aufbau.

import (
	"slices"
	"testing"

	"LCM/internal/core/services"
)

// selbstEntzug sind die Entzüge, die das Opfer mit seiner Sitzung selbst
// auslöst; die übrigen kommen aus entzuege.
func selbstEntzug(name string, browser *browser, o *opfer) (status int, selbst bool) {
	switch name {
	case abgemeldet:
		return browser.do("POST", "/api/v1/auth/logout", "", browser.withCSRF()).StatusCode, true
	case "Passwort geändert":
		body := `{"current_password":"` + tenantPassword + `","password":"` + neuesPasswort + `"}`
		return browser.do("POST", "/api/v1/users/"+id(o.id)+"/reset-password", body, browser.withCSRF()).StatusCode, true
	}
	return 0, false
}

func pruefeCookieSitzung(t *testing.T) {
	bu := &buehne{welt: baueWelt(t, trustAllProxies(t))}
	hash, err := services.HashPassword(tenantPassword)
	if err != nil {
		t.Fatal(err)
	}
	bu.hash = hash
	bu.neueRolle(t, "leer", nil)
	setSessionMode(t, bu.app, "cookie", true)
	server := "/api/v1/servers/" + id(bu.a.server)
	for _, e := range entzuege {
		if slices.Contains([]string{ohneEntzug, schluesselW}, e.name) {
			continue
		}
		o := &opfer{konto: bu.opferKonto(t, "cookie "+e.name)}
		web := cookieBrowser(t, bu.app)
		web.loginAs(o.name, tenantPassword, nil)
		if got := web.do("GET", server, "", nil).StatusCode; got != 200 || web.cookies[sessionCookie] == nil {
			t.Fatalf("Cookie-Sitzung vor dem Entzug: %d, Cookie %v", got, web.cookies[sessionCookie] != nil)
		}
		status, selbst := selbstEntzug(e.name, web, o)
		if !selbst {
			status = e.tue(t, bu, o).status
		}
		if status >= 300 {
			t.Fatalf("Cookie-Sitzung × %s: der Entzug schlägt fehl (%d)", e.name, status)
		}
		if got := web.do("GET", server, "", nil).StatusCode; got == 200 {
			t.Errorf("Cookie-Sitzung × %s: der Zugang geht noch", e.name)
		}
	}
}
