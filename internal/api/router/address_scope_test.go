package router_test

import (
	"fmt"
	"testing"
)

// TestSystemSchluesselNurFuerAdminsUeberDieAPI: Ein Gruppenverwalter hat
// servers:write, darf den System-SSH-Schlüssel aber weder beim Aufnehmen noch
// beim Neuverbinden benutzen.
func TestSystemSchluesselNurFuerAdminsUeberDieAPI(t *testing.T) {
	tn := newTenants(t)
	cases := []struct{ name, path, body string }{
		{"Aufnehmen", "/api/v1/servers/join",
			`{"name":"fremd","host":"10.0.0.9","login_user":"root","auth_method":"key"}`},
		{"Neu verbinden", fmt.Sprintf("/api/v1/servers/%d/reconnect", tn.serverA),
			`{"host":"10.0.0.9","auth_method":"key"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := doRequest(t, tn.app, "POST", tc.path, tn.a, tc.body)
			if r.StatusCode != 403 {
				t.Fatalf("erwartet 403, bekam %d", r.StatusCode)
			}
			assertErrorCode(t, r, "server.onboarding_key_admin_only")
		})
	}
}

// TestEigenerRechnerNurFuerAdminsUeberDieAPI: Kein Weg, der eine Adresse
// setzt, lässt einen Gruppenverwalter den eigenen Rechner eintragen.
func TestEigenerRechnerNurFuerAdminsUeberDieAPI(t *testing.T) {
	tn := newTenants(t)
	cases := []struct{ name, method, path, body string }{
		{"Aufnehmen", "POST", "/api/v1/servers/join",
			`{"name":"falsch","host":"127.0.0.1","login_user":"root","login_password":"geheim"}`},
		{"Neu verbinden", "POST", fmt.Sprintf("/api/v1/servers/%d/reconnect", tn.serverA),
			`{"host":"localhost","login_password":"geheim"}`},
		{"Einstellungen", "PATCH", fmt.Sprintf("/api/v1/servers/%d/settings", tn.serverA),
			`{"host":"::1"}`},
		{"RouterOS", "POST", "/api/v1/servers/routeros",
			`{"name":"router","host":"127.0.0.1","login_user":"admin","auth_method":"key"}`},
		{"DSM", "POST", "/api/v1/servers/dsm",
			`{"name":"nas","host":"localhost","port":1,"account":"lcm","password":"geheim"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := doRequest(t, tn.app, tc.method, tc.path, tn.a, tc.body)
			if r.StatusCode != 403 {
				t.Fatalf("erwartet 403, bekam %d", r.StatusCode)
			}
			assertErrorCode(t, r, "server.loopback_admin_only")
		})
	}
}

// Status und Fehlercode sind für eine fremde und eine freie Adresse gleich.
func TestAdresswechselAntwortetBeiFremderAdresseNeutral(t *testing.T) {
	tn := newTenants(t)
	path := fmt.Sprintf("/api/v1/servers/%d/settings", tn.serverA)
	for _, host := range []string{"web-b.test", "frei.test"} {
		resp := doRequest(t, tn.app, "PATCH", path, tn.a, `{"host":"`+host+`","port":22}`)
		if resp.StatusCode != 409 {
			t.Errorf("%s: Status %d, erwartet 409", host, resp.StatusCode)
		}
		assertErrorCode(t, resp, "server.address_unverified")
	}
}
