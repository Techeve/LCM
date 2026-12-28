package router_test

import (
	"net/http"
	"testing"
)

// Die Anmeldung nimmt nur JSON an: Ein Formular auf einer fremden Seite könnte
// den Browser sonst unbemerkt in einem fremden Konto anmelden.
func TestAnmeldungNurMitJSON(t *testing.T) {
	app := newTestApp(t)
	const (
		form = "username=admin&password=test-admin-passwort"
		body = `{"username":"admin","password":"test-admin-passwort"}`
	)
	cases := []struct {
		name, contentType, body string
		ok                      bool
	}{
		{"JSON", "application/json", body, true},
		{"JSON mit Zeichensatz", "application/json; charset=utf-8", body, true},
		{"Formular", "application/x-www-form-urlencoded", form, false},
		{"Text", "text/plain", body, false},
		{"Mehrteilig", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nadmin\r\n--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\ntest-admin-passwort\r\n--x--\r\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := doRequestWithHeaders(t, app, "POST", "/api/v1/auth/login", "", tc.body, map[string]string{"Content-Type": tc.contentType})
			want := http.StatusBadRequest
			if tc.ok {
				want = http.StatusOK
			}
			if r.StatusCode != want {
				t.Errorf("erwartet %d, bekam %d", want, r.StatusCode)
			}
		})
	}
}
