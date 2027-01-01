package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// TestRegistrierungsstandWirdGelesen: Die Ausgabe von subscription-manager
// entscheidet über einen Ampel-Befund - was hier falsch zugeordnet wird,
// erzeugt entweder einen Fehlalarm oder verschweigt einen ungepflegten Server.
func TestRegistrierungsstandWirdGelesen(t *testing.T) {
	cases := map[string]string{
		"Overall Status: Current":        domain.RHSMRegistered,
		"overall status: current":        domain.RHSMRegistered,
		"Overall Status: Not registered": domain.RHSMUnregistered,
		"Overall Status: Insufficient":   domain.RHSMInvalid,
		"Overall Status: Invalid":        domain.RHSMInvalid,
		"Overall Status: Unknown":        domain.RHSMInvalid,
		// Kein subscription-manager: leere Ausgabe, keine Aussage.
		"":                  "",
		"irgendwas anderes": "",
	}
	for out, want := range cases {
		if got := parseRHSMStatus(out); got != want {
			t.Errorf("%q → %q, erwartet %q", out, got, want)
		}
	}
}

// TestSimpleContentAccessGiltAlsRegistriert: Seit Simple Content Access prüft
// Red Hat keine Berechtigungen mehr und meldet "Disabled". Das als Mangel zu
// werten hieße, den Regelfall anzumahnen.
func TestSimpleContentAccessGiltAlsRegistriert(t *testing.T) {
	if got := parseRHSMStatus("Overall Status: Disabled\nContent Access Mode is set to Simple Content Access."); got != domain.RHSMRegistered {
		t.Errorf("Disabled → %q, erwartet registriert", got)
	}
}

// TestRhsmSkriptBleibtStummOhneSubscriptionManager: Auf Rocky, AlmaLinux und
// der ganzen Debian-Welt gibt es das Werkzeug nicht - dort darf nichts
// behauptet werden.
func TestRhsmSkriptBleibtStummOhneSubscriptionManager(t *testing.T) {
	if !strings.HasPrefix(rhsmStatusScript, "command -v subscription-manager >/dev/null 2>&1 || exit 0") {
		t.Errorf("das Skript prüft nicht zuerst auf das Werkzeug:\n%s", rhsmStatusScript)
	}
	// Ersatzweg für den eingeschränkten Modus: Das Consumer-Zertifikat gibt es
	// nur bei einer Registrierung.
	if !strings.Contains(rhsmStatusScript, "/etc/pki/consumer/cert.pem") {
		t.Errorf("kein Ersatzweg ohne Root:\n%s", rhsmStatusScript)
	}
}

// Die Statuszeile ist übersetzt, und das Consumer-Zertifikat belegt nur die
// Registrierung: Als root entscheidet allein die Auskunft des Werkzeugs, das
// Zertifikat zählt nur dort, wo sie nicht zu haben ist.
func TestRhsmStandAufDeutschemUndEnglischemSystem(t *testing.T) {
	cert := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(cert, []byte("zertifikat"), 0o644); err != nil {
		t.Fatal(err)
	}
	german := [2]string{"Gesamtstatus: Ungültig", "Overall Status: Invalid"}
	english := [2]string{"Overall Status: Invalid", "Overall Status: Invalid"}
	silent := [2]string{"", ""}
	root, service := [2]string{"0", "0"}, [2]string{"1000", "1000"}
	cases := map[string]struct {
		id, status [2]string
		cert       string
		want       string
	}{
		"root, deutsch":                 {root, german, cert, domain.RHSMInvalid},
		"root, englisch":                {root, english, cert, domain.RHSMInvalid},
		"root ohne auskunft":            {root, silent, cert, ""},
		"root ohne auskunft, ohne cert": {root, silent, cert + ".fehlt", domain.RHSMUnregistered},
		// Ohne root bleibt das Werkzeug stumm, in jeder Sprache.
		"dienstkonto":           {service, silent, cert, domain.RHSMRegistered},
		"dienstkonto ohne cert": {service, silent, cert + ".fehlt", domain.RHSMUnregistered},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			script := strings.ReplaceAll(rhsmStatusScript, "/etc/pki/consumer/cert.pem", tc.cert)
			out := runForeign(t, map[string][2]string{"id": tc.id, "subscription-manager": tc.status}, script)
			if got := parseRHSMStatus(out); got != tc.want {
				t.Errorf("%q → %q, erwartet %q", out, got, tc.want)
			}
		})
	}
}
