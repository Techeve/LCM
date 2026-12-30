package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/services"
)

// Das gespeicherte SMTP-Passwort gehört zu dem Zugang, für den es eingegeben
// wurde: Nach einem Wechsel muss es neu eingegeben werden.
func TestMailPasswortGehoertZumZugang(t *testing.T) {
	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }
	tests := []struct {
		name  string
		in    services.GlobalSettingsInput
		renew bool
	}{
		{name: "anderer Server", in: services.GlobalSettingsInput{MailHost: str("smtp.anderswo.example")}, renew: true},
		{name: "anderer Port", in: services.GlobalSettingsInput{MailPort: num(25)}, renew: true},
		{name: "anderer Benutzer", in: services.GlobalSettingsInput{MailUsername: str("zweiter")}, renew: true},
		{name: "ohne Verschlüsselung", in: services.GlobalSettingsInput{MailSecurity: str("none")}, renew: true},
		{name: "leeres Passwortfeld genügt nicht", in: services.GlobalSettingsInput{MailHost: str("smtp.anderswo.example"), MailPassword: str("")}, renew: true},
		{name: "mit neuem Passwort", in: services.GlobalSettingsInput{MailHost: str("smtp.anderswo.example"), MailPassword: str("neues-passwort")}},
		{name: "nur Schreibweise", in: services.GlobalSettingsInput{MailHost: str(" SMTP.example.com ")}},
		{name: "nur Absender", in: services.GlobalSettingsInput{MailFrom: str("neu@example.com")}},
		{name: "ohne Anmeldung", in: services.GlobalSettingsInput{MailHost: str("relay.intern.example"), MailUsername: str("")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, repo := newSettingsService(t)
			if _, err := svc.UpdateGlobal(services.GlobalSettingsInput{
				MailHost: str("smtp.example.com"), MailPort: num(587), MailUsername: str("lcm"),
				MailSecurity: str("starttls"), MailPassword: str("geheimes-passwort"),
			}, "admin"); err != nil {
				t.Fatal(err)
			}
			before, err := repo.Get()
			if err != nil {
				t.Fatal(err)
			}

			_, err = svc.UpdateGlobal(tt.in, "admin")
			if errors.Is(err, services.ErrMailPasswordRenew) != tt.renew {
				t.Fatalf("UpdateGlobal = %v, neues Passwort verlangt = %v", err, tt.renew)
			}
			after, err := repo.Get()
			if err != nil {
				t.Fatal(err)
			}
			if tt.renew && (after.MailHost != before.MailHost || after.MailPort != before.MailPort ||
				after.MailUsername != before.MailUsername || after.MailSecurity != before.MailSecurity) {
				t.Error("abgelehnte Änderung darf nichts speichern")
			}
		})
	}
}
