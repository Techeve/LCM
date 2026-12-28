package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// Das gespeicherte Geheimnis gehört zu dem Ziel, für das es eingegeben wurde.
// Wechselt der Typ oder der Mailserver, muss es neu eingegeben werden - sonst
// ginge es an ein Ziel, für das es nie gedacht war.
func TestKanalGeheimnisBleibtBeimAltenZiel(t *testing.T) {
	const mail = `{"host":"smtp.example.com","port":587,"username":"lcm","from":"lcm@example.com","recipients":["a@example.com"],"security":"starttls"}`
	change := func(old, new string) string { return strings.Replace(mail, old, new, 1) }

	cases := []struct {
		name, typ, config, secret string
		want                      error
	}{
		{"unverändert", domain.ChannelTypeEmail, mail, "", nil},
		{"nur Empfänger", domain.ChannelTypeEmail, change("a@example.com", "b@example.com"), "", nil},
		{"Schreibweise des Hosts", domain.ChannelTypeEmail, change("smtp.example.com", "SMTP.Example.com"), "", nil},
		{"anderer Host", domain.ChannelTypeEmail, change("smtp.example.com", "smtp.other.test"), "", services.ErrChannelSecretRenew},
		{"anderer Port", domain.ChannelTypeEmail, change("587", "25"), "", services.ErrChannelSecretRenew},
		{"ohne Verschlüsselung", domain.ChannelTypeEmail, change("starttls", "none"), "", services.ErrChannelSecretRenew},
		{"anderer Benutzer", domain.ChannelTypeEmail, change(`"lcm"`, `"other"`), "", services.ErrChannelSecretRenew},
		{"anderer Typ", domain.ChannelTypeWebhook, `{"format":"generic"}`, "", services.ErrChannelSecretRenew},
		{"anderer Host mit neuem Passwort", domain.ChannelTypeEmail, change("smtp.example.com", "smtp.other.test"), "neu", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newAlertEnv(t)
			channel, err := env.notification.Create(services.ChannelInput{Name: "Post", Type: domain.ChannelTypeEmail, Config: mail, Secret: "geheim"}, "admin")
			if err != nil {
				t.Fatal(err)
			}
			in := services.ChannelInput{Name: "Post", Type: tc.typ, Config: tc.config, Secret: tc.secret}
			_, err = env.notification.Update(channel.ID, in, "admin")
			if !errors.Is(err, tc.want) {
				t.Errorf("fehler %v, erwartet %v", err, tc.want)
			}
		})
	}
}

// Ohne gespeichertes Geheimnis gibt es nichts zu schützen.
func TestKanalOhneGeheimnisBleibtFreiAenderbar(t *testing.T) {
	const relay = `{"host":"relay.example.com","port":25,"from":"lcm@example.com","recipients":["a@example.com"],"security":"none"}`
	env := newAlertEnv(t)
	channel, err := env.notification.Create(services.ChannelInput{Name: "Relay", Type: domain.ChannelTypeEmail, Config: relay}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	in := services.ChannelInput{Name: "Relay", Type: domain.ChannelTypeEmail, Config: strings.Replace(relay, "relay.", "relay2.", 1)}
	if _, err := env.notification.Update(channel.ID, in, "admin"); err != nil {
		t.Errorf("relay ohne passwort: %v", err)
	}
}
