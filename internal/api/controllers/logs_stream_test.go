package controllers

import (
	"context"
	"errors"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
)

// Weiter lesen darf nur, wer als derselbe Benutzer angemeldet ist und das Recht
// noch hat.
func TestLogstromAnmeldungNochGueltig(t *testing.T) {
	holder := func(id uint, permissions ...string) *domain.User {
		role := domain.Role{}
		for _, code := range permissions {
			role.Permissions = append(role.Permissions, domain.Permission{Code: code})
		}
		user := &domain.User{Roles: []domain.Role{role}}
		user.ID = id
		return user
	}
	cases := []struct {
		name string
		user *domain.User
		err  error
		want bool
	}{
		{"unverändert", holder(7, domain.PermSettingsManage), nil, true},
		{"Recht entzogen", holder(7), nil, false},
		{"anderer Benutzer", holder(8, domain.PermSettingsManage), nil, false},
		{"abgemeldet", nil, errors.New("sitzung ungültig"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := &LogsController{validate: func(credential) (*domain.User, error) { return tc.user, tc.err }}
			if got := ctrl.stillAllowed(services.ConsoleLogin{UserID: 7, Credential: "x"})(); got != tc.want {
				t.Errorf("erlaubt = %v, erwartet %v", got, tc.want)
			}
		})
	}
}

// Der Logstrom läuft lange. Er endet, sobald die Anmeldung nicht mehr reicht
// oder der Browser weg ist.
func TestLogstromHerzschlag(t *testing.T) {
	cases := []struct {
		name  string
		valid int // Herzschläge, bei denen die Anmeldung noch gilt
		sent  bool
		want  int
	}{
		{"Anmeldung entzogen", 2, true, 2},
		{"sofort entzogen", 0, true, 0},
		{"Browser weg", 5, false, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checks, pings := 0, 0
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			keepAlive(ctx, time.Millisecond,
				func() bool { checks++; return checks <= tc.valid },
				func(string, string) bool { pings++; return tc.sent })
			if ctx.Err() != nil || pings != tc.want {
				t.Errorf("%d herzschläge (erwartet %d), abbruch: %v", pings, tc.want, ctx.Err())
			}
		})
	}
}
