package services

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// TestEndeDerSubscriptionStelltDenPaketkanalZurueck: Ohne gültigen Zugang
// sperrte die Vorrang-Regel des Enterprise-Kanals sonst jedes LCM-Update aus.
func TestEndeDerSubscriptionStelltDenPaketkanalZurueck(t *testing.T) {
	cases := []struct {
		name, channel string
		end           func(t *testing.T, s *SubscriptionService) error
		reverted      bool
	}{
		{"entfernt am enterprise-kanal", domain.AptChannelEnterprise, removeSubscription, true},
		{"entfernt am beta-kanal", domain.AptChannelBeta, removeSubscription, false},
		{"widerrufen am enterprise-kanal", domain.AptChannelEnterprise, revokeSubscription, true},
		{"widerrufen am community-kanal", domain.AptChannelCommunity, revokeSubscription, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, settings, started := newChannelEnv(t, tc.channel)
			srv, state := fakeSubscriptionServer(t)
			svc.serviceBase = srv.URL
			if _, err := svc.Activate("LCM-E-ABCDE-FGHJK-MNPQR-STUVW", "admin"); err != nil {
				t.Fatal(err)
			}
			state.VerifyStatus = 401
			var script string
			svc.WithLcmHostRunner(func(name, s, _, actor string, after func(ok bool)) (*domain.Job, error) {
				*started++
				script = s
				after(true)
				return &domain.Job{}, nil
			})

			if err := tc.end(t, svc); err != nil {
				t.Fatal(err)
			}

			if got := *started == 1; got != tc.reverted {
				t.Fatalf("%d jobs gestartet", *started)
			}
			st, err := settings.Get()
			if err != nil {
				t.Fatal(err)
			}
			want := tc.channel
			if tc.reverted {
				want = domain.AptChannelCommunity
				if !strings.Contains(script, "Community-Paketkanal wieder aktiv") {
					t.Errorf("anderes skript: %s", script)
				}
			}
			if st.SubscriptionAptChannel != want {
				t.Errorf("gespeicherter kanal %q, erwartet %q", st.SubscriptionAptChannel, want)
			}
		})
	}
}

func removeSubscription(_ *testing.T, s *SubscriptionService) error { return s.Remove("admin") }

func revokeSubscription(_ *testing.T, s *SubscriptionService) error {
	_, err := s.Verify("")
	return err
}
