package services

import (
	"os"
	"path/filepath"
	"slices"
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

// heldJobs ist ein Runner, dessen Jobs offen bleiben, bis der Test sie beendet -
// der echte meldet den Ausgang auch erst am Job-Ende.
type heldJobs struct {
	names   []string
	finish  []func(ok bool)
	refused error // gesetzt: Der Job startet gar nicht, der Ausgang wird nie gemeldet.
}

func (h *heldJobs) run(name, _, _, _ string, after func(ok bool)) (*domain.Job, error) {
	if h.refused != nil {
		return nil, h.refused
	}
	h.names = append(h.names, name)
	h.finish = append(h.finish, after)
	return &domain.Job{}, nil
}

// newRevertEnv baut eine aktivierte Installation mit offen gehaltenen Jobs.
// verifyStatus setzt, was der Dienst beim nächsten Lebenszeichen meldet.
func newRevertEnv(t *testing.T, channel string) (svc *SubscriptionService, jobs *heldJobs, verifyStatus func(string)) {
	t.Helper()
	svc, _, _ = newChannelEnv(t, channel)
	srv, state := fakeSubscriptionServer(t)
	svc.serviceBase = srv.URL
	if _, err := svc.Activate("LCM-E-ABCDE-FGHJK-MNPQR-STUVW", "admin"); err != nil {
		t.Fatal(err)
	}
	jobs = &heldJobs{}
	svc.WithLcmHostRunner(jobs.run)
	return svc, jobs, func(status string) { state.VerifyBody["status"] = status }
}

func wantJobs(t *testing.T, jobs *heldJobs, names ...string) {
	t.Helper()
	if !slices.Equal(jobs.names, names) {
		t.Fatalf("gestartete Jobs %q, erwartet %q", jobs.names, names)
	}
}

func wantChannel(t *testing.T, svc *SubscriptionService, channel string) {
	t.Helper()
	st, err := svc.settings.Get()
	if err != nil {
		t.Fatal(err)
	}
	if st.SubscriptionAptChannel != channel {
		t.Errorf("gespeicherter kanal %q, erwartet %q", st.SubscriptionAptChannel, channel)
	}
}

func verify(t *testing.T, svc *SubscriptionService) {
	t.Helper()
	if _, err := svc.Verify(""); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, svc *SubscriptionService) {
	t.Helper()
	if err := svc.Remove("admin"); err != nil {
		t.Fatal(err)
	}
}

// Der Paket-Server sperrt ab dem Ablauftag, eine Karenz brächte nichts.
func TestAblaufDerSubscriptionStelltSofortZurueck(t *testing.T) {
	svc, jobs, verifyStatus := newRevertEnv(t, domain.AptChannelEnterprise)
	verifyStatus("expired")

	verify(t, svc)
	wantJobs(t, jobs, subAptJobRevert)
	jobs.finish[0](true)
	wantChannel(t, svc, domain.AptChannelCommunity)
}

// Unbekannt ist nicht schlecht: Der Zugang gilt womöglich noch.
func TestUnklarerSubscriptionStandStelltNichtZurueck(t *testing.T) {
	for _, status := range []string{subscriptionStatusUnreachable, "", "irgendetwas"} {
		t.Run(status, func(t *testing.T) {
			svc, jobs, verifyStatus := newRevertEnv(t, domain.AptChannelEnterprise)
			if status == subscriptionStatusUnreachable {
				svc.serviceBase = "http://127.0.0.1:1"
			}
			verifyStatus(status)

			verify(t, svc)
			svc.RunDailyCheck()
			wantJobs(t, jobs)
		})
	}
}

func TestSubscriptionEntfernenWaehrendDerUmstellungStelltZurueck(t *testing.T) {
	enterprise := fakeChannelRepos(t, "1.48.1", "", "1.48.1")
	withInstalledVersion(t, "1.48.1")
	svc, jobs, _ := newRevertEnv(t, domain.AptChannelCommunity)
	if err := svc.settings.UpdateFields(map[string]any{"subscription_repo_url": enterprise}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetAptChannel(domain.AptChannelEnterprise, "admin"); err != nil {
		t.Fatal(err)
	}

	remove(t, svc)
	wantJobs(t, jobs, subAptJobEnable)
	jobs.finish[0](true)
	wantJobs(t, jobs, subAptJobEnable, subAptJobRevert)
	jobs.finish[1](true)
	wantChannel(t, svc, domain.AptChannelCommunity)
}

func TestKanalRueckstellungWirdTaeglichWiederholt(t *testing.T) {
	svc, jobs, _ := newRevertEnv(t, domain.AptChannelEnterprise)
	remove(t, svc)
	jobs.finish[0](false)
	wantChannel(t, svc, domain.AptChannelEnterprise)

	svc.RunDailyCheck()
	wantJobs(t, jobs, subAptJobRevert, subAptJobRevert)
	jobs.finish[1](true)
	wantChannel(t, svc, domain.AptChannelCommunity)

	svc.RunDailyCheck()
	svc.CheckOnStartupIfStale()
	wantJobs(t, jobs, subAptJobRevert, subAptJobRevert)
}

func TestKanalRueckstellungLaeuftNieZweimal(t *testing.T) {
	svc, jobs, _ := newRevertEnv(t, domain.AptChannelEnterprise)
	remove(t, svc)
	svc.RunDailyCheck()
	svc.CheckOnStartupIfStale()
	wantJobs(t, jobs, subAptJobRevert)
}

func TestKanalRueckstellungOhneJobstartBlockiertNicht(t *testing.T) {
	svc, jobs, _ := newRevertEnv(t, domain.AptChannelEnterprise)
	jobs.refused = ErrServerBusy
	remove(t, svc)
	wantJobs(t, jobs)

	jobs.refused = nil
	svc.RunDailyCheck()
	wantJobs(t, jobs, subAptJobRevert)
}

// Die Prüfung ist noch frisch, der Rückweg steht trotzdem aus.
func TestKanalRueckstellungWirdBeimStartNachgeholt(t *testing.T) {
	svc, jobs, verifyStatus := newRevertEnv(t, domain.AptChannelEnterprise)
	verifyStatus("expired")
	jobs.refused = ErrServerBusy
	verify(t, svc)

	jobs.refused = nil
	svc.CheckOnStartupIfStale()
	wantJobs(t, jobs, subAptJobRevert)
}

// Startet LCM neu, während der Wechsel auf Enterprise läuft, bleibt der alte
// Kanal gespeichert. Die Vorrang-Regel schreibt das Skript erst nach der
// bestandenen Prüfung, sie belegt den Wechsel.
func TestGelungenerEnterpriseWechselWirdNachgetragen(t *testing.T) {
	checks := map[string]func(*SubscriptionService){
		"beim Start":           (*SubscriptionService).CheckOnStartupIfStale,
		"bei der Tagesprüfung": (*SubscriptionService).RunDailyCheck,
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			svc, jobs, _ := newRevertEnv(t, domain.AptChannelCommunity)
			svc.aptPrefFile = filepath.Join(t.TempDir(), "lcm-enterprise.pref")

			check(svc)
			wantChannel(t, svc, domain.AptChannelCommunity)

			if err := os.WriteFile(svc.aptPrefFile, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			check(svc)
			wantChannel(t, svc, domain.AptChannelEnterprise)
			wantJobs(t, jobs)
		})
	}
}

// Ohne gültigen Zugang trägt LCM nichts nach, sonst stellte eine fremde Regel
// den Kanal von selbst um.
func TestOhneZugangWirdNichtsNachgetragen(t *testing.T) {
	svc, jobs, verifyStatus := newRevertEnv(t, domain.AptChannelCommunity)
	svc.aptPrefFile = filepath.Join(t.TempDir(), "lcm-enterprise.pref")
	if err := os.WriteFile(svc.aptPrefFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	verifyStatus("expired")

	verify(t, svc)
	svc.RunDailyCheck()
	wantChannel(t, svc, domain.AptChannelCommunity)
	wantJobs(t, jobs)
}
