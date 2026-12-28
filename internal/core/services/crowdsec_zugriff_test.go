package services_test

import (
	"errors"
	"testing"

	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// Ohne das Recht an den globalen Einstellungen gibt es nur die eine zentrale
// LAPI: Gibt es mehrere, wählt sie ein Administrator. Der Console-Key bleibt
// Administratoren vorbehalten.
func TestCrowdSecZugangsdatenNachRecht(t *testing.T) {
	svc, repo, cipher := newSettingsServiceWithCipher(t)
	enc, _ := cipher.EncryptString("konsolenschluessel123")
	if err := repo.UpdateFields(map[string]any{"crowd_sec_console_key_enc": enc}); err != nil {
		t.Fatal(err)
	}
	zentral, err := svc.SaveCrowdSecLapi(lapiInput("Zentral", "http://10.0.0.1:8080"), "admin")
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := svc.CrowdSecConfig(0, false)
	if err != nil || cfg.LapiPassword != "geheim" {
		t.Fatalf("die zentrale lapi muss ohne wahl gehen: %+v, %v", cfg, err)
	}
	if cfg.ConsoleKey != "" {
		t.Error("console-key ohne das recht an den einstellungen geliefert")
	}
	if admin, _ := svc.CrowdSecConfig(0, true); admin.ConsoleKey == "" {
		t.Error("administrator bekommt den console-key nicht")
	}

	zweite, err := svc.SaveCrowdSecLapi(lapiInput("Kunde", "http://10.0.0.2:8080"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint{0, zentral.ID, zweite.ID} {
		cfg, err := svc.CrowdSecConfig(id, false)
		if !errors.Is(err, services.ErrCrowdSecLapiReserved) || cfg.LapiPassword != "" {
			t.Errorf("lapi %d bei mehreren: %+v, %v", id, cfg, err)
		}
	}
	if list, err := svc.SelectableCrowdSecLapis(false); err != nil || len(list) != 0 {
		t.Errorf("auswahl ohne recht: %d einträge, %v", len(list), err)
	}
	if list, err := svc.SelectableCrowdSecLapis(true); err != nil || len(list) != 2 {
		t.Errorf("auswahl mit recht: %d einträge, %v", len(list), err)
	}
}

// Die Einrichtung selbst lehnt beides ab, bevor ein Job startet.
func TestCrowdSecEinrichtungPrueftDasRecht(t *testing.T) {
	env := newTestEnv(t)
	env.Settings.WithCrowdSecLapis(repositories.NewCrowdSecLapiRepository(env.DB()))
	env.Servers.WithCrowdSecConfig(env.Settings.CrowdSecConfig)
	for _, name := range []string{"Zentral", "Kunde"} {
		if _, err := env.Settings.SaveCrowdSecLapi(lapiInput(name, "http://"+name+".example:8080"), "admin"); err != nil {
			t.Fatal(err)
		}
	}
	id := joinTestServer(t, env, "web01")
	cases := []struct {
		name string
		in   services.SecurityToolInput
		want error
	}{
		{"console", services.SecurityToolInput{Tool: "crowdsec", LapiMode: "console"}, services.ErrCrowdSecConsoleAdminOnly},
		{"eine von mehreren lapis", services.SecurityToolInput{Tool: "crowdsec", LapiMode: "remote", LapiID: 2}, services.ErrCrowdSecLapiReserved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := env.Servers.ConfigureSecurityTool(repositories.ScopeAll(), id, tc.in, "manager")
			if !errors.Is(err, tc.want) {
				t.Errorf("fehler %v, erwartet %v", err, tc.want)
			}
		})
	}
}

// Wer nur Server sehen darf, sieht in den Auswahllisten keine Zugangsdaten aus
// den Adressen. Eine LAPI hat eigene Felder dafür und nimmt sie gar nicht an.
func TestZugangsdatenInAdressenBleibenVerborgen(t *testing.T) {
	env := newTestEnv(t)
	env.Settings.WithCrowdSecLapis(repositories.NewCrowdSecLapiRepository(env.DB()))

	if _, err := env.Settings.SaveCrowdSecLapi(lapiInput("Mit Zugang", "http://bot:geheim@10.0.0.1:8080"), "admin"); !errors.Is(err, services.ErrCrowdSecLapiInvalid) {
		t.Errorf("lapi mit zugangsdaten in der url: %v", err)
	}

	in := services.AptCacheInput{Name: "Cache", URL: "http://apt:geheim@10.0.0.2:3142"}
	if _, err := env.Settings.SaveAptCache(in, "admin"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		settingsAccess bool
		want           string
	}{
		{false, "http://10.0.0.2:3142"},
		{true, "http://apt:geheim@10.0.0.2:3142"},
	}
	for _, tc := range cases {
		caches, err := env.Settings.SelectableAptCaches(tc.settingsAccess)
		if err != nil || len(caches) != 1 || caches[0].URL != tc.want {
			t.Errorf("recht %v: %+v, %v", tc.settingsAccess, caches, err)
		}
	}
}
