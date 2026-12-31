package services

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Zentrale CrowdSec-LAPIs (Einstellungen → CrowdSec).
//
// Früher gab es genau eine LAPI, als drei Felder der globalen Einstellungen.
// Wer mehrere Standorte oder Kunden betreut, braucht aber mehrere - jede mit
// eigenem Namen, eigener Adresse und eigenem Maschinenkonto. Bei der
// Einrichtung von CrowdSec auf einem Server wird eine davon gewählt.

// ErrCrowdSecLapiInvalid signalisiert eine fehlgeschlagene Validierung; die
// konkrete Ursache steckt in der Meldung.
var ErrCrowdSecLapiInvalid = errors.New("ungültige crowdsec-lapi")

// ErrCrowdSecLapiSecretRenew: Das gespeicherte Passwort gilt nur für die
// Adresse und den Login, für die es eingegeben wurde.
var ErrCrowdSecLapiSecretRenew = fmt.Errorf("%w: beim wechsel von adresse oder login das passwort neu eingeben", ErrCrowdSecLapiInvalid)

// reLapiLogin: Maschinen-Logins von CrowdSec (cscli machines add). Der Login
// landet in der Credentials-Datei des Servers, also streng.
var reLapiLogin = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,128}$`)

// CrowdSecLapiInput sind die Formularwerte einer LAPI. Password leer heißt
// beim Bearbeiten „unverändert" - nur solange Adresse und Login bleiben.
type CrowdSecLapiInput struct {
	ID       uint   `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Login    string `json:"login"`
	Password string `json:"password"`
}

// WithCrowdSecLapis verdrahtet die LAPI-Verwaltung.
func (s *SettingsService) WithCrowdSecLapis(repo *repositories.CrowdSecLapiRepository) *SettingsService {
	s.crowdsecLapis = repo
	return s
}

// ListCrowdSecLapis liefert alle LAPIs (ohne Passwörter).
func (s *SettingsService) ListCrowdSecLapis() ([]domain.CrowdSecLapi, error) {
	return s.crowdsecLapis.List()
}

// SelectableCrowdSecLapis sind die LAPIs, die der Aufrufer einem Server
// zuweisen darf. Ohne das Recht an den globalen Einstellungen ist das nur die
// eine zentrale LAPI: Bei mehreren (etwa je Kunde eine) ist nicht hinterlegt,
// welche für wen gedacht ist.
func (s *SettingsService) SelectableCrowdSecLapis(settingsAccess bool) ([]domain.CrowdSecLapi, error) {
	all, err := s.crowdsecLapis.List()
	if err != nil || settingsAccess {
		return all, err
	}
	if len(all) > 1 {
		return []domain.CrowdSecLapi{}, nil
	}
	// Ältere Einträge können Zugangsdaten in der Adresse tragen.
	for i := range all {
		all[i].URL = domain.WithoutUserinfo(all[i].URL)
	}
	return all, nil
}

// SaveCrowdSecLapi legt eine LAPI an (ID 0) oder aktualisiert sie.
func (s *SettingsService) SaveCrowdSecLapi(in CrowdSecLapiInput, actor string) (*domain.CrowdSecLapi, error) {
	lapi, err := s.lapiForSave(in)
	if err != nil {
		return nil, err
	}
	if err := normalizeLapiInput(&in, lapi.ID == 0); err != nil {
		return nil, err
	}
	if lapi.ID != 0 && in.Password == "" && (in.URL != lapi.URL || in.Login != lapi.Login) {
		return nil, ErrCrowdSecLapiSecretRenew
	}
	if other, err := s.crowdsecLapis.FindByName(in.Name); err == nil && other.ID != lapi.ID {
		return nil, fmt.Errorf("%w: name %q ist bereits vergeben", ErrCrowdSecLapiInvalid, in.Name)
	}
	lapi.Name, lapi.URL, lapi.Login = in.Name, in.URL, in.Login
	if in.Password != "" {
		if lapi.PasswordEnc, err = s.cipher.EncryptString(in.Password); err != nil {
			return nil, err
		}
	}
	if err := s.crowdsecLapis.Save(lapi); err != nil {
		return nil, err
	}
	s.audit.Log(actor, "crowdsec.lapi.save", "crowdsec_lapi", lapi.ID, lapi.Name+" ("+lapi.URL+", Login "+lapi.Login+")")
	return lapi, nil
}

// lapiForSave lädt die zu bearbeitende LAPI bzw. liefert eine neue.
func (s *SettingsService) lapiForSave(in CrowdSecLapiInput) (*domain.CrowdSecLapi, error) {
	if in.ID == 0 {
		return &domain.CrowdSecLapi{}, nil
	}
	return s.crowdsecLapis.FindByID(in.ID)
}

// normalizeLapiInput säubert und prüft die Formularwerte. URL und Login
// landen in der Credentials-Datei der Server - daher streng.
func normalizeLapiInput(in *CrowdSecLapiInput, isNew bool) error {
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimRight(strings.TrimSpace(in.URL), "/")
	in.Login = strings.TrimSpace(in.Login)
	if !validAllowlistName(in.Name) {
		return fmt.Errorf("%w: name fehlt, ist länger als 64 Zeichen oder enthält Anführungszeichen/Steuerzeichen", ErrCrowdSecLapiInvalid)
	}
	u, err := url.Parse(in.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(in.URL, " '\"`\\") {
		return fmt.Errorf("%w: url muss mit http:// oder https:// beginnen und einen host enthalten", ErrCrowdSecLapiInvalid)
	}
	if u.User != nil {
		return fmt.Errorf("%w: Zugangsdaten gehören in die Felder Login und Passwort, nicht in die url", ErrCrowdSecLapiInvalid)
	}
	if !reLapiLogin.MatchString(in.Login) {
		return fmt.Errorf("%w: login fehlt oder enthält unerlaubte zeichen (erlaubt: a-z, 0-9, . _ @ -)", ErrCrowdSecLapiInvalid)
	}
	if isNew && in.Password == "" {
		return fmt.Errorf("%w: passwort fehlt", ErrCrowdSecLapiInvalid)
	}
	return nil
}

// DeleteCrowdSecLapi entfernt eine LAPI aus LCM. Die angebundenen Server
// bleiben angebunden - LCM verwaltet die LAPI nur nicht mehr.
func (s *SettingsService) DeleteCrowdSecLapi(id uint, actor string) error {
	lapi, err := s.crowdsecLapis.FindByID(id)
	if err != nil {
		return err
	}
	if err := s.crowdsecLapis.Delete(id); err != nil {
		return err
	}
	s.audit.Log(actor, "crowdsec.lapi.delete", "crowdsec_lapi", id, lapi.Name)
	return nil
}

// CrowdSecConfig liefert den entschlüsselten Zugang für die Installation:
// die gewählte LAPI und den Console-Key. lapiID 0 nimmt die einzige LAPI,
// wenn es genau eine gibt - so funktionieren API-Aufrufe aus der Zeit, als
// es nur eine gab, unverändert weiter. Ohne settingsAccess gibt es keinen
// Console-Key und nur eine LAPI aus SelectableCrowdSecLapis.
func (s *SettingsService) CrowdSecConfig(lapiID uint, settingsAccess bool) (CrowdSecConfig, error) {
	cfg := CrowdSecConfig{}
	if settingsAccess {
		cfg.ConsoleKey = s.crowdSecConsoleKey()
	}
	lapi, err := s.resolveLapi(lapiID, settingsAccess)
	if errors.Is(err, ErrCrowdSecLapiReserved) {
		return CrowdSecConfig{}, err
	}
	if err != nil {
		return cfg, nil // keine LAPI gewählt - die Installation meldet das selbst
	}
	password, err := s.cipher.DecryptString(lapi.PasswordEnc)
	if err != nil {
		return cfg, err
	}
	cfg.LapiURL, cfg.LapiLogin, cfg.LapiPassword = lapi.URL, lapi.Login, password
	return cfg, nil
}

// crowdSecConsoleKey liefert den hinterlegten Enrollment-Key; ein fehlender
// oder unlesbarer Key zählt als nicht hinterlegt.
func (s *SettingsService) crowdSecConsoleKey() string {
	st, err := s.settings.Get()
	if err != nil || st.CrowdSecConsoleKeyEnc == "" {
		return ""
	}
	key, err := s.cipher.DecryptString(st.CrowdSecConsoleKeyEnc)
	if err != nil {
		return ""
	}
	return key
}

func (s *SettingsService) resolveLapi(id uint, settingsAccess bool) (*domain.CrowdSecLapi, error) {
	all, err := s.crowdsecLapis.List()
	if err != nil {
		return nil, err
	}
	if !settingsAccess && len(all) > 1 {
		return nil, ErrCrowdSecLapiReserved
	}
	if id != 0 {
		return s.crowdsecLapis.FindByID(id)
	}
	if len(all) != 1 {
		return nil, repositories.ErrNotFound
	}
	return &all[0], nil
}

// CheckCrowdSecLapis prüft vom LCM-Host aus jede LAPI (Login-Probe). Speist
// die CrowdSec-Seite und den Alarm crowdsec_lapi_down.
func (s *SettingsService) CheckCrowdSecLapis() ([]CrowdSecLapiStatus, error) {
	lapis, err := s.crowdsecLapis.List()
	if err != nil {
		return nil, err
	}
	out := make([]CrowdSecLapiStatus, 0, len(lapis))
	for i := range lapis {
		out = append(out, s.checkLapi(&lapis[i]))
	}
	return out, nil
}

// CheckCrowdSecLapi prüft eine einzelne LAPI.
func (s *SettingsService) CheckCrowdSecLapi(id uint) (*CrowdSecLapiStatus, error) {
	lapi, err := s.crowdsecLapis.FindByID(id)
	if err != nil {
		return nil, err
	}
	status := s.checkLapi(lapi)
	return &status, nil
}

func (s *SettingsService) checkLapi(lapi *domain.CrowdSecLapi) CrowdSecLapiStatus {
	status := CrowdSecLapiStatus{Configured: true, Message: "passwort nicht lesbar"}
	if password, err := s.cipher.DecryptString(lapi.PasswordEnc); err == nil {
		status = *probeCrowdSecLapi(lapi.URL, lapi.Login, password)
	}
	status.ID, status.Name = lapi.ID, lapi.Name
	return status
}

// lcmHostLapiName ist der Name, unter dem LCM die auf dem eigenen Host
// eingerichtete LAPI einträgt.
const lcmHostLapiName = "LCM-Host"

// AdoptHostCrowdSecLapi trägt die auf dem LCM-Host eingerichtete LAPI ein:
// Gibt es die Adresse schon, bekommt sie die neuen Zugangsdaten, sonst
// entsteht ein Eintrag „LCM-Host".
func (s *SettingsService) AdoptHostCrowdSecLapi(lapiURL, login, password string) error {
	in := CrowdSecLapiInput{Name: lcmHostLapiName, URL: lapiURL, Login: login, Password: password}
	if existing, err := s.crowdsecLapis.FindByURL(strings.TrimRight(lapiURL, "/")); err == nil {
		in.ID, in.Name = existing.ID, existing.Name
	}
	_, err := s.SaveCrowdSecLapi(in, "lcm-host")
	return err
}

// legacyLapiName ist der Name der aus den alten Einstellungen übernommenen LAPI.
const legacyLapiName = "Standard-LAPI"

// MigrateLegacyCrowdSecLapi übernimmt die einzelne LAPI aus den globalen
// Einstellungen (bis 1.45) in die Liste und leert die alten Felder. Läuft bei
// jedem Start, wirkt aber nur, solange dort noch etwas steht.
func (s *SettingsService) MigrateLegacyCrowdSecLapi() error {
	st, err := s.settings.Get()
	if err != nil || st.CrowdSecLapiURL == "" {
		return err
	}
	if st.CrowdSecLapiConfigured() {
		lapi := &domain.CrowdSecLapi{Name: legacyLapiName, URL: strings.TrimRight(st.CrowdSecLapiURL, "/"),
			Login: st.CrowdSecLapiLogin, PasswordEnc: st.CrowdSecLapiPasswordEnc}
		if _, err := s.crowdsecLapis.FindByURL(lapi.URL); errors.Is(err, repositories.ErrNotFound) {
			if err := s.crowdsecLapis.Save(lapi); err != nil {
				return err
			}
		}
	}
	return s.settings.UpdateFields(map[string]any{
		"crowd_sec_lapi_url": "", "crowd_sec_lapi_login": "", "crowd_sec_lapi_password_enc": "",
	})
}
