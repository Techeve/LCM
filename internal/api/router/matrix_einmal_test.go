package router_test

// Einmal-Nachweise gelten genau einmal, auch bei zwei gleichzeitigen
// Einlösungen. Der halb fertige Login (Passwort gut, Code fehlt) ist nach einem
// Entzug nichts mehr wert.

import (
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/totp"
)

// gleichzeitig löst zweimal parallel ein und zählt die Erfolge.
func gleichzeitig(einloesen func() bool) int {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		erfolge int
	)
	start := make(chan struct{})
	for range 2 {
		wg.Go(func() {
			<-start
			if einloesen() {
				mu.Lock()
				defer mu.Unlock()
				erfolge++
			}
		})
	}
	close(start)
	wg.Wait()
	return erfolge
}

// genauEinmal: Von zwei gleichzeitigen Einlösungen gelingt eine, danach keine.
func genauEinmal(t *testing.T, name string, einloesen func() bool) {
	t.Helper()
	if got := gleichzeitig(einloesen); got != 1 {
		t.Errorf("%s: %d von 2 gleichzeitigen Einlösungen gelingen, erwartet 1", name, got)
	}
	if einloesen() {
		t.Errorf("%s: das Verbrauchte gilt noch einmal", name)
	}
}

func pruefeEinmal(t *testing.T) {
	b := baueBuehne(t)
	o := b.neuesOpfer(t, "einmal")
	origin := http.Header{"Origin": {"http://" + b.host}}
	fahrkarten := map[string]func() bool{
		"Ereignis-Fahrkarte": func() bool { return b.oeffne(t, "/api/v1/events?ticket="+o.ticket, origin) != nil },
		"Konsolen-Fahrkarte": func() bool { return b.oeffne(t, b.konsolenPfad(o.konsolenTicket), nil) != nil },
	}
	for name, einloesen := range fahrkarten {
		genauEinmal(t, name, einloesen)
	}
}

// pruefeLink löst einen Link mit einem neuen Passwort ein.
func pruefeLink(t *testing.T, b *buehne, path, token string) {
	t.Helper()
	body := `{"token":"` + token + `","password":"Link-` + tenantPassword + `"}`
	genauEinmal(t, path, func() bool { return b.sende(path, body) == 200 })
}

func pruefeAktivierungslink(t *testing.T) {
	b := baueBuehne(t)
	k := b.opferKonto(t, "eingeladen")
	token := feld(t, b.rufe(t, b.admin.key, "POST", "/api/v1/users/activation-links/generate",
		`{"user_id":`+id(k.id)+`}`), "token")
	pruefeLink(t, b, "/users/activation-links/consume", token)
}

func pruefeLinuxAktivierungslink(t *testing.T) {
	b := baueBuehne(t)
	generate := "/api/v1/linux-users/" + id(b.a.linuxUser) + "/activation-links/generate"
	token := feld(t, b.rufe(t, b.admin.key, "POST", generate, "{}"), "token")
	pruefeLink(t, b, "/linux-users/activation-links/consume", token)

	token = feld(t, b.rufe(t, b.admin.key, "POST", generate, "{}"), "token")
	if err := b.db.Delete(&domain.LinuxUser{}, b.a.linuxUser).Error; err != nil {
		t.Fatal(err)
	}
	if got := b.sende("/linux-users/activation-links/consume",
		`{"token":"`+token+`","password":"Link-`+tenantPassword+`"}`); got == 200 {
		t.Error("Link eines gelöschten Linux-Benutzers gilt noch")
	}
}

const totpGeheimnis = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// halbAngemeldet legt ein Konto mit zweitem Faktor an und geht den ersten
// Schritt. Zurück kommt der zweite, je Aufruf mit dem Code eines anderen
// Zeitfensters (ein Code gilt nur einmal).
func (b *buehne) halbAngemeldet(t *testing.T, name string) (konto, func(fenster int) int) {
	t.Helper()
	k := b.opferKonto(t, name)
	enc, err := b.cipher.EncryptString(totpGeheimnis)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.db.Model(&domain.User{}).Where("id = ?", k.id).
		Updates(map[string]any{"totp_enabled": true, "totp_secret_enc": enc}).Error; err != nil {
		t.Fatal(err)
	}
	challenge := feld(t, b.sitzung(t, "", "POST", "/auth/login",
		`{"username":"`+name+`","password":"`+tenantPassword+`"}`), "challenge")
	return k, func(fenster int) int {
		code, err := totp.Code(totpGeheimnis, time.Now().Add(time.Duration(fenster)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return b.sende("/auth/login/2fa", `{"challenge":"`+challenge+`","code":"`+code+`"}`)
	}
}

func pruefeZwischenschritt(t *testing.T) {
	b := baueBuehne(t)
	_, weiter := b.halbAngemeldet(t, "zweiter-faktor")
	if got := weiter(0); got != 200 {
		t.Fatalf("zweiter Schritt ohne Entzug: %d", got)
	}
	if got := weiter(1); got == 200 {
		t.Error("die Challenge eröffnet eine zweite Sitzung")
	}
	// Abmelden und das eigene Passwort ändern setzen eine Sitzung voraus, Rollen
	// und Gruppen ändern nichts daran, wer sich anmelden darf.
	sinnvoll := []string{"Konto gesperrt", "Passwort zurückgesetzt", "Konto gelöscht"}
	for _, e := range entzuege {
		if !slices.Contains(sinnvoll, e.name) {
			continue
		}
		k, weiter := b.halbAngemeldet(t, "halb "+e.name)
		if got := e.tue(t, b, &opfer{konto: k}); got.status >= 300 {
			t.Fatalf("%s: %d %s", e.name, got.status, got.rumpf)
		}
		if got := weiter(0); got == 200 {
			t.Errorf("2FA-Zwischenschritt × %s: die Anmeldung geht noch durch", e.name)
		}
	}
}
