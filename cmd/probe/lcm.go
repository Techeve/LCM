package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"LCM/internal/infrastructure/tlsx"
	"LCM/internal/runtimeport"
)

// fetchTimeout: Antwortet LCM nicht binnen zehn Sekunden, gilt es für diese
// Minute als nicht erreichbar - genau das soll in der Zeile stehen.
const fetchTimeout = 10 * time.Second

// maxSnapshot begrenzt die Antwort; eine Momentaufnahme hat einige zehn KB.
const maxSnapshot = 8 << 20

// lcmClient holt die Momentaufnahme von LCM.
type lcmClient struct {
	base    string
	keyFile string
	dataDir string
}

func newLCMClient(cfg runConfig) *lcmClient {
	base := cfg.url
	if base == "" {
		base = fmt.Sprintf("https://127.0.0.1:%d", uiPort(cfg))
	}
	return &lcmClient{base: strings.TrimSuffix(base, "/"), keyFile: cfg.keyFile, dataDir: cfg.lcmData}
}

// uiPort ist der Port der Oberfläche: der, den der laufende LCM im
// Datenverzeichnis vermerkt hat (die Einstellungen können ihn ändern), sonst
// der aus der Konfiguration.
func uiPort(cfg runConfig) int {
	if port, ok := runtimeport.Read(cfg.lcmData); ok {
		return port
	}
	return lcmPort(cfg.lcmConfig)
}

// lcmPort liest den Port aus der Konfiguration von LCM, Vorgabe 9310.
func lcmPort(path string) int {
	var cfg struct {
		Port int `json:"port"`
	}
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &cfg) == nil && cfg.Port > 0 {
		return cfg.Port
	}
	return 9310
}

type fetchResult struct {
	at   time.Time
	took float64 // Millisekunden
	body []byte
	err  error
}

// pollLCM holt im Takt eine Momentaufnahme und reicht sie weiter.
func pollLCM(ctx context.Context, c *lcmClient, every time.Duration, out chan<- fetchResult) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		started := time.Now()
		body, err := c.fetch(ctx)
		res := fetchResult{at: started, took: float64(time.Since(started).Microseconds()) / 1000, body: body, err: err}
		select {
		case out <- res:
		case <-ctx.Done():
			return
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

// errNoKey: Ohne Schlüssel fragt lcm-probe nicht. Das ist kein Ausfall von
// LCM und steht deshalb nicht als lcm_down in der Datei.
var errNoKey = errors.New("kein API-Schlüssel")

// fetch fragt GET /api/v1/system/db ab. Der Schlüssel wird jedes Mal neu
// gelesen, damit ein nachträglich hinterlegter ohne Neustart greift.
//
// Der Schlüssel liest als Administrator alles. Er geht deshalb nur an eine
// Gegenstelle, die das Zertifikat aus dem Datenverzeichnis vorzeigt. Klartext
// gibt es nur, wenn --url ausdrücklich http:// auf den eigenen Rechner nennt
// (LCM mit --dev): Einen Rückfall nach dem Verhalten der Gegenstelle darf es
// nicht geben, denn den Port belegt, solange LCM steht, jedes lokale Konto.
func (c *lcmClient) fetch(ctx context.Context) ([]byte, error) {
	raw, err := os.ReadFile(c.keyFile)
	key := strings.TrimSpace(string(raw))
	if err != nil || key == "" {
		return nil, errNoKey
	}
	tlsCfg, err := c.tlsFor()
	if err != nil {
		return nil, fmt.Errorf("schlüssel wird nicht gesendet: %w", err)
	}
	return c.get(ctx, tlsCfg, key)
}

// tlsFor prüft die Adresse, bevor der Schlüssel sie erreicht, und liefert die
// TLS-Konfiguration dazu (nil: ausdrücklich gewünschter Klartext).
func (c *lcmClient) tlsFor() (*tls.Config, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	switch {
	case u.Scheme == "https":
		return tlsx.PinnedStrict(c.dataDir)
	case u.Scheme == "http" && isLoopback(c.base):
		return nil, nil
	default:
		return nil, fmt.Errorf("%s ist weder https noch http auf dem eigenen Rechner", c.base)
	}
}

// isLoopback sagt, ob die Adresse auf den eigenen Rechner zeigt.
func isLoopback(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// get holt die Antwort über eine Verbindung, die danach geschlossen wird: Ein
// Abruf je Minute braucht kein Keep-Alive, und das Zertifikat wird so jedes
// Mal frisch gelesen.
func (c *lcmClient) get(ctx context.Context, tlsCfg *tls.Config, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/system/db", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", key)
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg, DisableKeepAlives: true},
		// Umleitungen nähmen den Kopf X-API-Key mit.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshot))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %.200s", resp.StatusCode, body)
	}
	if !json.Valid(body) {
		return nil, errors.New("antwort ist kein JSON")
	}
	return body, nil
}
