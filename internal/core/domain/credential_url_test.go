package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWithoutUserinfo(t *testing.T) {
	cases := map[string]string{
		"http://10.0.0.2:3142":             "http://10.0.0.2:3142",
		"http://apt:geheim@10.0.0.2:3142/": "http://10.0.0.2:3142/",
		"http://apt@10.0.0.2:3142":         "http://10.0.0.2:3142",
		// Von Hand geschriebene Drop-ins: nicht als Adresse lesbar.
		"http://apt:ge%heim@10.0.0.2:3142": "http://10.0.0.2:3142",
		"apt:geheim@10.0.0.2:3142":         "10.0.0.2:3142",
		"DIRECT":                           "DIRECT",
		"":                                 "",
	}
	for raw, want := range cases {
		if got := WithoutUserinfo(raw); got != want {
			t.Errorf("%q: %q, erwartet %q", raw, got, want)
		}
	}
}

// TestServerZeigtCacheAdresseOhneZugangsdaten: Jede Ausgabe eines Servers
// lässt Benutzer und Passwort weg, der Wert selbst bleibt.
func TestServerZeigtCacheAdresseOhneZugangsdaten(t *testing.T) {
	const stored = "http://apt:geheim@10.0.0.2:3142"
	server := Server{AptProxyURL: stored}
	wrapped := struct {
		*Server
		Extra string `json:"extra"`
	}{&server, "x"}
	for name, value := range map[string]any{"Server": server, "Liste": []Server{server}, "eingebettet": wrapped} {
		out, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "geheim") || !strings.Contains(string(out), `"apt_proxy_url":"http://10.0.0.2:3142"`) {
			t.Errorf("%s: %s", name, out)
		}
	}
	if server.AptProxyURL != stored {
		t.Errorf("gespeicherter Wert gekürzt: %s", server.AptProxyURL)
	}
}
