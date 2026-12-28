package mcp_test

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"

	"LCM/internal/netfilter"
)

// Ein MCP-Aufruf ist klein: Größere Rümpfe nimmt der Listener nicht an, auch
// nicht gepackt und auch nicht vor der Anmeldung.
func TestMCPRumpfGrenzen(t *testing.T) {
	addr := startGuarded(t, &netfilter.Holder{}, nil)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte(ping + strings.Repeat(" ", 8<<20)))
	_ = zw.Close()

	cases := []struct {
		name, body, encoding string
		status               int
	}{
		{"üblicher Aufruf", ping, "", 200},
		{"über 1 MiB", ping + strings.Repeat(" ", 1<<20), "", 413},
		{"gepackt über 1 MiB", packed.String(), "gzip", 413},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", "http://"+addr+"/mcp", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer x")
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				// Zu große Rümpfe lehnt der Server an der Kopfzeile ab und
				// schließt, während der Client noch schreibt.
				if tc.status != 413 {
					t.Fatal(err)
				}
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Errorf("erwartet %d, bekam %d", tc.status, resp.StatusCode)
			}
		})
	}
}
