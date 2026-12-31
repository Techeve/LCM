package advisories

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// pagedOSV antwortet je querybatch-Aufruf mit der Antwort, die reply aus der
// Anfrage und der Nummer des Aufrufs baut. Leer heißt: Fehler 500.
func pagedOSV(t *testing.T, reply func(call int, queries []osvQuery) string) *OSV {
	t.Helper()
	call := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("anfrage nicht lesbar: %v", err)
		}
		body := reply(call, req.Queries)
		call++
		if body == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return NewOSV(srv.URL)
}

func advisoryIDs(list []Advisory) []string {
	ids := make([]string, 0, len(list))
	for _, a := range list {
		ids = append(ids, a.ID)
	}
	return ids
}

// Folgeseiten werden nur für die Abfragen mit Token geholt, die Zuordnung zum
// purl bleibt. Auch eine leere Seite mit Token läuft weiter.
func TestOSVQueryFollowsNextPageToken(t *testing.T) {
	purls := []string{"pkg:deb/debian/linux@6.1", "pkg:deb/debian/bash@5.2", "pkg:deb/debian/openssl@3.0"}
	var tokens [][]string
	osv := pagedOSV(t, func(call int, queries []osvQuery) string {
		sent := []string{}
		for _, q := range queries {
			sent = append(sent, q.Package.Purl+" "+q.PageToken)
		}
		tokens = append(tokens, sent)
		switch call {
		case 0:
			return `{"results":[
			  {"vulns":[{"id":"CVE-2026-1"}],"next_page_token":"a1"},
			  {"vulns":[{"id":"CVE-2026-2"}]},
			  {"next_page_token":"c1"}
			]}`
		case 1:
			return `{"results":[{"next_page_token":"a2"},{"vulns":[{"id":"MAL-2026-3"}]}]}`
		default:
			return `{"results":[{"vulns":[{"id":"CVE-2026-4"}]}]}`
		}
	})

	got, err := osv.Query(context.Background(), purls)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	want := map[string][]string{
		purls[0]: {"CVE-2026-1", "CVE-2026-4"},
		purls[1]: {"CVE-2026-2"},
		purls[2]: {"MAL-2026-3"},
	}
	for purl, ids := range want {
		if have := advisoryIDs(got[purl]); !slices.Equal(have, ids) {
			t.Errorf("%s: %v, erwartet %v", purl, have, ids)
		}
	}
	wantSent := [][]string{
		{purls[0] + " ", purls[1] + " ", purls[2] + " "},
		{purls[0] + " a1", purls[2] + " c1"},
		{purls[0] + " a2"},
	}
	if !slices.EqualFunc(tokens, wantSent, slices.Equal) {
		t.Errorf("anfragen: %q, erwartet %q", tokens, wantSent)
	}
}

// Ein gekürzter Stand darf nie als vollständig gelten.
func TestOSVQueryRejectsIncompleteResult(t *testing.T) {
	const paged = `{"results":[{"vulns":[{"id":"CVE-2026-1"}],"next_page_token":"again"}]}`
	cases := map[string]func(int, []osvQuery) string{
		"follow-up page fails": func(call int, _ []osvQuery) string {
			if call == 0 {
				return paged
			}
			return ""
		},
		"follow-up page too short": func(call int, _ []osvQuery) string {
			if call == 0 {
				return paged
			}
			return `{"results":[]}`
		},
		"token never ends": func(call int, _ []osvQuery) string {
			if call > 2*osvMaxPages {
				return `{"results":[{}]}`
			}
			return paged
		},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := pagedOSV(t, reply).Query(context.Background(), []string{"pkg:deb/debian/linux@6.1"})
			if err == nil {
				t.Errorf("kein fehler, ergebnis %v", got)
			}
		})
	}
}
