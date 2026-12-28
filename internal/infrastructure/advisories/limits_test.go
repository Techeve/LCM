package advisories

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bigAnswer antwortet mit gültigem JSON, das mit size Bytes Füllung zu groß ist.
func bigAnswer(t *testing.T, head, tail string, size int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, head+strings.Repeat("a", size)+tail)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Die Antworten der Feeds werden nur bis zu einer Grenze gelesen.
func TestAntwortenDerFeedsSindBegrenzt(t *testing.T) {
	ctx := context.Background()
	t.Run("euvd", func(t *testing.T) {
		srv := bigAnswer(t, `[{"cveId":"CVE-2026-1","pad":"`, `"}]`, maxEUVDBytes)
		if _, err := NewEUVD(srv.URL).ExploitedCVEs(ctx); err == nil {
			t.Error("übergroße Antwort angenommen")
		}
	})
	t.Run("osv", func(t *testing.T) {
		srv := bigAnswer(t, `{"pad":"`, `","results":[{}]}`, maxOSVBytes)
		if _, err := NewOSV(srv.URL).Query(ctx, []string{"pkg:deb/debian/bash@5?distro=debian-12"}); err == nil {
			t.Error("übergroße Antwort angenommen")
		}
	})
	t.Run("spiegel", func(t *testing.T) {
		srv := dumpServer(t, "Debian", map[string]string{"CVE-2026-1.json": opensslRecord})
		defer srv.Close()
		local := NewLocalOSV(t.TempDir(), srv.URL)
		local.maxDump = 10
		if _, err := local.Refresh(ctx, debian12); err == nil {
			t.Error("übergroßer Dump angenommen")
		}
	})
}

// Ein übergroßer Eintrag im Dump fällt weg, die übrigen bleiben.
func TestSpiegelUeberspringtUebergrosseEintraege(t *testing.T) {
	big := strings.Replace(opensslRecord, "Loch in openssl", strings.Repeat("a", maxRecordBytes), 1)
	srv := dumpServer(t, "Debian", map[string]string{"CVE-2026-1.json": big, "CVE-2026-2.json": offenerRecord})
	defer srv.Close()
	local := NewLocalOSV(t.TempDir(), srv.URL)
	if _, err := local.Refresh(context.Background(), debian12); err != nil {
		t.Fatal(err)
	}
	openssl, bash := "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12", "pkg:deb/debian/bash@5.2-1?distro=debian-12"
	got, err := local.Query(context.Background(), []string{openssl, bash})
	if err != nil {
		t.Fatal(err)
	}
	if len(got[openssl]) != 0 || len(got[bash]) != 1 {
		t.Errorf("openssl %d, bash %d Funde; erwartet 0 und 1", len(got[openssl]), len(got[bash]))
	}
}
