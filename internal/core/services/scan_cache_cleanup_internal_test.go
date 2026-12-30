package services

import (
	"errors"
	"strings"
	"testing"
	"time"

	"LCM/internal/infrastructure/trivy"
)

// Die Bereinigung leert den Scan-Cache wöchentlich; ein Fehlschlag steht im
// Protokoll, lässt sie aber nicht scheitern.
func TestBereinigungLeertDenScanCacheSonntags(t *testing.T) {
	sunday := time.Date(2027, 1, 3, 3, 30, 0, 0, time.UTC)
	cases := []struct {
		name    string
		now     time.Time
		scanner *trivy.Fake
		cleaned int
		report  string
	}{
		{"sonntag", sunday, &trivy.Fake{IsAvailable: true}, 1, "container-scan-cache geleert"},
		{"montag", sunday.AddDate(0, 0, 1), &trivy.Fake{IsAvailable: true}, 0, ""},
		{"ohne trivy", sunday, &trivy.Fake{}, 0, ""},
		{"trivy ohne clean", sunday, &trivy.Fake{IsAvailable: true, CleanErr: errors.New("unknown command")}, 1,
			"nicht geleert: unknown command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := (&Executor{scanner: tc.scanner}).cleanScanCache(tc.now)
			if tc.scanner.Cleaned != tc.cleaned {
				t.Errorf("geleert %d-mal, erwartet %d", tc.scanner.Cleaned, tc.cleaned)
			}
			if (tc.report == "") != (report == "") || !strings.Contains(report, tc.report) {
				t.Errorf("Protokoll = %q, erwartet %q", report, tc.report)
			}
		})
	}
}
