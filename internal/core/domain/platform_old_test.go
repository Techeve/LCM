package domain

import (
	"testing"
	"time"
)

// TestSehrAlteReleasesSindAbgelaufen: Auch unterhalb der gepflegten Versionen
// darf kein System als „unbekannt“ durchgehen.
func TestSehrAlteReleasesSindAbgelaufen(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	cases := []struct{ id, version, name, eol string }{
		{"ubuntu", "12.04", "Ubuntu 12.04.5 LTS", "2017-04"},
		{"ubuntu", "14.04", "Ubuntu 14.04.6 LTS", "2019-04"},
		{"ubuntu", "22.10", "Ubuntu 22.10", "2023-07"},
		{"ubuntu", "23.04", "Ubuntu 23.04", "2024-01"},
		{"ubuntu", "23.10", "Ubuntu 23.10", "2024-07"},
		{"debian", "7", "Debian GNU/Linux 7 (wheezy)", "2018-05"},
		{"debian", "8", "Debian GNU/Linux 8 (jessie)", "2020-06"},
		{"rhel", "5.11", "Red Hat Enterprise Linux Server 5.11", "2017-03"},
		{"rhel", "6.10", "Red Hat Enterprise Linux Server 6.10", "2020-11"},
		{"centos", "7", "CentOS Linux 7 (Core)", "2024-06"},
		{"centos", "8", "CentOS Linux 8", "2021-12"},
		{"centos", "8", "CentOS Stream 8", "2024-05"},
	}
	for _, tc := range cases {
		got := OSSupportStatus(tc.id, tc.version, tc.name, now)
		if !got.Known || got.Supported || got.EOL != tc.eol || got.Severity != "critical" {
			t.Errorf("%s: %+v, erwartet abgelaufen seit %s", tc.name, got, tc.eol)
		}
	}
	linux := OSSupportStatus("centos", "7", "CentOS Linux 7 (Core)", now)
	if linux.Distro != "CentOS Linux" || linux.SummaryParams["recommended"] != "CentOS Stream 10" {
		t.Errorf("centos linux: %+v", linux)
	}
}
