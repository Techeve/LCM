package services

import (
	"strings"
	"testing"
)

// TestRPMBestandBehaeltDieEpoche: Ohne Epoche gälte jedes Paket mit Epoche
// gegen die Fix-Version als veraltet.
func TestRPMBestandBehaeltDieEpoche(t *testing.T) {
	for _, mgr := range []string{"dnf", "zypper"} {
		t.Run(mgr, func(t *testing.T) {
			pkgs, _, _ := scanPackagesAndRepos(mgr, func(label, cmd string) string {
				switch {
				case label == "packages":
					if !strings.Contains(cmd, "%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}") {
						t.Errorf("abfrage ohne epoche: %s", cmd)
					}
					return "openssl-libs 1:3.0.7-24.el9\nbash 5.1.8-9.el9\n"
				case mgr == "dnf" && strings.Contains(cmd, "list --upgrades"):
					return "openssl-libs.x86_64    1:3.0.7-25.el9    baseos\n"
				}
				return ""
			})
			if len(pkgs) != 2 || pkgs[0].Version != "1:3.0.7-24.el9" || pkgs[1].Version != "5.1.8-9.el9" {
				t.Fatalf("bestand %+v", pkgs)
			}
			if mgr == "dnf" && pkgs[0].CandidateVersion != "1:3.0.7-25.el9" {
				t.Errorf("kandidat %q, erwartet mit epoche", pkgs[0].CandidateVersion)
			}
		})
	}
}
