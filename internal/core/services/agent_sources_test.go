package services

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestAgentQuellenBewertung(t *testing.T) {
	hosts := AgentSourceHosts{Mirrors: []string{"spiegel.example.org"}, Caches: []string{"cache.lan:3142"}}
	cases := map[string]agentOrigin{
		"https://repo.techeve.de":                                   originTrusted,
		"http://REPO.techeve.de/apt":                                originTrusted,
		"https://spiegel.example.org/apt":                           originTrusted,
		"http://cache.lan:3142/HTTPS///repo.techeve.de/apt":         originTrusted,
		"http://cache.lan:3142/repo.techeve.de/apt":                 originTrusted,
		"http://cache.lan:3142/HTTPS///pakete.example.org/apt":      originForeign,
		"http://HTTPS///repo.techeve.de/apt":                        originTrusted,
		"http://HTTPS///pakete.example.org/apt":                     originForeign,
		"http://anderer.lan:3142/HTTPS///repo.techeve.de/apt":       originForeign,
		"https://repo.techeve.de.example.org/apt":                   originForeign,
		"https://repo.techeve.de@example.org/apt":                   originForeign,
		"file:///srv/pakete":                                        originForeign,
		"file://repo.techeve.de/srv":                                originForeign,
		"/srv/pakete":                                               originForeign,
		"https://$spiegel/rpm":                                      originUnknown,
		"https://mirrors.example.org/metalink?repo=$releasever&a=1": originForeign,
	}
	for address, want := range cases {
		if got := hosts.judgeURL(address); got != want {
			t.Errorf("%s: %d, erwartet %d", address, got, want)
		}
	}
	if hosts.judge(nil) != originUnknown {
		t.Error("ohne adresse gilt die quelle als unbekannt")
	}
	if hosts.judge([]string{"https://repo.techeve.de", "https://pakete.example.org"}) != originForeign {
		t.Error("eine fremde adresse macht die quelle fremd")
	}
}

// TestAgentUnbekannteQuelleGiltWieBisher: Ohne feststellbare Adresse läuft das
// Update, das Protokoll merkt es an.
func TestAgentUnbekannteQuelleGiltWieBisher(t *testing.T) {
	v := judgeAgentSources("dnf", parseAgentVersions("dnf", "LCM_AGENT_VERSIONS\nlcm-agent 2.3.0-1 irgendwo\n"), AgentSourceHosts{})
	if !v.UnknownSource || !slices.Equal(v.Available, []string{"2.3.0"}) {
		t.Errorf("%+v", v)
	}
}

// TestAgentRepoAdressenDnf: Die Adressen kommen aus den Repo-Dateien, auch aus
// Folgezeilen; Kommentare zählen nicht.
func TestAgentRepoAdressenDnf(t *testing.T) {
	box := newScriptBox(t, "runuser")
	box.write("repos/a.repo", "[techeve-lcm]\nname=LCM\nbaseurl=https://repo.techeve.de/rpm\n#baseurl=https://alt.example.org\n\n"+
		"[fremd]\nbaseurl = https://eins.example.org/el9\n  https://zwei.example.org/el9\nenabled=1\n", 0o644)
	box.write("repos/b.repo", "[fedora]\nmetalink=https://mirrors.example.org/metalink?repo=f\n", 0o644)
	script := strings.Replace(agentRepoURLsDnf, "/etc/dnf/dnf.conf /etc/yum.repos.d/*.repo", box.path("repos")+"/*.repo", 1)
	code, out := box.run(script, "")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	v := parseAgentVersions("dnf", out)
	want := map[string][]string{
		"techeve-lcm": {"https://repo.techeve.de/rpm"},
		"fremd":       {"https://eins.example.org/el9", "https://zwei.example.org/el9"},
		"fedora":      {"https://mirrors.example.org/metalink?repo=f"},
	}
	for id, urls := range want {
		if !slices.Equal(v.RepoURLs[id], urls) {
			t.Errorf("%s: %q", id, v.RepoURLs[id])
		}
	}
}

// TestAgentBindungLehntSonderbareKennungAb: Lässt sich die fremde Quelle nicht
// sauber ausschließen, wird nicht installiert.
func TestAgentBindungLehntSonderbareKennungAb(t *testing.T) {
	v := agentVersions{Family: pkgDnf, ForeignRepos: []string{"x';id;'"}}
	if script, err := agentInstallFrom("dnf", v, "2.3.0"); err == nil {
		t.Errorf("angenommen: %s", script)
	}
}

func TestAgentQuellenEinstellung(t *testing.T) {
	got, err := normalizeAgentPackageSources(" Spiegel.Example.org \r\n\n10.0.0.5\nfd00::5\nspiegel.example.org\n")
	if err != nil || got != "spiegel.example.org\n10.0.0.5\nfd00::5" {
		t.Errorf("%q, %v", got, err)
	}
	for _, bad := range []string{"https://spiegel.example.org", "spiegel.example.org:443", "spiegel.example.org/apt",
		"a b", "*.example.org", "-x.example.org", "fe80::1%eth0", "user@host", strings.Repeat("a.", 130) + "de"} {
		if _, err := normalizeAgentPackageSources(bad); !errors.Is(err, ErrAgentSourcesInvalid) {
			t.Errorf("%q angenommen: %v", bad, err)
		}
	}
}
