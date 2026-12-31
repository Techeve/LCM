package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runKernelScript führt den Entfernungs-Lauf gegen Attrappen aus und liefert
// die Pakete, die er entfernen lässt, sortiert.
func runKernelScript(t *testing.T, script, running string, installed []string) (purged []string, output string) {
	t.Helper()
	purged, output, err := tryKernelScript(t, script, running, installed, "")
	if err != nil {
		t.Fatalf("Lauf: %v\n%s", err, output)
	}
	return purged, output
}

// tryKernelScript ist runKernelScript für Läufe, die abbrechen dürfen. cascade
// sind Pakete, die apt laut Probelauf zusätzlich mitnähme.
func tryKernelScript(t *testing.T, script, running string, installed []string, cascade string) (purged []string, output string, runErr error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("kein sh")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "apt-get.log")
	var list, held strings.Builder
	for _, name := range installed {
		if rest, ok := strings.CutPrefix(name, "hi  "); ok {
			held.WriteString(rest + "\n")
		} else {
			name = "ii  " + name
		}
		list.WriteString(name + "\n")
	}
	fakes := map[string]string{
		"uname":      "echo '" + running + "'",
		"dpkg-query": "cat <<'LIST'\n" + list.String() + "LIST",
		"apt-mark":   "printf '%s' '" + held.String() + "'",
		"apt-get": "if [ \"$1 $2\" = '-s purge' ]; then shift 2; for p in \"$@\" " + cascade + "; do echo \"Purg $p [1.0]\"; done; exit 0; fi\n" +
			`echo "$@" | tee -a ` + log,
		"dpkg": "exit 0",
		"df":   "exit 0",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(sh, "-c", script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, runErr := cmd.CombinedOutput()
	args, _ := os.ReadFile(log)
	_, names, found := strings.Cut(string(args), "-y purge ")
	if found {
		purged = strings.Fields(names)
		slices.Sort(purged)
	}
	return purged, string(out), runErr
}

// ubuntuKernels: zwei Varianten derselben ABI 40, deren Namen sich verlängern.
var ubuntuKernels = []string{
	"linux-image-6.8.0-41-generic", "linux-modules-6.8.0-41-generic",
	"linux-headers-6.8.0-41-generic", "linux-headers-6.8.0-41",
	"linux-image-6.8.0-40-generic", "linux-modules-6.8.0-40-generic",
	"linux-modules-extra-6.8.0-40-generic", "linux-headers-6.8.0-40-generic",
	"linux-tools-6.8.0-40-generic",
	"linux-image-6.8.0-40-generic-64k", "linux-modules-6.8.0-40-generic-64k",
	"linux-headers-6.8.0-40-generic-64k", "linux-tools-6.8.0-40-generic-64k",
	"linux-headers-6.8.0-40", "linux-tools-6.8.0-40",
	"linux-image-generic", "linux-headers-generic",
}

var debianArm64Kernels = []string{
	"linux-image-6.12.41+deb13-arm64", "linux-headers-6.12.41+deb13-arm64",
	"linux-image-6.12.38+deb13-arm64", "linux-image-6.12.38+deb13-arm64-unsigned",
	"linux-image-6.12.38+deb13-arm64-dbg", "linux-headers-6.12.38+deb13-arm64",
	"linux-headers-6.12.38+deb13-common",
	"linux-image-6.12.38+deb13-arm64-16k", "linux-headers-6.12.38+deb13-arm64-16k",
	"linux-image-arm64",
}

func TestRemoveKernelsScriptHitsOnlyTheRelease(t *testing.T) {
	cases := []struct {
		name, running string
		installed     []string
		releases      []string
		want          []string
	}{
		{
			name: "Ubuntu, -64k bleibt", running: "6.8.0-41-generic", installed: ubuntuKernels,
			releases: []string{"6.8.0-40-generic"},
			want: []string{
				"linux-headers-6.8.0-40-generic", "linux-image-6.8.0-40-generic", "linux-modules-6.8.0-40-generic",
				"linux-modules-extra-6.8.0-40-generic", "linux-tools-6.8.0-40-generic",
			},
		},
		{
			name: "Ubuntu, generic bleibt", running: "6.8.0-41-generic", installed: ubuntuKernels,
			releases: []string{"6.8.0-40-generic-64k"},
			want: []string{
				"linux-headers-6.8.0-40-generic-64k", "linux-image-6.8.0-40-generic-64k",
				"linux-modules-6.8.0-40-generic-64k", "linux-tools-6.8.0-40-generic-64k",
			},
		},
		{
			name: "Ubuntu, beide: gemeinsame Header gehen mit", running: "6.8.0-41-generic", installed: ubuntuKernels,
			releases: []string{"6.8.0-40-generic-64k", "6.8.0-40-generic"},
			want: []string{
				"linux-headers-6.8.0-40", "linux-headers-6.8.0-40-generic", "linux-headers-6.8.0-40-generic-64k",
				"linux-image-6.8.0-40-generic", "linux-image-6.8.0-40-generic-64k", "linux-modules-6.8.0-40-generic",
				"linux-modules-6.8.0-40-generic-64k", "linux-modules-extra-6.8.0-40-generic", "linux-tools-6.8.0-40",
				"linux-tools-6.8.0-40-generic", "linux-tools-6.8.0-40-generic-64k",
			},
		},
		{
			name: "Debian arm64", running: "6.12.41+deb13-arm64", installed: debianArm64Kernels,
			releases: []string{"6.12.38+deb13-arm64"},
			want: []string{
				"linux-headers-6.12.38+deb13-arm64", "linux-image-6.12.38+deb13-arm64",
				"linux-image-6.12.38+deb13-arm64-dbg", "linux-image-6.12.38+deb13-arm64-unsigned",
			},
		},
		{
			name: "Proxmox signiert", running: "6.8.12-5-pve",
			installed: []string{"proxmox-kernel-6.8.12-5-pve-signed", "proxmox-kernel-6.8.12-4-pve-signed", "proxmox-headers-6.8.12-4-pve"},
			releases:  []string{"6.8.12-4-pve"},
			want:      []string{"proxmox-headers-6.8.12-4-pve", "proxmox-kernel-6.8.12-4-pve-signed"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, out := runKernelScript(t, removeKernelsScript(c.releases, nil, nil), c.running, c.installed)
			if !slices.Equal(got, c.want) {
				t.Errorf("entfernt %v\nerwartet %v\n%s", got, c.want, out)
			}
		})
	}
}

// TestRemoveKernelsScriptKeepsPinned: Trifft ein Pin „nicht entfernen" ein Paket
// einer Fassung, bleibt die ganze Fassung - mit Begründung in der Ausgabe.
func TestRemoveKernelsScriptKeepsPinned(t *testing.T) {
	releases := []string{"6.8.0-40-generic-64k", "6.8.0-40-generic"}

	got, out := runKernelScript(t, removeKernelsScript(releases, []string{"linux-modules-extra-*"}, nil), "6.8.0-41-generic", ubuntuKernels)
	want := []string{
		"linux-headers-6.8.0-40-generic-64k", "linux-image-6.8.0-40-generic-64k",
		"linux-modules-6.8.0-40-generic-64k", "linux-tools-6.8.0-40-generic-64k",
	}
	if !slices.Equal(got, want) {
		t.Errorf("entfernt %v\nerwartet %v\n%s", got, want, out)
	}
	if !strings.Contains(out, "übersprungen: 6.8.0-40-generic - linux-modules-extra-6.8.0-40-generic ist per Pin linux-modules-extra-*") {
		t.Errorf("Begründung fehlt:\n%s", out)
	}

	got, out = runKernelScript(t, removeKernelsScript(releases, []string{"Linux-Headers-*", "Linux-Image-*"}, nil), "6.8.0-41-generic", ubuntuKernels)
	if len(got) != 0 || !strings.Contains(out, "Nichts zu entfernen.") {
		t.Errorf("alles gepinnt, entfernt wurde %v\n%s", got, out)
	}
}

// apt nimmt beim purge alles mit, was von den Kernel-Paketen abhängt. Trifft das
// ein angepinntes oder fest geschütztes Paket, bleibt alles stehen. Die
// Kernel-Präfixe zählen nicht - sonst ginge kein Kernel mehr weg.
func TestRemoveKernelsScriptPrueftDieKette(t *testing.T) {
	script := removeKernelsScript([]string{"6.8.0-40-generic"}, []string{"My-Driver*"}, nil)
	cases := []struct{ name, cascade, refused string }{
		{"angepinnt", "my-driver-dkms", "my-driver-dkms"},
		{"geschützt", "sudo", "sudo"},
		{"nur Kernel-Präfix", "linux-image-generic", ""},
		{"sonstiges geht mit wie bisher", "some-dkms", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			purged, out, err := tryKernelScript(t, script, "6.8.0-41-generic", ubuntuKernels, c.cascade)
			if c.refused == "" {
				if err != nil || len(purged) == 0 {
					t.Errorf("sollte entfernen: %v, %v\n%s", err, purged, out)
				}
				return
			}
			want := "geschützte oder angepinnte Pakete: " + c.refused
			if err == nil || len(purged) != 0 || !strings.Contains(out, want) {
				t.Errorf("sollte ablehnen: %v, %v, erwartet %q\n%s", err, purged, want, out)
			}
		})
	}
}

// TestKernelAufraeumenGehalteneKernel: Ein gehaltener Kernel ist installiert.
// Hat LCM ihn eingefroren, geht er mit weg; hält ihn ein Admin, bleibt seine
// Fassung und das Protokoll nennt den Grund.
func TestKernelAufraeumenGehalteneKernel(t *testing.T) {
	installed := []string{"hi  linux-image-6.8.0-39-generic", "linux-image-6.8.0-40-generic", "linux-image-6.8.0-41-generic"}
	releases := []string{"6.8.0-39-generic", "6.8.0-40-generic"}
	for _, tc := range []struct {
		name   string
		frozen []string
		want   []string
	}{
		{"von lcm eingefroren", []string{"linux-image-*"}, []string{"linux-image-6.8.0-39-generic", "linux-image-6.8.0-40-generic"}},
		{"vom admin gehalten", nil, []string{"linux-image-6.8.0-40-generic"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := runKernelScript(t, removeKernelsScript(releases, nil, tc.frozen), "6.8.0-41-generic", installed)
			if !slices.Equal(got, tc.want) {
				t.Errorf("entfernt %v:\n%s", got, out)
			}
			if tc.frozen == nil && !strings.Contains(out, "per apt-mark hold gesperrt") {
				t.Errorf("grund fehlt:\n%s", out)
			}
		})
	}
}
