package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeUnit ist die Antwort von systemctl show zu einer Unit.
type fakeUnit struct{ load, active, file string }

var (
	unitMissing  = fakeUnit{"not-found", "inactive", ""}
	unitMasked   = fakeUnit{"masked", "inactive", "masked"}
	unitOff      = fakeUnit{"loaded", "inactive", "disabled"}
	unitEnabled  = fakeUnit{"loaded", "inactive", "enabled"}
	unitRunning  = fakeUnit{"loaded", "active", "disabled"}
	unitBroken   = fakeUnit{"loaded", "failed", "enabled"}
	unitFromInit = fakeUnit{"loaded", "inactive", "generated"}
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func systemctlStub(service, socket fakeUnit) string {
	answer := func(u fakeUnit) string {
		return "case $3 in LoadState) echo LoadState=" + u.load + " ;; ActiveState) echo ActiveState=" + u.active +
			" ;; UnitFileState) echo UnitFileState=" + u.file + " ;; esac"
	}
	return "#!/bin/sh\ncase $4 in docker.service) " + answer(service) + " ;; docker.socket) " + answer(socket) + " ;; esac\n"
}

func TestDockerGoneScript(t *testing.T) {
	const docker = "#!/bin/sh\necho 'Docker version 28.5.1, build e180ab8'\n"
	const podman = "#!/bin/sh\necho 'podman version 5.4.0'\n"
	cases := map[string]struct {
		docker          string // "" = echter Client
		daemon          bool
		files           []string
		service, socket fakeUnit // leer = kein systemd
		openrc          bool
		gone            bool
	}{
		"nur client":                     {service: unitMissing, socket: unitMissing, gone: true},
		"paket entfernt, maskiert":       {service: unitMasked, socket: unitMasked, gone: true},
		"paket entfernt, init-skript":    {service: unitFromInit, socket: unitMissing, gone: true},
		"abgeschaltet":                   {daemon: true, service: unitOff, socket: unitOff, gone: true},
		"socket noch eingeschaltet":      {daemon: true, service: unitOff, socket: unitEnabled},
		"dienst eingeschaltet, gestoppt": {daemon: true, service: unitEnabled, socket: unitOff},
		"abgeschaltet, läuft noch":       {daemon: true, service: unitRunning, socket: unitOff},
		"dienst kaputt":                  {daemon: true, service: unitBroken, socket: unitOff},
		"daemon ohne unit":               {daemon: true, service: unitMissing, socket: unitMissing},
		"unit ohne daemon im pfad":       {service: unitEnabled, socket: unitMissing},
		"von hand gestartet":             {daemon: true, service: unitOff, socket: unitOff, files: []string{"proc/812/comm"}},
		"podman als docker":              {docker: podman, service: unitMissing, socket: unitMissing},
		"podman-socket":                  {service: unitMissing, socket: unitMissing, files: []string{"run/podman/podman.sock"}},
		"snap":                           {service: unitMissing, socket: unitMissing, files: []string{"snap/bin/docker"}},
		"synology":                       {service: unitMissing, socket: unitMissing, files: []string{"var/packages/x"}},
		"unbekanntes init-system":        {},
		"openrc, nur client":             {openrc: true, gone: true},
		"openrc, abgeschaltet":           {openrc: true, daemon: true, files: []string{"etc/init.d/docker"}, gone: true},
		"openrc, im runlevel": {openrc: true, daemon: true,
			files: []string{"etc/init.d/docker", "etc/runlevels/default/docker"}},
		"openrc, gestartet": {openrc: true, daemon: true,
			files: []string{"etc/init.d/docker", "run/openrc/started/docker"}},
		"openrc, daemon ohne dienst": {openrc: true, daemon: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, bin := t.TempDir(), t.TempDir()
			if tc.docker == "" {
				tc.docker = docker
			}
			writeTestFile(t, filepath.Join(bin, "docker"), tc.docker)
			if tc.daemon {
				writeTestFile(t, filepath.Join(bin, "dockerd"), "#!/bin/sh\n")
			}
			if tc.service != (fakeUnit{}) {
				writeTestFile(t, filepath.Join(bin, "systemctl"), systemctlStub(tc.service, tc.socket))
				writeTestFile(t, filepath.Join(root, "run/systemd/system/x"), "")
			}
			if tc.openrc {
				writeTestFile(t, filepath.Join(root, "run/openrc/softlevel"), "default")
			}
			for _, file := range tc.files {
				writeTestFile(t, filepath.Join(root, file), "dockerd\n")
			}

			cmd := exec.Command("sh", "-c", dockerGoneScript(root))
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if got := strings.TrimSpace(string(out)) == dockerGone; got != tc.gone {
				t.Errorf("weg=%v, erwartet %v (%q)", got, tc.gone, out)
			}
		})
	}
}
