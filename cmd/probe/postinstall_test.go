package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestPostinstallEntferntNurDieAlteUnit: Das Paket-Skript darf nur die Unit
// entfernen, die wirklich das alte Messskript startet - nie eine eigene Unit,
// die es bloß erwähnt.
func TestPostinstallEntferntNurDieAlteUnit(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("kein sh")
	}
	cases := []struct {
		name, unit string
		removed    bool
	}{
		{"direkt", "ExecStart=/usr/local/sbin/lcm-probe", true},
		{"mit argument", "ExecStart=/usr/local/sbin/lcm-probe loop", true},
		{"systemd-praefixe", "ExecStart=-+/usr/local/sbin/lcm-probe", true},
		{"ueber eine shell", "ExecStart=/bin/sh /usr/local/sbin/lcm-probe", true},
		{"shell mit option", "ExecStart=-/usr/bin/bash -eu /usr/local/sbin/lcm-probe", true},
		{"shell-befehl", "ExecStart=/bin/sh -c '/usr/local/sbin/lcm-probe loop'", true},
		{"nur kommentar", "# replaces /usr/local/sbin/lcm-probe\nExecStart=/usr/bin/lcm-probe run", false},
		{"auskommentiert", "#ExecStart=/usr/local/sbin/lcm-probe\nExecStart=/usr/bin/lcm-probe run", false},
		{"laengerer name", "ExecStart=/usr/local/sbin/lcm-probe-neu", false},
		{"nur argument", "ExecStart=/usr/bin/lcm-probe run --old /usr/local/sbin/lcm-probe", false},
		{"andere zeile", "ExecStartPre=/usr/bin/test ! -e /usr/local/sbin/lcm-probe\nExecStart=/usr/bin/lcm-probe run", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			unit := filepath.Join(root, "etc/systemd/system/lcm-probe.service")
			script := filepath.Join(root, "usr/local/sbin/lcm-probe")
			for path, content := range map[string]string{unit: "[Service]\n" + tc.unit + "\n", script: "#!/bin/sh\n"} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "etc/lcm-probe"), 0o700); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(sh, "../../packaging/scripts/probe-postinstall.sh")
			cmd.Env = append(os.Environ(), "LCM_PKG_ROOT="+root)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("postinstall: %v\n%s", err, out)
			}
			for _, path := range []string{unit, script} {
				_, err := os.Stat(path)
				if gone := os.IsNotExist(err); gone != tc.removed {
					t.Errorf("%s entfernt=%v, erwartet %v", filepath.Base(path), gone, tc.removed)
				}
			}
		})
	}
}
