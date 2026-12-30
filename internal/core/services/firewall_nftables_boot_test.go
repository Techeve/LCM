package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const nftDistroConfig = "#!/usr/sbin/nft -f\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\ninclude \"/etc/nftables.d/*.nft\"\n"

// nftBox führt ein Skript mit umgebogenem /etc aus. loaded ist die Tabelle, die
// nft gerade kennt, initSystem entweder systemctl oder rc-update.
type nftBox struct {
	root, bin string
	t         *testing.T
}

func newNftBox(t *testing.T, initSystem, config, loaded string) *nftBox {
	t.Helper()
	b := &nftBox{root: t.TempDir(), t: t}
	b.bin = filepath.Join(b.root, "bin")
	calls := shellQuote(filepath.Join(b.root, "calls"))
	stubs := map[string]string{
		"nft":      `case "$*" in "list table ` + loaded + `") exit 0 ;; esac; exit 1`,
		initSystem: `echo "` + initSystem + ` $*" >> ` + calls,
	}
	for _, tool := range []string{"cat", "sed", "grep", "head", "mkdir", "rm"} {
		path := "/usr/bin/" + tool
		if _, err := os.Stat(path); err != nil {
			path = "/bin/" + tool
		}
		stubs[tool] = `exec ` + path + ` "$@"`
	}
	for name, body := range stubs {
		b.write("bin/"+name, "#!/bin/sh\n"+body+"\n", 0o755)
	}
	b.write("etc/"+config, nftDistroConfig, 0o644)
	b.write("etc/conf.d/nftables", "save_objects=\"counters\"\n", 0o644)
	return b
}

func (b *nftBox) write(name, content string, mode os.FileMode) {
	b.t.Helper()
	file := filepath.Join(b.root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), mode); err != nil {
		b.t.Fatal(err)
	}
}

func (b *nftBox) run(script string) {
	b.t.Helper()
	// BSD-sed (macOS) verlangt bei -i ein Argument.
	script = strings.ReplaceAll(strings.ReplaceAll(script, "/etc/", b.root+"/etc/"), "sed -i ", "sed -i.alt ")
	cmd := exec.Command("/bin/sh", "-c", "set -e\nPATH="+shellQuote(b.bin)+"\n"+script)
	if out, err := cmd.CombinedOutput(); err != nil {
		b.t.Fatalf("%v:\n%s", err, out)
	}
}

func (b *nftBox) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(b.root, name))
	return string(raw)
}

// Die Grundkonfiguration von Alpine sperrt auch SSH. Gilt sie noch nicht, darf
// sie auch nach dem nächsten Neustart nicht gelten.
func TestNftStartSetztGrundkonfigurationNichtInKraft(t *testing.T) {
	const override = "etc/systemd/system/nftables.service.d/lcm.conf"
	const rules = "/etc/nftables.d/lcm.nft"

	t.Run("OpenRC", func(t *testing.T) {
		b := newNftBox(t, "rc-update", "nftables.nft", "keine")
		b.run(nftBootScript())
		b.run(nftBootScript())
		if got := b.read("etc/conf.d/nftables"); strings.Count(got, `rules_file="`+b.root+rules+`"`) != 1 {
			t.Errorf("Dienst lädt nicht genau die Regeln von LCM:\n%s", got)
		}
		b.run(nftBootOffScript())
		if got := b.read("etc/conf.d/nftables"); strings.Contains(got, "rules_file") || !strings.Contains(got, "save_objects") {
			t.Errorf("Zeile von LCM nicht sauber entfernt:\n%s", got)
		}
		if calls := b.read("calls"); !strings.Contains(calls, "rc-update add nftables default") || !strings.HasSuffix(calls, "rc-update del nftables default\n") {
			t.Errorf("Dienst nicht ein- und wieder ausgeschaltet:\n%s", calls)
		}
	})
	t.Run("systemd", func(t *testing.T) {
		b := newNftBox(t, "systemctl", "nftables.conf", "keine")
		b.run(nftBootScript())
		if got := b.read(override); !strings.Contains(got, "ExecStart=\nExecStart="+b.bin+"/nft -f "+b.root+rules+"\n") {
			t.Errorf("Dienst lädt nicht nur die Regeln von LCM:\n%s", got)
		}
		b.run(nftBootOffScript())
		if b.read(override) != "" || !strings.Contains(b.read("calls"), "systemctl disable nftables") {
			t.Errorf("Deaktivieren lässt etwas zurück:\n%s", b.read("calls"))
		}
	})
	t.Run("eigene Regeln gelten schon", func(t *testing.T) {
		b := newNftBox(t, "systemctl", "nftables.conf", "inet filter")
		b.run(nftBootScript())
		b.run(nftBootOffScript())
		if b.read(override) != "" || strings.Contains(b.read("calls"), "disable") {
			t.Errorf("Regeln des Betreibers angetastet:\n%s", b.read("calls"))
		}
	})
}

func TestNftDormantLiestJedeSchreibweise(t *testing.T) {
	b := newNftBox(t, "systemctl", "nftables.conf", "ip nat")
	b.write("etc/nftables.conf", "table filter {\n}\n  table ip nat {\n}\n# table ip6 aus {\ntable inet x-1 { chain y { } }\n", 0o644)
	b.run(nftDormantFunc + "\nlcm_nft_dormant > /etc/ergebnis")
	if got := b.read("etc/ergebnis"); got != "ip filter\ninet x-1\n" {
		t.Errorf("nicht geladene Tabellen: %q", got)
	}
}
