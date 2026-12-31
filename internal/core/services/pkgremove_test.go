package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// removalBox ist ein Server, dessen Paketverwaltung im Probelauf sim ausgibt und
// mit simExit endet. Die Frage nach Verwaisten (zypper, pacman) beantwortet sie
// aus "candidates"; jeder andere Aufruf entfernt und steht danach in "removed".
func removalBox(t *testing.T, mgr, sim string, simExit int) *scriptBox {
	t.Helper()
	box := newScriptBox(t, "runuser")
	for _, tool := range []string{"sort", "tr"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("kein %s", tool)
		}
		if err := os.Symlink(real, box.path("bin/"+tool)); err != nil {
			t.Fatal(err)
		}
	}
	body, err := os.ReadFile("testdata/pkgremove/" + sim)
	if err != nil {
		t.Fatal(err)
	}
	box.write("sim", string(body), 0o644)
	manager := map[string]string{pkgApt: "apt-get", pkgDnf: "dnf", pkgYum: "yum", pkgZypper: "zypper",
		pkgPacman: "pacman", pkgApk: "apk"}[mgr]
	box.fake(manager, "case \" $* \" in *' packages --unneeded '*|*' -Qdtq '*) cat "+box.path("candidates")+"; exit 0 ;;\n"+
		"*' -s '*|*' --assumeno '*|*' --dry-run '*|*' --simulate '*|*' --print '*)\n"+
		"  echo \"$LC_ALL $*\" > "+box.path("probe")+"; cat "+box.path("sim")+"; exit "+strconv.Itoa(simExit)+" ;; esac\n"+
		"echo \"$*\" >> "+box.path("removed")+"\n")
	box.fake("dpkg", "")
	return box
}

type removalCase struct {
	name, mgr, sim string
	simExit        int
	packages       string
	pins           []domain.PackagePin
	// refused nennt, was die Ablehnung sagen muss; leer heißt: es wird entfernt.
	refused []string
	// blocked: Der Schutz lehnt ab (eigener Exit-Code), nicht der Probelauf
	// scheitert.
	blocked bool
	// candidates sind die Verwaisten, die zypper und pacman beim Aufräumen nennen.
	candidates string
}

func TestEntfernenPrueftWasMitWegfiele(t *testing.T) {
	const nothing = "Es wurde nichts entfernt."
	pin := func(name string) []domain.PackagePin { return []domain.PackagePin{{Name: name, NoRemove: true}} }
	cases := []removalCase{
		{name: "apt harmlos", mgr: pkgApt, sim: "apt-libpq.txt", packages: "libpq5"},
		{name: "apt nimmt ssh und sudo mit", blocked: true, mgr: pkgApt, sim: "apt-cascade-ssh.txt", packages: "libwrap0",
			refused: []string{nothing, "openssh-server sudo"}},
		{name: "apt nimmt Angepinntes mit", blocked: true, mgr: pkgApt, sim: "apt-libpq.txt", packages: "libpq5",
			pins: pin("PostgreSQL-client*"), refused: []string{nothing, "gesichert sind: postgresql-client-19"}},
		{name: "apt Hold schützt nicht vor dem Entfernen", mgr: pkgApt, sim: "apt-libpq.txt", packages: "libpq5",
			pins: []domain.PackagePin{{Name: "postgresql-19", Hold: true}}},
		{name: "apt purge und fremde Architektur", blocked: true, mgr: pkgApt, sim: "apt-purge-arch.txt", packages: "libfoo",
			refused: []string{"gesichert sind: linux-image-6.12.0-9-amd64"}},
		{name: "apt Probelauf scheitert", mgr: pkgApt, sim: "apt-unmet.txt", simExit: 100, packages: "libssl3t64",
			refused: []string{nothing, "Exit-Code 100", "unmet dependencies"}},
		{name: "apt lehnt selbst ab", blocked: true, mgr: pkgApt, sim: "apt-refused.txt", simExit: 100, packages: "libpam-modules",
			refused: []string{nothing, "lehnt das Entfernen selbst ab"}},
		{name: "apt 3 lehnt selbst ab", blocked: true, mgr: pkgApt, sim: "apt-refused-solver3.txt", simExit: 100, packages: "libpam-modules",
			refused: []string{nothing, "lehnt das Entfernen selbst ab"}},
		{name: "apt Auswahl fehlt im Probelauf", mgr: pkgApt, sim: "apt-libpq.txt", packages: "libpq5 htop",
			refused: []string{nothing, "nennt htop nicht"}},

		{name: "dnf4 harmlos mit umbrochenem Namen", mgr: pkgDnf, sim: "dnf4-harmless.txt", simExit: 1, packages: "nginx"},
		{name: "dnf4 umbrochener Name ist angepinnt", blocked: true, mgr: pkgDnf, sim: "dnf4-harmless.txt", simExit: 1, packages: "nginx",
			pins: pin("nginx-mod-*"), refused: []string{"nginx-mod-http-image-filter-with-a-rather-long-package-name"}},
		{name: "dnf4 abhängige Pakete", blocked: true, mgr: pkgDnf, sim: "dnf4-cascade-ssh.txt", simExit: 1, packages: "openssl-libs",
			refused: []string{nothing, "openssh-server sudo"}},
		{name: "dnf4 eigene Sperre", blocked: true, mgr: pkgDnf, sim: "dnf4-protected.txt", simExit: 1, packages: "openssl-libs",
			refused: []string{nothing, "schützt selbst", "protected packages: sudo"}},
		{name: "dnf4 übersetzte Ausgabe", mgr: pkgDnf, sim: "dnf4-german.txt", simExit: 1, packages: "openssl-libs",
			refused: []string{nothing, "nicht lesbar"}},
		{name: "dnf4 abgebrochen", mgr: pkgDnf, sim: "dnf4-harmless.txt", simExit: 137, packages: "nginx",
			refused: []string{nothing, "Exit-Code 137"}},
		{name: "dnf5 harmlos", mgr: pkgDnf, sim: "dnf5-harmless.txt", simExit: 1, packages: "nginx"},
		{name: "dnf5 nimmt den Kernel mit", blocked: true, mgr: pkgDnf, sim: "dnf5-cascade-kernel.txt", simExit: 1,
			packages: "linux-firmware", refused: []string{nothing, "gesichert sind: kernel-core"}},
		{name: "dnf5 lehnt selbst ab", blocked: true, mgr: pkgDnf, sim: "dnf5-refused.txt", simExit: 1,
			packages: "openssl-libs", refused: []string{nothing, "lehnt das Entfernen selbst ab", "package sudo-"}},
		{name: "dnf5 löst nicht auf", mgr: pkgDnf, sim: "dnf5-unresolved.txt", simExit: 1, packages: "nginx",
			refused: []string{nothing, "nicht lesbar"}},
		{name: "yum", blocked: true, mgr: pkgYum, sim: "yum-cascade.txt", simExit: 1, packages: "openssl-libs",
			refused: []string{nothing, "openssh-server"}},

		{name: "zypper harmlos, Muster sind keine Pakete", mgr: pkgZypper, sim: "zypper-harmless.xml", packages: "nginx"},
		{name: "zypper mit Hinweis-Exitcode", mgr: pkgZypper, sim: "zypper-harmless.xml", simExit: 106, packages: "nginx"},
		{name: "zypper abhängige Pakete", blocked: true, mgr: pkgZypper, sim: "zypper-cascade-ssh.xml", packages: "libopenssl3",
			refused: []string{nothing, "openssh-server"}},
		{name: "zypper ohne Zusammenfassung", mgr: pkgZypper, sim: "zypper-nothing.xml", packages: "nginx",
			refused: []string{nothing, "nicht lesbar"}},
		{name: "zypper Probelauf scheitert", mgr: pkgZypper, sim: "zypper-harmless.xml", simExit: 4, packages: "nginx",
			refused: []string{nothing, "Exit-Code 4"}},

		{name: "apk harmlos", mgr: pkgApk, sim: "apk-curl.txt", packages: "curl"},
		{name: "apk behält Benötigtes", mgr: pkgApk, sim: "apk-kept.txt", packages: "zlib"},
		{name: "apk nimmt ssh mit", blocked: true, mgr: pkgApk, sim: "apk-cascade-ssh.txt", packages: "my-meta",
			refused: []string{nothing, "openssh-server openssh-server-common"}},
		{name: "apk Probelauf scheitert", mgr: pkgApk, sim: "apk-error.txt", simExit: 99, packages: "curl",
			refused: []string{nothing, "Exit-Code 99"}},
		{name: "apk Ausgabe ohne Abschluss", mgr: pkgApk, sim: "apk-error.txt", packages: "curl",
			refused: []string{nothing, "nicht lesbar"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			box := removalBox(t, tc.mgr, tc.sim, tc.simExit)
			script := pkgGuardedRemoveScript(tc.mgr, strings.Fields(tc.packages), tc.pins)
			code, out := box.run(script, "")
			assertRemoval(t, tc, box, code, out)
		})
	}
}

func assertRemoval(t *testing.T, tc removalCase, box *scriptBox, code int, out string) {
	t.Helper()
	removed := box.read("removed")
	if len(tc.refused) == 0 {
		if code != 0 || !strings.Contains(removed, tc.packages) {
			t.Errorf("sollte entfernen: exit %d, entfernt %q: %s", code, removed, out)
		}
		if probe := box.read("probe"); !strings.HasPrefix(probe, "C ") || !strings.Contains(probe, tc.packages) {
			t.Errorf("probelauf ohne LC_ALL=C oder pakete: %q", probe)
		}
		return
	}
	want := 1
	if tc.blocked {
		want = domain.ExitRemovalRefused
	}
	if code != want || removed != "" {
		t.Errorf("sollte ablehnen: exit %d (erwartet %d), entfernt %q: %s", code, want, removed, out)
	}
	for _, want := range tc.refused {
		if !strings.Contains(out, want) {
			t.Errorf("%q fehlt: %s", want, out)
		}
	}
}

// pacman -R ohne Kaskaden-Optionen entfernt nur die genannten Pakete und bricht
// ab, wenn sie noch gebraucht werden: Dort gibt es nichts zu prüfen.
func TestEntfernenBeiPacmanNurDieGenannten(t *testing.T) {
	got := pkgGuardedRemoveScript(pkgPacman, []string{"htop"}, nil)
	if got != "pacman -R --noconfirm htop" {
		t.Errorf("pacman: %q", got)
	}
}

// Der Probelauf braucht im eingeschränkten Modus nichts über die Whitelist hinaus.
func TestEntfernenProbelaufStehtAufDerWhitelist(t *testing.T) {
	for _, mgr := range []string{pkgApt, pkgDnf, pkgYum, pkgZypper, pkgApk} {
		probe, ok := removalProbeFor(mgr)
		if !ok {
			t.Fatalf("%s ohne Probelauf", mgr)
		}
		requireWhitelisted(t, probe)
	}
	for _, mgr := range []string{pkgApt, pkgDnf, pkgYum, pkgZypper, pkgPacman} {
		probe, ok := autoremoveProbeFor(mgr)
		if !ok {
			t.Fatalf("%s ohne Probelauf beim Aufräumen", mgr)
		}
		requireWhitelisted(t, probe)
	}
}

func requireWhitelisted(t *testing.T, probe removalProbe) {
	t.Helper()
	binary, _, _ := strings.Cut(probe.command, " ")
	if !slices.ContainsFunc(allowedSudoBinaries, func(b sudoBinary) bool { return b.name == binary }) {
		t.Errorf("%s steht nicht auf der Whitelist", binary)
	}
}

// Die Liste für das Skript trifft dieselben Namen wie isProtectedPackage.
func TestSchutzlisteAlsMuster(t *testing.T) {
	patterns := protectedPackagePatterns()
	if !slices.Equal(patterns, protectedPackagePatterns()) {
		t.Error("reihenfolge wechselt - Vorschau und Lauf zeigten Verschiedenes")
	}
	for _, p := range patterns {
		if !isProtectedPackage(strings.TrimSuffix(p, "*")) {
			t.Errorf("%q ist nicht geschützt", p)
		}
	}
	if want := len(protectedPackageExact) + len(protectedPackagePrefixes); len(patterns) != want {
		t.Errorf("%d Muster, erwartet %d", len(patterns), want)
	}
}

// writeCandidates legt die Antwort auf die Frage nach Verwaisten ab.
func writeCandidates(t *testing.T, box *scriptBox, fixture string) {
	t.Helper()
	body, err := os.ReadFile("testdata/pkgremove/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	box.write("candidates", string(body), 0o644)
}

// Aufräumen darf keine geschützten Pakete mitnehmen. Alte Kernel soll es
// weiter entfernen, und nichts zu tun ist ein Erfolg. Eine Ablehnung endet hier
// als gewöhnlicher Fehler: Der Admin muss handeln.
func TestAufraeumenPrueftWasWegfiele(t *testing.T) {
	const nothing = "Es wurde nichts entfernt."
	cases := []removalCase{
		{name: "apt räumt alte Kernel weg", mgr: pkgApt, sim: "apt-autoremove-kernel.txt", packages: "autoremove"},
		{name: "apt nichts zu tun", mgr: pkgApt, sim: "apt-autoremove-nothing.txt", packages: "autoremove"},
		{name: "apt nähme ssh mit", mgr: pkgApt, sim: "apt-autoremove-ssh.txt", packages: "autoremove",
			refused: []string{nothing, "geschützte Pakete: openssh-server", "apt-mark manual openssh-server"}},
		// busybox ist wegen Alpine geschützt, und dort gibt es kein Aufräumen.
		{name: "apt räumt busybox weg", mgr: pkgApt, sim: "apt-autoremove-busybox.txt", packages: "autoremove"},
		{name: "apt Probelauf scheitert", mgr: pkgApt, sim: "apt-unmet.txt", simExit: 100, packages: "autoremove",
			refused: []string{nothing, "Exit-Code 100"}},

		{name: "dnf4 räumt alte Kernel weg", mgr: pkgDnf, sim: "dnf4-autoremove.txt", simExit: 1, packages: "autoremove"},
		{name: "dnf4 nichts zu tun", mgr: pkgDnf, sim: "dnf4-nothing.txt", packages: "autoremove"},
		{name: "dnf5 nichts zu tun", mgr: pkgDnf, sim: "dnf5-nothing.txt", packages: "autoremove"},
		{name: "dnf4 nähme sudo mit", mgr: pkgDnf, sim: "dnf4-autoremove-sudo.txt", simExit: 1,
			packages: "autoremove", refused: []string{nothing, "dnf mark user sudo", "dnf mark install sudo"}},
		{name: "dnf4 eigene Sperre", mgr: pkgDnf, sim: "dnf4-protected.txt", simExit: 1,
			packages: "autoremove", refused: []string{nothing, "schützt selbst"}},
		{name: "dnf5 lehnt selbst ab", mgr: pkgDnf, sim: "dnf5-refused.txt", simExit: 1,
			packages: "autoremove", refused: []string{nothing, "lehnt das Entfernen selbst ab"}},
		{name: "dnf4 übersetzte Ausgabe", mgr: pkgDnf, sim: "dnf4-german.txt", simExit: 1, packages: "autoremove",
			refused: []string{nothing, "nicht lesbar"}},
		{name: "yum nichts zu tun", mgr: pkgYum, sim: "yum-nothing.txt", packages: "autoremove"},
		{name: "yum nähme ssh mit", mgr: pkgYum, sim: "yum-cascade.txt", simExit: 1, packages: "autoremove",
			refused: []string{nothing, "yumdb set reason user openssh-server"}},

		{name: "zypper harmlos", mgr: pkgZypper, sim: "zypper-harmless.xml", candidates: "zypper-unneeded.txt",
			packages: "nginx vim-plugin-nginx"},
		{name: "zypper nähme über die Kette ssh mit", mgr: pkgZypper, sim: "zypper-cascade-ssh.xml",
			candidates: "zypper-unneeded-ssl.txt", packages: "libopenssl3",
			refused: []string{nothing, "geschützte Pakete: openssh-server", "zypper install --force openssh-server"}},
		{name: "zypper Verwaister fehlt im Probelauf", mgr: pkgZypper, sim: "zypper-harmless.xml",
			candidates: "zypper-unneeded-ssl.txt", packages: "libopenssl3",
			refused: []string{nothing, "nennt libopenssl3 nicht"}},
		{name: "zypper Probelauf scheitert", mgr: pkgZypper, sim: "zypper-harmless.xml", simExit: 4,
			candidates: "zypper-unneeded.txt", packages: "nginx", refused: []string{nothing, "Exit-Code 4"}},

		{name: "pacman harmlos", mgr: pkgPacman, sim: "pacman-autoremove.txt", candidates: "pacman-orphans.txt",
			packages: "libfoo"},
		{name: "pacman nähme über die Kette sudo mit", mgr: pkgPacman,
			sim: "pacman-autoremove-sudo.txt", candidates: "pacman-orphans.txt", packages: "libfoo",
			refused: []string{nothing, "pacman -D --asexplicit sudo"}},
		{name: "pacman Probelauf scheitert", mgr: pkgPacman, sim: "pacman-autoremove.txt", simExit: 1,
			candidates: "pacman-orphans.txt", packages: "libfoo", refused: []string{nothing, "Exit-Code 1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			box := removalBox(t, tc.mgr, tc.sim, tc.simExit)
			if tc.candidates != "" {
				writeCandidates(t, box, tc.candidates)
			}
			code, out := box.run(pkgAutoremoveScript(tc.mgr), "")
			assertRemoval(t, tc, box, code, out)
		})
	}
}

func TestAufraeumenOhneVerwaiste(t *testing.T) {
	for mgr, none := range map[string]string{pkgZypper: "zypper-unneeded-none.txt", pkgPacman: "pacman-orphans-none.txt"} {
		t.Run(mgr, func(t *testing.T) {
			box := removalBox(t, mgr, "apt-libpq.txt", 0)
			writeCandidates(t, box, none)
			code, out := box.run(pkgAutoremoveScript(mgr), "")
			if code != 0 || box.read("removed") != "" || box.read("probe") != "" {
				t.Errorf("exit %d, entfernt %q, probelauf %q: %s", code, box.read("removed"), box.read("probe"), out)
			}
		})
	}
}

// Angepinnte Verwaiste spart zypper vorher aus: Geprüft wird, was danach noch
// entfernt würde.
func TestAufraeumenPrueftNurUngepinnteVerwaiste(t *testing.T) {
	box := removalBox(t, pkgZypper, "zypper-only-nginx.xml", 0)
	writeCandidates(t, box, "zypper-unneeded.txt")
	pins := []domain.PackagePin{{Name: "vim-plugin-nginx", NoRemove: true}}

	code, out := box.run(pkgAutoremoveScriptWithPins(pkgZypper, pins), "")

	probe, removed := box.read("probe"), box.read("removed")
	if code != 0 || !strings.Contains(removed, "remove --clean-deps nginx") || strings.Contains(probe+removed, "vim-plugin") {
		t.Errorf("exit %d, probelauf %q, entfernt %q: %s", code, probe, removed, out)
	}
}

// apt liest die Schutzliste der Pins beim Probelauf - sie muss vorher stehen.
func TestAufraeumenProbelaufNachDenPins(t *testing.T) {
	pins := []domain.PackagePin{{Name: "nginx", NoRemove: true}}
	for restricted, pinStep := range map[bool]string{false: aptPinFile, true: "package-pins"} {
		script := autoremoveScript(restricted, pkgApt, pins)
		written, probed := strings.Index(script, pinStep), strings.Index(script, "apt-get -s autoremove")
		if written < 0 || probed < written {
			t.Errorf("eingeschränkt=%v: Pins bei %d, Probelauf bei %d", restricted, written, probed)
		}
	}
}

// „Nicht entfernen" hält auch, wenn erst die Kette von --clean-deps oder -s das
// angepinnte Paket mitnähme.
func TestAufraeumenPinHaeltAuchInDerKette(t *testing.T) {
	cases := []removalCase{
		{name: "zypper", mgr: pkgZypper, sim: "zypper-harmless.xml", candidates: "zypper-unneeded-nginx.txt",
			packages: "nginx", pins: []domain.PackagePin{{Name: "vim-plugin-*", NoRemove: true}},
			refused: []string{"geschützte Pakete: vim-plugin-nginx"}},
		{name: "pacman", mgr: pkgPacman, sim: "pacman-autoremove.txt", candidates: "pacman-orphans.txt",
			packages: "libfoo", pins: []domain.PackagePin{{Name: "libbar", NoRemove: true}},
			refused: []string{"geschützte Pakete: libbar", "pacman -D --asexplicit libbar"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			box := removalBox(t, tc.mgr, tc.sim, tc.simExit)
			writeCandidates(t, box, tc.candidates)
			code, out := box.run(pkgAutoremoveScriptWithPins(tc.mgr, tc.pins), "")
			assertRemoval(t, tc, box, code, out)
		})
	}
}

// TestEntfernenEingefrorener: Einfrieren hält die Version, es verbietet nicht
// das Entfernen. apt braucht dafür eine Freigabe, zypper muss die Sperre lösen -
// und setzt sie wieder, wenn das Entfernen scheitert.
func TestEntfernenEingefrorener(t *testing.T) {
	hold := []domain.PackagePin{{Name: "nginx", Hold: true}}
	const flag = "--allow-change-held-packages"
	if s := pkgGuardedRemoveScript(pkgApt, []string{"nginx"}, hold); !strings.Contains(s, flag+" -y remove nginx") {
		t.Errorf("apt ohne freigabe:\n%s", s)
	}
	if s := pkgGuardedRemoveScript(pkgApt, []string{"curl"}, hold); strings.Contains(s, flag) {
		t.Errorf("freigabe ohne eingefrorenes paket:\n%s", s)
	}
	sim, err := filepath.Abs("testdata/pkgremove/zypper-only-nginx.xml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, fail string
		pins       []domain.PackagePin
		exit       int
		locks      string
	}{
		{"eingefroren", "0", hold, 0, ""},
		{"entfernen scheitert", "1", hold, 1, "solvable_name: nginx\n"},
		{"sperre des admins", "0", nil, 1, "solvable_name: nginx\n"},
	} {
		t.Run("zypper "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			locks := filepath.Join(dir, "etc/zypp/locks")
			if err := os.MkdirAll(filepath.Dir(locks), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(locks, []byte("solvable_name: nginx\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("LOCKS", locks)
			script := pkgGuardedRemoveScript(pkgZypper, []string{"nginx"}, tc.pins)
			code := exitCodeWithStubs(t, dir, script, map[string]string{"zypper": `case "$*" in
  *removelock*) : >"$LOCKS" ;;
  *addlock*) echo 'solvable_name: nginx' >>"$LOCKS" ;;
  *) ! grep -q nginx "$LOCKS" || exit 4
     case "$*" in *--xmlout*) cat ` + sim + ` ;; *) exit ` + tc.fail + ` ;; esac ;;
esac`})
			if code != 0 {
				code = 1
			}
			if got := readFile(t, locks); code != tc.exit || got != tc.locks {
				t.Errorf("exit %d, sperren %q", code, got)
			}
		})
	}
}

// Auch das Aufräumen mit zypper lässt Eingefrorene aus - sonst verwirft zypper
// den ganzen Lauf.
func TestAufraeumenSpartEingefroreneAus(t *testing.T) {
	box := removalBox(t, pkgZypper, "zypper-only-nginx.xml", 0)
	writeCandidates(t, box, "zypper-unneeded.txt")

	code, out := box.run(pkgAutoremoveScriptWithPins(pkgZypper, []domain.PackagePin{{Name: "vim-plugin-nginx", Hold: true}}), "")

	if removed := box.read("removed"); code != 0 || !strings.Contains(removed, "remove --clean-deps nginx") || strings.Contains(removed, "vim-plugin") {
		t.Errorf("exit %d, entfernt %q: %s", code, removed, out)
	}
}

func TestKernelAufraeumenTrotzHold(t *testing.T) {
	for _, tc := range []struct {
		frozen []string
		want   bool
	}{{[]string{"Linux-Image-*"}, true}, {[]string{"nginx"}, false}, {nil, false}} {
		script := removeKernelsScript([]string{"6.8.0-40-generic"}, nil, tc.frozen)
		_, out := runKernelScript(t, script, "6.8.0-41-generic", ubuntuKernels)
		if strings.Contains(out, "--allow-change-held-packages") != tc.want {
			t.Errorf("hold %v:\n%s", tc.frozen, out)
		}
	}
}
