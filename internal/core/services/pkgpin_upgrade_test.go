package services

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"LCM/internal/core/domain"
)

func holdNginx() []domain.PackagePin {
	return []domain.PackagePin{{Name: "nginx", Hold: true}}
}

// runWithStubs führt script mit nachgestellten Werkzeugen aus. Jeder Aufruf
// eines Stubs landet in der zurückgegebenen Liste.
func runWithStubs(t *testing.T, script string, stubs map[string]string) (calls string, ok bool) {
	t.Helper()
	root := t.TempDir()
	ok = exitCodeWithStubs(t, root, script, stubs) == 0
	data, _ := os.ReadFile(filepath.Join(root, "calls"))
	return string(data), ok
}

// exitCodeWithStubs ist runWithStubs im Verzeichnis root, mit dem Exit-Code.
func exitCodeWithStubs(t *testing.T, root, script string, stubs map[string]string) int {
	t.Helper()
	log := filepath.Join(root, "calls")
	for name, body := range stubs {
		stub := "#!/bin/sh\necho \"" + name + " $*\" >>" + log + "\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(root, name), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script = strings.NewReplacer("/etc/", root+"/etc/", "/var/lib/", root+"/var/lib/").Replace(script)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+root+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	t.Logf("ausgabe:\n%s", out)
	if werr := os.WriteFile(filepath.Join(root, "output"), out, 0o600); werr != nil {
		t.Fatal(werr)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode()
}

// TestUpgradeWaitsForHoldPins: Erst der Hold, dann das Update - und ohne Hold
// kein Update.
func TestUpgradeWaitsForHoldPins(t *testing.T) {
	cases := []struct {
		name, mgr, hold string
		stubs           map[string]string
	}{
		{"apt", pkgApt, "apt-mark hold nginx", map[string]string{
			"apt-mark":   `[ "$1" = hold ] && exit $HOLDRC; exit 0`,
			"dpkg-query": "echo installed nginx",
		}},
		{"dnf", pkgDnf, "dnf versionlock add nginx", map[string]string{
			"dnf": `[ "$2" = add ] && exit $HOLDRC; exit 0`,
			"rpm": "echo nginx",
		}},
		{"zypper", pkgZypper, "zypper --non-interactive addlock nginx", map[string]string{
			"zypper": `[ "$2" = addlock ] && exit $HOLDRC; exit 0`,
			"rpm":    "echo nginx",
		}},
	}
	for _, tc := range cases {
		for _, holdRC := range []string{"0", "1"} {
			t.Run(tc.name+" exit "+holdRC, func(t *testing.T) {
				t.Setenv("HOLDRC", holdRC)
				stubs := map[string]string{"upgrade": ""}
				for name, body := range tc.stubs {
					stubs[name] = body
				}
				calls, ok := runWithStubs(t, upgradeWithPins(false, tc.mgr, holdNginx(), "upgrade"), stubs)
				hold, upgrade := strings.Index(calls, tc.hold), strings.Index(calls, "upgrade \n")
				if hold < 0 {
					t.Fatalf("hold fehlt:\n%s", calls)
				}
				if holdRC == "0" && (!ok || upgrade < hold) {
					t.Errorf("update sollte nach dem hold laufen (ok=%v):\n%s", ok, calls)
				}
				if holdRC == "1" && (ok || upgrade >= 0) {
					t.Errorf("ohne hold darf nicht aktualisiert werden (ok=%v):\n%s", ok, calls)
				}
			})
		}
	}
}

// TestUpgradeApkIgnoresHoldPins: apk kennt kein hold, der Lauf lässt das Paket aus.
func TestUpgradeApkIgnoresHoldPins(t *testing.T) {
	for _, infoRC := range []string{"0", "1"} {
		t.Run("apk info exit "+infoRC, func(t *testing.T) {
			t.Setenv("INFORC", infoRC)
			stubs := map[string]string{"apk": `[ "$1" != info ] && exit 0; printf 'busybox\nnginx\n'; exit $INFORC`}
			calls, ok := runWithStubs(t, upgradeWithPins(false, pkgApk, holdNginx(), pkgUpgradeAllScript(pkgApk)), stubs)
			upgraded := strings.Contains(calls, "apk upgrade")
			if infoRC == "0" && (!ok || !strings.Contains(calls, "apk upgrade --ignore nginx\n")) {
				t.Errorf("nginx sollte ausgelassen werden (ok=%v):\n%s", ok, calls)
			}
			if infoRC == "1" && (ok || upgraded) {
				t.Errorf("ohne bestand darf nicht aktualisiert werden (ok=%v):\n%s", ok, calls)
			}
		})
	}
}

func TestUpgradeWithoutHoldPinsIsUnchanged(t *testing.T) {
	for _, mgr := range []string{pkgApt, pkgDnf, pkgZypper, pkgPacman, pkgApk} {
		for _, pins := range [][]domain.PackagePin{nil, kernelPins()} {
			if got := upgradeWithPins(false, mgr, pins, pkgUpgradeAllScript(mgr)); got != pkgUpgradeAllScript(mgr) {
				t.Errorf("%s: skript ohne versions-pin verändert:\n%s", mgr, got)
			}
		}
	}
}

// TestAptUpgradesSkipHeldPackages: Ein ausdrücklich genanntes Paket, das an
// einem Hold scheitert, bricht apt ab - und mit ihm alle anderen Updates des
// Laufs. Nur das fällt weg; was apt aus anderem Grund zurückhält, bleibt dabei.
func TestAptUpgradesSkipHeldPackages(t *testing.T) {
	// nginx ist gehalten, nginx-meta hängt daran, curl ginge nur durch Entfernen
	// eines anderen Pakets, broken geht auch ohne Holds nicht.
	stubs := map[string]string{
		"apt-mark": `printf '%s' "$HELD"`,
		"apt":      `printf '%s/x-security 2 all [upgradable from: 1]\n' nginx nginx-meta curl broken`,
		"apt-get": `for p; do :; done
case " $* " in
  *" -s "*" upgrade ") printf 'The following packages have been kept back:\n  nginx nginx-meta curl broken\n' ;;
  *" -s "*) case "$p" in
      broken) exit 100 ;;
      nginx*) case "$HELD $*" in *Dir::State::status=*) ;; nginx*) exit 100 ;; esac ;;
    esac ;;
esac`,
		"dpkg": "",
	}
	targeted := aptUpgradeChosenScript([]string{"nginx-meta", "curl"})
	cases := []struct{ name, held, script, want string }{
		{"security ohne hold", "", aptSecurityUpgradeScript(), "install --only-upgrade -y nginx nginx-meta curl broken\n"},
		{"security mit hold", "nginx\n", aptSecurityUpgradeScript(), "install --only-upgrade -y curl broken\n"},
		{"unbeteiligter hold", "other\n", aptSecurityUpgradeScript(), "install --only-upgrade -y nginx"},
		{"vorgezogene updates", "nginx\n", "LCM_APT_FORCE='nginx-meta curl'\n" + aptUpgradeAllScript(), "install --only-upgrade -y curl\n"},
		{"gezielte updates", "nginx\n", targeted, "install --only-upgrade -y curl\n"},
		{"nur blockierte gewählt", "nginx\n", aptUpgradeChosenScript([]string{"nginx-meta"}), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HELD", tc.held)
			calls, ok := runWithStubs(t, tc.script, stubs)
			// Die Probeläufe zählen nicht, nur was wirklich installiert.
			var installs strings.Builder
			for _, line := range strings.SplitAfter(calls, "\n") {
				if strings.Contains(line, "--force-confold") {
					installs.WriteString(line)
				}
			}
			got := installs.String()
			if !ok || !strings.Contains(got, tc.want) || (tc.want == "" && strings.Contains(got, "--only-upgrade")) {
				t.Errorf("erwartet %q (ok=%v):\n%s", tc.want, ok, calls)
			}
		})
	}
}

// TestAptReportNamesHoldAsReason: Was an einem Hold hängt, nennt das Protokoll
// auch so - nicht als „nur durch Entfernen anderer Pakete".
func TestAptReportNamesHoldAsReason(t *testing.T) {
	dir := t.TempDir()
	exitCodeWithStubs(t, dir, aptUpgradeAllScript()+"\n", map[string]string{
		"apt-mark": `echo nginx`,
		"apt-get": `case " $* " in
  *" -s "*" upgrade ") printf 'The following packages have been kept back:\n  nginx-meta curl\n' ;;
  *" -s "*nginx-meta*) case "$*" in *Dir::State::status=*) ;; *) exit 100 ;; esac ;;
esac`,
		"dpkg": "",
	})
	out := readFile(t, filepath.Join(dir, "output"))
	if !strings.Contains(out, "nginx-meta - braucht ein Paket") || !strings.Contains(out, "curl - liesse sich nur durch Entfernen") {
		t.Errorf("gründe im protokoll:\n%s", out)
	}
}

// TestHoldWaitsForAptLock: Hält gerade ein anderer Lauf apt, wartet auch das
// Festhalten - und gibt nach der Frist den Exit-Code für „apt ist belegt".
func TestHoldWaitsForAptLock(t *testing.T) {
	flock, err := exec.LookPath("flock")
	if err != nil {
		t.Skip("kein flock")
	}
	patient := upgradeWithPins(false, pkgApt, holdNginx(), "true")
	impatient := strings.ReplaceAll(patient, "-ge "+strconv.Itoa(aptLockWaitSeconds), "-ge 0")
	cases := []struct {
		name, script, held string
		want               int
	}{
		{"wird frei", patient, "1", 0},
		{"bleibt belegt", impatient, "30", aptLockBusyExit},
		{"anwenden und aufräumen", pkgPinScript(false, pkgApt, holdNginx()), "1", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			lock := filepath.Join(dir, "var/lib/dpkg/lock-frontend")
			if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
				t.Fatal(err)
			}
			holder := exec.Command(flock, lock, "sleep", tc.held)
			if err := holder.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
			time.Sleep(200 * time.Millisecond)

			// apt-mark scheitert wie dpkg, solange die Sperre gehalten wird.
			stubs := map[string]string{
				"apt-mark":   `[ "$1" != hold ] || ` + flock + ` -n ` + lock + ` true`,
				"dpkg-query": "echo installed nginx",
				"apt-get":    "",
				"dpkg":       "",
			}
			if code := exitCodeWithStubs(t, dir, tc.script, stubs); code != tc.want {
				t.Errorf("exit %d, erwartet %d", code, tc.want)
			}
		})
	}
}

// TestZypperSkipsWhatLocksBlock: zypper bricht ab, sobald ein genanntes Paket
// oder ein Patch an einer Sperre scheitert. Dann fällt nur das weg.
func TestZypperSkipsWhatLocksBlock(t *testing.T) {
	stubs := map[string]string{"zypper": `case "$*" in
  *"help patch"*) echo '  --skip-not-applicable-patches' ;;
  *--dry-run*) case "$*" in *lcmsrv*) [ ! -s "$LOCKS" ] || { echo 'remove lock to allow'; exit 4; } ;; esac ;;
esac`}
	named := pkgUpgradePackagesScript(pkgZypper, []string{"lcmsrv", "lcmother"})
	security := pkgSecurityUpgradeScript(pkgZypper)
	cases := []struct{ name, locks, script, want string }{
		{"security mit sperre", "solvable_name: lcmlib\n", security, "patch --category security --skip-not-applicable-patches\n"},
		{"security ohne sperre", "", security, "patch --category security\n"},
		{"gezielt mit sperre", "solvable_name: lcmlib\n", named, "--non-interactive update lcmother\n"},
		{"gezielt ohne sperre", "", named, "--non-interactive update lcmsrv lcmother\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			locks := filepath.Join(dir, "etc/zypp/locks")
			if err := os.MkdirAll(filepath.Dir(locks), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(locks, []byte(tc.locks), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("LOCKS", locks)
			code := exitCodeWithStubs(t, dir, tc.script, stubs)
			if calls := readFile(t, filepath.Join(dir, "calls")); code != 0 || !strings.Contains(calls, tc.want) {
				t.Errorf("erwartet %q (exit %d):\n%s", tc.want, code, calls)
			}
		})
	}
}

// TestDnfUpgradesAroundHolds: Mit Hold darf dnf (dnf4: best=True) nicht den
// ganzen Lauf verwerfen, nur weil ein Update am gesperrten Paket hängt.
func TestDnfUpgradesAroundHolds(t *testing.T) {
	for name, script := range map[string]string{
		"alle":     pkgUpgradeAllScript(pkgDnf),
		"security": pkgSecurityUpgradeScript(pkgDnf),
		"gezielt":  pkgUpgradePackagesScript(pkgDnf, []string{"openssl"}),
	} {
		if got := upgradeWithPins(false, pkgDnf, holdNginx(), script); !strings.Contains(got, "upgrade --setopt=best=False") {
			t.Errorf("%s ohne best=False:\n%s", name, got)
		}
		if got := upgradeWithPins(false, pkgDnf, nil, script); strings.Contains(got, "best=False") {
			t.Errorf("%s ohne hold verändert:\n%s", name, got)
		}
	}
}

// TestPacmanNamesHoldAsCause: Arch kennt keine Teil-Updates. Scheitert der Lauf
// an den eingefrorenen Paketen, sagt das Protokoll es - sonst nicht.
func TestPacmanNamesHoldAsCause(t *testing.T) {
	script := upgradeWithPins(false, pkgPacman, holdNginx(), pkgUpgradeAllScript(pkgPacman))
	for _, tc := range []struct {
		name, withoutPins string
		want              bool
	}{{"an den pins", "exit 0", true}, {"andere ursache", "exit 1", false}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "etc/pacman.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			code := exitCodeWithStubs(t, dir, script, map[string]string{"pacman": `case "$*" in
  -Qq) echo nginx ;;
  --config*) ` + tc.withoutPins + ` ;;
  *--print*) echo 'error: failed to prepare transaction (could not satisfy dependencies)'; exit 1 ;;
  -Syu*) exit 1 ;;
esac`})
			out := readFile(t, filepath.Join(dir, "output"))
			if code != 1 || strings.Contains(out, "keine Teil-Updates") != tc.want {
				t.Errorf("exit %d, ausgabe:\n%s", code, out)
			}
		})
	}
}
