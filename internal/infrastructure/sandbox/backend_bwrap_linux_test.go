//go:build linux

package sandbox

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// argsAsString macht die Aufrufzeile für Prüfungen greifbar.
func argsAsString(spec Spec, name string, args []string) string {
	return strings.Join(bwrapArgs(spec, name, args), " ")
}

// TestBwrapTrenntNetzNurWennErlaubt: der SBOM-Scan läuft ohne Netz, der
// Datenbank-Download mit. Das ist der Unterschied zwischen „kann nichts
// abfließen lassen" und „kann es doch".
func TestBwrapTrenntNetzNurWennErlaubt(t *testing.T) {
	ohne := argsAsString(BaseSystemSpec().WithNet(false), "/usr/bin/trivy", nil)
	if !strings.Contains(ohne, "--unshare-all") {
		t.Error("ohne Netzfreigabe fehlt --unshare-all - der Prozess käme ins Netz")
	}
	mit := argsAsString(BaseSystemSpec().WithNet(true), "/usr/bin/trivy", nil)
	if strings.Contains(mit, "--unshare-all") {
		t.Error("mit Netzfreigabe darf --unshare-all nicht gesetzt sein (der Download bräuchte das Netz)")
	}
	for _, want := range []string{"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts"} {
		if !strings.Contains(mit, want) {
			t.Errorf("auch mit Netz muss %s getrennt bleiben", want)
		}
	}
}

// TestBwrapHaengtKeinProcEin: Unter lcm.service (ProtectKernelTunables) lehnt
// der Kernel ein neues /proc ab, die ganze Sandbox startete dann nicht und LCM
// fiel still auf Landlock zurück.
func TestBwrapHaengtKeinProcEin(t *testing.T) {
	if line := argsAsString(BaseSystemSpec(), "/usr/bin/trivy", nil); strings.Contains(line, "/proc") {
		t.Errorf("die Aufrufzeile hängt /proc ein: %s", line)
	}
}

// TestBwrapBindetNurDasErlaubte: das LCM-Datenverzeichnis darf in der
// Aufrufzeile nicht auftauchen - weder lesend noch schreibend.
func TestBwrapBindetNurDasErlaubte(t *testing.T) {
	spec := BaseSystemSpec().WithPaths(nil, []string{"/tmp/lcm-sbom-42.json"}, []string{"/var/lib/lcm/trivy"})
	spec.ScratchTmp = true
	line := argsAsString(spec, "/usr/bin/trivy", []string{"sbom", "/tmp/lcm-sbom-42.json"})

	if !strings.Contains(line, "--bind-try /var/lib/lcm/trivy /var/lib/lcm/trivy") {
		t.Error("der Trivy-Cache muss beschreibbar hineingereicht werden")
	}
	if !strings.Contains(line, "--ro-bind-try /tmp/lcm-sbom-42.json /tmp/lcm-sbom-42.json") {
		t.Error("die SBOM-Datei muss lesbar hineingereicht werden")
	}
	// Der Cache liegt INNERHALB des Datenverzeichnisses - das ist erlaubt und
	// unschädlich (es entsteht nur ein leeres Gerüst). Verboten ist, das
	// Verzeichnis SELBST einzubinden: dann lägen lcm.key und app.db offen.
	for _, verboten := range []string{
		"--ro-bind-try /var/lib/lcm /var/lib/lcm",
		"--bind-try /var/lib/lcm /var/lib/lcm",
		"/var/lib/lcm/lcm.key", "/var/lib/lcm/app.db",
	} {
		if strings.Contains(line, verboten) {
			t.Errorf("die Aufrufzeile reicht %q hinein - Master-Key bzw. Datenbank wären lesbar", verboten)
		}
	}
}

// TestBwrapEigenesTmpZuerst: Reihenfolge ist bedeutsam. Bubblewrap arbeitet
// die Optionen der Reihe nach ab - steht das --tmpfs NACH einem eingehängten
// Pfad unterhalb von /tmp, verdeckt es diesen wieder.
//
// Genau daran scheiterte der erste echte Scan: die SBOM-Datei liegt in /tmp,
// wurde eingehängt und vom nachfolgenden tmpfs unsichtbar gemacht. Der
// ursprüngliche Test prüfte nur die SCHREIBpfade und ging deshalb durch -
// deshalb deckt er jetzt lesende wie schreibende Pfade ab.
func TestBwrapEigenesTmpZuerst(t *testing.T) {
	spec := BaseSystemSpec().WithPaths(nil,
		[]string{"/tmp/lcm-sbom-1.json"}, // lesend (die SBOM-Datei)
		[]string{"/tmp/cache"})           // schreibend
	spec.ScratchTmp = true
	line := argsAsString(spec, "/bin/true", nil)

	tmpfs := strings.Index(line, "--tmpfs /tmp")
	if tmpfs < 0 {
		t.Fatalf("--tmpfs /tmp fehlt: %s", line)
	}
	for _, nach := range []string{
		"--ro-bind-try /tmp/lcm-sbom-1.json",
		"--bind-try /tmp/cache",
	} {
		pos := strings.Index(line, nach)
		if pos < 0 {
			t.Fatalf("erwartete Option %q fehlt: %s", nach, line)
		}
		if tmpfs > pos {
			t.Errorf("--tmpfs /tmp steht nach %q und verdeckt den Pfad damit", nach)
		}
	}
}

// TestBwrapProgrammStehtAmEnde: nach „--" folgt das Programm mit seinen
// Argumenten - sonst deutete Bubblewrap sie als eigene Optionen.
func TestBwrapProgrammStehtAmEnde(t *testing.T) {
	args := bwrapArgs(BaseSystemSpec(), "/usr/bin/trivy", []string{"sbom", "--quiet"})
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		t.Fatal("der Trenner -- fehlt")
	}
	got := strings.Join(args[sep+1:], " ")
	if got != "/usr/bin/trivy sbom --quiet" {
		t.Errorf("nach dem Trenner steht %q", got)
	}
}

// TestBwrapUmgebungNurUeberEnv: Der Kindprozess bekommt die knappe Umgebung
// aus childEnv, nie die von LCM (dort kann LCM_ENCRYPTION_KEY stehen). Und
// nichts davon steht in der Aufrufzeile: Die liest jedes Konto des Hosts, die
// Proxy-Angabe kann Zugangsdaten tragen.
func TestBwrapUmgebungNurUeberEnv(t *testing.T) {
	t.Setenv("LCM_ENCRYPTION_KEY", "master-key-geheim")
	t.Setenv("HTTPS_PROXY", "http://dienst:proxy-geheim@proxy.example:3128")
	cmd := bwrapCommand(context.Background(), BaseSystemSpec(), "/usr/bin/trivy", "--version")

	if args := strings.Join(cmd.Args, " "); strings.Contains(args, "geheim") {
		t.Errorf("ein Geheimnis steht in der Aufrufzeile: %s", args)
	}
	env := strings.Join(cmd.Env, "\n")
	if !strings.Contains(env, "HTTPS_PROXY=http://dienst:proxy-geheim@") || !strings.Contains(env, "PATH=") {
		t.Errorf("Umgebung des Kindprozesses unvollständig: %q", env)
	}
	if strings.Contains(env, "master-key-geheim") {
		t.Errorf("der Master-Key steht in der Umgebung: %q", env)
	}
}

// TestBwrapReasonUnterscheidetFehlendVonDefekt: „Paket fehlt" und „installiert,
// startet aber nicht" brauchen verschiedene Abhilfen. Die Meldung „Paket fehlt"
// bei installiertem Bubblewrap schickte auf Debian 13 in die Irre.
func TestBwrapReasonUnterscheidetFehlendVonDefekt(t *testing.T) {
	if got := bwrapReason(errBwrapMissing); !strings.Contains(got, "fehlt") {
		t.Errorf("fehlendes Paket: %q", got)
	}
	got := bwrapReason(errors.New("bwrap: Can't mkdir parents for /proc"))
	if strings.Contains(got, "fehlt") || !strings.Contains(got, "installiert, startet aber nicht") ||
		!strings.Contains(got, "Can't mkdir parents") {
		t.Errorf("defektes Bubblewrap: %q", got)
	}
}

// TestProbeMeldetFehlendesBubblewrap: Die Karte „LCM-Host“ bietet „Sandbox
// nachrüsten“ an, wenn bubblewrap fehlt - auch dann, wenn Landlock die Sperre
// trägt. Dafür muss der Befund im Status stehen und zum Host passen.
func TestProbeMeldetFehlendesBubblewrap(t *testing.T) {
	st := Recheck()
	_, err := exec.LookPath(bwrapBinary)
	want := err != nil && st.Backend != "bubblewrap"
	if st.BubblewrapMissing != want {
		t.Errorf("BubblewrapMissing = %v, erwartet %v (Status %+v, LookPath: %v)", st.BubblewrapMissing, want, st, err)
	}
}
