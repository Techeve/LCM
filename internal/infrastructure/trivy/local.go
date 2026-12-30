package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sandbox"
)

// localRunner startet Trivy als Kindprozess auf dem LCM-Host - der Weg für
// eine normale Installation (.deb/systemd). Im Container-Betrieb tritt an
// seine Stelle der remoteRunner.
type localRunner struct {
	binary    string        // Pfad/Name des Trivy-Binaries (z.B. "trivy")
	cacheDir  string        // Vuln-DB-Cache (z.B. <state>/trivy)
	timeout   time.Duration // Zeitlimit je SBOM-Scan
	maxOutput int           // größter Bericht, den ein Lauf liefern darf
	refresher *DBRefresher
}

// sbomTimeout ist das Zeitlimit eines SBOM-Scans (lokale Datenbank, kein Netz).
const sbomTimeout = 5 * time.Minute

// imageTimeout ist das Zeitlimit eines Image-Scans - deutlich großzügiger als
// beim SBOM-Scan, weil Trivy die Image-Layer erst herunterladen muss.
const imageTimeout = 15 * time.Minute

// dbUpdateTimeout: der Download der Datenbank geht über das Netz und ist
// mehrere hundert MB groß.
const dbUpdateTimeout = 10 * time.Minute

func newLocal(binary, cacheDir string) *localRunner {
	if binary == "" {
		binary = "trivy"
	}
	l := &localRunner{binary: binary, cacheDir: cacheDir, timeout: sbomTimeout, maxOutput: maxSidecarResponse}
	l.refresher = NewDBRefresher(cacheDir, l.downloadDB)
	return l
}

// available prüft, ob das Trivy-Binary auffindbar ist.
func (l *localRunner) available() bool {
	if l == nil || l.binary == "" {
		return false
	}
	if strings.ContainsRune(l.binary, os.PathSeparator) {
		info, err := os.Stat(l.binary)
		return err == nil && !info.IsDir()
	}
	_, err := exec.LookPath(l.binary)
	return err == nil
}

// command baut den Trivy-Aufruf - eingesperrt, soweit das System es hergibt
// (siehe Paket sandbox). Trivy darf damit nur sein eigenes Binary, seinen
// Cache, die übergebene SBOM-Datei und die Systemgrundlagen sehen; das
// LCM-Datenverzeichnis mit Datenbank und Master-Key ist für den Prozess
// nicht vorhanden.
//
// allowNet trennt die beiden Betriebsarten sauber: der SBOM-Scan wertet nur
// die lokale Datenbank aus und braucht KEIN Netz - ein manipuliertes Trivy
// könnte dabei also nicht einmal etwas abfließen lassen. Netz bekommen nur
// der Datenbank-Download und der Image-Scan, die ohne nicht arbeiten können.
func (l *localRunner) command(ctx context.Context, allowNet bool, readFiles []string, args ...string) *exec.Cmd {
	var read []string
	var write []string
	if l.cacheDir != "" {
		// Der Cache muss VOR dem Start existieren: Bubblewrap übergeht einen
		// fehlenden Pfad (--bind-try), Trivy schriebe die Datenbank dann in
		// das flüchtige Dateisystem der Sandbox, und der Download sähe
		// erfolgreich aus, ohne dass je eine Datei ankäme. Auf einer
		// frischen Installation gibt es das Verzeichnis noch nicht.
		_ = os.MkdirAll(l.cacheDir, 0o700)
		write = append(write, l.cacheDir)
	}
	// Absoluter Binärpfad: liegt Trivy außerhalb der Standardverzeichnisse,
	// muss sein Verzeichnis ausdrücklich erlaubt werden.
	bin, err := resolveBinary(l.binary)
	if err == nil {
		read = append(read, filepath.Dir(bin))
	} else {
		bin = l.binary // der Aufruf scheitert dann mit Trivys eigener Meldung
	}
	spec := sandbox.BaseSystemSpec().WithPaths(read, readFiles, write).WithNet(allowNet)
	// Trivy legt beim Auswerten Zwischendateien an - es bekommt dafür ein
	// eigenes /tmp, nicht das des Hosts.
	spec.ScratchTmp = true
	return sandbox.Command(ctx, spec, bin, args...)
}

// resolveBinary liefert den absoluten Pfad des Trivy-Binaries. Der
// Landlock-Starter wird per execve zum Programm und sucht dabei nicht im
// PATH: Mit dem bloßen Namen „trivy" scheiterte dort jeder Aufruf, auf Hosts
// ohne Bubblewrap lief der CVE-Scan also gar nicht.
func resolveBinary(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}

// scanSBOM schreibt das SBOM in eine temporäre Datei und lässt Trivy es prüfen.
// Die Datei ist nötig, weil das Werkzeug einen Pfad erwartet - beim
// remoteRunner entfällt sie, dort geht das SBOM direkt über die Leitung.
func (l *localRunner) scanSBOM(ctx context.Context, sbom []byte) ([]byte, error) {
	f, err := os.CreateTemp("", "lcm-sbom-*.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(sbom); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()

	// Kein Netz: der SBOM-Scan wertet nur die lokale Datenbank aus. Von den
	// Dateien des Hosts bekommt Trivy nur diese eine SBOM zu sehen.
	return l.run(ctx, false, []string{f.Name()}, sbomScanArgs(l.cacheDir, f.Name())...)
}

// scanImage lässt Trivy ein Container-Image aus der Registry prüfen.
func (l *localRunner) scanImage(ctx context.Context, ref string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout)
	defer cancel()

	// Netz nötig: zieht die Image-Layer aus der Registry.
	return l.run(ctx, true, nil, imageScanArgs(l.cacheDir, ref)...)
}

// imageScanArgs baut die Aufrufzeile des Image-Scans.
func imageScanArgs(cacheDir, ref string) []string {
	args := []string{"image", "--format", "json", "--quiet", "--scanners", "vuln",
		// --skip-java-db-update: Die Java-Datenbank ist ein zweiter Download
		// von rund anderthalb Gigabyte, den Trivy beim ersten Java-Artefakt in
		// einem Image nachzieht. Für eine Flotte aus Linux-Servern trägt sie
		// nichts bei - die Befunde am Paketbestand kommen aus der normalen
		// Schwachstellen-Datenbank -, kostet aber auf einer kleinen Maschine
		// genau die Reserve, die dem Dienst daneben fehlt.
		"--skip-java-db-update",
		// --skip-db-update: Sonst lüde Trivy mitten im Scan selbst nach und
		// schriebe in die aktive Datenbank. Das macht allein der DBRefresher.
		"--skip-db-update"}
	if cacheDir != "" {
		args = append(args, "--cache-dir", cacheDir)
	}
	// Die Referenz kommt vom verwalteten Server. „--" davor: Eine Referenz
	// mit führendem Bindestrich läse Trivy sonst als Option.
	return append(args, "--", ref)
}

// run führt den Aufruf aus und liefert stdout; stderr landet im Fehlertext.
func (l *localRunner) run(ctx context.Context, allowNet bool, readFiles []string, args ...string) ([]byte, error) {
	cmd := l.command(ctx, allowNet, readFiles, args...)
	stdout, stderr := &cappedBuffer{limit: l.maxOutput}, &cappedBuffer{limit: maxStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.truncated {
		return nil, fmt.Errorf("der bericht von trivy ist größer als %d MiB", l.maxOutput>>20)
	}
	return stdout.data.Bytes(), nil
}

// maxStderr begrenzt, was von den Meldungen eines Laufs behalten wird.
const maxStderr = 1 << 20 // 1 MiB

// cappedBuffer behält höchstens limit Byte und verwirft den Rest, damit das
// Programm trotzdem zu Ende läuft. bytes.Buffer ist nicht eingebettet: Dessen
// ReadFrom nähme io.Copy sonst an der Grenze vorbei.
type cappedBuffer struct {
	data      bytes.Buffer
	limit     int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	keep := min(len(p), b.limit-b.data.Len())
	b.truncated = b.truncated || keep < len(p)
	b.data.Write(p[:keep])
	return len(p), nil
}

func (b *cappedBuffer) String() string { return b.data.String() }

// sbomScanArgs baut die Aufrufzeile des SBOM-Scans.
//
// --skip-db-update ist der wichtige Teil: Der Scan wertet aus, was da ist, und
// lädt NICHTS nach. Trivy hält seine Datenbank nur 24 Stunden für gültig und
// will danach mitten im Scan nachladen - in der Sandbox gibt es dafür kein
// Netz, und der Scan endete mit einem Fatal-Fehler. Die CVE-Bewertung fiel
// damit täglich zwischen Ablauf der Datenbank und dem nächsten Datenbank-Lauf
// komplett aus (in der Testumgebung beobachtet). Fürs Nachladen ist UpdateDB
// da - mit Netz und als eigener Job; dass die Datenbank alt ist, meldet die
// Ampel ohnehin als Hinweis.
func sbomScanArgs(cacheDir, sbomFile string) []string {
	args := []string{"sbom", "--format", "json", "--quiet", "--scanners", "vuln", "--skip-db-update"}
	if cacheDir != "" {
		args = append(args, "--cache-dir", cacheDir)
	}
	return append(args, sbomFile)
}

// versionOutput ist die JSON-Ausgabe von `trivy --version --format json`.
// Der Aufruf braucht KEIN Netz - er liest nur die Metadaten der lokalen
// Datenbank; damit ist er auch auf abgeschotteten Hosts aussagekräftig.
type versionOutput struct {
	Version         string `json:"Version"`
	VulnerabilityDB *struct {
		Version      int        `json:"Version"`
		UpdatedAt    *time.Time `json:"UpdatedAt"`
		NextUpdate   *time.Time `json:"NextUpdate"`
		DownloadedAt *time.Time `json:"DownloadedAt"`
	} `json:"VulnerabilityDB"`
}

// info liefert Scanner-Version, DB-Stand und den Zustand der Abschottung.
// Die Frische-Bewertung macht der Aufrufer über EvaluateCVEDB - die Domain
// kennt die Schwellen, nicht diese Infrastruktur-Schicht.
func (l *localRunner) info(ctx context.Context) domain.CVEDBStatus {
	sb := sandbox.Available()
	st := domain.CVEDBStatus{
		Freshness: domain.CVEDBUnknown,
		Sandboxed: sb.Active, SandboxBackend: sb.Backend, SandboxNote: sb.Reason,
	}
	if !l.available() {
		return st
	}
	st.Available = true

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	args := []string{"--version", "--format", "json"}
	if l.cacheDir != "" {
		args = append(args, "--cache-dir", l.cacheDir)
	}
	out, err := l.command(ctx, false, nil, args...).Output()
	if err != nil {
		st.Error = fmt.Sprintf("trivy --version fehlgeschlagen: %v", err)
		return st
	}
	var v versionOutput
	if err := json.Unmarshal(out, &v); err != nil {
		st.Error = fmt.Sprintf("trivy-versionsausgabe parsen: %v", err)
		return st
	}
	st.Version = v.Version
	if v.VulnerabilityDB != nil {
		st.UpdatedAt = v.VulnerabilityDB.UpdatedAt
		st.NextUpdate = v.VulnerabilityDB.NextUpdate
		st.DownloadedAt = v.VulnerabilityDB.DownloadedAt
	}
	// Kein DB-Block bzw. kein Zeitstempel heißt: noch nie geladen. Das ist
	// keine Kleinigkeit - dann hat noch kein Scan echte Daten gesehen, also
	// klar benennen statt still „unbekannt" zu lassen.
	if st.UpdatedAt == nil {
		st.Error = "keine Schwachstellen-Datenbank vorhanden - sie wurde noch nie geladen"
	}
	return st
}

// updateDB gleicht die Schwachstellen-Datenbank ab (siehe DBRefresher).
func (l *localRunner) updateDB(ctx context.Context) (DBUpdate, error) {
	ctx, cancel := context.WithTimeout(ctx, dbUpdateTimeout)
	defer cancel()
	return l.refresher.Refresh(ctx)
}

// cleanScanCache ruft `trivy clean --scan-cache` auf (ab Trivy 0.53; ältere
// Fassungen melden einen Fehler).
func (l *localRunner) cleanScanCache(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	args := []string{"clean", "--scan-cache"}
	if l.cacheDir != "" {
		args = append(args, "--cache-dir", l.cacheDir)
	}
	_, err := l.run(ctx, false, nil, args...)
	return err
}

// downloadDB lädt die Datenbank in cacheDir, ohne zu scannen
// (`--download-db-only`). Der Pfad liegt unter l.cacheDir, die Sandbox gibt ihn
// also frei.
func (l *localRunner) downloadDB(ctx context.Context, cacheDir string) (string, error) {
	cmd := l.command(ctx, true, nil, "image", "--download-db-only", "--cache-dir", cacheDir)
	stdout, stderr := &cappedBuffer{limit: maxStderr}, &cappedBuffer{limit: maxStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()

	// Trivy schreibt seinen Fortschritt auf stderr - der gehört ins
	// Job-Protokoll, gerade im Fehlerfall (Proxy, Rate-Limit, kein Netz).
	output := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	if err != nil {
		return output, fmt.Errorf("trivy-datenbank-update fehlgeschlagen: %w", err)
	}
	return output, nil
}
