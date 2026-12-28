package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"LCM/internal/core/domain"
)

// versionStubs sind die Werkzeuge des Zielsystems, soweit sie über Konten
// entscheiden: stat meldet die Besitzer aus der Umgebung, setpriv und su
// vermerken in RUNAS, unter welchem Konto sie starten.
var versionStubs = map[string]string{
	"stat": `case "$3" in
"$LCM_OWNED") echo "1001 1001 755 app" ;;
"$LCM_GROUP") echo "0 50 775 root" ;;
*) echo "0 0 755 root" ;;
esac`,
	"id": `echo "${LCM_UID:-0}"`,
	"setpriv": `[ -z "$LCM_NO_SETPRIV" ] || exit 1
RUNAS=${1#--reuid=}
export RUNAS
shift 3
exec "$@"`,
	"su": `script=$4 RUNAS=su:$6
export RUNAS
shift 6
exec /bin/sh -c "$script" "$@"`,
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestVersionskommandoLaeuftNieAlsRootUeberFremdeDateien: Kann ein anderes
// Konto ändern, was das Kommando ausführt oder liest, läuft es unter diesem
// Konto - und ohne Root (eingeschränkter Modus) führt LCM fremde Programme gar
// nicht aus.
func TestVersionskommandoLaeuftNieAlsRootUeberFremdeDateien(t *testing.T) {
	const binary = "{path}/app-bin --version"
	cases := []struct {
		name    string
		command string
		// owned und group sind Pfade relativ zum Wurzelverzeichnis des Falls.
		owned, group string
		env          []string
		want         string
	}{
		{name: "nur Root kann ändern", command: binary, want: "9.9 as root"},
		{name: "Verzeichnis gehört der Anwendung", command: binary, owned: "app", want: "9.9 as 1001"},
		{name: "Programm gehört der Anwendung", command: binary, owned: "app/app-bin", want: "9.9 as 1001"},
		{name: "Unterverzeichnis gehört der Anwendung", command: binary, owned: "app/lib", want: "9.9 as 1001"},
		{name: "Programm aus dem Suchpfad", command: "appctl --version", owned: "bin/appctl", want: "9.9 as 1001"},
		{name: "Gruppe darf schreiben", command: binary, group: "app", want: "9.9 as 65534"},
		{name: "ohne setpriv über su", command: binary, owned: "app", env: []string{"LCM_NO_SETPRIV=1"}, want: "9.9 as su:app"},
		{name: "ohne Root kein fremdes Programm", command: binary, owned: "app", env: []string{"LCM_UID=1002"}, want: ""},
		{name: "ohne Root kein fremdes Skript", command: "sh {path}/app-bin", owned: "app", env: []string{"LCM_UID=1002"}, want: ""},
		{name: "ohne Root bleibt das Lesen", command: "cat {path}/VERSION | head -1", owned: "app", env: []string{"LCM_UID=1002"}, want: "1.2.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			const report = `echo "9.9 as ${RUNAS:-root}"`
			writeScript(t, filepath.Join(root, "app", "app-bin"), report)
			writeScript(t, filepath.Join(root, "app", "lib", "module"), "")
			writeScript(t, filepath.Join(root, "bin", "appctl"), report)
			for name, body := range versionStubs {
				writeScript(t, filepath.Join(root, "bin", name), body)
			}
			if err := os.WriteFile(filepath.Join(root, "app", "VERSION"), []byte("1.2.3\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			entry := domain.AppCatalogEntry{Slug: "app", Markers: "path " + filepath.Join(root, "app"), VersionCommand: tc.command}

			cmd := exec.Command("sh", "-c", appScanScript([]domain.AppCatalogEntry{entry}, ""))
			cmd.Env = append([]string{"PATH=" + filepath.Join(root, "bin") + ":/usr/bin:/bin"}, tc.env...)
			for name, rel := range map[string]string{"LCM_OWNED": tc.owned, "LCM_GROUP": tc.group} {
				if rel != "" {
					cmd.Env = append(cmd.Env, name+"="+filepath.Join(root, rel))
				}
			}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("Skript: %v\n%s", err, out)
			}
			apps, _ := parseAppScan(string(out), []domain.AppCatalogEntry{entry})
			if len(apps) != 1 || apps[0].Version != tc.want {
				t.Errorf("Ausgabe %q, Funde %+v, erwartet Version %q", out, apps, tc.want)
			}
		})
	}
}
