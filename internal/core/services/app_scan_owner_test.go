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
"$LCM_ACL") echo "0 0 775 root" ;;
*) echo "0 0 755 root" ;;
esac`,
	"id": `echo "${LCM_UID:-0}"`,
	// find läuft echt: Die Dateien des Testlaufs gelten als die von root, nur
	// $LCM_OWNED gehört einem anderen Konto.
	"find": `for a in "$@"; do [ "$a" = -prune ] && exec /usr/bin/find "$@"; done
case ${LCM_OWNED:-none} in "$2"/*) echo "$LCM_OWNED"; exit 0 ;; esac
me=$(/usr/bin/id -u) n=$#
while [ "$n" -gt 0 ]; do
  a=$1
  shift
  [ "$prev" = -user ] && a=$me
  set -- "$@" "$a"
  prev=$a n=$((n-1))
done
exec /usr/bin/find "$@"`,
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
	const git = "git -C {path} describe --tags"
	// Liegt tiefer im Baum, als das Programm selbst reicht.
	const deep = "app/lib/pkg/module.py"
	cases := []struct {
		name    string
		command string
		// owned und group sind Pfade relativ zum Wurzelverzeichnis des Falls.
		// acl trägt wie nach einer ACL-Freigabe das Gruppen-Schreibrecht bei
		// Gruppe root, writable ist im Dateisystem gruppenbeschreibbar.
		owned, group, acl, writable string
		env                         []string
		want                        string
	}{
		{name: "nur Root kann ändern", command: binary, want: "9.9 as root"},
		{name: "Verzeichnis gehört der Anwendung", command: binary, owned: "app", want: "9.9 as 1001"},
		{name: "Programm gehört der Anwendung", command: binary, owned: "app/app-bin", want: "9.9 as 1001"},
		{name: "Unterverzeichnis gehört der Anwendung", command: binary, owned: "app/lib", want: "9.9 as 1001"},
		{name: "Programm aus dem Suchpfad", command: "appctl --version", owned: "bin/appctl", want: "9.9 as 1001"},
		{name: "Gruppe darf schreiben", command: binary, group: "app", want: "9.9 as 65534"},
		{name: "ACL-Freigabe bei Gruppe root", command: binary, acl: "app", want: "9.9 as 65534"},
		{name: "tiefer liegende Datei beschreibbar", command: binary, acl: deep, writable: deep, want: "9.9 as 65534"},
		{name: "tiefer liegende Datei gehört der Anwendung", command: binary, owned: deep, want: "9.9 as 1001"},
		{name: "Verweis auf beschreibbare Datei außerhalb", command: binary, writable: "shared/ext.py", want: "9.9 as 65534"},
		{name: "git führt aus dem Arbeitsbaum nichts aus", command: git, owned: deep, want: "9.9 as root"},
		{name: "git mit beschreibbarem Repository", command: git, writable: "app/.git/refs/tags/v9", want: "9.9 as 65534"},
		{name: "ohne Root nichts über tief beschreibbare Dateien", command: binary, writable: deep, env: []string{"LCM_UID=1002"}, want: ""},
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
			writeScript(t, filepath.Join(root, deep), "")
			writeScript(t, filepath.Join(root, "app", ".git", "refs", "tags", "v9"), "")
			writeScript(t, filepath.Join(root, "shared", "ext.py"), "")
			if err := os.Symlink(filepath.Join(root, "shared"), filepath.Join(root, "app", "lib", "ext")); err != nil {
				t.Fatal(err)
			}
			writeScript(t, filepath.Join(root, "bin", "git"), report)
			if tc.writable != "" {
				if err := os.Chmod(filepath.Join(root, tc.writable), 0o775); err != nil {
					t.Fatal(err)
				}
			}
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
			for name, rel := range map[string]string{"LCM_OWNED": tc.owned, "LCM_GROUP": tc.group, "LCM_ACL": tc.acl} {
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
