package services

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

func aclProfile(rules ...domain.ProfilePathRule) *domain.PrivilegeProfile {
	return &domain.PrivilegeProfile{ID: 3, Slug: "web", Name: "Web", PathRules: rules}
}

// aclBox ist ein Server mit einem freigegebenen Baum <box>/srv/www/private.
// setfacl schreibt mit, von wo aus es welche Einträge setzt, und scheitert,
// solange <box>/kaputt liegt.
func aclBox(t *testing.T) (*scriptBox, string) {
	t.Helper()
	box := newScriptBox(t, "runuser")
	dir, err := filepath.EvalSymlinks(box.dir)
	if err != nil {
		t.Fatal(err)
	}
	box.dir = dir
	box.write("srv/www/private/.keep", "", 0o644)
	box.fake("getent", "echo x\n")
	box.fake("setfacl", "echo \"setfacl $* @$(pwd -P)\" >> "+box.path("log")+"\n[ ! -e "+box.path("kaputt")+" ]\n")
	return box, box.path("srv/www")
}

// TestACLSetztVererbungOhneSymlinks: Ohne -P folgt setfacl Symlinks. Die
// Default-ACL ist die Vererbung - eine Verweigerung vererbt nichts und nimmt
// die geerbte Freigabe weg.
func TestACLSetztVererbungOhneSymlinks(t *testing.T) {
	box, www := aclBox(t)
	// Die Verweigerung steht in der Liste vorn und muss trotzdem zuletzt wirken.
	code, out := box.run(profilePathScript(aclProfile(
		domain.ProfilePathRule{Path: www + "/private", Mode: domain.PathModeDeny},
		domain.ProfilePathRule{Path: www, Mode: domain.PathModeReadWrite},
	)), "")
	want := []string{
		"setfacl -RP -m g:lcm-prof-web:rwX . @" + www,
		"setfacl -RP -d -m g:lcm-prof-web:rwX . @" + www,
		"setfacl -RP -m g:lcm-prof-web:--- . @" + www + "/private",
		"setfacl -RP -d -x g:lcm-prof-web . @" + www + "/private",
	}
	if got := strings.Split(strings.TrimSpace(box.read("log")), "\n"); code != 0 || !slices.Equal(got, want) {
		t.Errorf("exit %d, ausgabe %q\nbekam  %q\nwollte %q", code, out, got, want)
	}
}

// TestACLRuecknahme nimmt Zugriff UND Vererbung zurück - sonst erbten neue
// Dateien weiterhin ein Recht, das aus dem Profil längst entfernt ist. Was
// nicht gelingt, ist ein Fehler.
func TestACLRuecknahme(t *testing.T) {
	box, www := aclBox(t)
	code, out := box.run(removeProfilePathScript("web", www), "")
	log := box.read("log")
	if code != 0 || !strings.Contains(log, "-RP -x g:lcm-prof-web .") || !strings.Contains(log, "-RP -d -x g:lcm-prof-web .") {
		t.Fatalf("exit %d, ausgabe %q, log %q", code, out, log)
	}
	box.write("kaputt", "", 0o644)
	if code, out := box.run(removeProfilePathScript("web", www), ""); code == 0 {
		t.Errorf("gescheiterte rücknahme gilt als erledigt: %q", out)
	}
	if code, out := box.run(profilePathScript(aclProfile(
		domain.ProfilePathRule{Path: www, Mode: domain.PathModeRead},
	)), ""); code == 0 {
		t.Errorf("gescheiterte vergabe gilt als erledigt: %q", out)
	}
}

// TestACLLinkWeiterOben: Ein Link im Elternordner führte die Rechte woanders
// hin. Vergeben wird dann nicht, und eine Rücknahme gilt nicht als erledigt.
func TestACLLinkWeiterOben(t *testing.T) {
	box, www := aclBox(t)
	if err := os.Symlink(www, box.path("verweis")); err != nil {
		t.Fatal(err)
	}
	through := box.path("verweis") + "/private"
	code, out := box.run(profilePathScript(aclProfile(
		domain.ProfilePathRule{Path: through, Mode: domain.PathModeReadWrite},
	)), "")
	if code != 0 || !strings.Contains(out, "symlink") {
		t.Errorf("vergabe: exit %d, ausgabe %q", code, out)
	}
	if code, out := box.run(removeProfilePathScript("web", through), ""); code == 0 {
		t.Errorf("rücknahme über einen link gilt als erledigt: %q", out)
	}
	if log := box.read("log"); log != "" {
		t.Errorf("über den link geändert:\n%s", log)
	}
}

// TestACLDurchlaufOhneLinks: Kann der Server das, läuft setfacl in einem
// Mount-Namensraum, in dem keinem Link gefolgt wird.
func TestACLDurchlaufOhneLinks(t *testing.T) {
	for name, tc := range map[string]struct {
		flags  string
		inside bool
	}{
		"nosymfollow wirkt":       {"rw,nosymfollow", true},
		"nosymfollow wirkt nicht": {"rw,relatime", false},
	} {
		t.Run(name, func(t *testing.T) {
			box, www := aclBox(t)
			box.write("mountinfo", "36 35 98:0 / "+www+" "+tc.flags+" - ext4 /dev/sda1 rw\n", 0o644)
			box.fake("mount", "echo \"mount $*\" >> "+box.path("log")+"\n")
			box.fake("unshare", "shift\nLCM_NS=1 exec \"$@\"\n")
			box.fake("setfacl", "echo \"setfacl ns=$LCM_NS\" >> "+box.path("log")+"\n")
			code, out := box.run(removeProfilePathScript("web", www), "")
			log := box.read("log")
			if code != 0 || strings.Contains(log, "setfacl ns=1") != tc.inside || !strings.Contains(log, "setfacl ns=") {
				t.Errorf("exit %d, ausgabe %q, log %q", code, out, log)
			}
			if !strings.Contains(log, "remount,bind,nosymfollow "+www) {
				t.Errorf("einschränkung nicht versucht: %q", log)
			}
		})
	}
}

// TestACLRechteSpezifikation: Großes X setzt das Durchgangs-/Ausführrecht nur
// auf Verzeichnisse - kleines x machte jede Textdatei im Baum ausführbar.
func TestACLRechteSpezifikation(t *testing.T) {
	cases := map[string]string{
		domain.PathModeRead:      "rX",
		domain.PathModeReadWrite: "rwX",
		domain.PathModeDeny:      "---",
	}
	for mode, want := range cases {
		if got := aclSpecFor(mode); got != want {
			t.Errorf("modus %q: erwartet %q, bekam %q", mode, want, got)
		}
	}
}

// TestACLProbePruefotDasDateisystem: Das Werkzeug allein genügt nicht - auf
// ZFS ohne acltype=posixacl ist setfacl vorhanden und bewirkt nichts.
func TestACLProbePruefotDasDateisystem(t *testing.T) {
	for _, marker := range []string{"setfacl -m", "getfacl", "acl-ok", "rm -rf"} {
		if !strings.Contains(aclProbeScript, marker) {
			t.Errorf("probe enthält %q nicht: %s", marker, aclProbeScript)
		}
	}
}

// TestGespeicherteRootPfadeWirkenNichtWeiter: Eine Regel, die vor der
// verschärften Prüfung gespeichert wurde, fällt beim Anwenden weg und wird
// gemeldet - sie wirkte sonst weiter, nur weil sie in der Datenbank steht.
func TestGespeicherteRootPfadeWirkenNichtWeiter(t *testing.T) {
	profile := &domain.PrivilegeProfile{
		Slug:      "web",
		EditRules: []domain.ProfileEditRule{{Path: "/etc/cron.d/job"}, {Path: "/etc/nginx//nginx.conf"}},
		PathRules: []domain.ProfilePathRule{
			{Path: "/etc/systemd", Mode: domain.PathModeReadWrite},
			{Path: "/srv/www/", Mode: domain.PathModeRead},
		},
	}
	expanded, notes := expandProfile(profile, "apt")
	if len(expanded.EditRules) != 1 || expanded.EditRules[0].Path != "/etc/nginx/nginx.conf" {
		t.Errorf("dateiregeln: %+v", expanded.EditRules)
	}
	if len(expanded.PathRules) != 1 || expanded.PathRules[0].Path != "/srv/www" {
		t.Errorf("verzeichnisrechte: %+v", expanded.PathRules)
	}
	if len(notes) != 2 {
		t.Errorf("verworfene regeln nicht gemeldet: %v", notes)
	}
}

// TestHomeDesServiceUsersBleibtFrei: Ein abweichend benannter Service-User ist
// erst am Server bekannt. Ein Verzeichnisrecht auf sein Home - oder rekursiv
// darüber - fiele sonst auf LCMs eigenen Zugang.
func TestHomeDesServiceUsersBleibtFrei(t *testing.T) {
	server := &domain.Server{ServiceUser: "verwalter"}
	profile := aclProfile(
		domain.ProfilePathRule{Path: "/home/verwalter/.ssh", Mode: domain.PathModeReadWrite},
		domain.ProfilePathRule{Path: "/home", Mode: domain.PathModeRead},
		domain.ProfilePathRule{Path: "/home/anna", Mode: domain.PathModeRead},
	)
	kept, report := withoutServiceHome(server, []*domain.PrivilegeProfile{profile})
	if len(kept[0].PathRules) != 1 || kept[0].PathRules[0].Path != "/home/anna" {
		t.Errorf("behalten: %+v", kept[0].PathRules)
	}
	if strings.Count(report, "übersprungen") != 2 {
		t.Errorf("übersprungene regeln nicht gemeldet: %q", report)
	}
}

// TestGeaenderterPfadWirdErkannt: Nur was unverändert gefordert bleibt, darf
// stehen bleiben - ein geänderter Modus muss neu gesetzt und der alte Eintrag
// zurückgenommen werden.
func TestGeaenderterPfadWirdErkannt(t *testing.T) {
	old := domain.AppliedProfilePath{ProfileID: 3, Path: "/srv/www", Mode: domain.PathModeReadWrite}
	soll := []domain.AppliedProfilePath{{ProfileID: 3, Path: "/srv/www", Mode: domain.PathModeRead}}
	if pathStillWanted(old, soll) {
		t.Error("ein geänderter modus darf nicht als unverändert gelten")
	}
	soll[0].Mode = domain.PathModeReadWrite
	if !pathStillWanted(old, soll) {
		t.Error("unveränderter pfad wurde als weggefallen erkannt")
	}
	if pathStillWanted(old, nil) {
		t.Error("ohne soll-eintrag muss der pfad als weggefallen gelten")
	}
}
