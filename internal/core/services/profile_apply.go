package services

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/storage/repositories"
)

// Anwenden der Berechtigungsprofile auf einem Zielsystem.
//
// Ein Profil wirkt über eine eigene Linux-Gruppe (`lcm-prof-<slug>`) und eine
// sudoers-Datei, die auf diese Gruppe ausgestellt ist. Damit hängen die Rechte
// am PROFIL statt am einzelnen Konto: Zuordnen heißt Gruppenmitgliedschaft
// setzen, entziehen heißt sie lösen - kein Aufräumen pro Benutzer.
//
// Die mitgelieferten Profile bleiben bewusst beim bisherigen Weg: Der
// Voll-Administrator schreibt weiterhin die per-Benutzer-Datei
// `/etc/sudoers.d/lcm-<username>`, der Standardbenutzer entfernt sie. Dadurch
// ändert das Update auf bestehenden Servern keine einzige Datei; die
// Gruppen-Mechanik entsteht erst dort, wo jemand ein eigenes Profil zuweist.

// profileSudoersContent baut den Inhalt der sudoers-Datei eines Profils.
//
// Je Regel eine eigene Zeile statt einer kommagetrennten Liste: In sudoers
// trennt das Komma die Kommandos, und eine Zeile je Regel ist auch beim
// Nachlesen auf dem Server die verständlichere Form.
//
// Kommandos stehen maskiert darin (domain.SudoersCommand), auch für den Helper.
func profileSudoersContent(profile *domain.PrivilegeProfile) string {
	group := "%" + domain.ProfileGroupName(profile.Slug)
	lines := []string{
		fmt.Sprintf("# LCM - Berechtigungsprofil %q (%s).", profile.Name, profile.Slug),
		"# Von LCM verwaltet; nicht von Hand bearbeiten.",
	}
	for _, rule := range profile.SudoRules {
		runAs := rule.RunAs
		if runAs == "" {
			runAs = "root"
		}
		tag := "NOPASSWD:"
		if rule.RequirePassword {
			tag = "PASSWD:"
		}
		lines = append(lines, fmt.Sprintf("%s ALL=(%s) %s %s", group, runAs, tag, domain.SudoersCommand(rule.Command)))
	}
	// sudoedit-Regeln laufen ohne Passwort: Der Editor startet als der
	// Benutzer, zurückgeschrieben wird als root - es gibt keine Root-Shell,
	// aus der jemand ausbrechen könnte.
	for _, rule := range profile.EditRules {
		lines = append(lines, fmt.Sprintf("%s ALL=(root) NOPASSWD: sudoedit %s", group, domain.SudoersCommand(rule.Path)))
	}
	return strings.Join(lines, "\n") + "\n"
}

// profileHasSudoers meldet, ob das Profil überhaupt eine sudoers-Datei braucht.
// Ein Profil nur mit Verzeichnisrechten braucht die Gruppe, aber keine Datei.
func profileHasSudoers(profile *domain.PrivilegeProfile) bool {
	return len(profile.SudoRules) > 0 || len(profile.EditRules) > 0
}

// ensureProfileGroupScript legt die Profilgruppe an - distributionsbewusst,
// weil BusyBox kein groupadd kennt (dasselbe Muster wie beim Anlegen der
// Benutzer). Idempotent.
func ensureProfileGroupScript(slug string) string {
	group := domain.ProfileGroupName(slug)
	return fmt.Sprintf(
		"if ! getent group %s >/dev/null 2>&1; then "+
			"if command -v groupadd >/dev/null 2>&1; then groupadd %s; "+
			"elif command -v addgroup >/dev/null 2>&1; then addgroup %s; "+
			"else echo 'weder groupadd noch addgroup vorhanden' >&2; exit 1; fi; fi",
		group, group, group)
}

// writeProfileSudoersScript schreibt die sudoers-Datei eines Profils -
// erst in eine .tmp, dann per visudo geprüft, dann atomar getauscht.
//
// Ohne die Prüfung genügt EIN Syntaxfehler in /etc/sudoers.d, um sudo auf dem
// gesamten System lahmzulegen - auch für LCMs eigenen Zugang. Dasselbe Muster
// nutzt bereits das Umschalten in den eingeschränkten Modus.
//
// Gelingt das nicht, verschwindet auch die bisherige Datei: Sie kann Rechte
// enthalten, die der Betreiber gerade entzogen hat. Lieber bis zum nächsten
// gelungenen Abgleich keine Rechte aus dem Profil als die alten.
func writeProfileSudoersScript(profile *domain.PrivilegeProfile) string {
	sudoersPath := domain.ProfileSudoersPath(profile.Slug)
	tmp := sudoersPath + ".tmp"
	steps := strings.Join([]string{
		// Fehlt visudo, bricht die Kette sonst mit einem rohen
		// "visudo: command not found" ab - der Grund (sudo ist gar nicht
		// installiert) steht dann nirgends. Der Join meldet genau diesen Fall
		// seit jeher im Klartext; hier fehlte er (Etappe G, 20.08.2026).
		"{ command -v visudo >/dev/null 2>&1 || { " +
			"echo 'FEHLER: visudo nicht gefunden - ohne sudo lassen sich " +
			"Berechtigungsprofile nicht anwenden. Auf dem Zielsystem sudo " +
			"installieren (z.B. apt-get install sudo, pacman -S sudo).' >&2; false; }; }",
		writeFileB64(profileSudoersContent(profile), tmp),
		fmt.Sprintf("chmod 440 %s", tmp),
		fmt.Sprintf("visudo -cf %s >/dev/null", tmp),
		fmt.Sprintf("mv %s %s", tmp, sudoersPath),
	}, " && ")
	// Die .tmp muss ebenfalls weg: Sie bliebe sonst bei jedem Versuch liegen.
	return fmt.Sprintf("{ %s; } || { rm -f %s %s; echo 'LCM: sudo-Regeln des Profils %s nicht eingerichtet, "+
		"die alte Datei ist entfernt.' >&2; false; }", steps, tmp, sudoersPath, profile.Slug)
}

// removeProfileSudoersScript entfernt die Datei eines Profils, das auf diesem
// Server keine Regeln (mehr) trägt.
func removeProfileSudoersScript(slug string) string {
	return fmt.Sprintf("rm -f %s", domain.ProfileSudoersPath(slug))
}

// joinProfileGroupStep nimmt ein Konto in seine Profilgruppe auf. Die übrigen
// hat lcm_leave_profile_groups vorher gelöst: Es gehört in GENAU EINE, sonst
// summierten sich Rechte beim Profilwechsel auf.
func joinProfileGroupStep(username, group string) string {
	return fmt.Sprintf("usermod -aG %[2]s %[1]s 2>/dev/null || addgroup %[1]s %[2]s 2>/dev/null || true", username, group)
}

// pruneProfilesScript entfernt sudoers-Dateien und Gruppen von Profilen, die
// auf diesem Server nicht mehr gebraucht werden.
//
// Ermittelt wird das am Server selbst (Dateien mit dem Präfix `lcm-prof-`)
// statt aus einer Zustandstabelle in der Datenbank: Der Bestand auf dem
// System ist die Wahrheit, das ist selbstheilend, und es kann nichts
// zurückbleiben, weil ein Datenbankeintrag fehlte. Eine Gruppe wird nur
// gelöscht, wenn sie kein Mitglied mehr hat - fremde Mitglieder fasst LCM
// nicht an.
func pruneProfilesScript(wantedSlugs []string) string {
	wanted := make([]string, 0, len(wantedSlugs))
	for _, slug := range wantedSlugs {
		wanted = append(wanted, domain.ProfileGroupName(slug))
	}
	sort.Strings(wanted)
	keep := strings.Join(wanted, " ")
	return strings.Join([]string{
		fmt.Sprintf("KEEP=' %s '", keep),
		"for f in /etc/sudoers.d/lcm-prof-*; do",
		"  [ -e \"$f\" ] || continue",
		"  n=$(basename \"$f\")",
		"  case \"$KEEP\" in *\" $n \"*) continue;; esac",
		"  rm -f \"$f\"",
		"done",
		"for g in $(getent group | cut -d: -f1 | grep '^lcm-prof-' || true); do",
		"  case \"$KEEP\" in *\" $g \"*) continue;; esac",
		// Nur löschen, wenn niemand mehr drin ist - weder als Haupt- noch als
		// Nebengruppe.
		"  [ -z \"$(getent group \"$g\" | cut -d: -f4)\" ] || continue",
		"  groupdel \"$g\" >/dev/null 2>&1 || delgroup \"$g\" >/dev/null 2>&1 || true",
		"done",
	}, "\n")
}

// profileApplyScript baut den vollständigen Vorlauf eines Servers: Gruppen und
// sudoers-Dateien der dort wirksamen Profile, danach das Aufräumen.
// wanted enthält die Profile, die auf diesem Server tatsächlich gebraucht
// werden - mitgelieferte Profile gehören NICHT dazu (sie laufen über den
// bisherigen per-Benutzer-Weg).
//
// Jeder Schritt läuft für sich: Ein gescheitertes Profil hält die anderen
// nicht auf, der Lauf endet aber mit Fehler.
func profileApplyScript(wanted []*domain.PrivilegeProfile) string {
	steps := []string{"LCM_RC=0"}
	slugs := make([]string, 0, len(wanted))
	for _, profile := range wanted {
		slugs = append(slugs, profile.Slug)
		steps = append(steps, isolatedStep(ensureProfileGroupScript(profile.Slug)))
		if profileHasSudoers(profile) {
			steps = append(steps, isolatedStep(writeProfileSudoersScript(profile)))
		} else {
			steps = append(steps, isolatedStep(removeProfileSudoersScript(profile.Slug)))
		}
	}
	steps = append(steps, pruneProfilesScript(slugs))
	// Kontotyp „nur Dateizugriff": Der sshd bekommt sein Drop-in immer neu
	// gerechnet - auch wenn KEIN Profil (mehr) sftp verlangt, denn dann muss
	// die Datei verschwinden.
	steps = append(steps, isolatedStep(profileSSHDScript(wanted)))
	steps = append(steps, checkBlanketRule, "exit $LCM_RC")
	return strings.Join(steps, "\n")
}

// isolatedStep lässt einen Schritt in einer Subshell laufen: Sein exit oder
// Fehlschlag beendet nicht den ganzen Lauf, merkt ihn aber als gescheitert.
func isolatedStep(step string) string {
	return "( " + step + "\n) || LCM_RC=1"
}

// pauschalRegelPruefen meldet eine sudo-Regel, die JEDEM alles erlaubt.
//
// openSUSE liefert das ab Werk aus (/usr/etc/sudoers: "ALL ALL=(ALL) ALL"
// zusammen mit "Defaults targetpw"). Praktisch haelt die Beschraenkung - ohne
// root-Passwort geht nichts durch -, aber "sudo -l" zeigt fuer ein Profilkonto
// trotzdem "(ALL) ALL". Wer damit die Frage "was darf dieses Konto?"
// beantwortet, liest etwas anderes, als das Profil verspricht.
//
// LCM aendert die Zeile NICHT: Sie gehoert der Distribution, und sie
// stillschweigend zu entfernen waere ein Eingriff, den niemand angeordnet hat.
// Gemeldet wird sie aber - Verschweigen waere hier das Schlechtere.
// Gefunden im Langzeittest (Etappe G, 21.08.2026) auf openSUSE Leap 16.
const checkBlanketRule = `for f in /etc/sudoers /usr/etc/sudoers; do ` +
	`[ -f "$f" ] || continue; ` +
	`grep -qE '^[[:space:]]*ALL[[:space:]]+ALL=\(ALL\)' "$f" && ` +
	`echo "LCM-PAUSCHALREGEL: $f"; done; true`

// ---- Wirkung auf das einzelne Konto ------------------------------------------

// profileEffect beschreibt, wie ein Profil auf ein einzelnes Konto wirkt.
type profileEffect struct {
	// FullRoot schreibt die per-Benutzer-Datei mit NOPASSWD:ALL - der Weg,
	// den es vor den Profilen schon gab.
	FullRoot bool
	// GroupSlug ist die Profilgruppe, in die das Konto gehört ("" = keine).
	GroupSlug string
	// NoShell setzt die Login-Shell auf nologin - der Kontotyp „nur
	// Dateizugriff". Der sshd erzwingt zusätzlich internal-sftp; die Shell
	// wegzunehmen ist der zweite Riegel am Konto selbst.
	NoShell bool
}

// effectFor bestimmt die Wirkung des auf einem Server geltenden Profils.
//
// Die mitgelieferten Profile laufen bewusst über den bisherigen Weg: Sie
// bilden genau die zwei Zustände ab, die es vorher gab, und erzeugen dadurch
// auf bestehenden Servern keine einzige Änderung. Die Gruppen-Mechanik
// entsteht nur dort, wo jemand ein eigenes Profil zuweist.
//
// Ohne Profil (Altbestand, den die Migration nicht erfasst hat) entscheidet
// weiterhin das alte sudo-Bit - ein Konto darf durch eine fehlende Zuordnung
// weder Rechte verlieren noch welche dazubekommen.
func effectFor(user *domain.LinuxUser, profile *domain.PrivilegeProfile) profileEffect {
	switch {
	case profile == nil:
		return profileEffect{FullRoot: user.Sudo}
	case profile.GrantsFullRoot:
		return profileEffect{FullRoot: true}
	case profile.Builtin:
		return profileEffect{}
	default:
		return profileEffect{
			GroupSlug: profile.Slug,
			NoShell:   profile.AccountType == domain.AccountTypeSFTP,
		}
	}
}

// ownProfiles filtert die selbst angelegten Profile heraus - nur für sie
// entstehen Gruppe und sudoers-Datei auf dem Zielsystem.
func ownProfiles(byUser map[string]*domain.PrivilegeProfile) []*domain.PrivilegeProfile {
	seen := make(map[uint]bool, len(byUser))
	var out []*domain.PrivilegeProfile
	for _, profile := range byUser {
		if profile == nil || profile.Builtin || seen[profile.ID] {
			continue
		}
		seen[profile.ID] = true
		out = append(out, profile)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out
}

// profileLabel beschreibt das wirksame Profil für den Sync-Bericht.
func profileLabel(profile *domain.PrivilegeProfile) string {
	if profile == nil {
		return "ohne Profil"
	}
	return "Profil " + profile.Name
}

// applyProfiles ermittelt das auf diesem Server wirksame Profil je Konto und
// richtet die dafür nötigen Gruppen und sudoers-Dateien ein.
//
// Liefert die Zuordnung Benutzername → Profil (nil = keines) und den Bericht.
// Die Zuordnung ist nur dann nil, wenn sie sich nicht ermitteln ließ; scheitert
// erst der Server, kommt sie zusammen mit dem Fehler.
func (s *ProvisioningService) applyProfiles(conn sshx.Conn, server *domain.Server, users []domain.LinuxUser) (map[string]*domain.PrivilegeProfile, string, error) {
	byUser := make(map[string]*domain.PrivilegeProfile, len(users))
	if s.profiles == nil {
		return byUser, "", nil // ohne Profil-Repository gilt das alte sudo-Bit
	}
	effective, err := s.linux.EffectiveProfilesForServer(server.ID)
	if err != nil {
		return nil, "", fmt.Errorf("berechtigungsprofile ermitteln: %w", err)
	}
	cache := make(map[uint]*domain.PrivilegeProfile, len(effective))
	for i := range users {
		id, ok := effective[users[i].ID]
		if !ok {
			continue
		}
		if _, loaded := cache[id]; !loaded {
			profile, err := s.profiles.FindByID(id)
			if err != nil {
				return nil, "", fmt.Errorf("berechtigungsprofil %d laden: %w", id, err)
			}
			cache[id] = profile
		}
		byUser[users[i].Username] = cache[id]
	}

	// Regelbausteine für die Distributions-Familie DIESES Servers auflösen -
	// derselbe Baustein ergibt auf Debian und RHEL unterschiedliche Zeilen.
	// Auch ohne eigene Profile geht es weiter: Ein Server, von dem das letzte
	// Profil abgezogen wurde, darf weder dessen Gruppe und sudoers-Datei noch
	// dessen Verzeichnisrechte behalten.
	family := pkgFamily(server.PackageManager)
	wanted := ownProfiles(byUser)
	expanded := make([]*domain.PrivilegeProfile, 0, len(wanted))
	names := make([]string, 0, len(wanted))
	var notes []string
	for _, profile := range wanted {
		resolved, blockNotes := expandProfile(profile, family)
		expanded = append(expanded, resolved)
		names = append(names, profile.Name)
		notes = append(notes, blockNotes...)
	}
	paths, err := s.planPathRules(server, expanded)
	if err != nil {
		return nil, "", err
	}
	// Verzeichnisrechte ZUERST zurücknehmen, solange die Gruppe noch besteht:
	// setfacl kennt sie nur beim Namen. Nach dem Aufräumen (groupdel) blieb der
	// Eintrag an der nackten GID hängen, und eine später angelegte Gruppe mit
	// derselben GID erbte die Rechte.
	//
	// Ab hier scheitert nichts mehr das Ganze: Die Konten bekommen ihre
	// Zuordnung in jedem Fall, die Fehler werden gesammelt.
	var failed []error
	if err := paths.runRevokes(conn, server); err != nil {
		failed = append(failed, err)
	}
	groupNotes, err := applyProfileGroups(conn, server, paths.openGroups(expanded))
	if err != nil {
		failed = append(failed, err)
	}
	report := ""
	if len(expanded) > 0 && err == nil {
		report = "Berechtigungsprofile eingerichtet: " + strings.Join(names, ", ") + "\n"
		for _, note := range append(notes, groupNotes...) {
			report += "  " + note + "\n"
		}
	}
	// Vergeben danach: Die Rechte hängen an der Profilgruppe, die im Schritt
	// davor entstanden ist.
	pathReport, err := s.grantPathRules(conn, server, paths)
	if err != nil {
		failed = append(failed, err)
	}
	return byUser, report + pathReport, errors.Join(failed...)
}

// applyProfileGroups richtet Gruppen und sudoers-Dateien der Profile ein und
// räumt nicht mehr gebrauchte ab. Eingeschränkter Modus: dieselbe Wirkung über
// den validierenden Helper statt über ein Root-Shell-Skript. Liefert die
// Hinweise für den Bericht.
func applyProfileGroups(conn sshx.Conn, server *domain.Server, profiles []*domain.PrivilegeProfile) ([]string, error) {
	if !server.RestrictedSudo {
		out, code, runErr := conn.Run(privRun(server, profileApplyScript(profiles)))
		if runErr != nil || code != 0 {
			return nil, profileScriptError(runErr, code, out)
		}
		return pauschalRegelHinweise(out), nil
	}
	var notes []string
	accepted := make([]*domain.PrivilegeProfile, 0, len(profiles))
	for _, profile := range profiles {
		kept, dropped := helperAcceptedRules(profile, server.HelperOutdated())
		accepted = append(accepted, kept)
		notes = append(notes, dropped...)
	}
	var failed []error
	for i, cmd := range helperProfileApplyCmds(accepted) {
		err := runProfileStep(conn, server, cmd)
		if err == nil {
			continue
		}
		failed = append(failed, err)
		// Die ersten Kommandos sind die Profile: Ein nicht eingerichtetes
		// verliert seine alte Datei. Das tut auch ein Helper, der sie bei
		// Ablehnung noch stehen lässt.
		if i < len(accepted) {
			failed = append(failed, runProfileStep(conn, server,
				helperCmd("profile-apply", accepted[i].Slug, helperB64(""))))
		}
	}
	return notes, errors.Join(failed...)
}

func runProfileStep(conn sshx.Conn, server *domain.Server, cmd string) error {
	out, code, runErr := conn.Run(privRun(server, cmd))
	if runErr != nil || code != 0 {
		return profileScriptError(runErr, code, out)
	}
	return nil
}

// helperAcceptedRules lässt im eingeschränkten Modus die Kommandos weg, die
// der Helper ablehnt: Eine einzige solche Regel ließe sonst den ganzen
// Abgleich scheitern. Jede wird gemeldet, damit niemand eine Regel sucht, die
// es auf diesem Server nicht gibt.
func helperAcceptedRules(profile *domain.PrivilegeProfile, helperOutdated bool) (*domain.PrivilegeProfile, []string) {
	var notes []string
	kept := make([]domain.ProfileSudoRule, 0, len(profile.SudoRules))
	for _, rule := range profile.SudoRules {
		if reason := helperRejects(rule.Command, helperOutdated); reason != "" {
			notes = append(notes, fmt.Sprintf("Regel %q gilt im eingeschränkten Modus nicht: %s", rule.Command, reason))
			continue
		}
		kept = append(kept, rule)
	}
	filtered := *profile
	filtered.SudoRules = kept
	return &filtered, notes
}

// helperRejects nennt den Grund, aus dem der Helper ein Kommando nicht nimmt
// (leer = er nimmt es). Bestätigte Root-gleichwertige Regeln gelten nur im
// Voll-Modus; ein Helper aus einer früheren Fassung kennt keine maskierten
// Doppelpunkte.
func helperRejects(command string, helperOutdated bool) string {
	err := domain.ValidateSudoCommand(command, false)
	var rootEquivalent *domain.ErrRootEquivalent
	switch {
	case errors.As(err, &rootEquivalent):
		return fmt.Sprintf("%s gewährt faktisch Root-Rechte (%s)", rootEquivalent.Binary, rootEquivalent.Reason)
	case errors.Is(err, domain.ErrSudoCommandNoArgs):
		return "ohne feste Argumente erlaubt sie jeden Aufruf"
	case helperOutdated && strings.Contains(command, ":"):
		return "der LCM-Helper auf diesem Server ist veraltet - bitte den Server neu verbinden"
	}
	return ""
}

// profileScriptError macht aus Fehlschlag und Ausgabe eine sprechende Meldung.
// Die Ausgabe des Zielsystems gehört dazu: Scheitert visudo, steht dort der
// Grund - ohne ihn bliebe nur „exit 1".
func profileScriptError(runErr error, code int, out string) error {
	if runErr != nil {
		return fmt.Errorf("berechtigungsprofile einrichten: %w", runErr)
	}
	return fmt.Errorf("berechtigungsprofile einrichten: exit %d: %s", code, summarize(out))
}

// ---- Regelbausteine auflösen -------------------------------------------------

// expandProfile löst die Regelbausteine eines Profils für die
// Distributionsfamilie EINES Servers auf und mischt sie unter die eigenen
// Regeln. Liefert eine Kopie des Profils und die Hinweise, die in den
// Sync-Bericht gehören.
//
// Die Familie entscheidet, weil dieselbe Aufgabe je Distribution anders
// heißt: Die Unit ist auf Debian/Ubuntu `apache2`, auf RHEL und SUSE `httpd`.
// Fehlt für die Familie eines Servers eine Variante, gilt der Baustein dort
// NICHT - und das wird gemeldet. Eine fehlende Regel heißt fehlende Rechte;
// still übersprungen sucht jemand stundenlang, warum der Dienst-Neustart nur
// auf den Debian-Servern geht.
func expandProfile(profile *domain.PrivilegeProfile, family string) (*domain.PrivilegeProfile, []string) {
	expanded := *profile
	expanded.SudoRules = append([]domain.ProfileSudoRule(nil), profile.SudoRules...)
	var notes []string
	expanded.EditRules, expanded.PathRules, notes = stillValidRules(profile)

	for i := range profile.BlockUses {
		use := &profile.BlockUses[i]
		if use.Block == nil {
			continue
		}
		variant := use.Block.VariantForFamily(family)
		if variant == nil {
			notes = append(notes, fmt.Sprintf(
				"Baustein %q gilt hier nicht: für die Distributions-Familie %q ist keine Variante hinterlegt",
				use.Block.Name, family))
			continue
		}
		values := domain.ParseBlockValues(use.Values)
		for _, cmd := range domain.BlockLines(variant.SudoCommands) {
			rendered := domain.NormalizeSudoCommand(domain.SubstituteBlockParams(cmd, values))
			// Erneut prüfen: Zwischen dem Speichern und dem Anwenden kann sich
			// der Baustein geändert haben, und ein nicht gefüllter Platzhalter
			// darf nie in einer sudoers-Datei landen.
			if err := domain.ValidateSudoCommand(rendered, false); err != nil {
				notes = append(notes, fmt.Sprintf("Regel aus Baustein %q verworfen (%v): %s", use.Block.Name, err, rendered))
				continue
			}
			runAs := variant.RunAs
			if runAs == "" {
				runAs = "root"
			}
			expanded.SudoRules = append(expanded.SudoRules, domain.ProfileSudoRule{Command: rendered, RunAs: runAs})
		}
		for _, file := range domain.BlockLines(variant.EditPaths) {
			rendered := domain.SubstituteBlockParams(file, values)
			if err := domain.ValidateEditPath(rendered); err != nil {
				notes = append(notes, fmt.Sprintf("Datei aus Baustein %q verworfen (%v): %s", use.Block.Name, err, rendered))
				continue
			}
			expanded.EditRules = append(expanded.EditRules, domain.ProfileEditRule{Path: path.Clean(rendered)})
		}
		for _, line := range domain.BlockLines(variant.PathRules) {
			rendered := domain.SubstituteBlockParams(line, values)
			mode, dir, ok := domain.ParseBlockPathRule(rendered)
			if !ok {
				notes = append(notes, fmt.Sprintf("Verzeichnisrecht aus Baustein %q verworfen (%v): %s", use.Block.Name, domain.ErrBlockPathLine, rendered))
				continue
			}
			if err := domain.ValidatePathRule(dir, mode); err != nil {
				notes = append(notes, fmt.Sprintf("Verzeichnisrecht aus Baustein %q verworfen (%v): %s", use.Block.Name, err, rendered))
				continue
			}
			expanded.PathRules = append(expanded.PathRules, domain.ProfilePathRule{Path: path.Clean(dir), Mode: mode})
		}
	}
	return &expanded, notes
}

// stillValidRules prüft die eigenen Datei- und Verzeichnisregeln beim Anwenden
// erneut. Eine Regel, die vor einer verschärften Prüfung gespeichert wurde -
// etwa ein Schreibrecht auf /etc/systemd -, darf nicht weiter wirken, nur weil
// sie schon in der Datenbank steht. Sie fällt weg und wird gemeldet; ein
// zuvor gesetztes Verzeichnisrecht nimmt der Abgleich danach zurück.
func stillValidRules(profile *domain.PrivilegeProfile) ([]domain.ProfileEditRule, []domain.ProfilePathRule, []string) {
	var notes []string
	edits := make([]domain.ProfileEditRule, 0, len(profile.EditRules))
	for _, rule := range profile.EditRules {
		if err := domain.ValidateEditPath(rule.Path); err != nil {
			notes = append(notes, fmt.Sprintf("Datei %s verworfen (%v)", rule.Path, err))
			continue
		}
		rule.Path = path.Clean(rule.Path)
		edits = append(edits, rule)
	}
	paths := make([]domain.ProfilePathRule, 0, len(profile.PathRules))
	for _, rule := range profile.PathRules {
		if err := domain.ValidatePathRule(rule.Path, rule.Mode); err != nil {
			notes = append(notes, fmt.Sprintf("Verzeichnisrecht %s verworfen (%v)", rule.Path, err))
			continue
		}
		rule.Path = path.Clean(rule.Path)
		paths = append(paths, rule)
	}
	return edits, paths, notes
}

// ---- Verzeichnisrechte (POSIX-ACL) -------------------------------------------

// aclProbeScript prüft, ob ACLs auf diesem System TATSÄCHLICH wirken: Ein
// Eintrag wird auf einem Wegwerf-Verzeichnis gesetzt und sofort wieder
// entfernt.
//
// Das Werkzeug allein genügt nicht. Auf ZFS ohne `acltype=posixacl`, auf
// NFS-Mounts und in manchen Container-Overlays ist setfacl vorhanden und
// bewirkt nichts - LCM meldete dann „Rechte gesetzt", ohne dass jemand welche
// hätte.
const aclProbeScript = `d=$(mktemp -d 2>/dev/null) || exit 0; ` +
	`setfacl -m g:root:rx "$d" >/dev/null 2>&1 && getfacl -p "$d" 2>/dev/null | grep -q '^group:root:' && echo acl-ok; ` +
	`rm -rf "$d"`

// aclSpecFor übersetzt einen Regel-Modus in die ACL-Rechte.
//
// Großes X statt x: Es setzt das Ausführ-/Durchgangsrecht nur auf
// Verzeichnisse und auf Dateien, die es ohnehin schon tragen - sonst würde
// eine Freigabe jede Textdatei im Baum ausführbar machen.
func aclSpecFor(mode string) string {
	switch mode {
	case domain.PathModeReadWrite:
		return "rwX"
	case domain.PathModeDeny:
		return "---"
	default:
		return "rX"
	}
}

// profilePathScript setzt die Verzeichnisrechte eines Profils.
//
// Zwei Eigenheiten, die im Code stehen müssen:
//
//   - `-P` (physical): Ohne das folgt setfacl Symlinks. Ein Benutzer mit
//     Schreibrecht im freigegebenen Baum könnte vor dem nächsten Abgleich
//     einen Link auf /etc legen und bekäme dessen Ziel mitfreigegeben. Gegen
//     Links weiter oben und gegen Tausch während des Durchlaufs sichert
//     lcm_path_acl (path_binding.go).
//   - Die Default-ACL (`-d`) ist die Vererbung: Was unter dem Pfad NEU
//     entsteht, erbt die Rechte automatisch. Das `-R` zieht einmalig den
//     Bestand nach. Eine Verweigerung vererbt nichts und entfernt, was eine
//     Freigabe darüber dort an Vererbung hinterlassen hat.
func profilePathScript(profile *domain.PrivilegeProfile) string {
	group := domain.ProfileGroupName(profile.Slug)
	var calls []string
	for _, rule := range sortedPathRules(profile.PathRules) {
		// Ein fehlender Pfad ist kein Fehler des Profils - er wird gemeldet
		// und übersprungen, damit ein einzelnes Verzeichnis nicht den ganzen
		// Abgleich anhält.
		calls = append(calls, pathACLStep(group, aclSpecFor(rule.Mode), rule.Path))
	}
	return pathACLCall(calls...)
}

func pathACLStep(group, spec, dir string) string {
	return fmt.Sprintf("lcm_path_acl %s %s %s || LCM_RC=1", group, spec, shellQuote(dir))
}

// sortedPathRules ordnet die Regeln so, dass die speziellere zuletzt wirkt:
// Jede Regel wird rekursiv gesetzt, ein Elternpfad nach seinem Unterpfad nähme
// dessen Verweigerung wieder zurück. Bei gleichem Pfad gewinnt die
// Verweigerung.
func sortedPathRules(rules []domain.ProfilePathRule) []domain.ProfilePathRule {
	sorted := slices.Clone(rules)
	depth := func(rule domain.ProfilePathRule) int { return strings.Count(path.Clean(rule.Path), "/") }
	rank := map[string]int{domain.PathModeRead: 0, domain.PathModeReadWrite: 1, domain.PathModeDeny: 2}
	slices.SortStableFunc(sorted, func(a, b domain.ProfilePathRule) int {
		return cmp.Or(cmp.Compare(depth(a), depth(b)), cmp.Compare(rank[a.Mode], rank[b.Mode]))
	})
	return sorted
}

// removeProfilePathScript nimmt die ACL-Einträge eines Profils auf einem Pfad
// zurück - für Pfade, die aus dem Profil verschwunden sind. Scheitert das,
// endet das Skript mit Fehler.
//
// Anders als bei den sudoers-Dateien lässt sich das NICHT am Server ablesen:
// ACL-Einträge tragen keinen Kommentar und keine Namenskonvention, über die
// man sie aufzählen könnte. Deshalb merkt sich LCM, welche Pfade es je Server
// gesetzt hat (AppliedProfilePath).
func removeProfilePathScript(slug, dir string) string {
	return pathACLCall(pathACLStep(domain.ProfileGroupName(slug), "remove", dir))
}

// pathPlan ist der Abgleich der Verzeichnisrechte eines Servers, getrennt in
// Rücknahme und Vergabe: Zurückgenommen wird vor dem Aufräumen der Gruppen,
// vergeben nach ihrem Anlegen.
type pathPlan struct {
	soll   []domain.AppliedProfilePath
	revoke []pathRevoke
	grant  []string
	// open sind die Einträge, deren Rücknahme noch aussteht. Sie bleiben
	// gemerkt, und ihre Gruppe bleibt bestehen: setfacl kennt sie nur beim
	// Namen.
	open []domain.AppliedProfilePath
	// stuck meldet Rücknahmen, die auf diesem Server gerade nicht möglich sind.
	stuck []error
	// report sammelt, was übersprungen wurde und warum.
	report string
	// apply ist gesetzt, wenn der Server ACLs trägt und es etwas abzugleichen
	// gibt - erst dann wird soll fortgeschrieben.
	apply bool
}

// pathRevoke ist ein zurückzunehmender Eintrag samt Kommando.
type pathRevoke struct {
	row  domain.AppliedProfilePath
	step string
}

// runRevokes nimmt jeden Eintrag einzeln zurück; gescheiterte bleiben offen.
func (p *pathPlan) runRevokes(conn sshx.Conn, server *domain.Server) error {
	failed := slices.Clone(p.stuck)
	for _, revoke := range p.revoke {
		if _, err := runPathStep(conn, server, revoke.step); err != nil {
			failed = append(failed, fmt.Errorf("verzeichnisrecht auf %s nicht zurückgenommen: %w", revoke.row.Path, err))
			p.open = append(p.open, revoke.row)
		}
	}
	return errors.Join(failed...)
}

// openGroups ergänzt die Profile um die Gruppen ausstehender Rücknahmen: ohne
// Regeln, damit keine sudo-Rechte zurückkommen, nur damit die Gruppe bleibt.
func (p *pathPlan) openGroups(profiles []*domain.PrivilegeProfile) []*domain.PrivilegeProfile {
	known := map[string]bool{}
	for _, profile := range profiles {
		known[profile.Slug] = true
	}
	all := slices.Clone(profiles)
	for _, row := range p.open {
		if row.Slug != "" && !known[row.Slug] {
			known[row.Slug] = true
			all = append(all, &domain.PrivilegeProfile{Slug: row.Slug})
		}
	}
	return all
}

// rows ist der fortzuschreibende Stand: das Soll und was noch offen ist.
func (p *pathPlan) rows() []domain.AppliedProfilePath {
	rows := slices.Clone(p.soll)
	for _, row := range p.open {
		row.ID = 0
		rows = append(rows, row)
	}
	return rows
}

// planPathRules plant die Verzeichnisrechte der auf diesem Server wirksamen
// Profile und die Rücknahme dessen, was aus den Profilen verschwunden ist.
//
// Übersprungen wird sichtbar: Ohne nutzbare ACLs bleiben die Pfadregeln eines
// Profils wirkungslos - das gehört in den Bericht, damit sich niemand auf
// Rechte verlässt, die es dort nicht gibt.
func (s *ProvisioningService) planPathRules(server *domain.Server, wanted []*domain.PrivilegeProfile) (*pathPlan, error) {
	previous, err := s.profiles.AppliedPathsForServer(server.ID)
	if err != nil {
		return nil, err
	}
	wanted, skipped := withoutServiceHome(server, wanted)
	plan := &pathPlan{report: skipped}
	for _, profile := range wanted {
		for _, rule := range profile.PathRules {
			plan.soll = append(plan.soll, domain.AppliedProfilePath{
				ServerID: server.ID, ProfileID: profile.ID, Slug: profile.Slug, Path: rule.Path, Mode: rule.Mode,
			})
		}
	}
	if len(plan.soll) == 0 && len(previous) == 0 {
		return plan, nil
	}
	if !server.ACLUsable {
		if len(plan.soll) > 0 {
			hint := "das Paket acl fehlt"
			if server.HasACL {
				hint = "das Dateisystem trägt keine ACLs (z.B. ZFS ohne acltype=posixacl)"
			}
			plan.report += fmt.Sprintf("Verzeichnisrechte übersprungen - %s. Die Pfadregeln der Profile wirken auf diesem Server NICHT.\n", hint)
		}
		for _, old := range previous {
			old.Slug = s.appliedSlug(old)
			plan.open = append(plan.open, old)
			if !pathStillWanted(old, plan.soll) {
				plan.stuck = append(plan.stuck, fmt.Errorf(
					"verzeichnisrecht auf %s nicht zurückgenommen: ACLs sind auf diesem Server nicht nutzbar", old.Path))
			}
		}
		return plan, nil
	}
	plan.apply = true
	// Ein entfernter Pfad darf keinen Zugriff überleben.
	for _, old := range previous {
		if pathStillWanted(old, plan.soll) {
			continue
		}
		slug := s.appliedSlug(old)
		if slug == "" {
			plan.report += fmt.Sprintf("Verzeichnisrecht auf %s NICHT zurückgenommen: Profil #%d ist gelöscht, "+
				"seine Gruppe ist nicht überliefert. Bitte auf dem Server prüfen (getfacl -p %s).\n", old.Path, old.ProfileID, old.Path)
			continue
		}
		old.Slug = slug
		plan.revoke = append(plan.revoke, pathRevoke{row: old, step: revokePathStep(server, slug, old.Path)})
	}
	for _, profile := range wanted {
		plan.grant = append(plan.grant, grantPathSteps(server, profile)...)
	}
	return plan, nil
}

// appliedSlug liefert die Gruppe eines gesetzten Eintrags. Einträge aus der
// Zeit vor dem gespeicherten Slug kennen nur das Profil - besteht es noch,
// folgt der Name daraus (der Slug ist unveränderlich).
func (s *ProvisioningService) appliedSlug(applied domain.AppliedProfilePath) string {
	if applied.Slug != "" {
		return applied.Slug
	}
	profile, err := s.profiles.FindByID(applied.ProfileID)
	if err != nil {
		return ""
	}
	return profile.Slug
}

// revokePathStep nimmt die ACL einer Profilgruppe auf einem Pfad zurück - im
// eingeschränkten Modus über den Helper, denn setfacl auf fremden Dateien
// braucht root.
func revokePathStep(server *domain.Server, slug, dir string) string {
	// Ältere Einträge stehen womöglich mit Schrägstrich am Ende da; der
	// Helper nimmt nur die kurze Form an.
	if strings.HasPrefix(dir, "/") {
		dir = path.Clean(dir)
	}
	if server.RestrictedSudo {
		return helperCmd("profile-acl", "remove", slug, "-", dir)
	}
	return removeProfilePathScript(slug, dir)
}

// grantPathSteps setzt die Verzeichnisrechte eines Profils (eingeschränkt:
// je Regel ein Helper-Aufruf).
func grantPathSteps(server *domain.Server, profile *domain.PrivilegeProfile) []string {
	if len(profile.PathRules) == 0 {
		return nil
	}
	if !server.RestrictedSudo {
		return []string{profilePathScript(profile)}
	}
	steps := make([]string, 0, len(profile.PathRules))
	for _, rule := range sortedPathRules(profile.PathRules) {
		steps = append(steps, helperCmd("profile-acl", "set", profile.Slug, rule.Mode, rule.Path))
	}
	return steps
}

// runPathStep führt einen Schritt aus.
func runPathStep(conn sshx.Conn, server *domain.Server, step string) (string, error) {
	out, code, runErr := conn.Run(privRun(server, step))
	if runErr != nil || code != 0 {
		return "", profileScriptError(runErr, code, out)
	}
	return out, nil
}

// grantPathRules vergibt die geplanten Verzeichnisrechte und schreibt den
// neuen Stand fort.
func (s *ProvisioningService) grantPathRules(conn sshx.Conn, server *domain.Server, plan *pathPlan) (string, error) {
	if !plan.apply {
		return plan.report, nil
	}
	var out strings.Builder
	var failed []error
	for _, step := range plan.grant {
		stepOut, err := runPathStep(conn, server, step)
		if err != nil {
			failed = append(failed, err)
		}
		out.WriteString(stepOut)
	}
	// Auch nach einem Fehler festhalten, was gesetzt sein kann: Ein zu viel
	// gemerkter Pfad wird nur einmal mehr zurückgenommen, ein vergessener bliebe.
	if err := s.profiles.ReplaceAppliedPaths(server.ID, plan.rows()); err != nil {
		failed = append(failed, err)
	}
	if len(failed) > 0 {
		return plan.report, errors.Join(failed...)
	}
	report := plan.report + fmt.Sprintf("Verzeichnisrechte gesetzt: %d Pfad(e)\n", len(plan.soll))
	// Meldungen des Skripts (fehlender Pfad, Symlink) gehören in den Bericht.
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			report += "  " + line + "\n"
		}
	}
	return report, nil
}

// withoutServiceHome lässt die Verzeichnisrechte weg, die das Home des
// Service-Users dieses Servers erfassen: Seine authorized_keys sind der Zugang
// von LCM. Den Standardnamen sperrt schon die Prüfung beim Speichern; ein
// abweichend benannter Service-User ist erst hier bekannt.
func withoutServiceHome(server *domain.Server, profiles []*domain.PrivilegeProfile) ([]*domain.PrivilegeProfile, string) {
	if server.ServiceUser == "" {
		return profiles, ""
	}
	home := "/home/" + server.ServiceUser
	var report string
	out := make([]*domain.PrivilegeProfile, 0, len(profiles))
	for _, profile := range profiles {
		filtered := *profile
		filtered.PathRules = nil
		for _, rule := range profile.PathRules {
			if domain.GrantReaches(rule.Path, rule.Mode, home) {
				report += fmt.Sprintf("Verzeichnisrecht auf %s übersprungen: es erfasst das Home des Service-Users (%s)\n", rule.Path, home)
				continue
			}
			filtered.PathRules = append(filtered.PathRules, rule)
		}
		out = append(out, &filtered)
	}
	return out, report
}

// pathStillWanted meldet, ob ein zuvor gesetzter Pfad weiterhin gefordert ist.
func pathStillWanted(old domain.AppliedProfilePath, soll []domain.AppliedProfilePath) bool {
	for _, want := range soll {
		if want.ProfileID == old.ProfileID && want.Path == old.Path && want.Mode == old.Mode {
			return true
		}
	}
	return false
}

// InstallACLSupport installiert das Paket `acl` auf einem Server.
//
// Nie ungefragt: Der Server zeigt den Hinweis, der Betreiber drückt den Knopf.
// Der Paketname ist auf allen fünf Paketverwaltungen derselbe. Ob es danach
// wirklich trägt, entscheidet der nächste Scan über die ACL-Probe - auf ZFS
// ohne acltype=posixacl bleibt es auch mit installiertem Paket wirkungslos.
func (s *ServerService) InstallACLSupport(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	return s.runPlanned(scope, id, actor, s.planACLSupport)
}

// planACLSupport baut die Installation des Pakets acl - für den Lauf und die
// Befehlsvorschau gleich.
func (s *ServerService) planACLSupport(server *domain.Server) (packagePlan, error) {
	return s.newPackagePlan(server, domain.RuleTypeScript,
		"ACL-Unterstützung installieren (Paket acl)",
		func(mgr string) string { return pkgInstallScript(mgr, []string{"acl"}) })
}

// ---- Kontotyp „nur Dateizugriff" ---------------------------------------------

// profileSSHDPath ist das von LCM verwaltete sshd-Drop-in der Profile.
const profileSSHDPath = "/etc/ssh/sshd_config.d/70-lcm-profiles.conf"

// profileSSHDContent baut das Drop-in für die Profile mit Kontotyp „nur
// Dateizugriff".
//
// ForceCommand internal-sftp beantwortet die Frage „welche Programme darf
// jemand starten" endgültig mit: keine. internal-sftp steckt im sshd selbst -
// es muss nichts kopiert und nichts gepflegt werden. Sichtbar bleibt, was die
// Verzeichnisrechte hergeben.
//
// Das abschließende `Match all` ist Pflicht und kein Schönheitsfehler: Die
// Include-Zeile steht in sshd_config GANZ OBEN, und ein Match-Block gilt bis
// zum nächsten Match. Ohne den Abschluss rutschte die gesamte restliche
// Konfiguration der Hauptdatei ungewollt in diesen Block.
//
// Bewusst OHNE ChrootDirectory: Ein Chroot versteckt genau die Verzeichnisse,
// die das Profil per ACL freigibt - die Daten müssten dafür ins Jail gespiegelt
// oder hineingemountet werden. Ohne Chroot begrenzt das Dateisystem, und das
// ist derselbe Maßstab wie bei allen anderen Profilrechten.
func profileSSHDContent(profiles []*domain.PrivilegeProfile) string {
	var blocks []string
	for _, profile := range profiles {
		if profile.AccountType != domain.AccountTypeSFTP {
			continue
		}
		blocks = append(blocks, strings.Join([]string{
			"Match Group " + domain.ProfileGroupName(profile.Slug),
			"    ForceCommand internal-sftp",
			// TCP allein genügt nicht: Unix-Sockets, Agent und Tunnel haben
			// eigene Schalter.
			"    AllowTcpForwarding no",
			"    AllowStreamLocalForwarding no",
			"    AllowAgentForwarding no",
			"    PermitTunnel no",
			"    X11Forwarding no",
			"    PermitTTY no",
		}, "\n"))
	}
	if len(blocks) == 0 {
		return ""
	}
	head := "# LCM - Berechtigungsprofile mit Kontotyp „nur Dateizugriff\".\n" +
		"# Von LCM verwaltet; nicht von Hand bearbeiten.\n"
	// Match all schließt ab - siehe oben.
	return head + strings.Join(blocks, "\n\n") + "\n\nMatch all\n"
}

// profileSSHDScript schreibt oder entfernt das Drop-in - mit Sicherung,
// `sshd -t` und Rollback.
//
// Ein Fehler in der sshd-Konfiguration sperrt nicht nur die Benutzer aus,
// sondern auch LCMs eigenen Zugang. Deshalb dasselbe Muster wie beim
// SSH-Härten: erst sichern, prüfen, neu laden - und bei Fehlschlag zurück.
//
// Neu geladen wird über sshdReloadScript, nicht über ein nacktes
// `systemctl reload`: Bei socket-aktiviertem sshd (Debian 13) scheitert der
// Reload am eigenen Bind, ssh.service bleibt `failed` und /run/sshd
// verschwindet. Dieser Abgleich läuft bei jedem Provisioning, auch ohne
// SFTP-Profil (dann wird nur das Drop-in entfernt), und traf so jeden Server
// mit ssh.socket. Ein Fehlschlag des Neuladens bleibt wie bisher folgenlos:
// die Konfiguration hat `sshd -t` bestanden.
func profileSSHDScript(profiles []*domain.PrivilegeProfile) string {
	content := profileSSHDContent(profiles)
	steps := []string{
		fmt.Sprintf("cp -a %s %s.lcmbak 2>/dev/null || true", profileSSHDPath, profileSSHDPath),
	}
	if content == "" {
		// Ohne sshd und Drop-in gibt es nichts zu prüfen (Rechner mit Agent).
		steps = append([]string{fmt.Sprintf("[ -f %s ] || command -v sshd >/dev/null 2>&1 || exit 0", profileSSHDPath)}, steps...)
		steps = append(steps, fmt.Sprintf("rm -f %s", profileSSHDPath))
	} else {
		// Ohne Include-Zeile liest sshd das Drop-in nicht (openSUSE).
		steps = append(steps,
			"( "+sshdEnsureIncludeScript+" ) || exit 1",
			"install -d -m 755 /etc/ssh/sshd_config.d",
			writeFileB64(content, profileSSHDPath),
			fmt.Sprintf("chmod 644 %s", profileSSHDPath))
	}
	steps = append(steps, strings.Join([]string{
		"if { mkdir -p /run/sshd 2>/dev/null; sshd -t 2>/dev/null; }; then",
		fmt.Sprintf("  rm -f %s.lcmbak;", profileSSHDPath),
		"  " + sshdReloadScript + " >/dev/null 2>&1 || true;",
		"else",
		fmt.Sprintf("  mv %s.lcmbak %s 2>/dev/null || rm -f %s;", profileSSHDPath, profileSSHDPath, profileSSHDPath),
		"  echo 'sshd lehnt die konfiguration ab - zurückgerollt' >&2;",
		"  exit 1;",
		"fi",
	}, " "))
	return strings.Join(steps, "\n")
}

// nologinShellStep setzt die Login-Shell eines Kontos auf nologin.
//
// Der Pfad weicht je Distribution ab (/usr/sbin/nologin, /sbin/nologin), und
// auf BusyBox gibt es ihn gar nicht - dann tut /bin/false denselben Dienst.
func nologinShellStep(username string) string {
	return fmt.Sprintf(
		"NOLOGIN=$(command -v nologin 2>/dev/null || true); "+
			"[ -n \"$NOLOGIN\" ] || { [ -x /usr/sbin/nologin ] && NOLOGIN=/usr/sbin/nologin; }; "+
			"[ -n \"$NOLOGIN\" ] || { [ -x /sbin/nologin ] && NOLOGIN=/sbin/nologin; }; "+
			"[ -n \"$NOLOGIN\" ] || NOLOGIN=/bin/false; "+
			"usermod -s \"$NOLOGIN\" %s 2>/dev/null || true", username)
}

// pauschalRegelHinweise wandelt die Marker des Anwenden-Skripts in Klartext.
func pauschalRegelHinweise(ausgabe string) []string {
	var hinweise []string
	for _, line := range strings.Split(ausgabe, "\n") {
		datei, found := strings.CutPrefix(strings.TrimSpace(line), "LCM-PAUSCHALREGEL: ")
		if !found {
			continue
		}
		hinweise = append(hinweise, "Achtung: "+datei+" erlaubt JEDEM Benutzer alles "+
			"(\"ALL ALL=(ALL) ALL\", Voreinstellung von openSUSE). Das Profil gilt "+
			"zusätzlich, begrenzt aber nicht - \"sudo -l\" zeigt deshalb auch \"(ALL) ALL\". "+
			"Ohne root-Passwort kommt dort niemand durch; wer das Konto wirklich "+
			"einschränken will, muss die Zeile auf dem Server selbst entfernen.")
	}
	return hinweise
}
