package services

import (
	"fmt"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Pläne der Paket-Aktionen.
//
// Jede Aktion, die auf dem Server ein Skript ausführt, baut es in einem
// planX-Schritt. Lauf und Befehlsvorschau (action_preview.go) rufen denselben
// Schritt auf: Die Vorschau kann deshalb nichts anderes zeigen, als der Lauf
// tatsächlich absetzt. Alle Prüfungen der Aktion (Schutzlisten, Pins,
// Unterstützung der Paketverwaltung) sitzen im Plan und gelten damit für
// beide.

// packagePlan beschreibt, was eine Paket-Aktion auf dem Server ausführt.
type packagePlan struct {
	jobType string
	name    string // Anzeigename des Jobs (ohne " @ Server")
	script  string // unverpackt; der Lauf übergibt rootSecretCmd(server, script, secret)
	secret  string // liest das Skript von stdin ($LCM_LINE); meist leer
}

// newPackagePlan baut das Skript für die erkannte Paketverwaltung des Servers.
// RouterOS hat keine (Linux-)Paketverwaltung - alle paketbasierten Aktionen
// (Updates, Tool-Installationen) sind dort nicht anwendbar. Zentraler
// Sperrpunkt, bevor ein sinnloser Job startet.
//
// Auf dem LCM-Host läuft ein Lauf, der Pakete einspielt, abgekoppelt von der
// SSH-Sitzung (lcmHostPackageScript) - sonst nähme der Neustart, den das
// Paket lcm auslöst, apt mitten im Lauf mit.
func (s *ServerService) newPackagePlan(server *domain.Server, jobType, name string, build func(mgr string) string) (packagePlan, error) {
	p, err := s.basePackagePlan(server, jobType, name, build)
	if err != nil {
		return p, err
	}
	p.script = lcmHostPackageScript(server, jobType, p.script)
	return p, nil
}

// basePackagePlan ist newPackagePlan ohne das Abkoppeln auf dem LCM-Host -
// für Skripte, die das selbst erledigen (Selbst-Update, RunLcmHostJob).
func (s *ServerService) basePackagePlan(server *domain.Server, jobType, name string, build func(mgr string) string) (packagePlan, error) {
	if err := ensureNotRouterOS(server); err != nil {
		return packagePlan{}, err
	}
	script := build(server.PackageManager)
	if jobType == domain.RuleTypeUpdate {
		script = aptUpgradeEnv(s.settings, s.servers, server) + script
	}
	return packagePlan{jobType: jobType, name: name, script: script}, nil
}

// runPlanned prüft den Zugriff, plant die Aktion und startet sie als Job.
func (s *ServerService) runPlanned(scope repositories.AccessScope, id uint, actor string, plan func(*domain.Server) (packagePlan, error)) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	p, err := plan(server)
	if err != nil {
		return nil, err
	}
	return s.startPlan(server, p, actor)
}

// startPlan legt den Job an (Concurrency-Lock pro Server) und führt den Plan
// asynchron aus.
func (s *ServerService) startPlan(server *domain.Server, plan packagePlan, actor string) (*domain.Job, error) {
	job, err := s.jobs.Start(&server.ID, nil, plan.jobType, plan.name+" @ "+server.Name, actor)
	if err != nil {
		return nil, err // u.a. ErrServerBusy → der Controller mappt auf 409
	}
	s.audit.Log(actor, "server.package-update", "server", server.ID, plan.name)
	return startJob(s.jobs, "job:package", job, func() {
		s.runPackageJob(job, server, plan, actor)
	}), nil
}

func (s *ServerService) planUpgradeAll(server *domain.Server) (packagePlan, error) {
	return s.newPackagePlan(server, domain.RuleTypeUpdate,
		"Alle Pakete aktualisieren", s.keepFrozen(server, pkgUpgradeAllScript))
}

func (s *ServerService) planRefresh(server *domain.Server) (packagePlan, error) {
	return s.newPackagePlan(server, domain.RuleTypePackageScan,
		"Paketliste aktualisieren", pkgRefreshScript)
}

func (s *ServerService) planUpgradeSecurity(server *domain.Server) (packagePlan, error) {
	return s.newPackagePlan(server, domain.RuleTypeSecurity,
		"Security-Updates einspielen", s.keepFrozen(server, pkgSecurityUpgradeScript))
}

// keepFrozen lässt einen Lauf über alle Pakete die eingefrorenen Versionen
// stehen.
func (s *ServerService) keepFrozen(server *domain.Server, build func(mgr string) string) func(mgr string) string {
	pins := s.effectivePins(server)
	return func(mgr string) string { return upgradeWithPins(server.RestrictedSudo, mgr, pins, build(mgr)) }
}

// planAutoremove: Die gesetzten Paket-Pins werden dabei durchgesetzt. Bei apt
// und dnf schreibt der Lauf zuerst die Schutzdatei (die Paketverwaltung
// respektiert sie dann selbst), bei zypper und pacman - die keine solche Datei
// kennen - wird die Kandidatenliste um die geschützten Pakete gekürzt. Ohne das
// räumte der Lauf weiterhin ältere Kernel weg.
func (s *ServerService) planAutoremove(server *domain.Server) (packagePlan, error) {
	pins := s.effectivePins(server)
	build := func(mgr string) string { return autoremoveScript(server.RestrictedSudo, mgr, pins) }
	return s.newPackagePlan(server, domain.RuleTypeAutoremove,
		"Nicht mehr benötigte Pakete entfernen", build)
}

// autoremoveScript räumt auf und setzt dabei die Pins durch - für den Klick und
// die Regel gleich.
func autoremoveScript(restricted bool, mgr string, pins []domain.PackagePin) string {
	if len(pins) == 0 {
		return pkgAutoremoveScript(mgr)
	}
	// Erst schützen, dann aufräumen - in dieser Reihenfolge, sonst ist die
	// Schutzdatei beim Lauf noch nicht da.
	return pkgPinScript(restricted, mgr, pins) + "\n" + pkgAutoremoveScriptWithPins(mgr, pins)
}

// removePackagesJobPrefix beginnt den Namen eines gezielten Entfernens. Es
// trägt den Job-Typ des Aufräumens; am Namen unterscheidet retryPlanFor beides.
const removePackagesJobPrefix = "Pakete entfernen: "

// planRemove: Geschützte Systempakete werden abgelehnt, ebenso Pakete, auf
// denen ein Pin „nicht entfernen" liegt - sonst schützte er nur gegen den
// Aufräum-Lauf und der Klick daneben entfernte das Paket doch. Was die
// Paketverwaltung darüber hinaus mitnähme, prüft das Skript selbst
// (pkgGuardedRemoveScript).
func (s *ServerService) planRemove(server *domain.Server, names []string) (packagePlan, error) {
	clean, err := parsePackageNames(strings.Join(names, " "))
	if err != nil {
		return packagePlan{}, err
	}
	for _, n := range clean {
		if isProtectedPackage(n) {
			return packagePlan{}, fmt.Errorf("%w: %s", ErrProtectedPackage, n)
		}
	}
	pins := s.effectivePins(server)
	for _, pin := range pins {
		if !pin.NoRemove {
			continue
		}
		for _, n := range clean {
			if pin.Matches(n) {
				return packagePlan{}, fmt.Errorf("%w: %s (Pin: %s)", ErrPinnedPackage, n, pin.Name)
			}
		}
	}
	if err := s.checkInstalled(server, clean); err != nil {
		return packagePlan{}, err
	}
	build := func(mgr string) string { return pkgGuardedRemoveScript(mgr, clean, pins) }
	return s.newPackagePlan(server, domain.RuleTypeAutoremove,
		removePackagesJobPrefix+strings.Join(clean, ", "), build)
}

// planUpdate: Ist version gesetzt, muss names genau ein Paket enthalten.
func (s *ServerService) planUpdate(server *domain.Server, names []string, version string) (packagePlan, error) {
	if version == "" {
		clean, err := parsePackageNames(strings.Join(names, " "))
		if err != nil {
			return packagePlan{}, err
		}
		if err := s.checkUpdatable(server, clean); err != nil {
			return packagePlan{}, err
		}
		pins := s.effectivePins(server)
		build := func(mgr string) string {
			return holdPinsFirst(server.RestrictedSudo, mgr, pins, pkgUpgradePackagesScript(mgr, clean))
		}
		return s.newPackagePlan(server, domain.RuleTypePackages,
			"Pakete aktualisieren: "+strings.Join(clean, ", "), build)
	}
	if len(names) != 1 {
		return packagePlan{}, ErrVersionOnePkg
	}
	if !validPackageName(names[0]) {
		return packagePlan{}, ErrInvalidPackage
	}
	if !rePackageVersion.MatchString(version) {
		return packagePlan{}, ErrInvalidVersion
	}
	if err := s.checkUpdatable(server, names); err != nil {
		return packagePlan{}, err
	}
	pins := s.effectivePins(server)
	build := func(mgr string) string {
		return holdPinsFirst(server.RestrictedSudo, mgr, pins, pkgInstallVersionScript(mgr, names[0], version))
	}
	return s.newPackagePlan(server, domain.RuleTypePackages,
		fmt.Sprintf("Paket %s → %s", names[0], version), build)
}

// checkUpdatable: nur erfasste Pakete, und keines, dessen Version ein Pin
// einfriert. Schutzliste und „nicht entfernen" betreffen das Aktualisieren nicht.
func (s *ServerService) checkUpdatable(server *domain.Server, names []string) error {
	pins := s.effectivePins(server)
	for _, n := range names {
		if pin, held := holdPin(pins, n); held {
			return fmt.Errorf("%w: %s (Pin: %s)", ErrHeldPackage, n, pin.Name)
		}
	}
	return s.checkInstalled(server, names)
}

// checkInstalled lässt nur Namen durch, die genau so im erfassten Bestand
// stehen. Alles andere deutet die Paketverwaltung um: apt liest "paket+" als
// Installationswunsch und einen Namen mit "." als Muster, dnf und zypper lösen
// "name.arch" und "name-version" auf - an Schutzliste und Pins vorbei.
func (s *ServerService) checkInstalled(server *domain.Server, names []string) error {
	found, missing, err := s.installedPackages(server, names)
	if err != nil || len(missing) == 0 {
		return err
	}
	if len(found) == 0 {
		count, err := s.servers.CountPackages(server.ID)
		if err != nil {
			return err
		}
		if count == 0 {
			return ErrNoPackageInventory
		}
	}
	return fmt.Errorf("%w: %s", ErrPackageNotInstalled, strings.Join(missing, ", "))
}

// requireSnapd weist Snap-Aktionen auf Servern ohne snapd ab, statt ein
// Kommando abzusetzen, das mit „command not found" endet.
func requireSnapd(server *domain.Server) error {
	if !server.HasSnap {
		return ErrNoSnapd
	}
	return nil
}

func (s *ServerService) planSnapRefreshAll(server *domain.Server) (packagePlan, error) {
	if err := requireSnapd(server); err != nil {
		return packagePlan{}, err
	}
	return s.newPackagePlan(server, domain.RuleTypeUpdate, "Alle Snaps aktualisieren",
		func(string) string { return snapRefreshAllScript() })
}

func (s *ServerService) planSnapRefresh(server *domain.Server, names []string) (packagePlan, error) {
	clean, err := parseSnapNames(strings.Join(names, " "))
	if err != nil {
		return packagePlan{}, err
	}
	if err := requireSnapd(server); err != nil {
		return packagePlan{}, err
	}
	return s.newPackagePlan(server, domain.RuleTypePackages,
		"Snap aktualisieren: "+strings.Join(clean, ", "),
		func(string) string { return snapRefreshScript(clean) })
}

func (s *ServerService) planSnapRemove(server *domain.Server, names []string) (packagePlan, error) {
	clean, err := parseSnapNames(strings.Join(names, " "))
	if err != nil {
		return packagePlan{}, err
	}
	for _, n := range clean {
		if isProtectedSnap(n) {
			return packagePlan{}, fmt.Errorf("%w: %s", ErrProtectedSnap, n)
		}
	}
	if err := requireSnapd(server); err != nil {
		return packagePlan{}, err
	}
	return s.newPackagePlan(server, domain.RuleTypePackages,
		"Snap entfernen: "+strings.Join(clean, ", "),
		func(string) string { return snapRemoveScript(clean) })
}

// packagesRuleScript baut den Lauf einer Paket-Regel für diesen Server. Eine
// Regel gilt für viele Server: Aktualisiert wird, was hier im Bestand steht und
// nicht eingefroren ist, der Rest wird genannt. invalid ist das Skript für eine
// unbrauchbare Paketliste.
func packagesRuleScript(servers *repositories.ServerRepository, server *domain.Server, command, invalid string, pins []domain.PackagePin) string {
	names, err := parsePackageNames(command)
	if err != nil {
		return invalid
	}
	installed, err := servers.FindPackages(server.ID)
	if err != nil || len(installed) == 0 {
		return "echo 'LCM: kein Paketbestand erfasst - bitte zuerst die Paketliste aktualisieren'; exit 1"
	}
	have := make(map[string]bool, len(installed))
	for _, pkg := range installed {
		have[pkg.Name] = true
	}
	var lines, targets []string
	for _, n := range names {
		if !have[n] {
			lines = append(lines, "echo 'LCM: "+n+" steht nicht im Paketbestand - übersprungen'")
		} else if _, held := holdPin(pins, n); held {
			lines = append(lines, "echo 'LCM: "+n+" ist per Pin eingefroren - übersprungen'")
		} else {
			targets = append(targets, n)
		}
	}
	if len(targets) == 0 {
		return strings.Join(append(lines, "echo 'LCM: nichts zu aktualisieren'"), "\n")
	}
	return strings.Join(append(lines, pkgUpgradePackagesScript(server.PackageManager, targets)), "\n")
}

// ruleScript liefert das Skript einer paketbezogenen Regel samt der Umgebung
// des Voll-Updates - der Lauf der Regel (Executor) und die Vorschau lesen es
// hier. Der zweite Rückgabewert ist false für nicht-paketbezogene Typen.
func ruleScript(settings *repositories.SettingsRepository, servers *repositories.ServerRepository, server *domain.Server, rule *domain.Rule, pins []domain.PackagePin) (string, bool) {
	script, ok := scriptForRule(server.PackageManager, rule.Type, rule.Command)
	if !ok {
		return "", false
	}
	switch rule.Type {
	case domain.RuleTypeUpdate:
		script = aptUpgradeEnv(settings, servers, server) + upgradeWithPins(server.RestrictedSudo, server.PackageManager, pins, script)
	case domain.RuleTypeSecurity:
		script = upgradeWithPins(server.RestrictedSudo, server.PackageManager, pins, script)
	case domain.RuleTypeAutoremove:
		script = autoremoveScript(server.RestrictedSudo, server.PackageManager, pins)
	case domain.RuleTypePackages:
		script = holdPinsFirst(server.RestrictedSudo, server.PackageManager, pins,
			packagesRuleScript(servers, server, rule.Command, script, pins))
	}
	return lcmHostPackageScript(server, rule.Type, script), true
}
