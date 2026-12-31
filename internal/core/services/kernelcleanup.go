package services

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Alte Kernel entfernen.
//
// Jedes Kernel-Update legt einen weiteren Kernel neben die vorhandenen. Das
// ist gewollt - der vorige ist die Rueckfallebene, wenn der neue nicht bootet.
// Nach einem Jahr Updates liegen davon aber ein Dutzend in /boot, und genau
// diese Partition ist auf vielen Installationen klein. Volles /boot heisst:
// Das naechste Kernel-Update bricht ab, und zwar mitten im dpkg-Lauf.
//
// Was stehen bleibt, entscheidet domain.RemovableKernels: der laufende
// Kernel, alles Neuere und der naechstaeltere als Rueckfallebene. Dazu bleibt
// jede Fassung, von der ein Pin „nicht entfernen" ein Paket trifft.

var (
	// ErrNoOldKernels: Es gibt nichts zu entfernen.
	ErrNoOldKernels = errors.New("keine alten Kernel zum Entfernen - es bleiben ohnehin nur der laufende, neuere und die Rückfallebene")
	// ErrKernelCleanupUnsupported: Der Aufraeum-Lauf ist bisher nur fuer
	// Debian/Ubuntu/Proxmox gebaut. Ein halb passendes Kommando auf einer
	// fremden Paketverwaltung waere schlimmer als keins.
	ErrKernelCleanupUnsupported = errors.New("alte Kernel entfernen ist derzeit nur auf apt-Systemen (Debian, Ubuntu, Proxmox) möglich")
)

// reKernelReleaseSafe laesst nur Zeichen zu, die in einer Kernel-Fassung
// vorkommen. Die Werte gehen in ein Shell-Skript - was hier durchkommt, ist
// harmlos.
var reKernelReleaseSafe = regexp.MustCompile(`^[0-9][A-Za-z0-9._+-]*$`)

var (
	// reKernelCompanion: die Anhaenge, unter denen Pakete derselben Fassung
	// liegen - dieselbe Zuordnung wie im Skript (removeKernelsScript).
	reKernelCompanion = regexp.MustCompile(`^(-(unsigned|signed|dbg|dbgsym))*$`)
	// reKernelABI: die ABI-Fassung ohne die Variante.
	reKernelABI = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+`)
)

// keptKernel ist eine Fassung, die ein Pin „nicht entfernen" festhaelt.
type keptKernel struct{ release, pkg, pin string }

// kernelCleanup sagt, welche alten Fassungen gehen und welche ein Pin haelt.
type kernelCleanup struct {
	releases []string
	kept     []keptKernel
}

// summary ist der Eintrag im Audit-Protokoll.
func (c kernelCleanup) summary() string {
	out := strings.Join(c.releases, ", ")
	for _, k := range c.kept {
		out += "; per Pin behalten: " + k.release
	}
	return out
}

// belongsToKernel meldet, ob ein Paket beim Entfernen dieser Fassung mitginge.
func belongsToKernel(pkg, release string) bool {
	if i := strings.Index(pkg, "-"+release); i >= 0 && reKernelCompanion.MatchString(pkg[i+1+len(release):]) {
		return true
	}
	base := reKernelABI.FindString(release)
	return base != "" && (pkg == "linux-headers-"+base || pkg == "linux-tools-"+base || pkg == "linux-buildinfo-"+base)
}

// pinnedKernel liefert den Grund, aus dem eine Fassung bleiben muss.
func pinnedKernel(release string, names []string, pins []domain.PackagePin) (keptKernel, bool) {
	for _, name := range names {
		if !belongsToKernel(name, release) {
			continue
		}
		for _, pin := range pins {
			if pin.NoRemove && pin.Matches(name) {
				return keptKernel{release: release, pkg: name, pin: pin.Name}, true
			}
		}
	}
	return keptKernel{}, false
}

// splitPinnedKernels teilt die alten Fassungen anhand des Paketbestands.
func (s *ServerService) splitPinnedKernels(server *domain.Server, info domain.KernelInfo, releases []string, pins []domain.PackagePin) (kernelCleanup, error) {
	if len(pinNames(pins, false)) == 0 {
		return kernelCleanup{releases: releases}, nil
	}
	installed, err := s.servers.FindPackages(server.ID)
	if err != nil {
		return kernelCleanup{}, err
	}
	var names []string
	for _, p := range installed {
		names = append(names, p.Name)
	}
	for _, k := range info.Installed {
		names = append(names, k.Name)
	}
	var out kernelCleanup
	for _, release := range releases {
		if kept, ok := pinnedKernel(release, names, pins); ok {
			out.kept = append(out.kept, kept)
		} else {
			out.releases = append(out.releases, release)
		}
	}
	return out, nil
}

// RemoveOldKernels entfernt die nicht mehr benoetigten Kernel eines Servers
// samt der zu ihnen gehoerenden Pakete (Module, Header, Tools).
func (s *ServerService) RemoveOldKernels(scope repositories.AccessScope, id uint, actor string) (*domain.Job, error) {
	server, err := s.servers.FindByID(scope, id)
	if err != nil {
		return nil, err
	}
	plan, cleanup, err := s.planKernelCleanup(server)
	if err != nil {
		return nil, err
	}
	job, err := s.startPlan(server, plan, actor)
	if err != nil {
		return nil, err
	}
	s.audit.Log(actor, "server.kernel-cleanup", "server", id, cleanup.summary())
	return job, nil
}

// planKernelCleanup waehlt die zu entfernenden Kernel und baut den Lauf. Das
// Skript bekommt alle alten Fassungen und prueft die Pins am Ziel noch einmal -
// dort steht, welche Pakete wirklich dazugehoeren.
func (s *ServerService) planKernelCleanup(server *domain.Server) (packagePlan, kernelCleanup, error) {
	if err := ensureNotRouterOS(server); err != nil {
		return packagePlan{}, kernelCleanup{}, err
	}
	// Kernel-Pakete stehen auf der Schutzliste der Paketverwaltung
	// (protectedPackagePrefixes) - mit gutem Grund: Ein von Hand entferntes
	// linux-image macht die Maschine unbootbar. Diese Aktion darf sie
	// anfassen, weil SIE die Auswahl trifft und den laufenden Kernel niemals
	// enthaelt. Im eingeschraenkten Modus laeuft sie ohne Root-Shell: das
	// Skript besteht nur aus Lesebefehlen und `apt-get purge`, und apt-get
	// steht auf der sudo-Whitelist.
	if pkgFamily(server.PackageManager) != pkgApt {
		return packagePlan{}, kernelCleanup{}, ErrKernelCleanupUnsupported
	}

	info := domain.BuildKernelInfoFor(server.KernelVersion, server.Virtualization,
		domain.ParseKernelPackages(server.InstalledKernels), !server.IsAPIDevice())
	releases, err := cleanupReleases(info)
	if err != nil {
		return packagePlan{}, kernelCleanup{}, err
	}
	pins := s.effectivePins(server)
	cleanup, err := s.splitPinnedKernels(server, info, releases, pins)
	if err != nil {
		return packagePlan{}, kernelCleanup{}, err
	}

	keep, frozen := pinNames(pins, false), pinNames(pins, true)
	plan, err := s.newPackagePlan(server, domain.RuleTypePackages,
		fmt.Sprintf("Alte Kernel entfernen (%d)", len(cleanup.releases)),
		func(string) string { return removeKernelsScript(releases, keep, frozen) })
	return plan, cleanup, err
}

// cleanupReleases zieht die zu entfernenden Kernel-Fassungen aus dem Inventar
// und prueft sie.
func cleanupReleases(info domain.KernelInfo) ([]string, error) {
	if !info.Managed {
		return nil, ErrKernelCleanupUnsupported
	}
	releases := make([]string, 0, len(info.Removable))
	for _, k := range info.Removable {
		release := strings.TrimSpace(k.Release)
		if release == "" || !reKernelReleaseSafe.MatchString(release) {
			continue
		}
		releases = append(releases, release)
	}
	if len(releases) == 0 {
		return nil, ErrNoOldKernels
	}
	return releases, nil
}

// removeKernelsScript baut den Entfernungs-Lauf.
//
// Die Paketnamen werden NICHT geraten, sondern auf dem Zielsystem gesucht:
// Je nach Distribution heissen die Begleitpakete anders (linux-modules-…,
// linux-headers-…, proxmox-headers-…), und eine hier gepflegte Liste waere
// schon bei der naechsten Ubuntu-Fassung unvollstaendig.
//
// Zur Fassung gehoert nur, was mit ihr endet oder einen bekannten Anhang
// traegt: "…-generic" ist ein Teil von "…-generic-64k", und das ist ein
// anderer Kernel.
//
// keep sind die Muster der Pins „nicht entfernen": Trifft eines ein Paket
// einer Fassung, bleibt die ganze Fassung. frozen sind die eingefrorenen - sie
// dürfen weg, apt braucht dafür eine Freigabe. Was sonst per apt-mark hold
// gesperrt ist, hält ein Admin: Solche Fassungen bleiben.
//
// Zwei Sicherungen sitzen im Skript selbst, nicht nur in der Auswahl davor:
// Der laufende Kernel wird ueber `uname -r` erneut ausgeschlossen, und ein
// Lauf ohne Treffer bricht nicht ab, sondern sagt es. Die Auswahl stammt aus
// dem zuletzt erfassten Inventar - zwischen Erfassung und Ausfuehrung kann
// ein Neustart den laufenden Kernel gewechselt haben.
func removeKernelsScript(releases, keep, frozen []string) string {
	var b strings.Builder
	b.WriteString(aptPrelude)
	b.WriteString("set -ef\n")
	b.WriteString("RUNNING=$(uname -r)\n")
	b.WriteString("echo \"Laufender Kernel: $RUNNING (bleibt)\"\n")
	b.WriteString("INSTALLED=$(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\\n' 2>/dev/null | " +
		"awk '$1 ~ /^[hi]i/ && $2 ~ /^(linux|proxmox|pve)-/ {print $2}')\n")
	b.WriteString(adminHeldStep(frozen))
	b.WriteString("REL_LIST='" + strings.Join(releases, " ") + "'\n")
	// dpkg-Namen sind immer klein; Pins greifen ohne Gross- und Kleinschreibung.
	b.WriteString("PIN_LIST='" + strings.ToLower(strings.Join(keep, " ")) + "'\n")
	b.WriteString("TARGETS=\n")
	b.WriteString("BASES=\n")
	b.WriteString("for REL in $REL_LIST; do\n")
	b.WriteString("  if [ \"$REL\" = \"$RUNNING\" ]; then echo \"übersprungen: $REL ist der laufende Kernel\"; continue; fi\n")
	// BASE ist die ABI-Fassung ohne die Variante (6.8.0-40-generic-64k ->
	// 6.8.0-40). Ubuntu legt die gemeinsamen Header und Tools darunter ab.
	b.WriteString("  BASE=$(printf '%s\\n' \"$REL\" | sed -n 's/^\\([0-9]*\\.[0-9]*\\.[0-9]*-[0-9][0-9]*\\).*/\\1/p')\n")
	b.WriteString("  FOUND=$(printf '%s\\n' \"$INSTALLED\" | awk -v r=\"-$REL\" -v b=\"$BASE\" '" +
		"{i = index($0, r)} " +
		"(i && substr($0, i + length(r)) ~ /^(-(unsigned|signed|dbg|dbgsym))*$/) || " +
		"(b != \"\" && ($0 == \"linux-headers-\" b || $0 == \"linux-tools-\" b || $0 == \"linux-buildinfo-\" b))')\n")
	b.WriteString("  if [ -z \"$FOUND\" ]; then echo \"nichts installiert für $REL\"; continue; fi\n")
	b.WriteString(skipPinnedRelease)
	b.WriteString(skipHeldRelease)
	b.WriteString("  TARGETS=\"$TARGETS $FOUND\"\n")
	b.WriteString("  BASES=\"$BASES $BASE\"\n")
	b.WriteString("done\n")
	// Letzte Sicherung: Was den laufenden Kernel im Namen traegt, wird
	// aussortiert - komme es, woher es wolle.
	b.WriteString("TARGETS=$(printf '%s\\n' $TARGETS | grep -v -F \"$RUNNING\" | sort -u || true)\n")
	b.WriteString(keepSharedKernelPackages)
	b.WriteString("if [ -z \"$TARGETS\" ]; then echo 'Nichts zu entfernen.'; exit 0; fi\n")
	b.WriteString("echo 'Wird entfernt:'; printf '  %s\\n' $TARGETS\n")
	b.WriteString("lcm_apt_wait || exit $?\nlcm_dpkg_repair\n")
	b.WriteString(purgeGuardScript(keep))
	purge := "lcm_apt -y purge $TARGETS\n"
	if len(frozen) > 0 {
		purge = "allow=\n[ -z \"$(printf '%s\\n' $TARGETS | pin_match " + shellQuote(strings.Join(frozen, " ")) +
			")\" ] || allow=--allow-change-held-packages\nlcm_apt $allow -y purge $TARGETS\n"
	}
	b.WriteString(purge)
	b.WriteString("df -h /boot 2>/dev/null || true\n")
	return b.String()
}

// adminHeldStep sammelt in $ADMIN_HELD die Holds, die nicht von LCM stammen.
func adminHeldStep(frozen []string) string {
	script := "ADMIN_HELD=$(apt-mark showhold 2>/dev/null || true)\n"
	if len(frozen) == 0 {
		return script
	}
	return script + pinMatchFunc +
		"ADMIN_HELD=$(printf '%s\\n' $ADMIN_HELD | grep -vxF -e \"$(printf '%s\\n' $ADMIN_HELD | pin_match " +
		shellQuote(strings.Join(frozen, " ")) + ")\" || true)\n"
}

// skipHeldRelease ueberspringt eine Fassung mit einem Paket aus $ADMIN_HELD.
const skipHeldRelease = `  HIT=$(printf '%s\n' $FOUND | grep -xF -e "$ADMIN_HELD" | head -n 1)
  if [ -n "$HIT" ]; then echo "übersprungen: $REL - $HIT ist per apt-mark hold gesperrt"; continue; fi
`

// skipPinnedRelease ueberspringt in der Schleife eine Fassung, von deren
// Paketen ($FOUND) eines auf ein Muster in $PIN_LIST passt.
const skipPinnedRelease = `  HIT=
  for PKG in $FOUND; do
    for PIN in $PIN_LIST; do
      case "$PKG" in $PIN) HIT="$PKG ist per Pin $PIN"; break 2 ;; esac
    done
  done
  if [ -n "$HIT" ]; then echo "übersprungen: $REL - $HIT vor dem Entfernen geschützt"; continue; fi
`

// keepSharedKernelPackages nimmt die gemeinsamen Pakete einer ABI-Fassung
// wieder aus $TARGETS, solange eine Variante installiert bleibt, die sie
// braucht (linux-headers-<BASE>-<Variante> haengt an linux-headers-<BASE>).
const keepSharedKernelPackages = `KEPT=$(printf '%s\n' "$INSTALLED" | grep -v -x -F "$TARGETS" || true)
for BASE in $(printf '%s\n' $BASES | sort -u); do
  for KIND in headers tools buildinfo; do
    SHARED="linux-$KIND-$BASE"
    printf '%s\n' $TARGETS | grep -q -x -F "$SHARED" || continue
    printf '%s\n' "$KEPT" | grep -q "^$SHARED-" || continue
    echo "bleibt: $SHARED (wird noch gebraucht)"
    TARGETS=$(printf '%s\n' $TARGETS | grep -v -x -F "$SHARED" || true)
  done
done
`
