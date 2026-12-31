package services

import (
	"strings"

	"LCM/internal/core/domain"
	"LCM/internal/storage/repositories"
)

// Zurückgehaltene Updates (apt).
//
// Nicht jedes Paket, das `apt list --upgradable` meldet, kommt mit einem
// Upgrade auch wirklich mit. Drei Gründe gibt es, und apt nennt sie selbst im
// Probelauf (`apt-get -s --with-new-pkgs upgrade`):
//
//   - hold:   per `apt-mark hold` gesperrt - eine bewusste Entscheidung des
//     Betreibers. Erscheint bei apt unter „kept back".
//   - phased: gestaffelte Auslieferung (Ubuntu, Phased-Update-Percentage).
//     Ubuntu gibt ein Update erst einem Teil der Rechner frei, um Fehler früh
//     zu erkennen; der Rest bekommt es später automatisch.
//   - kept:   ließe sich nur einspielen, wenn andere Pakete entfernt würden
//     oder ein Konflikt aufgelöst wird - das bleibt dem Menschen überlassen.
//
// Solche Pakete zählen nicht als überfällige Updates (die Ampel straft sie
// nicht ab). Eine bekannte CVE darauf zählt trotzdem - über die CVE-Kriterien
// der Ampel, nicht über die Update-Zahl.

// aptHeldBackFunc definiert lcm_apt_heldback: Je zurückgehaltenem Paket eine
// Zeile "name grund". Der Probelauf braucht keine Root-Rechte und nimmt keine
// Sperre. LCM_APT_PHASED gilt auch hier, damit Probelauf und echter Lauf
// dieselbe Entscheidung treffen.
const aptHeldBackFunc = `lcm_apt_heldback() {
  __holds=" $(apt-mark showhold 2>/dev/null | tr '\n' ' ') "
  LC_ALL=C apt-get -s ${LCM_APT_PHASED:+-o APT::Get::Always-Include-Phased-Updates=true} --with-new-pkgs upgrade 2>/dev/null |
    awk '/have been kept back:/ {m = "kept"; next} /deferred due to phasing:/ {m = "phased"; next} /^[^ ]/ {m = ""} m != "" {for (i = 1; i <= NF; i++) print $i, m}' |
    while read -r __p __why; do
      case "$__holds" in *" $__p "*) __why=hold ;; esac
      echo "$__p $__why"
    done
}
`

// aptBlockedFunc definiert lcm_apt_blocked: von den genannten Paketen die, die
// ein Hold verhindert - selbst gehalten oder an einem gehaltenen hängend. Nur sie
// dürfen aus einem Aufruf fallen: Eines davon, ausdrücklich genannt, ließe apt
// den ganzen Lauf abbrechen.
//
// „kept back" allein sagt das nicht (es kann auch „nur durch Entfernen" heißen).
// Deshalb je zurückgehaltenem Paket ein Probelauf, und gesperrt ist, was nur
// gegen den Paketstatus ohne Holds gelingt. apt-get --ignore-hold taugt dafür
// nicht: Der Solver von apt 3 übergeht es.
const aptBlockedFunc = `lcm_apt_probe() {
  __name=$1; shift
  apt-get -s ${LCM_APT_PHASED:+-o APT::Get::Always-Include-Phased-Updates=true} "$@" install --only-upgrade -y "$__name" >/dev/null 2>&1
}
lcm_apt_blocked() {
  __held=$(apt-mark showhold 2>/dev/null)
  [ -n "$__held" ] && [ $# -gt 0 ] || return 0
  __back=" $(lcm_apt_heldback | awk '{print $1}' | tr '\n' ' ') "
  __free=$(mktemp) || return 0
  sed 's/^Status: hold /Status: install /' /var/lib/dpkg/status >"$__free"
  for __p in "$@"; do
    if printf '%s\n' "$__held" | grep -qxF -e "$__p"; then echo "$__p"; continue; fi
    case $__back in *" $__p "*) ;; *) continue ;; esac
    lcm_apt_probe "$__p" || { lcm_apt_probe "$__p" -o Dir::State::status="$__free" && echo "$__p"; }
  done
  rm -f "$__free"
}
`

// aptSkipHeldStep nimmt aus $pkgs, was ein Hold verhindert, und nennt es.
const aptSkipHeldStep = "blocked=$(lcm_apt_blocked $pkgs)\n" + skipBlockedStep

// skipBlockedStep nimmt die Pakete aus $blocked aus $pkgs und nennt sie.
const skipBlockedStep = `if [ -n "$blocked" ]; then
  echo "LCM: wegen eines Hold nicht aktualisiert:" $blocked
  pkgs=$(printf '%s\n' $pkgs | grep -vxF -e "$blocked")
fi`

// aptHeldBackReport definiert lcm_apt_report: die menschenlesbare Fassung von
// lcm_apt_heldback für das Job-Protokoll nach einem Upgrade.
const aptHeldBackReport = `lcm_apt_report() {
  __left=$(lcm_apt_heldback)
  [ -n "$__left" ] || return 0
  __open=$(printf '%s\n' "$__left" | awk '$2 != "hold" {print $1}')
  __blocked=" $(lcm_apt_blocked $__open | tr '\n' ' ') "
  echo "LCM: $(printf '%s\n' "$__left" | wc -l | tr -d ' ') Paket(e) nicht aktualisiert:"
  printf '%s\n' "$__left" | while read -r __p __why; do
    case "$__blocked" in *" $__p "*) __why=blocked ;; esac
    case "$__why" in
      hold) __why="per apt-mark hold gesperrt" ;;
      blocked) __why="braucht ein Paket, das per Hold gesperrt ist" ;;
      phased) __why="gestaffelte Ubuntu-Auslieferung - kommt automatisch, sobald dieser Server an der Reihe ist" ;;
      *) __why="liesse sich nur durch Entfernen anderer Pakete einspielen - bitte von Hand pruefen (apt full-upgrade)" ;;
    esac
    echo "  $__p - $__why"
  done
}
`

// aptForceStep spielt gestaffelte Updates mit bekannter CVE gezielt ein
// (LCM_APT_FORCE, von aptUpgradeEnv gesetzt). Ein ausdrücklich genanntes
// Paket installiert apt ohne Rücksicht auf die Staffelung.
const aptForceStep = `pkgs=${LCM_APT_FORCE:-}
` + aptSkipHeldStep + `
if [ -n "$pkgs" ]; then
  echo "LCM: gestaffelte Updates mit bekannter CVE werden vorgezogen:" $pkgs
  lcm_apt install --only-upgrade -y $pkgs || rc=$?
fi`

// applyHeldBack trägt die Gründe aus lcm_apt_heldback am Paketbestand ein.
func applyHeldBack(pkgs []domain.Package, out string) {
	reasons := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		name, reason, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && domain.ValidHeldReason(reason) {
			reasons[name] = reason
		}
	}
	for i := range pkgs {
		if pkgs[i].Outdated() {
			pkgs[i].HeldReason = reasons[pkgs[i].Name]
		}
	}
}

// aptUpgradeEnv baut die Shell-Variablen, mit denen ein Voll-Upgrade läuft:
// die globale Entscheidung über gestaffelte Updates und die Liste der
// gestaffelten Pakete, auf denen eine CVE liegt. Die Namen stammen aus dem
// Scan und werden trotzdem geprüft - sie landen unquotiert im Skript.
func aptUpgradeEnv(settings *repositories.SettingsRepository, servers *repositories.ServerRepository, server *domain.Server) string {
	var env strings.Builder
	if settings != nil {
		if st, err := settings.Get(); err == nil && st.AptIncludePhased {
			env.WriteString("LCM_APT_PHASED=1\n")
		}
	}
	names, err := servers.PhasedPackagesWithCVE(server.ID)
	if err != nil {
		return env.String()
	}
	var safe []string
	for _, n := range names {
		if rePackageName.MatchString(n) {
			safe = append(safe, n)
		}
	}
	if len(safe) > 0 {
		env.WriteString("LCM_APT_FORCE='" + strings.Join(safe, " ") + "'\n")
	}
	return env.String()
}
