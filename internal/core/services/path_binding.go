package services

import "strings"

// Änderungen an Rechten auf Pfaden der Zielsysteme laufen als root, während
// andere Konten den Baum daneben oder darin umbauen können: Eine Prüfung und
// eine spätere Änderung über denselben Namen treffen nicht zwingend dasselbe
// Objekt. Beide Abläufe binden sich deshalb erst an das Objekt.

// boundPath ist das an lcm_bind geöffnete Objekt. chmod, chgrp, setfacl und
// `stat -L` auf diesem Namen treffen genau das geprüfte, auch wenn der Pfad
// inzwischen woandershin führt.
const boundPath = "/proc/self/fd/9"

// bindPathFunction definiert lcm_bind <pfad>: öffnet ihn als Deskriptor 9 und
// prüft, dass er ohne einen einzigen Symlink dorthin führt.
const bindPathFunction = `lcm_bind() {
  [ ! -L "$1" ] && { [ -d "$1" ] || [ -f "$1" ]; } && { true 9<"$1"; } 2>/dev/null &&
    exec 9<"$1" && [ "$(readlink ` + boundPath + `)" = "$1" ]
}`

// pathACLScript definiert lcm_path_acl <gruppe> <rX|rwX|---|remove> <pfad> für
// Voll-Modus und Helper (Meldungen deshalb ohne Umlaute).
//
// setfacl -R läuft über Pfade. Der Einstieg ist deshalb ein geprüftes `cd -P`,
// danach gilt nur noch ".". Wo Kernel und mount es können (nosymfollow, ab
// Linux 5.10), läuft der Durchlauf zusätzlich in einem eigenen
// Mount-Namensraum, in dem keinem Link gefolgt wird - ein währenddessen
// eingetauschter führt dann nicht aus dem Baum hinaus.
const pathACLScript = `lcm_acl_apply='cd -P -- "$1" && [ "$(pwd -P)" = "$1" ] || exit 1
lcm_rc=0
setfacl -RP "$2" "$3" . || lcm_rc=1
setfacl -RP -d "$4" "$5" . || lcm_rc=1
exit $lcm_rc'
lcm_acl_confine='mount --make-rprivate / && mount --rbind "$1" "$1" && mount -o remount,bind,nosymfollow "$1" &&
awk -v p="$1" "\$5 == p && \$6 ~ /nosymfollow/ { ok=1 } END { exit !ok }" /proc/self/mountinfo'
lcm_path_acl() {
  [ -d "$3" ] || { echo "pfad fehlt: $3"; return 0; }
  lcm_real=$(cd -P -- "$3" && pwd -P) || { echo "LCM: $3 ist nicht zugaenglich" >&2; return 1; }
  if [ "$lcm_real" != "$3" ]; then
    [ "$2" != remove ] || { echo "LCM: pfad enthaelt jetzt einen symlink, nicht zurueckgenommen: $3" >&2; return 1; }
    echo "pfad enthaelt einen symlink, uebersprungen: $3"
    return 0
  fi
  if ! getent group "$1" >/dev/null 2>&1; then
    [ "$2" != remove ] || { echo "gruppe $1 fehlt, nichts zurueckzunehmen: $3"; return 0; }
    echo "LCM: gruppe $1 fehlt" >&2
    return 1
  fi
  command -v setfacl >/dev/null 2>&1 || { echo "LCM: setfacl fehlt (paket acl)" >&2; return 1; }
  case $2 in
    remove) set -- "$3" -x "g:$1" -x "g:$1" ;;
    ---) set -- "$3" -m "g:$1:---" -x "g:$1" ;;
    *) set -- "$3" -m "g:$1:$2" -m "g:$1:$2" ;;
  esac
  if command -v unshare >/dev/null 2>&1 && unshare -m sh -c "$lcm_acl_confine" sh "$1" >/dev/null 2>&1; then
    unshare -m sh -c "$lcm_acl_confine && $lcm_acl_apply" sh "$@"
  else
    sh -c "$lcm_acl_apply" sh "$@"
  fi
}`

// pathACLCall ist ein Skript mit lcm_path_acl und den Aufrufen dahinter.
func pathACLCall(calls ...string) string {
	return pathACLScript + "\nLCM_RC=0\n" + strings.Join(calls, "\n") + "\nexit $LCM_RC"
}
