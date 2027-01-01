package services

import "strings"

// Sperren und Entfernen eines Kontos - eine Quelle für Voll-Modus und Helper.
//
// Die Reihenfolge ist fest: Zuerst alles, was der Benutzer nicht beeinflussen
// kann (sudoers, Profilgruppen, Passwort, Ablaufdatum, Prozesse), dann erst die
// Datei in seinem Home. Ein Schritt, der scheitert, hält die übrigen nicht auf,
// macht den Lauf aber zum Fehler: Ein halber Entzug darf nie als erledigt
// gelten. Meldungen ohne Umlaute, weil die Funktionen auch im Helper stehen;
// die Vorsätze "LCM: " und "LCM-WARNUNG: " liest lockWarnings.
const accountFunctionsScript = `lcm_uid_min() {
  for lcm_file in /etc/login.defs /usr/etc/login.defs; do
    [ -r "$lcm_file" ] || continue
    lcm_min=$(awk '$1=="UID_MIN"{print $2; exit}' "$lcm_file")
    break
  done
  echo "${lcm_min:-1000}"
}
lcm_is_system_account() {
  lcm_id=$(id -u "$1" 2>/dev/null) || return 1
  [ "$lcm_id" -lt "$(lcm_uid_min)" ] || [ "$lcm_id" -eq 65534 ]
}
# lcm_require_login_account <name>: vorhanden und kein System- oder
# Dienstkonto. UID 0 ist zugelassen, ein zweites root-Konto muss sperrbar sein.
lcm_require_login_account() {
  id -u "$1" >/dev/null 2>&1 || { echo "unbekanntes konto: $1" >&2; return 1; }
  [ "$(id -u "$1")" = 0 ] || ! lcm_is_system_account "$1" || { echo "systemkonto, nicht veraendert: $1" >&2; return 1; }
}
# lcm_is_service_account <name> <service-konto>
lcm_is_service_account() {
  lcm_id=$(id -u "$1" 2>/dev/null) || return 1
  [ -n "$2" ] && [ "$lcm_id" = "$(id -u "$2" 2>/dev/null)" ]
}
# lcm_other_profile_groups <name> [behalten]
lcm_other_profile_groups() {
  for lcm_group in $(id -nG "$1" 2>/dev/null); do
    case "$lcm_group" in lcm-prof-*) [ "$lcm_group" = "${2:-}" ] || echo "$lcm_group" ;; esac
  done
}
# lcm_leave_profile_groups <name> [behalten]: verlaesst alle anderen
# Profilgruppen und prueft es nach. BusyBox hat kein gpasswd, und sein deluser
# kennt nur "deluser USER" - dort hilft delgroup.
lcm_leave_profile_groups() {
  for lcm_leave in $(lcm_other_profile_groups "$1" "${2:-}"); do
    gpasswd -d "$1" "$lcm_leave" >/dev/null 2>&1 || deluser "$1" "$lcm_leave" >/dev/null 2>&1 || delgroup "$1" "$lcm_leave" >/dev/null 2>&1
  done
  lcm_left=$(lcm_other_profile_groups "$1" "${2:-}")
  [ -z "$lcm_left" ] || { echo "LCM: $1 ist noch in der Gruppe $lcm_left." >&2; return 1; }
}
lcm_lock_password() {
  if { usermod -L "$1" || passwd -l "$1"; } >/dev/null 2>&1; then return 0; fi
  case $(awk -F: -v u="$1" '$1==u{print $2}' /etc/shadow 2>/dev/null) in '!'*|'*'*) return 0 ;; esac
  echo "LCM: Das Passwort von $1 liess sich nicht sperren." >&2
  return 1
}
# Das Ablaufdatum sperrt jeden Login, auch mit einem Schluessel ausserhalb des
# LCM-Blocks. Ohne usermod und chage (BusyBox ohne Paket shadow) bleibt die
# Passwortsperre.
lcm_expire_account() {
  if { usermod -e 1 "$1" || chage -E 1 "$1"; } >/dev/null 2>&1; then return 0; fi
  [ "$(awk -F: -v u="$1" '$1==u{print $8}' /etc/shadow 2>/dev/null)" != 1 ] || return 0
  if command -v usermod >/dev/null 2>&1 || command -v chage >/dev/null 2>&1; then
    echo "LCM: $1 liess sich nicht ablaufen lassen." >&2
    return 1
  fi
  echo "LCM-WARNUNG: Ohne usermod und chage (Paket shadow) laeuft $1 nicht ab; das Passwort ist gesperrt."
}
# Sperren und Freigeben aus der Benutzer-Uebersicht gelten nur fuer lokale
# Konten: usermod und chage kennen Konten aus LDAP, SSSD oder Winbind nicht.
lcm_is_local_account() { awk -F: -v u="$1" '$1==u{found=1} END{exit !found}' /etc/passwd 2>/dev/null; }
lcm_shadow_field() { awk -F: -v u="$1" -v f="$2" '$1==u{print $f}' /etc/shadow 2>/dev/null; }
# lcm_disable_account <name>: Passwort gesperrt UND Konto abgelaufen - erst das
# Ablaufdatum sperrt auch die Anmeldung per Schluessel. Offene Sitzungen enden
# in jedem Fall; ein zweites Konto mit UID 0 behaelt sie, seine Prozesse sind
# von denen root nicht zu unterscheiden.
lcm_disable_account() {
  lcm_rc=0
  if lcm_is_local_account "$1"; then
    lcm_lock_password "$1" || lcm_rc=1
    lcm_expire_account "$1" >/dev/null || lcm_rc=1
    [ "$(lcm_shadow_field "$1" 8)" = 1 ] || { echo "LCM: $1 laeuft nicht ab, Schluessel-Login bleibt moeglich. Paket shadow pruefen." >&2; lcm_rc=1; }
  else
    echo "LCM: $1 ist kein lokales Konto - bitte im Verzeichnisdienst (LDAP/AD) sperren." >&2
    lcm_rc=1
  fi
  [ "$(id -u "$1")" = 0 ] || lcm_end_sessions "$1" || lcm_rc=1
  return "$lcm_rc"
}
# lcm_enable_account <name>: hebt Passwortsperre und Ablaufdatum auf. usermod -U
# lehnt Konten ohne Passwort ab; ein Fehler ist nur ein weiterhin gesperrter
# Passwort-Hash.
lcm_enable_account() {
  lcm_is_local_account "$1" || { echo "LCM: $1 ist kein lokales Konto - bitte im Verzeichnisdienst (LDAP/AD) freigeben." >&2; return 1; }
  usermod -U "$1" >/dev/null 2>&1 || passwd -u "$1" >/dev/null 2>&1
  # passwd -l unter RHEL setzt zwei "!", usermod -U nimmt je Aufruf eines weg.
  case $(lcm_shadow_field "$1" 2) in '!'*'$'*) usermod -U "$1" >/dev/null 2>&1 || passwd -u "$1" >/dev/null 2>&1 ;; esac
  usermod -e '' "$1" >/dev/null 2>&1 || chage -E -1 "$1" >/dev/null 2>&1
  lcm_rc=0
  case $(lcm_shadow_field "$1" 2) in '!'*'$'*) echo "LCM: Das Passwort von $1 liess sich nicht entsperren." >&2; lcm_rc=1 ;; esac
  [ -z "$(lcm_shadow_field "$1" 8)" ] || { echo "LCM: $1 ist weiterhin abgelaufen. Paket shadow pruefen." >&2; lcm_rc=1; }
  return "$lcm_rc"
}
# lcm_require_sftp_only <name>: Belegt sshd fuer das Konto die Beschraenkung
# auf Dateizugriff nicht, darf es sich nicht anmelden. Der naechste gelungene
# Abgleich hebt das Ablaufdatum wieder auf. Ohne sshd gibt es keine Anmeldung.
lcm_require_sftp_only() {
  command -v sshd >/dev/null 2>&1 || return 0
  mkdir -p /run/sshd 2>/dev/null
  lcm_eff=$(sshd -T -C "user=$1,host=localhost,addr=127.0.0.1" 2>/dev/null)
  printf '%s\n' "$lcm_eff" | grep -qix 'forcecommand internal-sftp' &&
    printf '%s\n' "$lcm_eff" | grep -qix 'allowtcpforwarding no' && return 0
  lcm_expire_account "$1"
  echo "LCM: sshd setzt die Beschraenkung auf Dateizugriff fuer $1 nicht durch, Konto gesperrt" >&2
  return 1
}

# lcm_user_pids <uid>: die laufenden Prozesse der UID samt allen Nachfahren -
# auch die root-Shell hinter einem sudo gehoert zur Sitzung. Direkt aus /proc,
# pkill fehlt nicht ueberall.
lcm_user_pids() {
  cat /proc/[0-9]*/status 2>/dev/null | awk -v uid="$1" -v self="$$" '
    $1=="State:" { state=$2 }
    $1=="Pid:" { pid=$2 }
    $1=="PPid:" { parent[pid]=$2 }
    $1=="Uid:" { if (state!="Z") live[pid]=1; if ($2==uid || $3==uid || $4==uid) hit[pid]=1 }
    END {
      do { more=0; for (p in parent) if (!(p in hit) && (parent[p] in hit)) { hit[p]=1; more=1 } } while (more)
      for (p in hit) if ((p in live) && p != self && p+0 > 1) printf "%s ", p
    }'
}
# lcm_end_sessions <name>: beendet Sitzungen und Prozesse des Kontos. Nur fuer
# Konten, die weder System- noch Management-Konto sind.
lcm_end_sessions() {
  lcm_uid=$(id -u "$1" 2>/dev/null) || return 0
  [ "$lcm_uid" -gt 0 ] || return 1
  if command -v loginctl >/dev/null 2>&1; then
    loginctl disable-linger "$1" >/dev/null 2>&1
    loginctl terminate-user "$1" >/dev/null 2>&1
  fi
  lcm_pids=$(lcm_user_pids "$lcm_uid")
  [ -n "$lcm_pids" ] || return 0
  # shellcheck disable=SC2086
  kill -TERM $lcm_pids 2>/dev/null
  sleep 1
  # Die erste Liste noch einmal: Endet der Elternprozess, haengt das Kind an 1.
  # shellcheck disable=SC2046,SC2086
  kill -KILL $lcm_pids $(lcm_user_pids "$lcm_uid") 2>/dev/null
  sleep 1
  [ -z "$(lcm_user_pids "$lcm_uid")" ] || { echo "LCM: Prozesse von $1 laufen noch." >&2; return 1; }
}
# lcm_lock_account <name> <service-konto>: Konto und Home bleiben.
lcm_lock_account() {
  if lcm_is_service_account "$1" "$2"; then
    echo "LCM: $1 ist der Management-Zugang und bleibt unveraendert." >&2
    return 1
  fi
  lcm_rc=0
  rm -f "/etc/sudoers.d/lcm-$1" || lcm_rc=1
  lcm_leave_profile_groups "$1" || lcm_rc=1
  lcm_lock_password "$1" || lcm_rc=1
  if lcm_is_system_account "$1"; then
    echo "LCM-WARNUNG: $1 ist ein Systemkonto. Rechte und Schluessel aus LCM sind entzogen; Ablaufdatum, Prozesse und Konto bleiben."
  else
    lcm_expire_account "$1" || lcm_rc=1
    lcm_end_sessions "$1" || lcm_rc=1
  fi
  lcm_authorized_keys "$1" '' || echo "LCM-WARNUNG: Der LCM-Schluesselblock von $1 liess sich nicht entfernen. Das Konto wird trotzdem gesperrt."
  return "$lcm_rc"
}
# lcm_delete_account <name>: mit Nachweis. BusyBox hat kein userdel.
lcm_delete_account() {
  if command -v userdel >/dev/null 2>&1; then userdel -r "$1"
  elif command -v deluser >/dev/null 2>&1; then deluser --remove-home "$1"
  else echo "weder userdel noch deluser vorhanden" >&2
  fi
  if id -u "$1" >/dev/null 2>&1; then
    echo "konto $1 besteht weiterhin - entfernen fehlgeschlagen" >&2
    return 1
  fi
}
# lcm_remove_account <name> <service-konto>: erst sperren, dann loeschen -
# scheitert das Loeschen, ist der Zugang trotzdem weg.
lcm_remove_account() {
  if id -u "$1" >/dev/null 2>&1; then
    lcm_is_service_account "$1" "$2" && { lcm_lock_account "$1" "$2"; return 1; }
    lcm_lock_account "$1" "$2"
    lcm_locked=$?
    lcm_is_system_account "$1" && return "$lcm_locked"
    lcm_end_sessions "$1" || return 1
    lcm_delete_account "$1" || return 1
  fi
  rm -f "/etc/sudoers.d/lcm-$1"
}
# lcm_has_trace <name>: sudo-Datei, Profilgruppe oder Schluesselblock von LCM.
# Die Schluesseldatei liest der Benutzer selbst (authorized_keys.go).
lcm_has_trace() {
  [ ! -e "/etc/sudoers.d/lcm-$1" ] || return 0
  [ -z "$(lcm_other_profile_groups "$1")" ] || return 0
  lcm_as_user "$1" 'grep -qxF "` + managedBegin + `" "$HOME/.ssh/authorized_keys"' 2>/dev/null
}
# lcm_remove_traced_account <name> <service-konto>: wie lcm_remove_account,
# aber nur mit Spur. Die Meldung liest KeptAccounts.
lcm_remove_traced_account() {
  if id -u "$1" >/dev/null 2>&1 && ! lcm_has_trace "$1"; then
    echo "` + keptAccountMark + `$1 - keine Spur von LCM auf diesem Server"
    return 0
  fi
  lcm_remove_account "$1" "$2"
}`

const keptAccountMark = "LCM-KONTO-BLEIBT: "

// KeptAccounts sind die Konten, die die Bereinigung laut Ausgabe auf dem Server
// gelassen hat.
func KeptAccounts(output string) []string {
	var names []string
	for line := range strings.Lines(output) {
		if rest, found := strings.CutPrefix(line, keptAccountMark); found {
			name, _, _ := strings.Cut(rest, " ")
			names = append(names, name)
		}
	}
	return names
}

// accountFunctions sind lcm_leave_profile_groups, lcm_lock_account,
// lcm_remove_account und lcm_remove_traced_account samt ihren Helfern. Sie
// brauchen lcm_authorized_keys (authorizedKeysFunctions).
func accountFunctions() string {
	return accountFunctionsScript
}

// accountScript ist das Grundgerüst der Skripte, die ein Konto verändern.
func accountScript(call string) string {
	return authorizedKeysFunctions() + "\n" + accountFunctions() + "\n" + call
}
