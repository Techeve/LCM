#!/bin/sh
# postinstall - sets up the LCM service after package installation:
# system user, directories, a production config (only on the very first
# install) and the enabled systemd service.
#
# All output is plain ASCII on purpose: package messages end up in terminals,
# log files and CI output whose encoding we do not control, and German
# umlauts routinely turn into mojibake there. The German texts therefore use
# ue/ae/oe/ss.
set -e

LCM_USER=lcm
LCM_GROUP=lcm
DATA_DIR=/var/lib/lcm
CONF_DIR=/etc/lcm
CONF_FILE="$CONF_DIR/config.json"
# LCM_PKG_ROOT is for packaging/scripts/scripts-test.sh only: the apt source
# migration (step 8) reads and writes below it.
ROOT="${LCM_PKG_ROOT:-}"

# lcm_lang picks the output language: English by default, German only if the
# system is actually set to German.
#
# Order follows POSIX (LC_ALL beats LC_MESSAGES beats LANG). dpkg often runs
# maintainer scripts with a stripped environment, so we fall back to the
# system-wide locale configuration - otherwise a German system would still
# get English output.
lcm_lang() {
	_l="${LC_ALL:-}"
	[ -z "$_l" ] && _l="${LC_MESSAGES:-}"
	[ -z "$_l" ] && _l="${LANG:-}"
	# grep -E/cut/tr statt sed: BSD- und busybox-sed beherrschen die
	# \|-Alternation in BRE nicht, das Skript laeuft aber auf allen dreien.
	for _f in /etc/default/locale /etc/locale.conf; do
		[ -n "$_l" ] && break
		[ -r "$_f" ] || continue
		_l=$(grep -E '^[[:space:]]*(LANG|LC_ALL|LC_MESSAGES)=' "$_f" 2>/dev/null |
			head -n 1 | cut -d= -f2- | tr -d '"'\''' | tr -d '[:space:]')
	done
	case "$_l" in
	de | de_* | De_* | DE_*) echo de ;;
	*) echo en ;;
	esac
}

# migrate_apt_suite moves the apt source of the community channel from the
# suite "stable" to "community": the repository server renamed the channel and
# keeps "stable" only for old installations, until it is switched off.
#
# Only entries whose URI is exactly https://repo.techeve.de (also http://,
# trailing slash allowed) are rewritten - never /enterprise..., /internal...,
# beta lines or foreign repositories. It handles the one-line format
# (sources.list, *.list, options in [] allowed) and deb822 (*.sources: URIs and
# Suites in the same stanza). Running it again changes nothing. It never
# fails the installation: whatever goes wrong, the source stays as it was.
#
# Duplicated in postinstall.sh and agent-postinstall.sh - dpkg maintainer
# scripts run standalone and cannot share a helper file. sed -E and plain
# POSIX awk only: the scripts run with GNU, BSD and busybox tools.
migrate_apt_suite() {
	[ -d "$ROOT/etc/apt" ] || return 0
	_tmp=$(mktemp 2>/dev/null) || return 0
	for _f in "$ROOT/etc/apt/sources.list" "$ROOT"/etc/apt/sources.list.d/*.list; do
		[ -f "$_f" ] || continue
		sed -E 's#^([[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?https?://repo\.techeve\.de/?[[:space:]]+)stable([[:space:]]|$)#\1community\4#' \
			"$_f" >"$_tmp" 2>/dev/null || continue
		apt_suite_replace "$_f" "$_tmp"
	done
	for _f in "$ROOT"/etc/apt/sources.list.d/*.sources; do
		[ -f "$_f" ] || continue
		awk '
			function flush(   i) {
				for (i = 1; i <= n; i++) {
					if (uri_ok && i == suite_line) sub(/stable[ \t]*$/, "community", buf[i])
					print buf[i]
				}
				n = 0; uri_ok = 0; suite_line = 0
			}
			/^[ \t]*$/ { flush(); print; next }
			{
				buf[++n] = $0
				if ($0 ~ /^[ \t]/ || index($0, ":") == 0) next
				key = tolower(substr($0, 1, index($0, ":") - 1))
				val = substr($0, index($0, ":") + 1)
				gsub(/^[ \t]+|[ \t]+$/, "", val)
				if (key == "uris" && val ~ /^https?:\/\/repo\.techeve\.de\/?$/) uri_ok = 1
				if (key == "suites" && val == "stable") suite_line = n
			}
			END { flush() }
		' "$_f" >"$_tmp" 2>/dev/null || continue
		apt_suite_replace "$_f" "$_tmp"
	done
	rm -f "$_tmp"
}

# apt_suite_replace overwrites $1 with $2 if they differ and $2 is not empty
# (cat > keeps owner, mode and symlinks of the original), and says so.
apt_suite_replace() {
	[ -s "$2" ] || return 0
	cmp -s "$1" "$2" 2>/dev/null && return 0
	cat "$2" >"$1" || return 0
	if [ "$(lcm_lang)" = "de" ]; then
		echo "lcm: Paketquelle ${1#"$ROOT"} von Suite stable auf community umgestellt."
	else
		echo "lcm: apt source ${1#"$ROOT"} moved from suite stable to community."
	fi
}

# 1. Dedicated, unprivileged system user (idempotent).
if ! getent group "$LCM_GROUP" >/dev/null 2>&1; then
	addgroup --system "$LCM_GROUP"
fi
if ! getent passwd "$LCM_USER" >/dev/null 2>&1; then
	adduser --system --ingroup "$LCM_GROUP" --home "$DATA_DIR" \
		--no-create-home --disabled-password --shell /usr/sbin/nologin \
		--gecos "LCM service" "$LCM_USER"
fi

# 2. Directories with matching permissions. /etc/lcm belongs to group lcm and is
#    group-writable: the service has to be able to write config.json - it adds
#    newly introduced options there, and a restore replaces the file. Without
#    that write permission the restore aborted at startup and, because the
#    staging directory stayed behind, kept aborting on every following start.
#    The systemd unit says the same (ReadWritePaths=/var/lib/lcm /etc/lcm);
#    the permissions now match that intent. Owner stays root, and nobody
#    outside the group can read the file.
#    The data directory holds the database, the master key and the TLS key:
#    the service alone (0700). Nothing else on the host needs to read it,
#    and LCM re-checks these permissions at start and every 15 minutes
#    (internal/perms) - a stray chmod does not stay unnoticed.
#    Both directories can be written by the service, and root must not follow a
#    link placed there: what happens in the data directory runs as the service
#    user, and while root works in /etc/lcm (steps 3 and 3a) the group cannot
#    swap entries - it gets write access back right after.
as_service() { runuser -u "$LCM_USER" -- "$@"; }
mkdir -p "$DATA_DIR" "$CONF_DIR"
chown "$LCM_USER:$LCM_GROUP" "$DATA_DIR"
chown "root:$LCM_GROUP" "$CONF_DIR"
chmod 0700 "$DATA_DIR"
chmod 0750 "$CONF_DIR"
# Files the service created earlier (key, database, backups) - tighten on
# upgrade too; nothing outside the service user may read them.
as_service chmod 0600 "$DATA_DIR"/lcm.key "$DATA_DIR"/lcm.key.new "$DATA_DIR"/lcm-key.pem "$DATA_DIR"/lcm-ca-key.pem "$DATA_DIR"/*.db "$DATA_DIR"/*.db-wal "$DATA_DIR"/*.db-shm 2>/dev/null || true
as_service chmod 0700 "$DATA_DIR"/backups "$DATA_DIR"/logs 2>/dev/null || true
as_service chmod 0600 "$DATA_DIR"/backups/*.lcmbak 2>/dev/null || true

# 3. Create the production config only if none exists. It holds no secret:
#    the session signing key is generated in memory on every start, the
#    master key lives in lcm.key or a systemd credential.
#    A link in its place stays untouched: whoever set it manages its target.
if [ -L "$CONF_FILE" ]; then
	echo "lcm: $CONF_FILE is a symbolic link - its target is left as it is."
elif [ ! -e "$CONF_FILE" ]; then
	cat > "$CONF_FILE" <<EOF
{
  "host": "0.0.0.0",
  "port": 9310,
  "database_path": "app.db",
  "access_token_ttl_minutes": 60,
  "admin_initial_password": "",
  "log_level": "info",
  "access_log": true,
  "api_key_rate_limit_per_minute": 120,
  "allowed_ips": [],
  "trust_proxy_header": false
}
EOF
	chown "root:$LCM_GROUP" "$CONF_FILE"
	chmod 0660 "$CONF_FILE"
	NEW_INSTALL=1
fi

# 3a. Existing installations were set up read-only for the service (0640 in a
#     0750 directory). Correct that on upgrade too - otherwise exactly those
#     installations keep the broken restore.
if [ -f "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
	chown "root:$LCM_GROUP" "$CONF_FILE"
	chmod 0660 "$CONF_FILE"
fi
chmod 0770 "$CONF_DIR"

# 3b. Self-management: give LCM SSH access to this very machine, so it appears
#     as a managed server ("lcm-host") without anyone onboarding it by hand.
#     Without it the host-specific features (Trivy, apt-cacher-ng, CrowdSec
#     LAPI) stay out of reach on a fresh install.
#
#     SECURITY: This creates a service account with sudo rights and hands LCM
#     a key for it. The account starts with full sudo rights - that is the
#     only way LCM can install its helper and the sudoers whitelist - and LCM
#     restricts it on its first start to that whitelist (package management,
#     docker, ufw, lcm-helper with its validated host subcommands). Only with
#     LCM_SELF_MANAGE_FULL=1 does the account keep NOPASSWD:ALL. Set
#     LCM_NO_SELF_MANAGE=1 during installation to skip self-management:
#         LCM_NO_SELF_MANAGE=1 apt install lcm
#
#     The private key is written to a file readable only by the service user.
#     LCM reads it once on the next start, stores it encrypted and deletes the
#     file.
#
#     Only the first installation sets this up. An upgrade never does: it would
#     hand LCM root rights again that someone took away (account, sudo rule or
#     server entry removed) or never granted. To manage this machine later, add
#     it in the web interface like any other server.
SELF_ONBOARD="$DATA_DIR/self-onboard.json"
SVC_USER=lcm-svc

if [ "${LCM_NO_SELF_MANAGE:-0}" = "1" ]; then
	SELF_MANAGE=skipped
elif [ ! -d /run/systemd/system ]; then
	# No systemd - typically a container. There "localhost" is the container,
	# not a host worth managing.
	SELF_MANAGE=skipped
elif ! command -v sshd > /dev/null 2>&1 && [ ! -x /usr/sbin/sshd ]; then
	SELF_MANAGE=nossh
elif [ -f /etc/sudoers.d/lcm-svc ] && getent passwd "$SVC_USER" > /dev/null 2>&1; then
	# Upgrade einer bestehenden Installation: Konto, Schluessel und
	# sudo-Regel stehen bereits, LCM traegt den passenden Private Key
	# verschluesselt in seiner Datenbank. Hier NICHTS anzufassen ist die
	# Voraussetzung dafuer, dass die Einschraenkung haelt: Ein erneutes
	# Schreiben ersetzte eine eingeschraenkte Whitelist durch NOPASSWD:ALL
	# (der eingeschraenkte Modus waere nach jedem Upgrade still weg), und
	# jedes Upgrade legte einen weiteren Schluessel in authorized_keys, den
	# LCM nie benutzt - die Uebergabedatei wird bei einem bereits
	# aufgenommenen Host beim Start verworfen.
	SELF_MANAGE=existing
elif [ -n "${2:-}" ]; then
	# dpkg passes the previously configured version on every upgrade.
	SELF_MANAGE=skipped
else
	if ! getent passwd "$SVC_USER" > /dev/null 2>&1; then
		adduser --system --group --home "/home/$SVC_USER" --shell /bin/sh \
			--disabled-password --gecos "LCM management account" "$SVC_USER" \
			> /dev/null 2>&1 || true
	fi
	if getent passwd "$SVC_USER" > /dev/null 2>&1; then
		SVC_HOME=$(getent passwd "$SVC_USER" | cut -d: -f6)

		# One key pair per installation, generated locally - it never leaves
		# this machine. In a directory of its own: a fixed name in /tmp could
		# be prepared by someone else.
		KEYDIR=$(mktemp -d)
		KEYFILE="$KEYDIR/key"
		# The key goes into authorized_keys as the account itself: its home is
		# its own, a link there must not redirect root.
		# shellcheck disable=SC2016 # expanded by the inner shell
		if ssh-keygen -t ed25519 -N '' -C "lcm-self" -f "$KEYFILE" > /dev/null 2>&1 &&
			runuser -u "$SVC_USER" -- sh -c '
				umask 077
				mkdir -p "$1/.ssh" && chmod 0700 "$1/.ssh" || exit 1
				grep -qxF "$2" "$1/.ssh/authorized_keys" 2>/dev/null ||
					printf "%s\n" "$2" >>"$1/.ssh/authorized_keys" || exit 1
				chmod 0600 "$1/.ssh/authorized_keys"
			' sh "$SVC_HOME" "$(cat "$KEYFILE.pub")"; then
			echo "$SVC_USER ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/lcm-svc
			chmod 0440 /etc/sudoers.d/lcm-svc

			# Handover file - only the service user may read it, and it writes
			# it itself (the key arrives on stdin, not in an argument).
			RESTRICTED=true
			[ "${LCM_SELF_MANAGE_FULL:-0}" = "1" ] && RESTRICTED=false
			# shellcheck disable=SC2016 # expanded by the inner shell
			printf '{"service_user":"%s","private_key_pem":%s,"public_key":%s,"restricted_sudo":%s}\n' \
				"$SVC_USER" \
				"$(awk 'BEGIN{printf "\""} {gsub(/\\/,"\\\\"); printf "%s\\n", $0} END{printf "\""}' "$KEYFILE")" \
				"$(awk 'BEGIN{printf "\""} {gsub(/"/,"\\\""); printf "%s", $0} END{printf "\""}' "$KEYFILE.pub")" \
				"$RESTRICTED" |
				as_service sh -c 'umask 077; rm -f "$1" && cat >"$1"' sh "$SELF_ONBOARD"
			SELF_MANAGE=ready
		fi
		rm -rf "$KEYDIR"
	fi
fi

# 3c. Restricted mode: refresh the helper. The helper (/usr/local/sbin/lcm-helper)
#     and the sudoers whitelist are written once, when the account is
#     restricted. Without this step a package update would never bring new
#     helper commands to this host - the web interface only refreshes remote
#     servers (via "Reconnect"). Only runs if the host really is restricted:
#     the helper exists and the sudoers file grants no NOPASSWD:ALL. Failing
#     only warns (see the notice below) and never breaks the installation.
SUDOERS_FILE="/etc/sudoers.d/$SVC_USER"
if [ -x /usr/local/sbin/lcm-helper ] && [ -f "$SUDOERS_FILE" ] &&
	! grep -Eq 'NOPASSWD:[[:space:]]*ALL' "$SUDOERS_FILE" 2> /dev/null; then
	HELPER_REFRESH=failed
	HELPER_LOG=/var/log/lcm-helper-refresh.log
	if PROVISION=$(mktemp) && /usr/bin/lcm restricted-provision "$SVC_USER" > "$PROVISION" 2> "$HELPER_LOG" &&
		[ -s "$PROVISION" ] && sh -e "$PROVISION" >> "$HELPER_LOG" 2>&1; then
		HELPER_REFRESH=ok
	fi
	rm -f "${PROVISION:-}"
fi

# 3d. Repair the CrowdSec vendor repo of earlier installs. The vendor's script
#     entered this distribution release even where the vendor does not serve it
#     (Debian 13, Ubuntu 26.04). Without a Release file every "apt-get update"
#     fails there. The generic path "any/ any" holds the same packages. Only this
#     one file is touched, and only while it names a distribution.
CS_LIST=/etc/apt/sources.list.d/crowdsec_crowdsec.list
if [ -f "$CS_LIST" ] && grep -Eq 'packagecloud\.io/crowdsec/crowdsec/(debian|ubuntu)/' "$CS_LIST"; then
	CS_NEW=$(sed -E -e 's#(packagecloud\.io/crowdsec/crowdsec/)(debian|ubuntu)/ [^ ]* #\1any/ any #' -e '/^deb-src /d' "$CS_LIST") &&
		[ -n "$CS_NEW" ] && printf '%s\n' "$CS_NEW" > "$CS_LIST" || true
fi

# 4. Register and start the systemd service (only if systemd is running).
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl enable lcm.service >/dev/null 2>&1 || true
	# Restart on upgrade, start on first install.
	systemctl restart lcm.service >/dev/null 2>&1 || true
fi

# 5. First-login instructions.
if [ "${NEW_INSTALL:-0}" = "1" ]; then
	if [ "$(lcm_lang)" = "de" ]; then
		cat <<'EOF'

============================================================
  LCM wurde installiert und als Dienst gestartet.

  Weboberflaeche:  https://<server-ip>:9310
                   (HTTPS, selbst signiert - die Warnung im
                   Browser ist zu erwarten)
  Konfiguration:   /etc/lcm/config.json
  Daten/Backups:   /var/lib/lcm

  Das erste Admin-Passwort wurde einmalig ins Journal
  geschrieben. Anzeigen mit:

      journalctl -u lcm | grep -A3 'Admin account'

  SICHERHEITSHINWEIS: Der Dienst lauscht auf 0.0.0.0:9310.
  Fuer den Produktivbetrieb den Zugriff per Firewall
  einschraenken oder einen Reverse-Proxy mit gueltigem
  Zertifikat davorschalten. Bind-Adresse aendern in
  /etc/lcm/config.json
============================================================

EOF
	else
		cat <<'EOF'

============================================================
  LCM has been installed and started as a service.

  Web interface:  https://<server-ip>:9310
                  (HTTPS, self-signed - the browser warning
                  is expected)
  Configuration:  /etc/lcm/config.json
  Data/backups:   /var/lib/lcm

  The initial admin password was written to the journal
  once. Show it with:

      journalctl -u lcm | grep -A3 'Admin account'

  SECURITY NOTE: The service listens on 0.0.0.0:9310. For
  production use, restrict access with a firewall or put a
  reverse proxy with a valid certificate in front of it.
  Change the bind address in /etc/lcm/config.json
============================================================

EOF
	fi
fi

# 6. Self-management notice. Shown whenever it was set up -
#    granting a service root access on this machine must never be silent.
if [ "${SELF_MANAGE:-}" = "ready" ]; then
	if [ "$(lcm_lang)" = "de" ]; then
		cat <<EOF
  Selbstverwaltung: Dieser Rechner wurde als Server
  "lcm-host" eingerichtet und erscheint nach dem naechsten
  Start in der Uebersicht.

  Dafuer wurde das Konto "$SVC_USER" mit sudo-Rechten
  angelegt (/etc/sudoers.d/lcm-svc) und ein Schluessel dafuer
  hinterlegt. Beim ersten Start beschraenkt LCM das Konto auf
  die sudoers-Whitelist (Paketverwaltung, Docker, ufw und den
  validierenden lcm-helper) - keine Root-Shell. Volle Rechte
  behaelt es nur mit LCM_SELF_MANAGE_FULL=1 bei der Installation.

  Nicht gewuenscht? Den Server in der Weboberflaeche
  loeschen - Updates richten ihn nicht wieder ein. Bei
  kuenftigen Installationen vorher abschalten mit:
      LCM_NO_SELF_MANAGE=1 apt install lcm

EOF
	else
		cat <<EOF
  Self-management: This machine was set up as the server
  "lcm-host" and appears in the overview after the next start.

  For that, the account "$SVC_USER" was created with sudo
  rights (/etc/sudoers.d/lcm-svc) and a key for it was stored.
  On its first start LCM limits the account to the sudoers
  whitelist (package management, docker, ufw and the validating
  lcm-helper) - no root shell. It keeps full rights only with
  LCM_SELF_MANAGE_FULL=1 at install time.

  Not wanted? Delete the server in the web interface - updates
  do not set it up again. To opt out of future installs up front:
      LCM_NO_SELF_MANAGE=1 apt install lcm

EOF
	fi
fi

# 7. The helper could not be refreshed: say so, and say what to do.
if [ "${HELPER_REFRESH:-}" = "failed" ]; then
	if [ "$(lcm_lang)" = "de" ]; then
		cat <<EOF
  WARNUNG: Der LCM-Helper auf diesem Rechner (/usr/local/sbin/lcm-helper)
  konnte nicht erneuert werden (Grund: $HELPER_LOG). Neue Aktionen im
  eingeschraenkten Modus funktionieren erst danach. Abhilfe: in der
  Weboberflaeche beim Server "lcm-host" "Neu verbinden" mit einem Admin-Login
  ausfuehren.

EOF
	else
		cat <<EOF
  WARNING: The LCM helper on this machine (/usr/local/sbin/lcm-helper)
  could not be refreshed (reason: $HELPER_LOG). New actions in restricted
  mode only work after that. Fix: in the web interface, run "Reconnect" with
  an admin login on the server "lcm-host".

EOF
	fi
fi

# 8. The community channel of the package repository was renamed from the suite
#    "stable" to "community"; move this host's apt source along.
migrate_apt_suite || true

exit 0
