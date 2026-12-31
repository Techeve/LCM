#!/bin/sh
# probe-postinstall - replaces the old measuring script and starts the
# service. Plain ASCII on purpose (see postinstall.sh).
set -e

# LCM_PKG_ROOT is for cmd/probe/postinstall_test.go only.
ROOT="${LCM_PKG_ROOT:-}"
OLD_SCRIPT=/usr/local/sbin/lcm-probe
OLD_UNIT=$ROOT/etc/systemd/system/lcm-probe.service

# The first lcm-probe was a shell script with its own unit, placed by hand on
# lcm-prod in October 2026. Its unit has the same name and lives in /etc, so it
# would shadow the packaged one. Remove both - but only if the unit really
# belongs to that script, never a unit someone wrote for the new binary.

# True if an ExecStart line of the unit starts exactly the old script, with
# systemd prefixes or a shell in front of it. A comment, a longer file name or
# the path as an argument do not count.
starts_old_script() {
	shell='((/usr)?(/bin/)?(sh|bash|dash)([[:space:]]+-[a-z]+)*[[:space:]]+)?'
	grep -Eq "^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*[-@+!:]*${shell}['\"]?${OLD_SCRIPT}(['\"[:space:]]|\$)" "$OLD_UNIT"
}

remove_old_probe() {
	[ -f "$OLD_UNIT" ] || return 0
	starts_old_script || return 0
	if [ -d "$ROOT/run/systemd/system" ]; then
		systemctl stop lcm-probe.service >/dev/null 2>&1 || true
		systemctl disable lcm-probe.service >/dev/null 2>&1 || true
	fi
	rm -f "$OLD_UNIT" "$ROOT$OLD_SCRIPT"
	echo "lcm-probe: old script $OLD_SCRIPT and its unit removed (logs in /var/log/lcm-probe kept)"
}

remove_old_probe

chmod 0700 "$ROOT/etc/lcm-probe"

if [ -d "$ROOT/run/systemd/system" ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl enable lcm-probe.service >/dev/null 2>&1 || true
	systemctl restart lcm-probe.service >/dev/null 2>&1 || true
fi

if [ ! -s "$ROOT/etc/lcm-probe/key" ]; then
	cat <<'MSG'

============================================================
  lcm-probe measures the host now. For the database it
  needs an LCM API key with scope "read" from an admin:

      echo '<key>' > /etc/lcm-probe/key
      chmod 600 /etc/lcm-probe/key

  No restart needed. Report: lcm-probe report
============================================================

MSG
fi

exit 0
