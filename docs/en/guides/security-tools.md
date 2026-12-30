---
sidebar:
  order: 12
title: Security tools (fail2ban / CrowdSec / SSH 2FA)
description: Install and configure fail2ban, CrowdSec or SSH 2FA at the push of a button.
---

LCM installs and configures **fail2ban** or **CrowdSec** on a server at the push of
a button - both ban repeatedly suspicious IPs (brute-force protection). fail2ban
is the lean, standalone choice (log analysis + IP ban on exactly this host);
CrowdSec is the distributed approach (a local agent, an optional firewall
bouncer, shared decisions via a Local API / the CrowdSec Console).

## Lockout protection

Either tool could lock LCM out via an SSH ban. That's why LCM automatically adds
its **own source IP** (the IP it reaches the server from) **to the allowlist**
before the protection goes live. This IP is read from `$SSH_CONNECTION` on the
server during the hardware scan and prefilled in the form; more IPs can be added.
In addition, **loopback** (`127.0.0.1/8` and `::1`) is always on the list.

:::note[Why the source IP is read unprivileged]
LCM reads `$SSH_CONNECTION` deliberately **without** sudo - a `sudo` wrapper would
discard the environment variable and the auto-detected IP would be empty. The
result overwrites the `LCMSourceIP` stored during the last scan, so that an IP
change of the LCM host (e.g. after a move) does not defeat lockout protection.
:::

## Install

Server detail → **Actions → "Security tools"**. Choose the tool in the modal:

- **fail2ban** - only asks for allowlist IPs. LCM installs fail2ban, writes its
  own drop-in `/etc/fail2ban/jail.d/99-lcm.local` (`backend = systemd` on systemd hosts,
  `ignoreip` with the allowlist, sshd jail enabled) and starts the service. An
  existing `jail.local` is left **untouched** - your own jails and tightened
  settings (`bantime`, `maxretry`) stay in effect.
- **CrowdSec** - additionally selectable:
  - install the **firewall bouncer** (enforces bans; nftables preferred),
  - **collections** (default `crowdsecurity/sshd`),
  - **LAPI binding**: *Local* (standalone), *Central LAPI* or *CrowdSec Console* -
    the two central options use the credentials configured under *Settings →
    CrowdSec*.
  - **Allowlist IPs** (LCM IP prefilled).

LCM installs packages through the package manager; vendor repository,
configuration and service start need root. In full mode they run as a script, on
servers in restricted sudo mode through the validating `lcm-helper` (with the
same script parts, every parameter strictly checked). The action runs as an
**asynchronous, logged job**; afterwards LCM re-reads the actual state
(installed + active) and stores it.

If the tool is not running afterwards, the job fails and shows the last messages
of the service. LCM keeps checking for a few seconds, because CrowdSec, for
example, only exits shortly after the start when it cannot reach the central
LAPI.

### What fail2ban writes

The generated drop-in `/etc/fail2ban/jail.d/99-lcm.local` is deliberately
minimal and robust across distributions. On servers without systemd (Alpine) the line
`backend = systemd` is left out and fail2ban reads the log files instead:

```ini
[DEFAULT]
backend = systemd
ignoreip = 127.0.0.1/8 ::1 203.0.113.10 198.51.100.0/24

[sshd]
enabled = true
```

The `ignoreip` line is the union of loopback, the LCM source IP, the manually
added IPs and the resolved named allowlists. `ignoreip` accepts IP **and** CIDR -
both are allowed.

fail2ban reads `jail.conf` → `jail.d/*.conf` → `jail.local` → `jail.d/*.local`;
the LCM drop-in comes last and therefore takes precedence for `ignoreip` and
`[sshd]`. Everything else from your own `jail.local` - further jails,
`bantime`, `maxretry` - stays in effect. When removing, LCM only clears its own
file; `/etc/fail2ban` remains if it still holds foreign configuration.

### What CrowdSec sets up

CrowdSec is installed via the official packagecloud.io repo (or the Alpine
community repo).

:::note[Not every distribution release is available there]
For some releases the vendor has no packages in its repo: **Debian 13** and
**Ubuntu 26.04** have no suite, **EL 10**, **Fedora** and **openSUSE** have an
empty repo. LCM detects this and uses the vendor's generic repo with the same
packages instead. The job reports the **installed version**.

If an earlier run left a broken package source on such a server that made
every `apt-get update` fail, running the setup again repairs it. This also
covers the switch from the older distribution package; LCM reinstalls the
enabled rules.
:::

LCM then configures, depending on your choice:

- the selected **collections** (`cscli collections install crowdsecurity/sshd …`);
  if a collection or the bouncer cannot be installed, the job ends as failed
  and names the part,
- the optional **firewall bouncer** - automatically
  `crowdsec-firewall-bouncer-nftables` if `nft` is present, otherwise
  `crowdsec-firewall-bouncer-iptables`,
- the **allowlist as a parser whitelist** at
  `/etc/crowdsec/parsers/s02-enrich/lcm-whitelist.yaml`. You can enter single
  addresses and networks in one list, LCM separates them for CrowdSec:

  ```yaml
  name: lcm/whitelist
  description: "LCM management allowlist"
  whitelist:
    reason: "LCM management"
    ip:
      - "::1"
      - "203.0.113.10"
    cidr:
      - "127.0.0.1/8"
      - "198.51.100.0/24"
  ```

Secrets (LAPI password, console key) reach the server on **standard input** and
appear in no command, neither in the process list nor in the SSH log. The LAPI
password ends up in `/etc/crowdsec/local_api_credentials.yaml` with `chmod 600`.
`cscli console enroll` accepts the console key only as an argument, so it is
visible on the server during that one call.

## The three LAPI modes

The **Local API (LAPI)** is CrowdSec's decision service: the agent reports attack
signals, the LAPI issues ban decisions, the bouncer enforces them. LCM offers
three bindings:

| Mode | What for | Prerequisite |
| --- | --- | --- |
| **Local** (`local`) | Each server runs its own LAPI (standalone). Ideal for single, isolated hosts. | none |
| **Central LAPI** (`remote`) | Servers report to a shared LAPI - shared ban lists for all connected to it. With several LAPIs, one is chosen. | at least one LAPI under *Settings → CrowdSec*; the machine must be registered there (`cscli machines add`) |
| **CrowdSec Console** (`console`) | Additionally connect to CrowdSec's cloud console (`cscli console enroll`). | enrollment key under *Settings → CrowdSec* |

The central credentials apply to the whole instance. Users who may not manage
the settings (role *Manager*) can connect a server to the central LAPI as long
as exactly one is stored. With several LAPIs, and for the console, an
administrator sets up the connection.

If you pick *remote* or *console* without stored credentials, LCM aborts the
action **before** the job starts with a clear message - no half-configured server
is left behind.

## Maintain central credentials

*Settings → CrowdSec*:

- **Central LAPIs** - a list, each LAPI with a **label** (e.g. "LAPI
  Techeve", "LAPI Service 2000"), URL, machine login and password (stored
  encrypted; empty when editing = unchanged; after changing the address or
  login, enter the password again). This way several sites or customers can
  each have their own LAPI.
- **CrowdSec Console** - enrollment key (stored encrypted).

For *Central LAPI*, the install form offers a choice of the stored LAPIs.
Only configured options are selectable.

## CrowdSec LAPI on the LCM host

Instead of running an external LAPI server, LCM can set up the **CrowdSec Local
API directly on the LCM host** and wire up the credentials **automatically**.
Step by step:

1. Open the server detail of the **LCM host** (localhost) → **"LCM host"**
   card → **"Set up CrowdSec LAPI"** (optionally install the local firewall
   bouncer too).
2. LCM installs CrowdSec, opens the LAPI on `0.0.0.0:8080`
   (`/etc/crowdsec/config.yaml.local`), generates a random password and creates
   the machine account **`lcm-managed`** (idempotent - an existing account is
   replaced).
3. LCM reads the generated password back from the job output and **adds the
   LAPI as "LCM-Host" to the list under Settings → CrowdSec** (if the address
   already exists, that entry gets the new credentials). The URL points at
   the host's first non-loopback IP, e.g. `http://203.0.113.5:8080`, login
   `lcm-managed`.
4. From now on, managed servers can enroll in **remote mode** with no further
   input: just *Actions → Security tools → CrowdSec → Central LAPI*.

If CrowdSec is not running after the setup, the job fails. LCM stores the new
credentials anyway, because the old password is no longer valid on the LCM host.
Fix the cause or run the setup again.

The plain-text password is blacked out in the job log and in the SSH log - afterwards
it exists only encrypted in the settings. (LCM host only, Debian/Ubuntu/apt only.)

:::caution[The LAPI speaks http]
LCM sets up the LAPI without TLS. The machine password and the reports of the
servers cross the network unencrypted. Use it only inside a trusted network or
VPN. For https, configure a certificate in CrowdSec that the servers trust and
change the address under *Settings → CrowdSec* to `https://…`. Then connect the
servers again.
:::

:::caution[Make the LAPI port reachable]
In remote mode servers connect to **port 8080** of the LCM host. Open the port in
the [firewall](/en/guides/firewall) for the source IPs of the managed servers -
best via a named [IP allowlist](/en/guides/allowlists). The firewall bouncer in
turn needs `nftables` or `iptables` on the respective host. There is no port
conflict with LCM: LCM itself listens on **9310** (UI/API) by default, while the
LAPI keeps its CrowdSec default **8080**.
:::

## Monitoring the LAPI & connected servers

The **Settings → CrowdSec** page offers, per LAPI:

- **Check** - a login probe from the LCM host (POST `/v1/watchers/login`
  with the stored machine credentials). It distinguishes three states:
  *reachable + login OK*, *reachable but login rejected* (stale credentials)
  and *unreachable*.
- **Monitoring** - LCM recommends an alert rule of type **"CrowdSec LAPI
  unreachable"**; it can be created here with one click. With the rule active,
  LCM checks **every** LAPI **automatically every 30 minutes** (with the alert
  evaluation) and reports outages via the assigned
  [notification channel](/en/guides/alerts). Without a channel, only the alert
  history is kept.
- **Connected servers** - all servers whose CrowdSec agent reports to one of
  the LAPIs stored here according to its credentials file
  (`/etc/crowdsec/local_api_credentials.yaml`, read live during scans) -
  including connection mode and service status.

## Managing (service, allowlist, bans)

Once a tool is installed, the **Security** tab of the server detail page shows a
management card per tool. It covers exactly what would otherwise require an SSH
session on the machine - and the ban list is typically what you need when you
can **no longer** reach that machine.

| Area | Effect |
| --- | --- |
| **Service** | Start, stop, restart and autostart on/off. Covers systemd, SysV and OpenRC. |
| **Allowlist** | Rewrites `ignoreip` (fail2ban) or the parser whitelist (CrowdSec) and reloads it - without reinstalling. Free-form IPs plus the centrally managed [IP allowlists](/en/guides/allowlists) via multi-select. |
| **Ban list** | Shows the currently banned addresses (fail2ban: jail, CrowdSec: scenario, cause and remaining time) and lifts a ban with one click. |
| **Uninstall** | Removes package, service and configuration (for CrowdSec the bouncer as well). Only after an explicit confirmation. If the package cannot be removed (held, package manager busy), the configuration stays and the job reports the failure; the service is then stopped. |

Every action runs as a **job** on the server. The card's buttons stay disabled
while the job runs; "completed" is only reported once the job has actually
finished - a failed job is reported as an error. Afterwards state and ban list
are reloaded automatically.

For the service, what LCM measures afterwards counts: if it is not running after
start or restart, or still running after stop, the job fails and shows the
messages. Autostart on/off fails if the service manager rejects the command.

After lifting a ban, LCM checks the ban list: if the address is still there, the job
fails and, for fail2ban, names the jails. The allowlist only counts as applied once
the service has loaded it and is running.

:::note[Lockout protection applies here too]
When applying the allowlist, LCM always adds the IP it currently reaches the
server from - even if the field is left empty. That source IP is read without
`sudo` (`$SSH_CONNECTION`), because `sudo` discards this variable.
:::

:::note[Restricted sudo mode]
All management actions are available in [restricted sudo mode](/en/reference/security-model)
too: service control, allowlist, unban, the ban list and removal run through
the `lcm-helper`. Only SSH 2FA stays blocked (it changes PAM and sshd). If the
tool is not (or no longer) installed on the server, the job ends with an error
rather than a misleading success message.
:::

## Display & detection

The **hardware scan** detects an already-installed fail2ban/CrowdSec (via
`fail2ban-client` or `cscli`/`crowdsec` on the path) and whether the service is
**active** (both systemd **and** OpenRC are checked). On the server detail page,
**System & security** shows a **"Security tool"** row with the detected tool and
the active state.

## Selecting allowlists

In the install dialog (fail2ban/CrowdSec) you can, alongside ad-hoc IPs, also
assign the centrally managed **[IP allowlists](/en/guides/allowlists)** via
multi-select - their IPs are added to `ignoreip` (fail2ban) or the parser
whitelist (CrowdSec).

:::note[Allowlist resolution is visible]
If a selected allowlist cannot be resolved when applying, LCM does **not** abort
the protection - the LCM source IP and the manually entered IPs still apply - but
appends a visible **`LCM-WARNUNG`** to the job output. That way nobody assumes
protection that isn't there.
:::

## Distribution coverage

| Package manager | fail2ban | CrowdSec |
| --- | --- | --- |
| apt (Debian/Ubuntu) | ✅ | ✅ (packagecloud.io repo) |
| dnf (RHEL/Rocky/Alma/Fedora) | ✅ | ✅ (packagecloud.io repo) |
| zypper (openSUSE/SLES) | ✅ | ✅ (packagecloud.io repo) |
| apk (Alpine) | ✅ | ✅ (community repo, no extra repo) |
| pacman (Arch) | ✅ | ❌ - LCM reports this honestly (`ErrCrowdSecUnsupported`) |

## SSH 2FA (TOTP alongside the SSH key)

Via **Actions → "Security tools" → SSH 2FA** you can additionally enable
**SSH 2FA** (needs full sudo access, the action runs as a logged job): SSH
logins then require **key + TOTP one-time code**
(`google-authenticator-libpam`, works with any authenticator app).

What LCM sets up:

- The PAM module is installed and hooked in at the **very top** of
  `/etc/pam.d/sshd` (`pam_google_authenticator.so nullok`); the password
  stack in the auth section is disabled - otherwise a password prompt would
  follow the code. All changes are marker-based and fully reversible on
  removal (backup: `/etc/pam.d/sshd.lcm-backup`).
- An sshd drop-in (`40-lcm-2fa.conf`) sets
  `AuthenticationMethods publickey,keyboard-interactive:pam` - deliberately
  sorted alphabetically **before** the hardening drop-in and before
  `50-redhat.conf` of RHEL 9 and its clones (OpenSSH takes the first value
  found per option). Pure password logins via SSH are gone after this.
- If the setup fails half-way, LCM rolls back the PAM change and the drop-in
  right away.

**Gentle rollout (`nullok`):** users **without** TOTP set up still get in
with their key - nobody is locked out by enabling the feature. Enrollment is
self-service: run `google-authenticator` on the server and scan the QR code
with the app. The **2FA** column on the
**[Users](/en/guides/linux-users#per-server-user-overview)** tab shows who is
already enrolled.

Two built-in lockout protections:

- The **LCM service user** stays on pure key auth via a `Match` exception -
  LCM's SSH client does not answer keyboard-interactive prompts.
- After enabling, LCM verifies with a **fresh connection** that access still
  works; if it fails, everything is **rolled back** automatically.

Existing sessions stay open - so enroll your own code before logging out.

Distribution coverage: apt, dnf/yum (RHEL clones need EPEL), zypper and
pacman. The option is not available on **Alpine (apk)** - its sshd is built
without PAM by default. On removal, the users' TOTP secrets
(`~/.google_authenticator`) are kept; they apply again immediately when the
feature is re-enabled.
