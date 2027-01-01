---
sidebar:
  order: 21
title: Security Model
description: Authentication, browser session, RBAC, API keys, and LCM's other hardening measures.
---

## Overview

| Building block | Technology | Location |
|---|---|---|
| Password hashing | argon2id (OWASP parameters) | `internal/core/services/auth_service.go` |
| User auth | server session (memory or cookie), idle 60 min, 12 h at most | `AuthService` + `middlewares.Authenticate` |
| Service auth | API keys (SHA-256 hashed) | `APIKeyService` |
| Authorization | RBAC: user → roles → permissions | `middlewares.RequirePermission` |
| Secrets | generated `config.json` (0600) | `internal/config/config.go` |

## Passwords: argon2id

Passwords are hashed exclusively with **argon2id** (64 MiB memory, 4 threads - resistant to GPU cracking). There is nowhere in the entire system where a plaintext password is stored. For an unknown username, the login compares against a dummy hash so that "user does not exist" and "wrong password" cannot be distinguished by timing, and returns the same error in both cases (no user-enumeration leak).

## Password policy

The server is the **sole authority**: every place that sets a password (creating
a user, resetting a password, invitation/activation link, Linux user activation)
calls the same function, `services.EnforcePasswordPolicy`. The strength meter in
the UI merely mirrors these rules for instant feedback while typing - it can be
bypassed and is deliberately **not** a security control.

A password is rejected if any rule applies:

| Rule | Rationale |
|---|---|
| shorter than **12 characters** (counted in characters, not bytes) | floor against offline cracking |
| longer than 200 characters | abuse via oversized request bodies |
| fewer than **3 character classes** (upper, lower, digits, symbols) | from 20 characters 2 suffice - length replaces complexity (NIST SP 800-63B) |
| fewer than 6 **distinct** characters | "AAAAbbbb1111" is weak despite its length |
| contains **username, first/last name or an email fragment** | the first candidates in any targeted attack |
| **dominated** by an obvious term (`admin`, `password`, `lcm`, …) | "admin-admin-1A!" is guessed, not chosen |
| is a known **default password** | including leetspeak and an appended year: `P4ssw0rd!2026` is caught just like `password` |
| contains a **predictable sequence** (`1234`, `abcd`, `qwerty`, `1qaz2wsx`) | checked forwards and backwards |
| contains too many **repetitions** (`aaa`, or a short repeated block `abcabcabc`) | looks long, isn't |
| starts/ends with **whitespace** or contains **control characters** | input mistakes and copy artefacts |

The check returns **machine-readable codes** (`too_short`, `contains_identity`,
`common_password`, …). The UI translates them in both languages and shows
concretely what is missing - instead of a blanket rejection.

:::note[Existing passwords]
The policy applies when a password is **set**. Passwords already in use stay
valid until they are next changed.
:::

## Activation and reset links

A link works **exactly once** and only until it expires (invitations 48 hours by
default, 30 days at most; password reset 1 hour). It sets a password but **never
unblocks an account**: it cannot be redeemed for blocked or system accounts, and
none is issued for them. A
password rejected as too weak does not use it up.

An open link of an LCM account also expires as soon as

- the password is changed or set by an administrator,
- the account is blocked or unblocked,
- another link of the same account is redeemed,
- the account's email address changes,
- an administrator issues a new link.

An open link of a Linux user expires as soon as a new one is issued or one is
redeemed, the user is blocked, their email address changes, an SSH key is
revoked, or the user is removed from a server or a group. A blocked Linux user
cannot redeem a link.

"Forgot password?" does not invalidate an open invitation - otherwise anyone who
knows the address could do that. After unblocking, a new link is needed. It sends
at most three links per account and hour (a freshly issued invitation counts);
the response stays the same.

## Two-factor authentication (TOTP)

**In regular operation, 2FA is enabled by default for administrators.** When
seeding a fresh database, LCM sets `require_2fa_roles = admin`. Reason: the admin
account manages SSH access and root privileges for the entire fleet - a password
alone is not enough. The setting can be changed under *Settings → Security* (card "Sign-in",
*Two-factor required for*); unknown role names are **rejected** so a typo cannot silently disable the
requirement.

In **development (`--dev`) and demo mode (`--demo`)** the requirement is
deliberately off - there it would only get in the way, and neither mode is
intended for production.

Setting it up requires the **current password** - a stolen session alone cannot
set a second factor. Enabling it ends all **other sessions** of the account; your
own stays.

Enforcement is server-side and complete: `middlewares.AccountRemediation` works
as an allowlist (fail-closed) and lets an account that must set up 2FA reach only
the endpoints needed for that. All places that verify a TOTP code - login,
disabling 2FA, changing your own password - share the **same** per-account
brute-force counter, so switching endpoints does not bypass the lockout.

## Brute-force protection

Failed attempts are counted on **two** keys simultaneously:

- **per client IP** (threshold 5) - stops rapid guessing from a single source.
  With IPv6, the `/64` counts as well (threshold 15), because one connection has a vast
  number of addresses there;
- **per account** (threshold 15) - stops password spraying distributed across many
  IPs that would deliberately evade the IP lockout. The higher threshold and the
  capped lockout duration prevent an attacker from cheaply locking out a
  legitimate account.

Both lockouts grow exponentially (max. 15 minutes) and decay after 15 minutes
without a failure. Check and count happen in **one** operation under the same
lock - otherwise hundreds of parallel requests could slip past the check together
before the first failure is recorded.

Being signed in does not allow unlimited password guesses either: changing the
password, changing the email address and setting up 2FA share one counter per
account (threshold 5).

The client IP is determined **once per request** (`middlewares.ResolveClientIP`)
and shared by the IP allowlist, the login lockout, the access log and the
security log. Behind a reverse proxy it comes from `X-Forwarded-For` - but only
if `trust_proxy_header` is set **and** the peer is listed in `trusted_proxies`
(`netfilter.ProxyTrust`). The header is read from the right: the first address
that is not a trusted proxy counts. Whatever the client itself writes on the
left does not count. Since 2.0 an empty list trusts no one. Without that, the address behind a proxy would be
identical for **all** clients - five failed attempts by an attacker would have
locked login for the entire installation; and without the list anyone reaching
the port directly could choose their own address.

An accepted **TOTP code is valid exactly once** (RFC 6238): the same code is not
accepted a second time within the verification window, and after it only a newer
one is accepted - no earlier one either. Login reports this as its
own error (`auth.totp_reused`) so nobody mistakes a correct code for a wrong one;
the lockout counts it like a wrong code. The challenge of the two-step login is
revoked after the second step. At login, passwords above
1024 bytes are not hashed at all - argon2id is deliberately expensive, and the
endpoint is reachable anonymously. For the same reason login runs at most as many
password checks at the same time as LCM uses cores; beyond that it answers
`auth.password_busy` (503) after a short wait. That does not count as a failed
attempt.

## Links in emails: `public_base_url`

Links in password-reset and invitation emails are built **exclusively** from the
public addresses (*Settings → General*), never from the request's `Host` header.
In address mode A that is the `public_base_url` setting, in B and C the address of
the web UI derived from name and port.

:::caution[Why this matters]
If the base address came from the request, an attacker could trigger a password
reset for someone **else's** account using a forged `Host` header. The victim
would receive a genuine LCM email - carrying a valid token on the attacker's
domain. One click would be enough for a full account takeover.
:::

If `public_base_url` is not set, LCM falls back to its own configuration (scheme,
host and port of the listener). Depending on the network setup the link may then
not be reachable from outside - but it is never misleading. For production, the
address should be set.

## Sign-in in the browser

The web interface signs in through a **server session**. The browser carries only a
random, opaque value (32 random bytes); user, start, and last activity live in the
process's memory. There is no JWT sign-in and no bearer login: `Authorization: Bearer`
does not count as a sign-in at the REST API. Scripts use `X-API-Key`.

How the browser carries the value is set by the operator under *Settings → General →
Sign-in in the browser* (`browser_session_mode`). The question comes once, right after the
mandatory steps of the first sign-in; the card explains both ways.

| | In memory (`memory`, default) | Session cookie (`cookie`) |
|---|---|---|
| Requirement | none | HTTPS only |
| Carrier | header `X-LCM-Session`; the value lives only in a variable of the tab | cookie `__Host-lcm_session` (HttpOnly, Secure, SameSite=Strict, Path=/, no Domain) |
| Cookies | none | session and `__Host-lcm_csrf` |
| CSRF | not needed (a browser does not send the header by itself) | header `X-CSRF-Token` on every changing request |
| Reload, new tab, closing | signed out; on closing a `keepalive` logout ends the session on the server | signed in, applies to all tabs |
| Expiry | idle limit ("Session length in minutes" setting), after 12 hours at the latest unless the idle limit is set longer | same |

**The value belongs to one way.** Every session carries its transport (`cookie` or
`header`) and is valid only through it: a cookie that belongs to a header session is not
a sign-in, and vice versa. `Authenticate` checks `X-API-Key`, then `X-LCM-Session`, then
the cookie.

**Cookie only with HTTPS.** "HTTPS" means a real TLS connection, or
`X-Forwarded-Proto: https` from a trusted proxy (`trust_proxy_header` and
`trusted_proxies`, the same rule as for `X-Forwarded-For`). The server rejects setting
`cookie` over HTTP with 422 `settings.session_cookie_needs_https`. If it is set to
`cookie` and a login still arrives over plain HTTP (say HTTPS was taken down), nobody is
locked out: the login runs as a `memory` session, without a cookie. If someone signs in in
`memory` mode and the browser still sends cookies of an earlier cookie session, the login
response deletes them - the only `Set-Cookie` line this variant ever has.

**Switching.** When the way changes, **all** browser sessions of all users end, including the
operator's own, and open event channels are closed. The security log records the switch
(`session.mode.changed`). If the way stays the same, nothing ends.

**Mandatory steps and password.** A password change also ends the session (it is older than the
password change). The interface then signs out and leads to the login; this holds for both
ways. Sessions also end on deactivation and role change.

**WebSockets.** A browser cannot set a header on a WebSocket. The event channel
(`GET /api/v1/events`) and the console therefore connect with a **one-time ticket**
(`POST /api/v1/events/ticket` and `.../terminal/ticket`): valid for 30 seconds, exactly once,
bound to user and session, for the console also to the server. With `cookie`, the console also
requires the cookie of the same session when connecting. No ticket is bound to the client
address, which can switch between IPv4 and IPv6. The event channel keeps
checking the session on a timer (without extending it), limits connections per session,
checks the origin, and closes on sign-out - the same for both ways. Scripts connect with
`X-API-Key`. The access log redacts the value of `ticket`.

**What the interface does so that `memory` does not get in the way:** downloads go through
fetch and blob instead of links, the live log through a stream over fetch instead of
`EventSource`. Error states reload data or modules instead of reloading the page. A new version
reloads the page; anyone who was signed in in `memory` signs in again and returns to the same
address.

The Content Security Policy is strict: `script-src 'self'`, `style-src 'self'` without inline styles, plus Trusted Types.

## 2FA challenge (JWT)

The second sign-in step needs a short-lived intermediate token: after the password, with 2FA
enabled, `POST /api/v1/auth/login` returns a **challenge**, an HS256-signed JWT with the claim
`twofa_pending`. It authorizes only `POST /api/v1/auth/login/2fa`, never an access, is valid
briefly, and is revoked when redeemed. The signature method is explicitly pinned to HS256
(`jwt.WithValidMethods`), which prevents algorithm confusion.

The signing material is drawn fresh from `crypto/rand` on every process start and lives only in
memory (`newSigningKey` in `auth_service.go`); the CSRF secret is derived from it too. There is no
stored secret.

**Role resolution:** permissions are **not** stored in the session. On every request the user is
loaded fresh from the DB together with their roles/permissions - role changes and deactivations
take effect immediately.

**Session invalidation on every restart:** sessions live only in memory. Every (re)start ends all
of them - this specifically covers the case where an old session would otherwise trust a freshly
seeded admin with the same ID (rebuild, process restart, newly created database).

## RBAC: user → role → permission

```
User "alice" ──> Role "admin"   ──> Permissions: users:read, users:write, servers:write, ...
User "bob"   ──> Role "manager" ──> Permissions: servers:read, servers:write, jobs:read, ...
```

Permission codes are constants in `internal/core/domain/rbac.go`. Routes are protected declaratively:

```go
// Logged in only:
auth.Post("/2fa/setup", middlewares.RequireAuth(), authCtrl.SetupTOTP)

// Logged in AND permission:
servers.Get("/:id/storage-history", middlewares.RequirePermission(domain.PermServersRead), serverCtrl.StorageHistory)
```

`RequirePermission` responds 401 (not logged in) or 403 (logged in, but the right is missing). Role resolution happens in the background: `Authenticate` loads the user with `Preload("Roles.Permissions")`, and `HasPermission` then only checks in-memory.

**Visibility:** someone who only manages their own groups sees only those groups
on a server. Without `users:read` or `linuxusers:read` the group view names other
people without addresses and sign-in data. LCM returns the commands of custom
actions only with `settings:manage`; otherwise you see name and description. Job
output and SSH logs mask passwords and keys in common notations.

**Removing a server** affects every group the server belongs to - including its history and, with cleanup, their accounts. A manager may therefore only do this when they manage all groups of the server (the System group does not count); otherwise it is reserved for an administrator.

Besides accounts and LCM access, the cleanup also removes leftovers that carry
credentials or point into your infrastructure:

- the LCM APT cache setting (`/etc/apt/apt.conf.d/02lcm-apt-cache`),
- the access to a central CrowdSec LAPI that is registered in LCM
  (`/etc/crowdsec/local_api_credentials.yaml`) and the keys of bouncers that talk
  to it directly. CrowdSec and the bouncers that cannot work without that access
  are stopped and disabled. A standalone CrowdSec with its LAPI on the same server
  stays as it is.

Firewall rules, packages and all other services stay. If something cannot be
removed, the server is removed anyway and LCM shows what is left. All servers sign
in to the central LAPI with the same machine account, so LCM deregisters nothing
there. If you no longer trust a removed server, set a new password on the central
LAPI. Delete bouncer keys there with `cscli bouncers delete`.

**Linux users of the System group** reach a server that was connected by someone without the admin role only after an admin approves them: that person has root there and could capture passwords and keys. The same applies again on reconnect with a different host key. Only an admin issues a new agent token for a server that holds such accounts. The rules of the System group apply right away (see [Approval for the System group](/en/guides/linux-users/#approval-for-the-system-group)).

**The right `system:endpoints`** manages LCM's endpoints: allowed networks per service and certificates (upload, removal, reload, Let's Encrypt). It belongs to **`admin` alone** and is part of neither `settings:manage` nor the manager's rights: whoever changes it decides who can reach LCM and whom browsers and agents accept LCM from.

**`admin` only, although `servers:write` is enough otherwise:** signing in with the system SSH key when adding or reconnecting a server. It opens every server prepared for it, and the target address can be chosen freely. The same applies to an address that points to the LCM host itself (`localhost`, `127.0.0.1`, `::1` and equivalent spellings): that entry on port 22 counts as the LCM host and gets tasks that affect the whole instance. If several entries point there, LCM runs none of these tasks until only one is left.

**Changing an address:** without the admin role LCM accepts a new address in the server settings only if the same server answers there with its known key. The rejection does not tell whether the address is already registered elsewhere. For agent servers only an admin enters an address; a group manager may still set the SSH port.

**Introducing a new permission:**

1. Define the constant in `domain/rbac.go` (convention: `resource:action`).
2. Describe it in `storage/seed.go` and assign it to the appropriate roles.
3. Protect the route with it.
4. Optionally use `auth.can('...')` in the frontend for the UI - this is purely cosmetic; the real check is always done by the server.

## API keys for service communication

For processes without a browser (CI, cron, other services) there are API keys (`X-API-Key` header):

- Creating and revoking needs a browser session: an API key cannot issue or remove keys.
- Created via `POST /api/v1/apikeys` (permission `apikeys:manage`); the plaintext key (`lcm_…`) is included **only in this one response**.
- Creating a key requires the current password (`current_password`), with the same lock after failed attempts as a password change: a key stays valid after sign-out, so a session alone must not be able to issue one.
- Only the SHA-256 hash is stored. A DB leak does not reveal any valid keys.
- Each key runs in the permission context of the user who created it - RBAC applies unchanged.
- Keys can expire (`expires_in_days`) and be revoked.

**Scopes:** when creating a key you choose `"scope": "read"`, `"readwrite"` (default) or `"mcp"`. A `read` key may only use `GET`/`HEAD`/`OPTIONS` - any writing method is rejected with **403** in the `Authenticate` middleware, *before* controller code runs and in addition to the RBAC check. This lets you issue, for example, monitoring keys that cannot change anything even in an admin context. One exception for reading: a `read` key cannot download backups (**403**, `auth.key_read_only_backup`), even if an admin created it - an archive holds the whole database including the master key. The backup list and status stay readable. An `mcp` key is strictly isolated: it works **only** on the separate MCP listener (see below) and is rejected on the regular REST API/UI. Migration 1 automatically sets keys from older versions to `readwrite` (previous behavior).

**Rate limiting:** `api_key_rate_limit_per_minute` in config.json (default 120, `0` = off) limits requests **per API key per minute** (fixed window, in-memory). The limit applies before key validation - even brute-force attempts with invalid keys are throttled. On exceeding it: **429** with a `Retry-After` header. Browser sessions are not affected. For multi-instance deployments the limit belongs in the reverse proxy or a shared store.

The seeding user `system` exists for background processes without a user context; it cannot log in with a password (`IsSystem`).

## Logging & access log

The log service (`internal/logging/logging.go`) is based on `log/slog`:

- **Level** via `log_level` in config.json (`debug`, `info`, `warn`, `error`).
- **Debug mode at startup:** `./lcm -debug` raises the level to `debug` without changing the config - for development and troubleshooting.
- **Access log** (`access_log: true`): every API request is logged with method, path, status, duration, IP, and username; 4xx as `WARN`, 5xx as `ERROR`. At debug level, additionally the query string and user agent.
- **Audit mirror:** every audit entry (permission changes, server actions, settings) is also written as a journal line `audit action=… actor=…` - the database lives on the node, the journal can be forwarded (`journalctl -u lcm | grep -E " (audit|security) "`, forwarding via `rsyslog`/`systemd-journal-upload`).
- Passwords, tokens, and request bodies are never logged.

## CVE scan of the package inventory (Trivy)

The package inventory of all servers, centrally recorded in the DB, is checked daily (cron configurable, default `30 2 * * *`) against the Trivy vulnerability database - **agentless**: for each server a CycloneDX SBOM is generated from the package records and scanned locally with `trivy sbom`; the managed servers are not contacted for this.

- **Status effect:** critical CVE → red light, high CVE → yellow (with an insight explanation).
- **Graceful degrade:** if Trivy is not installed on the LCM host, the feature disables itself cleanly (notice in the UI and job log); everything else runs normally. Trivy is set up separately (see Installation).
- **Alerts:** the "Vulnerabilities (CVE)" alert rule notifies from a configurable minimum severity (see Settings → Alerts).
- **Known limit of the image scan:** LCM checks the address of a registry before it starts Trivy, and Trivy then resolves the name again on its own. A compromised server with its own DNS name could trigger a request to the LCM host this way, without seeing its response.
- Code: `internal/core/services/cvescan.go` (SBOM/PURL building), `internal/infrastructure/trivy/` (CLI binding).

## Restricted mode of the management user

During onboarding (or later via *restrict privileges*) the LCM user can be
moved from `NOPASSWD:ALL` to a sudoers whitelist: package management (apt,
dnf/yum, zypper, pacman, apk), Docker, ufw and the strictly validating
`lcm-helper`. Free-form scripts, custom actions, SSH 2FA
and locking down directories are then blocked.

The helper is the only place for everything that needs root and is not on the
whitelist: package channel of the LCM host, repositories, APT cache, SSH, users,
firewalld and nftables, fail2ban and CrowdSec, package pins, reboot. Every subcommand
has fixed parameters (enumerations, IPs, ports, URLs, package names; free text
only base64-encoded) and writes only paths LCM manages. It runs the same script
parts as full mode so the two cannot drift apart. A subcommand that took a
script or a freely chosen path does not exist on purpose - it would be a root
shell. One deliberate exception to "no foreign scripts": `crowdsec-repo` runs
the vendor's setup script from packagecloud.io as root, as in full mode. The
address is fixed and the caller only picks `deb` or `rpm`; trust rests on
packagecloud and TLS.

**Helper version.** The helper is written when restricting. On the LCM host
`postinstall.sh` renews it on every package update (`lcm restricted-provision`,
only if the host is restricted); a failure there only warns. Remote restricted
servers are renewed by **Reconnect** with an admin login - a self-updating helper
would be a free root path. Until then the status shows "helper outdated".

**Source and checks.** The helper template is a shell script in
`internal/core/services/lcm-helper.sh`, embedded into the binary;
`lcm_helper.go` fills in the shared script parts at the `@@…@@` placeholders
and derives the helper version from the template and those parts. The
pipeline checks the rendered script with `sh -n` and, in the
`helper-shellcheck` job, with shellcheck (POSIX sh, severity `warning` and
above).

**Proof instead of assumption.** After switching, LCM checks - as the
restricted user - whether the helper and the system's package manager really
are reachable via `sudo`. If not, full mode is restored within the same run and
the failure is reported, rather than leaving behind a server whose core
functions are dead and whose way back leads only through the server console.
Part of this is that LCM sets the sudo search path (`secure_path`) itself: RHEL
10 and its clones do not include `/usr/local/sbin`, where the helper lives; on
openSUSE LCM additionally disables `targetpw` for that user.

**What the mode achieves - and what it does not.** It reduces the attack
surface against operating mistakes and accidental changes, and makes explicit
what LCM is allowed to do on the system. It is **not** a protection against an
attacker who has obtained the service key:

- `apt-get`/`dpkg` run arbitrary code as root via hooks
  (`-o APT::Update::Pre-Invoke::=…`),
- `docker run -v /:/host …` mounts the entire host filesystem.

Both are the very purpose of these programs, and `sudo` cannot reliably filter
their arguments. Without them the mode would be pointless, since package
updates and Docker are exactly the actions that should keep working.

Anyone needing real protection against a compromised service account would
have to put these commands behind narrowly validating `lcm-helper`
subcommands (only certain apt transactions without `-o` overrides, Docker
without host mounts and without `--privileged`) - that cuts the feature set
considerably and is deliberately not the current state.

## Privilege profiles: the arguments are part of the rule

A Linux user distributed by LCM gets its root rights through a **privilege
profile** (see [Linux users](/en/guides/linux-users/)). The security boundary
there is the sudoers allowlist, and it stands or falls with the arguments:
`sudo` compares the **complete** command line.

Input validation therefore rejects whatever cannot be bounded:

| Rejected | Why |
|---|---|
| relative path | the user's search path would decide which program runs as root |
| wildcards (`*`, `?`, `[]`) | `apt-get install *` permits any package - package scripts run as root |
| shell metacharacters, **comma** | in sudoers the comma **separates** commands; one comma would smuggle a second command into the same rule |
| bare `systemctl`, `apt-get`, `docker`, `find`, `tar`, `rsync`, `git`, `dpkg` … | without fixed arguments every call is allowed, including `systemctl edit` - an editor as root |

Two additions LCM makes itself:

- **`--no-pager`** for `systemctl` and `journalctl`. Without it the pager runs
  as root, and in `less` a plain `!sh` is enough for a root shell - an
  apparently read-only `status` command would be a full privilege escalation.
- **`sudoedit` instead of an editor command.** `sudo nano /etc/…` is
  effectively a root shell. `sudoedit` starts the editor as the user and writes
  the file back as root afterwards.

Programs from which an arbitrary command can be started as root **regardless of
the arguments** - shells, interpreters, editors, pagers, launchers (`timeout`,
`systemd-run`, the dynamic loader), `dd`, `tee`, `chmod` … - and calls such as
`systemctl edit` or `docker run` are not forbidden, but they require an explicit confirmation per rule plus an
audit entry. The list is deliberately **not** exhaustive: it catches the common
cases, the responsibility for composing a profile stays with the operator.

In **restricted mode** it is not LCM that writes the file but the
`lcm-helper` - and it does not take the specification on trust. It accepts only
exactly the line form LCM writes itself: its own profile group, one target user,
only `NOPASSWD:` or `PASSWD:`, an absolute path or `sudoedit <file>`, with a
backslash only in front of a colon (the way sudoers wants it). It rejects
`ALL` in any form, commas, wildcards, `#include` lines and every program from
the same list of root-equivalent programs LCM checks when saving. After that
`visudo` runs. Without that check a compromised LCM could hand the restricted
service user exactly the full rights back through a profile file that the mode
is meant to prevent. Confirmed root-equivalent rules are therefore dropped in
restricted mode, with a note in the job log; the same applies to stored bare
commands. Likewise `repo-add` accepts no
source with `trusted`, `Trusted:` or `allow-insecure`.

A Linux user with the profile "full root rights", on the other hand, gets root
in restricted mode too. The mode limits LCM's service access, not the rights LCM
deliberately gives a user. The interface says so when assigning it.

**Paths that mean root.** File and directory rules may not open paths through
which code can be started as root: `/etc/cron*`, `/var/spool/cron`,
`/etc/systemd`, `/run/systemd`, `/etc/pam.d`, `/etc/ld.so.*`, `/etc/profile*`,
`/etc/environment`, `/etc/sudo*`, `/etc/init.d`, `/etc/logrotate*`,
the sources and configuration of the package managers (`/etc/apt`, `/etc/yum*`,
`/etc/dnf`, `/etc/zypp`, `/etc/pacman*`, `/etc/apk`, `/etc/rpm`),
`/etc/kernel`, `/etc/grub.d`, `/etc/local.d`, `/etc/conf.d` and more, plus the
service user's home. For read and write
a path above them is blocked too, such as `/var`, because the grant reaches down
recursively. Stored rules on paths blocked since then drop out visibly at the
next sync. The helper checks the same list again.

**Directory rights and SFTP in restricted mode.** The helper sets and removes
the profiles' access rights through `profile-acl`: only for `lcm-prof-*` groups,
only on checked paths and never through a symlink. Removal uses the group name
and happens before `groupdel`, so no right stays attached to a group number that
becomes free. SFTP accounts get the `nologin` shell here as well, and through
`profile-sftp` the same block with `ForceCommand internal-sftp` as in full mode,
checked with `sshd -t`.

## SSH hardening: proven, not claimed

Hardening writes its own drop-ins (`60-lcm-hardening.conf` and, ahead of all
foreign drop-ins, `00-lcm-hardening.conf`) and then reads back
the **effective** configuration (`sshd -T` evaluates includes and match
blocks). A server counts as hardened only if `sshd` demonstrably reports
password authentication as `no`:

- if it still reports `yes` - for instance because of a start option of the
  service - the drop-in is rolled back and the failure reported;
- if the check yields **no result at all**, that does not count as success
  either: `ssh_hardened` stays off and the response names the missing proof.
  For a security function an unproven success message is more harmful than an
  honest failure - whoever reads "hardened" stops looking.

The same measurement applies when the server is **refreshed**: the drop-in
being present is not enough, `ssh_hardened` stays on only while `sshd -T`
still reports `passwordauthentication no`. Drop-ins like `50-cloud-init.conf`
on Ubuntu cloud images no longer win against `00-lcm-hardening.conf`; a line
added later above the `Include` of the main file is caught at the next sync.

The configuration file is not assumed to live under `/etc/ssh`: openSUSE Leap
16 has a stateless `/etc` and ships it as `/usr/etc/ssh/sshd_config`.

## Self-management of the LCM host

Installing the package sets up the machine itself as a managed server named
**`lcm-host`**. Without it, the host-specific features (Trivy, apt-cacher-ng,
CrowdSec LAPI) would stay out of reach on a fresh install until someone
onboarded the host by hand.

:::caution[What this means]
`postinstall.sh` creates the account **`lcm-svc`**, initially with
`NOPASSWD:ALL` (`/etc/sudoers.d/lcm-svc`, mode 0440), and stores an SSH key
for it. **On its first start LCM limits the account to the sudoers whitelist**
- package management, docker, ufw and the validating `lcm-helper`, whose
subcommands `host-install`, `host-apt-cacher`, `host-crowdsec-lapi`,
`host-self-update` and `host-apt-channel` carry the host functions. The account has no root shell
afterwards; the effect check and the fallback to full mode are the same as
when restricting any other server. It keeps full rights only with
`LCM_SELF_MANAGE_FULL=1` at install time.

**Existing installations stay as they are.** An upgrade no longer touches an
existing `lcm-svc` - neither the sudoers rule nor its `authorized_keys`. The one
exception: if the host is already restricted, `postinstall.sh` renews helper,
whitelist and shims through `lcm restricted-provision` - the whitelist is never
replaced by `NOPASSWD:ALL`. That
is deliberate: previously every package update rewrote the `NOPASSWD:ALL` line
and would silently have undone a restricted whitelist. To switch your own host,
use the server action **restrict privileges**; at start LCM states where you
stand (`security event=selfhost.full-sudo` or `selfhost.restricted`). What restricted mode does and does
not achieve is described above: apt and docker execute code as root by
design - whoever takes over the service still reaches root on the host that
way, just not with a single command.

This is a deliberate trade-off: a tool that manages its own host needs the same
rights there as on any other managed server. The installation output states the
fact on **every** install.
:::

### How the key is handed over

The private key is **not left on the filesystem**:

1. `postinstall.sh` generates the key pair locally, adds the public key to
   `lcm-svc`'s `authorized_keys` and writes the private key to
   `/var/lib/lcm/self-onboard.json` (mode 0600, owned by `lcm`).
2. On the next start LCM reads that file, encrypts the key into the database
   with the master key and **deletes the file** - including when the
   registration fails or is deliberately skipped. A clear-text key must not be
   left behind.

The host key of `127.0.0.1` is probed and stored as a trust anchor just like for
any other server: self-management does not waive strict host-key checking.

### When LCM does NOT add itself

| Case | Behaviour |
|---|---|
| `LCM_NO_SELF_MANAGE=1` during installation | Account, sudoers rule and handover file are never created |
| Update of an existing installation | Nothing is set up anew - only the first installation does that |
| Container (Docker/Podman/LXC) | No entry - "localhost" there is the container, not the host |
| No SSH service reachable | No entry |
| localhost already managed | No duplicate (detected via loopback + port 22, not by name) |
| The entry was deleted | It does not come back - deleting sets `self_server_disabled` |

The last case is the important escape hatch: anyone who does not want
self-management deletes the server in the web interface. That removes the entry
**and** records that it must not be re-created.

Updates create neither the account nor the sudoers rule. Opting out with
`LCM_NO_SELF_MANAGE=1`, or removing them by hand later, therefore stays in
effect. To manage this machine after all, add it in the web interface like any
other server. The same applies if no SSH service was present at the first
installation.

:::note[Manual cleanup]
Deleting the server removes LCM's access. The account and the sudoers rule stay
on the host; to remove those as well:

```bash
sudo rm -f /etc/sudoers.d/lcm-svc
sudo userdel -r lcm-svc
```
:::

## File permissions: checked, not assumed

The data directory (`/var/lib/lcm`: database, master key, the TLS keys of
uploaded and obtained certificates too, backups) belongs to the service user
alone: `0700`, secrets `0600`. That includes the control socket `control.sock`
(`0600`): only the service user and root may send the `lcm tls` and `lcm network`
commands to the running service. Every call carries the token from
`control.token` (`0600`, new at every start): a sandboxed scanner runs as the
same user but cannot read that file. The configuration
(`/etc/lcm`) belongs to root, group `lcm` may read and write (restore), nobody
else. The package script sets this - and LCM **checks it itself at start and
every 15 minutes** (`internal/perms`): files owned by the service are tightened
again; what it cannot fix (foreign owner, root-owned configuration with world
bits) is reported as `security event=permissions.insecure`. A `chmod 777`, a
restore with the wrong umask or a planted file does not go unnoticed.

## Input: limits at the door

Every path parameter that must be a UUID (jobs, SSH sessions, deep-scan
reports) is parsed as a UUID before any query runs. Names are single-line and
at most 64 characters, descriptions 1000, scripts and custom actions 32 KiB;
control characters are never allowed. Hosts consist only of the characters of
a hostname or IP address, ports lie in 1-65535, email addresses are exactly one
address. The check lives in the controllers (`validate.go`) and answers 422
with the field name - the domain check in the service (name free, role known,
cron valid) is unaffected.

## At-rest encryption & master-key rotation

All secrets in the database are encrypted field by field with **AES-256-GCM**. The **master key** lives separately from the DB: on first start as `lcm.key` (file permissions 0600) in the data directory, after the migration as a systemd credential (see below) only encrypted in the credential store (`internal/infrastructure/crypto`). Without it the encrypted fields are unreadable - which is why it belongs in every [backup](/en/guides/backups/); the archive carries it even when no file exists any more.

### Master key as a systemd credential

`lcm credentials init` (as root) moves the key from the file into a systemd
credential:

```bash
sudo lcm credentials init            # binding: TPM2 + host key if a TPM exists, otherwise host key
sudo lcm credentials init --with-key=tpm2
sudo systemctl restart lcm
```

The command encrypts the key with `systemd-creds` into
`/etc/credstore.encrypted/lcm.key`, verifies that exactly the current key
comes back, writes the unit drop-in `LoadCredentialEncrypted=lcm.key:…` and
only then destroys `lcm.key`. At start systemd decrypts the credential into an
in-memory directory only the service can see (`$CREDENTIALS_DIRECTORY`); the
journal reports `master key source=credential`.

What it buys: no plaintext key in the data directory any more. A copy of the
directory, an archive without passphrase, a stray `rsync` - all worthless.
With TPM binding that also holds for an image of the whole machine; with host
binding only (container without TPM) a container backup includes systemd's
host key - there only an encrypted container backup closes the gap. What it
does not buy: whoever has root on the running machine still reaches the key;
that is the price of unattended restarts.

If the key found does not match the database, LCM aborts the start before it
writes anything, see
[If the key does not match the database](/en/guides/backups/#if-the-key-does-not-match-the-database).

Order at start: `LCM_ENCRYPTION_KEY` (explicit override), then `lcm.key`, then
the credential. The file deliberately wins over the credential: after a
restore or `rotate-db-key` it is back and belongs to the database. LCM then
reports `security event=masterkey.file-overrides-credential`; running
`lcm credentials init` again moves the new key into the credential and removes
the file.

The same mechanism carries two more secrets, each as `SetCredentialEncrypted=`
in the unit drop-in: `trivy_token` (instead of `config.json`/environment) and
`backup_passphrase` (instead of `LCM_BACKUP_PASSPHRASE`). A credential takes
precedence over file and environment.

For the backups themselves it goes one step further: with **recipient keys**
([age](https://age-encryption.org), X25519) the archives are encrypted to
public keys - the scheduled backup then needs **no secret on the server** at
all, the private key stays offline with the operator. Whoever takes over the
host gets the archives, but not the key to them. Setup in the
[backup guide](/en/guides/backups/).

Stored encrypted are, among others (full list in `internal/storage/rotate.go`):

- **SSH credentials:** the server private key (`servers.private_key_enc`), the default SSH password, and the onboarding SSH key in the settings;
- the **RouterOS login password** (`servers.login_password_enc`) for devices using password authentication;
- users' **2FA secrets** (`users.totp_secret_enc`) and Linux-user passwords;
- the **system mailer** SMTP password and **notification-channel secrets** (SMTP password or webhook URL);
- **CrowdSec credentials** on the LCM host: the LAPI machine passwords (`crowdsec_lapis.password_enc`) and console key (`crowd_sec_console_key_enc`);
- the **credentials of the DNS provider** for Let's Encrypt with DNS-01 (`global_settings.acme_dns_config_enc`). The keys of uploaded and obtained certificates live as files with `0600` in the data directory and are part of the system backup.

Large console output (job/SSH output) as well as the server host/name go through a GORM serializer (`aesgcm`); the server name additionally carries a **blind index** derived from the master key for searching without storing the plaintext.

Values of 512 bytes and more are compressed with zstd **before** encryption - encrypted data cannot be compressed afterwards, and console output shrinks to about a sixth. The price: the length of a value reveals something about its content. Following the CRIME/BREACH pattern, this is only exploitable if an attacker can place their own text next to a secret in the **same** field and observe the length repeatedly. Console output is redacted before storage and kept at rest; no such observation channel exists.

**Plaintext leftovers:** installations from before field encryption may still hold old output in plaintext in free pages of the database file. The nightly log cleanup therefore compacts the database once per installation (`VACUUM`) and truncates the write-ahead log. If there is not enough free disk space (about twice the database), a warning is logged and LCM tries again on the next run.

**Rotation:** the subcommand `lcm rotate-db-key` generates a new master key and re-encrypts all registered fields in **one** transaction - the DB never ends up in a mixed state. The server-name blind index is recomputed with the new key. Newly introduced encrypted columns must be registered in `encryptedColumns` (or `serializerColumns`) so that rotation picks them up.

Before rewriting, the command stores the new key as `lcm.key.new` in the data directory (0600, same owner as `lcm.key`) and renames it to `lcm.key` afterwards. If it is interrupted in between, the key that belongs to the database is always on disk: if `lcm.key` no longer matches, the message at start names `lcm.key.new` and says whether it matches - then rename it to `lcm.key`.

The command only runs while no service is running on the data directory (a lock on the directory, `flock`): a running service would keep writing with the old key. The service does not start while a rotation is in progress. If the key comes from `LCM_ENCRYPTION_KEY`, the command aborts without changing anything - the variable would take precedence over the new key in `lcm.key`.

## LCM Remote (agent listener)

Servers behind NAT connect **outbound** via `lcm-agent` (MQTT over WebSocket) on a **separate, dedicated port** (default `9320`, `internal/remote`) - separate from UI/REST. The enrollment token is shown in plaintext only on first display; at rest only its hash is stored. The agent listener serves the certificate by the requested name (a certificate of your own, otherwise that of LCM's own CA). During enrollment the agent **pins** the fingerprint of the certificate LCM serves for its address, plus the issuing certificate authority if it is a private one (MitM protection). A private certificate authority counts only together with the **name check** against the agent's address. Commands over the agent transport are subject to the same silence limit as the job watchdog: they are aborted when no output arrives for longer than the permitted time. Details: [LCM Remote](/en/guides/remote/).

## MCP interface (AI agents)

The optional MCP listener (`internal/mcp`, off by default, port `9330`, bind address like the web UI) exposes **read-only** server properties to AI agents. Security-relevant points:

- **Dedicated scope:** access only with an API key of scope `mcp` (bearer token); such keys work nowhere else.
- **The owner's permissions:** every request requires `servers:read` on the key's owner and no pending obligation (password change, 2FA setup), otherwise **403**. Only the servers within the owner's visibility are visible.
- **Whitelist DTO:** only the curated `ServerView` struct is serialized - **never** `domain.Server`. By construction it carries no passwords, login users, private/public keys, host-key fingerprints, or agent tokens.
- **No write tools:** only `list_servers`, `get_server`, and `fleet_summary` - no configuring actions.
- **Always encrypted:** the endpoint speaks HTTPS only (LCM's certificate pool), on existing installations too. A client using `http://` does not get through.
- **Toggleable at runtime:** with a switch under *Settings → General* and *Settings → MCP*. Details: [MCP interface](/en/guides/mcp/).

## Further measures

- **Error handling:** internal errors only reach the client as a generic "internal server error" - no stack traces or SQL details.
- **Security headers:** `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` (see `middlewares/security.go`).
- **XSS:** the web interface renders exclusively via Lit templates (automatic escaping), backed by the strict CSP and Trusted Types.
- **Input validation:** the backend checks every input itself and does not rely on bound parameters alone. A search metric rejects SQL in strings, numbers have fixed limits, and IP addresses, networks, and IPv6 are strictly validated (`internal/inputcheck`, `middlewares.InputGuard`).
- **Build gates:** `make build` aborts on `npm audit` or `govulncheck` findings.
- **Default bind:** `127.0.0.1` - anyone exposing it externally deliberately sets `"host": "0.0.0.0"` and should serve TLS with a real certificate, either a certificate of your own or Let's Encrypt in LCM itself ([Certificates](/en/guides/zertifikate/)) or through a reverse proxy (Caddy, nginx).
- **Allowed networks per service:** The web UI, the agent and MCP each have a list of allowed networks (a setting in the interface, which only an admin changes; the config.json mirrors it as `allowed_ips`, `agent_allowed_ips`, `mcp_allowed_ips`). Empty means all networks, the default. Non-matching clients get an early **403** (`IPAllowlist` middleware, before auth/logging). The lists can be swapped at runtime. The config.json does not lock the interface; only an environment variable locks a field (and that applies to ports, not to network lists). You fix a lockout from the console: set the list in config.json to `[]` and restart LCM, or run `lcm network reset`, which resets the setting and the file. How file and interface work together is described under [Configuration file config.json](/en/guides/config-json/#file-interface-and-environment). LCM refuses a web UI list that would lock out the admin making the change, and disconnects agents outside a narrower agent list only after confirmation. The client's address is filtered: that of the direct TCP connection, behind a reverse proxy with `trust_proxy_header: true` **plus** `trusted_proxies` the one from `X-Forwarded-For` (from those peers only). The public agent download and the Let's Encrypt check on port 80 are exempt. The matcher lives in the `internal/netfilter` package. See [Allowed networks](/en/guides/netzbereiche/) and [Reverse proxy](/en/guides/reverse-proxy/).
- **Certificates are checked before loading:** Every certificate (file, upload, ACME) goes through PEM check, key match, validity and `serverAuth` before it is served. If it fails, the previous state stays active. It is changed, uploaded or obtained through Let's Encrypt only with the right `system:endpoints`, and every change appears in the audit log. The program for the DNS provider `exec` is set by config.json alone (`acme_dns_exec`), by no account in LCM.
- **Body budget:** 1 MiB per request, checked on the headers before the body is read (`middlewares.BodyBudget`, request streaming). The large 64 MiB limit applies to the backup upload alone. Bodies without a length (chunked) are rejected outside the upload.
- **Email address only with password:** your own address receives the password reset. Changing it requires the current password - a stolen session alone cannot redirect the account to a foreign address.
- **Console ticket within scope:** the ticket for the web console is issued only for servers the user may see - the console permission alone is not enough.
- **Console only while the sign-in is valid:** the ticket is bound to the user and the sign-in (browser session or API key). When it is redeemed and while the console is open, LCM checks the sign-in, the active account, `servers:console`, the visibility of the server and whether the console is still allowed - at once after every changing request, otherwise every 10 seconds. If the check itself fails (database unreachable), the console ends after one minute.
- **Security log:** logins (`login.ok`, `login.failed`, `login.locked`, `login.2fa.*`), password and email changes, second factor, API keys and console tickets are written as **one journal line** with the fixed text `security` and the client address (`middlewares.SecurityEvent`). Successes are INFO, everything else WARN: `journalctl -u lcm -p warning | grep security`. Unlike the audit log in the database, the journal can be forwarded and is usable by fail2ban (`event=login.failed ip=<HOST>`).
