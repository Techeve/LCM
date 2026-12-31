---
sidebar:
  order: 10
title: Servers & Monitoring
description: Understand inventory collection, the traffic-light status, storage history, and the baseline schedules.
---

For every connected server, LCM regularly captures the current state and
condenses it into a traffic-light status. Contact happens over short-lived
SSH connections; the managed servers need no agent.

![Server detail page: operability, hardware, system & security](./img/server-detail.png)

## What gets captured

- **Operating system & platform** - distribution, version, kernel, virtualization
  (bare metal, VM, LXC), and OS support status (Ubuntu, Debian and the RHEL
  family: Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, CentOS Stream).
- **Hardware** - CPU model/cores, RAM, disk, IP addresses.
- **Key exchange** - the method negotiated for the SSH connection. If it
  reads `mlkem…` or `sntrup…`, the connection is **quantum-safe**; with
  `curve25519` or `ecdh-…` it is not. This is not a defect today - the
  connection is secure - but whoever records the traffic now could read it
  later with a quantum computer. The remedy is upgrading the far side to
  OpenSSH 9.9 or newer; LCM then negotiates ML-KEM by itself. On agent
  servers (MQTT instead of SSH) the field does not apply.
- **Hostname** - the name the system knows itself by (`hostnamectl`, else
  `/etc/hostname`). It is shown next to the display name when the two
  differ - if a server was added by IP, this tells you which machine it is.
  Deliberately without `hostname -f`: that does a DNS lookup and hangs
  exactly where the network is the problem.
- **Disks/volumes** - all mounted filesystems (passed-through storage volumes,
  not physical disks) with usage; the root volume `/` stays authoritative for
  the traffic light and forecast.
- **Reboot required** - LCM detects when the server requests a reboot (e.g.
  after a kernel update, like Ubuntu's login hint).
- **Packages** - installed packages including available updates; separated by
  package manager (apt/dpkg, dnf/yum/RPM, zypper, pacman, apk) and **Snap**.
- **Repositories** - configured package sources along with a security assessment
  (HTTPS, signed). The maintainable catalog of known package sources
  (Settings → Repositories) assigns each entry to a package manager and only
  offers it on matching servers; the APT cache binding (apt-cacher-ng) applies
  to apt systems only.

  Unencrypted sources can be switched to **https** with one button. First,
  LCM checks **from the server** which sources support HTTPS: many country
  mirrors (such as `de.archive.ubuntu.com` or `ftp.de.debian.org`) do not offer
  HTTPS. The confirmation dialog preselects only the sources that speak HTTPS;
  each one can be deselected or selected, and only the selected ones are
  switched. Sources without HTTPS stay on http and carry the mark **no HTTPS**
  in the source list, with a recommended mirror that supports HTTPS (such as
  `https://archive.ubuntu.com/ubuntu` or `https://deb.debian.org/debian`) -
  LCM does not swap the mirror automatically. If `apt-get update` fails after
  the switch, LCM rolls the change back. The switch is **reversible**: LCM keeps the backup copies of the source files under
  `/var/backups/lcm-apt-https` and therefore still knows later which source
  used to be http. Reverting affects **only those** - a third-party source
  that speaks https on its own stays untouched. The confirmation shows which sources are affected before anything runs.
- **Docker** - containers (including Compose projects) and images, see
  [Docker Monitoring](/en/guides/docker/).
- **Applications** - software installed outside the package manager (AdGuard
  Home, Nextcloud, mailcow …) plus running services that belong to no package,
  see [Applications](/en/guides/apps/).

## Traffic-light status & insights

Every server has a status of 🟢 **Excellent** (rich green), 🟢 **OK** (light
green), 🟡 (Warning), or 🔴 (Critical). The status derives from several
signals - among them reachability, CVE findings (critical → red, high →
yellow), and OS support. Hover over the status in the server list (in the
server detail view, click it) to see the concrete reasons ("insights") - you
never have to guess why a server isn't green.

### Red Hat: registration counts

On systems with `subscription-manager` LCM reads the registration state. The
reason is a fallacy that would otherwise pass unnoticed: an **unregistered RHEL
gets no package sources**. `dnf` finds nothing there - not because everything
is current, but because nobody could look. Without this finding such a server
would show "0 overdue updates" and thus look better than a well-kept one that
honestly reports three.

So LCM reports **🟡** when the system is not registered or its registration
carries no sufficient entitlement. "Disabled" counts as fine - with Simple
Content Access Red Hat no longer checks entitlements, and that is the normal
case. Rocky, AlmaLinux and CentOS do not know `subscription-manager`; the
finding is skipped there.

An operating system **out of support** (end-of-life) or **less than a month**
before end of support sets the server to **🔴 Critical** (see
[Security & CVE scans](/en/guides/security-cve/)).

**Excellent** requires a spotless server: not a single known CVE (not even low
ones), SSH hardening active and the firewall (ufw) active - Proxmox systems
bring their own firewall and count as covered. **OK** allows individual
low-severity CVEs as long as all updates (including security updates) are
installed.

For the traffic light and alerts, CVEs are **weighted**: findings from Docker
images do **not count at all** by default - they only count, at full severity,
for containers switched on in the *In the status* column of the *Containers*
tab. Findings of exposed packages - web servers, proxies, SSH/mail/DNS
servers, databases (list under *Settings → Security*, plus automatically detected services listening on
externally reachable ports) - count one level higher. The severity displayed
in the security views remains the raw rating.

All factors, thresholds and special cases in detail:
[Status calculation](/en/guides/status/).

## Renaming a server

Server detail → **Settings** (gear) → *Server settings* → section *General*,
field *Name*. The display name is
freely chosen and independent of what the server calls itself on the network,
but it must be **unique** - an already taken name is rejected with a message.

If the detected hostname differs from the display name, it is offered below the
field and can be adopted with one click.

## Disks, history & forecast

The **Storage** tab of the detail page lists all mounted **volumes**
(passed-through filesystems, not physical disks) with device, type and a usage
bar. The **root volume `/`** is marked "System" and stays authoritative for the
traffic light, history and forecast - it is the critical factor when
it fills up.

The health check measures the root filesystem's usage **hourly** (throttled) and
condenses it into **daily averages**. The tab shows a history from this (hovering
the chart reveals the percentage for each day) and extrapolates via **linear
regression** when capacity will be exhausted ("Unlimited" beyond one year). The
retention of the daily snapshots is configurable (90-365 days, *Settings →
General*).

:::note[Compressing filesystems]
LCM reads the actually **used blocks** (`df`), not the logical file size. On
ZFS or Btrfs with compression enabled the used amount is therefore below the
sum of the file sizes - this is correct and not a measurement error, but may
surprise when comparing both values.
:::

### Monitoring further volumes

Only `/` is monitored by default. Every other volume can be **added
individually** in the *Storage* tab (*Monitor*), with its own warning threshold in percent.

Why not all of them: a disk is allowed to be full. An archive is **supposed**
to fill up, and a backup disk at 95 % is not a defect but working as intended.
Alerting on it unasked would produce messages people dismiss - and whoever gets
used to that dismisses the important ones along with them.

For a monitored volume LCM checks two things:

- **Usage** against the configured threshold (default 85 %; a critical
  threshold can be set in addition).
- **Inodes** against the same threshold. A filesystem can stop accepting
  writes while plenty of bytes are still free - typical with many small files
  (maildirs, session files, package caches). ZFS and Btrfs allocate inodes
  dynamically: they do report a number, but a computed one - a 32 GB dataset
  reports 65 million inodes at 1 % usage. The check therefore never fires
  there, which is correct: that supply cannot run out.

Independently of any setting, LCM reports a volume mounted **read-only**. The
kernel switches a filesystem to `ro` by itself after an I/O or metadata error
to prevent further damage - otherwise nobody notices until the first write
fails.

:::note[Network storage is shown, but not monitored]
NFS, CIFS/SMB, SSHFS, CephFS and relatives appear in the list - you want to see
what is mounted - but cannot be monitored. Capacity and health are the
responsibility of the service providing the storage. From here only the client
view would be visible: every network hiccup would arrive as a storage problem
without anything being wrong with the storage itself.
:::

## Health of the storage sets

A full filesystem is visible in the usage bar. What is **not** visible there: a
ZFS pool that has been `DEGRADED` for three weeks because a disk failed. Btrfs
silently counting checksum errors. A software RAID running without redundancy.
An LVM thin pool whose metadata is filling up.

None of these systems report on their own - you have to look, and in practice
nobody does so regularly. LCM collects these states with every scan and shows
them in the *Storage* tab.

| Technology | Collected from | Reported when |
|---|---|---|
| **ZFS** | `zpool list`, `zpool status` | pool not `ONLINE`, read/write/checksum errors |
| **Btrfs** | `btrfs device stats`, `filesystem show` | counted device errors, missing device in the set |
| **Software RAID** | `/proc/mdstat` | set running without the intended redundancy (`[U_]`) |
| **LVM thin** | `lvs` | data or metadata above 80 %, critical from 95 % |

Collection is read-only. `zpool` and `/proc/mdstat` can be read without
special privileges; `btrfs device stats` and `lvs` refuse the service user -
for those the scan runs via `sudo`. In **restricted mode** (no general sudo)
Btrfs and LVM thin report "unknown" - deliberately no state, because a false
healthy would be worse than not knowing. If the technology is absent on a
server - the normal case - no entry and no work is created.
Unlike per-volume usage this part **cannot be switched off**: it costs nothing,
and a degraded pool is not a matter of taste.

A fixed defect disappears on the next scan by itself: the state is collected
afresh every run, not carried forward. If a set is removed or a pool exported,
no entry from yesterday is left behind either.

:::caution[Thin pools warn earlier]
The thresholds for LVM thin are deliberately lower than for an ordinary
filesystem. A full thin pool can no longer be cleaned up - extending it needs
free space itself - and a full metadata volume costs the pool for good. Waking
up at 95 % here is too late.
:::

## Offline marker

A server is marked **Offline** as soon as it was unreachable on **two
consecutive** contact attempts - in the server list as well as in the server
detail view.

Why only on the second: a single failure is everyday business (a lost packet, a
reboot in progress, a brief network hiccup) and says nothing yet. Only the
repetition separates "not reached right now" from "is offline". Every
successful contact resets the counter - "consecutive" means consecutive.

Every reachability contact counts: the health ping (every 15 minutes by
default), refresh runs and rule executions. A **reboot** triggered by LCM
itself deliberately does not count - the server is expected to be away briefly,
which is not a failed check. If it does not come back, the next health pings
count it anyway.

:::note[Independent of the traffic light]
The marker only says the server does not answer - not how bad that is. Whether
the unreachability is tolerated controls the **colour** (see below), not the
fact.
:::

## Unreachability non-critical

By default an unreachable server is immediately **🔴 Critical**. For servers that
are offline by design at times (branch offices, roaming devices) this can be
changed per server under *Server settings → Operation*:

- When **Unreachability non-critical** is enabled, an offline server does **not**
  become critical immediately. It **keeps its last known status** and is only
  **greyed out** in the server list (still clickable).
- Only after the **grace period until critical** (days, default **28**,
  configurable 1-365) of continuous unreachability does it turn red for being
  unreachable.

## Maintenance

"Unreachability non-critical" softens the verdict on a server that **should** be
reachable. **Maintenance** says something different: that right now it should
not be.

The *In maintenance* switch under *Server settings → Operation* takes a server out of service for a
while:

- no scheduled runs (health check, system sync, updates, baseline rules),
- no early warning and no CVE scan - its package inventory is frozen, so any
  finding would be a statement about how things looked back then,
- no alerts.

The server stays registered and visible; the list and detail view carry a yellow
**Maintenance** marker with the date. This is meant for systems that are off on
purpose: a powered-down test environment, a device being rebuilt, a machine
whose resources are needed elsewhere for now.

:::note[Why this is more than cosmetics]
Without this state, "off" counts as "broken". A single decommissioned system
then produces an unreachable warning every 15 minutes, and the real faults drown
in that noise.
:::

Switching it on and off is recorded in the audit log
(`server.maintenance.start` / `server.maintenance.end`): taking a server's
monitoring offline should be traceable.

## Baseline schedules (System group)

Every installation has a protected **System group** with two
non-deletable schedules that run on **all** servers:

| Schedule | Default | Content |
|---|---|---|
| **Health check** | every 15 min | Check reachability; enforce baseline rules and measure storage while doing so |
| **System sync** | daily 04:00 | Sync hardware & Linux users, refresh the package list, run the central Docker check |

:::note[The ping does not run twice]
A successful job **is** a server's sign of life. If something else already
talked to it within the health interval - a sync, an update, a reboot - the ping
is skipped: it would learn nothing new. The measure is the schedule's own
interval, not a fixed number; the window is as large as the interval. (The
baseline schedules cannot be edited in the interface, only switched on and off
and run by hand.)

It is skipped only when nothing else depends on it: if baseline rules apply to
the server, a user sync is still pending or the hourly storage measurement is
due, it runs anyway. If contact stops coming, it runs again as well. At night,
when sync and updates are working on every server, it is often skipped -
precisely in the window where the machine can least afford the load.

A health check triggered **by hand** always runs: whoever starts it wants fresh
contact.
:::

## When two schedules hit the same server

At most **one** job runs on a server at a time - two concurrent accesses to the
same package manager would be a system conflict. When a schedule hits a busy
server, its run is therefore **queued**: it shows up as
`pending` in the job list and starts as soon as the running job finishes.

The order in the queue:

1. **Strongest group priority first.** What counts is the priority of the group
   the rule comes from (lower = stronger; the System group deliberately has the
   weakest priority, so health check and sync do not push ahead of rules that
   carry actual intent).
2. **Ties go to whoever was triggered first.** Two groups of equal rank stay
   fair and predictable among themselves.
3. **A running job is never preempted.** Priority decides the queue, not an
   abort - anything else would make a half-applied update possible.

Two rules keep the queue short:

- **The same rule queues only once.** During a one-hour update you would
  otherwise end up with four health checks in a row, all checking the same
  thing.
- **Waiting too long drops out.** The limit is half the interval of the run's
  own schedule. Beyond that the next run is closer than its own start, so it
  would already be outdated by the time it ran. It is closed as `blocked` with
  a reason - never silently swallowed.

:::note[Manual actions do not wait]
Press a button while something is running and you still get an immediate refusal
("a job is already running on this server"). A silent delay would be dishonest
there - someone is standing in front of it waiting for an answer. Only scheduled
runs are queued; they have no human in front of them, just an interval.
:::

Queued jobs can be aborted from the job list just like running ones - they
release no lock, only their place in the queue.

## Refresh at the push of a button

On the server detail page:

- **Refresh hardware** - quick hardware/package scan.
- **Refresh everything** - full sync including Docker inventory and
  live status (e.g. APT cache binding, firewall).

## Package maintenance (update, clean up, remove)

The **Packages** tab on the server detail page bundles all package actions.
They run as a job and work across distributions (apt, dnf/yum, zypper, pacman,
apk) - LCM picks the right command automatically.

| Action | What it does | Command (apt example) |
|---|---|---|
| **Install all updates** | install all available updates | `apt-get -y upgrade` |
| **Security updates only** | security/bugfix updates only (where the distro has a dedicated channel; pacman/apk have none → full update) | `apt-get install --only-upgrade …` |
| **Remove unneeded packages** (autoremove) | remove no-longer-needed packages / orphaned dependencies | `apt-get -y autoremove` |
| **Version…** (per package) | pick a specific installable version (downgrade allowed) | `apt-get install -y --allow-downgrades name=version` |
| **Remove** (per package) | uninstall a package specifically | `apt-get -y remove name` |

Targeted **removal** and **updates** only accept names that appear exactly like
that in the recorded package inventory of the server. If the inventory is still
empty or outdated, refresh the package list first.

**Remove unneeded packages** is the antidote to an ever-growing package set: after many
updates, old kernel meta-packages, superseded libraries and orphaned
dependencies pile up. Per package manager LCM uses the right tool - `apt/dnf
autoremove`, zypper `packages --unneeded` + `remove --clean-deps`, pacman
orphans (`pacman -Qdtq | pacman -Rns`). apk already drops dependencies when
uninstalling and reports that honestly.

Before that, LCM checks in a dry run what would disappear - on click as well as
in the rule. If a protected system package is among it (such as the SSH server,
`sudo` or the package manager), **nothing** is removed and the job names the
package. Old kernels are still cleaned up. To keep the package, mark it on the
server as installed by you:

| Package manager | Command |
|---|---|
| apt | `apt-mark manual <package>` |
| dnf | `dnf mark user <package>` (older versions: `dnf mark install <package>`) |
| yum | `yumdb set reason user <package>` |
| zypper | `zypper install --force <package>` |
| pacman | `pacman -D --asexplicit <package>` |

“Remove unneeded packages” is also available as a **scheduled group rule** - so a
schedule keeps the package set of entire server groups lean over time (see
[Automation](/en/guides/monitoring/#baseline-schedules-system-group)).

### Refreshing and removing snaps

The **Snaps** tab offers the same actions as the package view: **refresh all** (`snap refresh`), refresh a
**single** one, and **remove**.

Two deliberate differences to apt:

- **No version picker.** A snap carries revisions and a channel; a downgrade
  goes through `snap revert` and is a different thing from a version-pinned
  `apt install`. A field that looks the same but does something else would
  mislead.
- **`snapd` and the base snaps** (`core`, `core22`, …) cannot be removed: they
  carry every other snap. LCM does not offer the button there and rejects the
  call server-side as well.

Removal runs without `--purge` - snapd takes a snapshot of the snap's data
first, which `snap restore` can bring back.

While an application from a snap is running, snapd postpones that snap's
update and still reports success for "refresh all". LCM therefore checks (from LCM 2.4) with
`snap refresh --list` after every run whether anything is still pending and
fails the run, naming the snap. Close the application and refresh again. Held
snaps (`snap refresh --hold`) do not count. After every package run LCM reads
the snap inventory again (from LCM 2.4).

Snaps are not checked for CVEs: there is no vulnerability database for snaps
that Trivy could evaluate.

### Removing old kernels

Every kernel update puts another kernel next to the existing ones - on
purpose, because the previous one is the fallback. After a year of updates
several of them sit in `/boot`, and on many installations that partition is
small. A full `/boot` aborts the next kernel update in the middle of the
`dpkg` run.

The kernel card on the **Overview** tab therefore shows what can go and
offers **Remove old kernels**. Always kept:

- the **running** kernel (`uname -r`),
- anything **newer** than it - that is what the next reboot activates,
- the **next-oldest** one as the fallback,
- every release with a package covered by a “never remove”
  [package pin](#package-pins-what-the-cleanup-must-not-touch). Preview and job
  name it together with the pin.

Everything below that is removed together with its companion packages
(modules, headers, tools). Shared headers and tools that a remaining variant
still needs stay. The package names are not guessed but looked up on
the target; the running kernel is excluded a second time inside the script, in
case the machine rebooted since the last inventory. Currently apt systems only
(Debian, Ubuntu, Proxmox); restricted sudo mode is enough, because the script
only reads and runs `apt-get purge`.

`apt-get purge` also takes along whatever depends on the kernel packages. So
right before it LCM works that out in a dry run (`apt-get -s purge`). If a
package pinned as “never remove” or a protected system package would be among
them, **nothing** is removed and the job names the package.

### Package pins: what the cleanup must NOT touch

The cleanup run is thorough - too thorough for kernels. As soon as an older
kernel has no dependency left, `apt autoremove` takes it away. Yet that is
exactly the fallback you need when a new kernel does not boot. Proxmox leads by
example and keeps several versions; with **package pins** LCM makes that
possible on every managed server.

A pin lives in the **Packages** tab and has two separate effects:

| Effect | Meaning | Use for |
|---|---|---|
| **never remove** | The package survives cleanup runs and targeted removal, but keeps receiving updates. | Kernels - keep several versions and still get security updates. |
| **freeze version** | The installed version stays put, no more updates; a targeted update is refused too. | Applications with a delicate version binding. **Dangerous for kernels** - security updates stop arriving. |

A pin is either **global** (all servers) or **for this server only**; on the
target the union of both takes effect. A trailing `*` is a prefix pattern:
`linux-image-*` covers the whole kernel series. The **Protect kernels** button
adds exactly those patterns for the server's package manager - deliberately as
“never remove”, not as a freeze. The spelling of a name is kept
(`NetworkManager`); matching ignores upper and lower case.

Each package manager gets its own mechanism:

| Package manager | never remove | freeze version |
|---|---|---|
| apt | `APT::NeverAutoRemove` (`/etc/apt/apt.conf.d/99lcm-package-pins`) | `apt-mark hold` |
| dnf / yum | `/etc/dnf/protected.d/lcm-package-pins.conf` | `versionlock` (plugin installed on demand) |
| zypper | no dedicated mechanism - LCM skips the packages during the cleanup run and stops if the chain would take them along (same for pacman) | `zypper addlock` |
| pacman | `HoldPkg` | `IgnorePkg` |
| apk | not applicable (apk has no autoremove) | no hold: updates of all packages leave frozen ones out (`apk upgrade --ignore`) |

The **Apply on the server** button writes the files right away; the cleanup run
writes them itself before removing anything. Applying is idempotent - pins
deleted in LCM also disappear on the server.

Freezes are also set on the server before every update run: all packages,
security updates, single packages, rules and bulk update. If that fails, nothing
is updated. After deleting a freeze, click **Apply on the server** to release it
there. On Alpine a targeted update of another package can still pull a frozen
package along as a dependency. Holds an admin has set by hand
stay the admin's business before updates.

If an update needs a frozen package in a new version, that update stays behind
and all others are installed; the job names what is missing (on SUSE these are
the affected patches). **Arch Linux** does not support partial upgrades: there
nothing at all is updated in that case until you release the version, and the
job says so. A frozen package can be removed unless it is also pinned as
“never remove”.

:::note[Excluded on Proxmox]
On Proxmox VE/PBS/PMG the feature is disabled: Proxmox manages kernel retention
itself (its own meta packages, `proxmox-boot-tool`). A second protection list
next to it would make both mechanisms fight each other.
:::

:::caution[Protected system packages]
**Targeted removal** is guarded by a confirmation, and LCM refuses critical
system packages outright: the SSH server (lockout protection), `sudo` and init
(LCM would lose its privileges), the package manager itself, the kernel and
libc. Trying to remove one of them ends with a clear message - not a broken
server.

LCM also checks **what would go along with it**: removing a library otherwise
takes every package that needs it. Right before removing, the package manager
works out in a dry run what would disappear (`apt-get -s`, `dnf --assumeno`,
`zypper --dry-run`, `apk del --simulate`). If that includes a protected package
or one pinned as “never remove”, **nothing** is removed and the job fails,
naming those packages. The same applies if the dry run fails or its output
cannot be read. pacman does not need this: `pacman -R` removes only the named
packages and aborts if one of them is still required.
:::

## Jobs & logs

Every action - whether scheduled or manual - runs as a **job** and is stored
with the exact SSH console output (secrets are redacted before
storage). The *Jobs* page offers filters (status, type, server, triggered by, period) and hides
health checks by default. A **concurrency lock** per server prevents
overlapping jobs.

## Log of the LCM service (Settings → Events)

*Settings → Events* shows the log of the LCM service itself: what LCM is doing
right now and where it fails. These lines are otherwise only available through
`journalctl` on the LCM host. The page needs the settings permission.

- **Search the log** - the filter *From level* (all, debug, info, warn, error)
  and a text search; *Reload* reads the lines again.
- **Follow live** - keeps appending new lines; *Stop* ends the stream. If it
  drops, a notice appears and you start it again.
- **Debug logging (30 minutes)** - switches debug logging on for 30 minutes: LCM
  logs every SSH command with its output and then switches back by itself.
  Switching it on again extends the period. Staying on `debug` permanently
  fills the log of a small machine faster than rotation clears it.
