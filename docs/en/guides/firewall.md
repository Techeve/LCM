---
sidebar:
  order: 14
title: Firewall (ufw / firewalld / nftables)
description: Multi-distro firewall with detailed rules and port suggestions.
---

LCM manages each server's host firewall - with the tool that matches the
distribution, and detailed allow rules (port, TCP/UDP, IP version, allowed
sources, note).

## Backend per distribution

| Distribution | Firewall tool |
| --- | --- |
| Ubuntu | **ufw** |
| RHEL, Rocky, AlmaLinux, Fedora, CentOS Stream, openSUSE/SLES | **firewalld** |
| Debian, Arch, Alpine | **nftables** (direct, LCM-owned table) |
| other distributions | ufw (default) |

**Conflict check:** before installing anything, LCM always checks whether a
different firewall tool is already installed. If one exists, **that** one is
used - LCM never installs a second firewall next to an existing one (two
packet filters fight each other). If none exists, LCM installs the designated
tool automatically.

## Rules

Server detail → **Firewall**. Each rule consists of:

- **port** (1-65535),
- **protocol** - TCP or UDP,
- **IP version** - IPv4, IPv6 or both,
- **allowed sources** (optional) - named allowlists and/or your own IPs and
  networks (CIDR); without a selection the rule applies to every sender,
- **note** (optional) - what this rule is for. Where the tool supports
  comments (ufw, nftables) it also ends up in the rule set on the target.

The **SSH port is always open** (lockout protection); everything else is
blocked when enabled. Applying runs as a job - including installing the tool
when missing, and verifying that the firewall is actually active afterwards.

### SSH rule (not deletable, sources editable)

The SSH allow rule is shown in the editor as the **top, locked row** - with the
server's actual SSH port (even if it differs from 22). It **cannot be deleted**
(that would lock you out); port and protocol are read-only. What you *can* set
are the **allowed sources**: restrict SSH to specific sender addresses or
networks. Empty = reachable from anywhere. The address LCM reaches the server
from is offered as a template - if it is missing from the list, the editor
warns, because that would lock LCM itself out.

### LCM's own ports on the LCM host

On its own host LCM keeps the ports open that it is listening on when applying:
web interface, agent and MCP only while they are switched on, the shared port
when in use, and port 80 for Let's Encrypt (HTTP-01). You do not have to add
them. A rule of your own for one of these ports, e.g. from your network only,
takes precedence. If you switch a service on later, apply the rules again.

### What the server already allows

On refresh LCM reads what **ufw** and **nftables** allow inbound. As long as no
rules are stored, these releases are pre-filled in the editor, for nftables from
all tables including protocol, sources and note. Check the list before applying
for the first time. Port ranges of 33 ports or more and ports named only by a
named set are not taken over.

If your own nftables rules already block everything they do not allow, LCM shows
**own rules** instead of "inactive", and the note about the missing firewall goes
away. LCM does not manage these rules. If you enable the firewall in LCM, both
apply: a port is open only if your rules and those of LCM allow it.

### Suggestions from the port scan

The hardware scan inventories the server's **listening services**
(`ss -tulnp`, TCP and UDP, loopback excluded). The firewall dialog shows them
as suggestion chips - one click turns port, protocol, IP version and the
service name (as the note) into a rule.

Ports published by Docker do **not** appear as suggestions, only as a note:
Docker writes its own forwards into the packet filter and bypasses the host
firewall entirely. A rule for such a port changes nothing about reachability -
it would only pretend the port were governed by LCM. To keep it closed from
outside, bind the container publication instead (`127.0.0.1:8080:80` rather
than `8080:80`).

## Per-backend particularities

- **ufw** - declarative rebuild (`ufw --force reset` → rules → enable). A
  v4-only/v6-only rule is expressed via the destination `0.0.0.0/0` or `::/0`
  (a ufw particularity); without one, a rule applies to both families.
  With `IPV6=no` in `/etc/default/ufw`, ufw rejects IPv6-only rules; LCM
  then skips them (with a note in the job output) and applies the IPv4
  parts. If SSH is allowed for IPv6 sources only, LCM stops before the
  rebuild instead of locking SSH out.
- **firewalld** - LCM manages the **default zone declaratively**: all ports
  and rich rules of the zone are re-set (rules with a family or source
  restriction become rich rules). Zone *services* (e.g. the preconfigured ssh
  service or Cockpit) are removed as well - they would leave more open than
  configured; the job output lists what was removed (`LCM: entfernt - …`).
  Forward ports, source ports and protocols stay in place
  ([see below](#other-openings-with-firewalld)), and so does the zone target.
  LCM does not touch masquerading or other zones. A single `--reload` activates everything
  at once.
- **nftables** - LCM owns its **own table `inet lcm`** and never touches
  foreign tables (Docker, fail2ban, …). The ruleset is replaced atomically
  (one transaction, no rule-less window), syntax-checked with `nft -c` first,
  and persisted via `/etc/nftables.d/lcm.nft` + include (systemd or
  OpenRC/Alpine). Disabling only removes the LCM table. Alpine and Arch ship a
  base configuration that blocks almost everything. If it is not in effect on the
  server so far, the service loads only the rules of LCM at boot. If you enabled the
  firewall there before LCM 2.5.5, apply it again before the next reboot: otherwise
  Alpine blocks SSH as well.

:::note[Restricted sudo mode]
All three tools are manageable in restricted mode too. **ufw** is on the sudo
whitelist; for **firewalld** and **nftables** (service control, files under
`/etc`) the validating `lcm-helper` steps in. It runs the same script as full
mode but checks every parameter: for firewalld only port and rich-rule releases (and, when removing, entries as `firewall-cmd` prints them)
in the generated form, for nftables only lines as LCM generates them for its own
table `inet lcm` - foreign tables, `include` or `flush` are refused.
:::

## Other openings with firewalld

LCM never sets forward ports, source ports or protocols of the default zone
itself. They still let traffic through, for example a forward from port 80 to
8080. LCM does **not remove them on its own**, because a service may need them:

- Applying leaves them in place, the job output lists them as open
  (`LCM: offen - …`). They do not count as drift, so a baseline rule does not
  re-apply all the time.
- LCM remembers them whenever it reads the firewall state. The server turns
  yellow and the firewall window lists every opening.
- **Remove** takes away exactly this opening, after a confirmation with a
  command preview, permanently and at runtime. LCM then reads the state again;
  if something is still there, the job fails. LCM cannot restore an opening.
- LCM removes the protocol `tcp` (or `6`) and TCP source ports only if the SSH
  port is also released on its own, at runtime and permanently (port, rich rule
  for the address of LCM, or with port 22 the service `ssh`), so that you do not
  lock yourself out; otherwise apply the firewall rules first.
- A forward that covers the **SSH port** is shown but not removed: LCM may reach
  the server through it. It does not turn the server yellow.

### Zone target ACCEPT

If the target of the default zone is `ACCEPT`, **every port is open**. LCM's
rules then restrict nothing. `default`, `DROP` and `%%REJECT%%` are fine.

- LCM reads the target at runtime and in the permanent configuration. If either
  is `ACCEPT`, the firewall window warns you.
- Applying and baseline rules never change the target. They list it as open in
  the job output.
- **Reset** sets the target to `default` after a confirmation with a command
  preview and reloads firewalld. Rules that existed only at runtime are lost.
- The SSH port has to be released on its own first, at runtime and permanently.
  Otherwise the target stays: apply the firewall rules first.
- Afterwards LCM opens a new SSH connection. If that fails, it sets the target
  back to `ACCEPT`.

LCM only checks the default zone. Zones to which you bound interfaces or
sources yourself are not covered.

In restricted mode this needs a current `lcm-helper`. If it is outdated,
reconnect the server.

## Group rule

Under **Groups**, the firewall can be defined as a **policy rule** (enforce) -
with the same rule editor. On every connection LCM checks the actual state
(a cheap hash/set comparison per backend) and only re-applies the ruleset on
drift; a missing tool is installed along the way.

:::note[Docker & Proxmox]
Container ports **published by Docker** bypass the host firewall (Docker
filters ahead of the INPUT chain - with all three backends). LCM shows these
ports honestly on the server but deliberately does not intervene. **Proxmox**
systems are excluded: pve-firewall manages the rules there.
:::

## Source restriction: allowlists and custom IPs

Each rule can restrict its **allowed sources** - in two ways that combine
freely:

- **[IP allowlists](/guides/allowlists)** (shared pool): pick one or more
  named lists via multi-select.
- **Custom IPs/networks**: enter individual IPv4/IPv6 addresses or CIDR
  networks directly on the rule (comma or space separated), e.g.
  `203.0.113.7, 10.0.0.0/24` - no named list required.

With at least one source set, the rule opens the port **only for the union of
those source IPs** - all other sources are blocked. Without sources the rule
applies to all. Rendered as `ufw allow … from …`, firewalld
`source address="…"` or nftables `ip/ip6 saddr { … }`. When list contents
change, the firewall policy rule re-applies the ruleset automatically on its
next run.

:::caution[Empty sources never open]
If a rule's source restriction resolves to **zero IPs** (e.g. because the
referenced allowlist was emptied or deleted), the rule is **skipped** when
applying - the port stays closed. LCM never silently turns a restricted rule
into an open one.

SSH is the exception: if the restriction of the SSH access resolves to zero IPs,
skipping it would lock you out. LCM then stops before changing anything - when
applying, in rules and when changing the SSH port.
:::

## Rendered rule examples

To make tangible what LCM actually writes onto the server per backend, here is
the same rule intent in all three tools. Each example shows the line(s) produced
from **one** rule in the editor.

### A simple port (HTTP 80/tcp, all addresses, all sources)

Rule: port `80`, TCP, IP version *both*, no source restriction.

| Backend | Rendered rule |
| --- | --- |
| ufw | `ufw allow proto tcp to any port 80 comment 'lcm'` |
| firewalld | `firewall-cmd --permanent --zone=<zone> --add-port=80/tcp` (simple allow, no rich rule) |
| nftables | `tcp dport 80 accept` |

### IPv4-only or IPv6-only (HTTPS 443/tcp)

Rule: port `443`, TCP, IP version *IPv4* (or *IPv6*).

| Backend | IPv4 only | IPv6 only |
| --- | --- | --- |
| ufw | `ufw allow proto tcp to 0.0.0.0/0 port 443 comment 'lcm'` | `ufw allow proto tcp to ::/0 port 443 comment 'lcm'` |
| firewalld | `rule family="ipv4" port port="443" protocol="tcp" accept` | `rule family="ipv6" port port="443" protocol="tcp" accept` |
| nftables | `meta nfproto ipv4 tcp dport 443 accept` | `meta nfproto ipv6 tcp dport 443 accept` |

ufw has no explicit family option and therefore expresses a v4-only/v6-only
allow via the wildcard destination `0.0.0.0/0` or `::/0` - without a destination
the rule applies to both families.

### Source restriction (only specific senders)

Rule: port `443`, TCP, source `203.0.113.7` (from an allowlist or
entered as a custom IP).

| Backend | Rendered rule |
| --- | --- |
| ufw | `ufw allow proto tcp from 203.0.113.7 to any port 443 comment 'lcm'` |
| firewalld | `rule family="ipv4" source address="203.0.113.7" port port="443" protocol="tcp" accept` |
| nftables | `ip saddr { 203.0.113.7 } tcp dport 443 accept` |

Multiple sources produce one line per source in **ufw**, one rich rule per
source (split by family) in **firewalld**, and a combined set in **nftables**
(`ip saddr { a, b, c }`).

### Mixed IPv4 + IPv6 in one rule

Rule: port `443`, TCP, IP version *both*, sources `203.0.113.7` **and**
`2001:db8:acab::1` (e.g. an allowlist with v4 and v6 entries). LCM splits the
sources cleanly by address family - each line matches its family:

| Backend | Rendered rule(s) |
| --- | --- |
| ufw | `... from 203.0.113.7 to any port 443 ...` **and** `... from 2001:db8:acab::1 to any port 443 ...` |
| firewalld | `rule family="ipv4" source address="203.0.113.7" ...` **and** `rule family="ipv6" source address="2001:db8:acab::1" ...` |
| nftables | `ip saddr { 203.0.113.7 } tcp dport 443 accept` **and** `ip6 saddr { 2001:db8:acab::1 } tcp dport 443 accept` |

## Why there is no destination address

A packet filter knows two independent axes, and they are easily mixed up:

- **destination address** (`to …` / `destination address` / `daddr`): on
  **which local address** of the server the port is opened at all.
- **source** (`from …` / `source address` / `saddr`): **who** (which sender IP
  or network) may connect to that port.

LCM only offers the source. The reason is practice: whoever wants a service
"reachable internally only" almost always means "only from the internal
network" - the source. Two similar-sounding fields side by side invite filling
in the wrong one, leaving a port open to everyone while it looks restricted.

Only one special case is really lost: the same sender may reach a service on
one local address but not on another. If you need that, bind the service
itself to the intended address (in its own configuration) - the more robust
place for it anyway, because it holds even without a firewall.
