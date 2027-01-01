---
sidebar:
  order: 13
title: Docker Monitoring
description: Container and image inventory, central registry update check, and image CVE scans.
---

LCM captures the Docker inventory of every server and checks centrally whether
images are outdated or vulnerable. The update check runs entirely on the
LCM host - the servers are not contacted for it.

## Inventory (agentless)

The system sync captures per server:

- **Containers** (`docker ps -a`) including their assignment to the Compose
  project via the `com.docker.compose.*` labels,
- **Images** (`docker images --digests`).

The server flags `has_docker` / `has_compose` indicate whether Docker or Compose
is present. Podman and Compose v1 are out of scope.

If Docker cannot be read, for example because the service is stopped, LCM keeps
the previous inventory including its CVE findings. The job log reports this as a
warning.
If the service has been removed or disabled, containers, images and their CVE
findings disappear with the next scan.

## Central update check

The **Docker check** is part of the daily system sync (see
[Monitoring](/en/guides/monitoring/)). It queries the registry HTTP API for the
current digest behind each tag and compares it with the locally recorded
digest - **deduplicated** per reference (`nginx:1.25` on 12 servers = 1
registry call). Result per image:

- **Update available** - the registry carries a newer digest.
- **not checkable (private)** - private registry, not queryable anonymously.
- **built locally** - no registry digest, not checkable.

The global **Containers** page (*Images* tab) lists every unique image across all visible
servers, with a usage count and CVE badges - handy for spotting at a glance
how many servers still run an outdated `nginx:1.25`:

![Containers page: images with update and CVE status](./img/docker-overview.png)

## Image CVE scan

In the same run LCM scans the **used** images with Trivy - addressed by
`repo@digest` (exactly the running state) and deduplicated per (repository,
digest). The findings land in the same vulnerability table as the package
scan. By default they do **not** feed status/alerts - image CVEs only count,
at full severity, for containers switched on in the *In the status* column of a server's
*Containers* tab (called **CVE-relevant** below) (critical → 🔴, high → 🟡; see
[Status calculation](/en/guides/status/)). Outdated used images → 🟡.

## Actions

The *Containers* tab of a server (screenshot below, server `web01`) shows a
Compose project with two services (`webshop`) and a standalone container
(`uptime-kuma`), followed by the image inventory with the *In the status*
toggle per container.

![Containers tab of a server: Compose project, standalone container and images](./img/docker-tab.png)

- **Update project** - `docker compose pull && up -d` in the
  project's `working_dir`. A single service within the project can be
  targeted individually via "Update" on its row.
- **Pull** (on the image) - `docker pull` (recreating the
  container is deliberately left to the operator, see the hint in the UI).
- **Update all images** - pulls all in-use, tagged registry images of the
  server in one job (`docker pull` per image); locally built images are left
  untouched.
- **In the status** (CVE-relevant) - a toggle per container: by default, Docker CVEs
  do **not** feed the traffic light/alerts (see
  [Status calculation](/en/guides/status/)); the toggle explicitly marks a
  container as relevant, e.g. when its image is directly reachable from
  outside.
- **Delete** (on an unused image) - individually via button (`docker rmi`).
- **Cleanup** - **Clean up unused** (all at once) and the group rule "Docker:
  prune unused images" (`docker-prune`, on a schedule) come in two
  [variants](#two-cleanup-variants).

All actions run as a logged SSH job with a subsequent
inventory rescan.

**Example:** a server runs ten containers from five different images, and
only `nginx:1.25` is exposed externally (port 80/443). Instead of treating
all five images as CVE-relevant, it's enough to mark just the `nginx`
container - its CVEs then count fully toward the traffic light, while the
other four images stay excluded unless someone marks them too.

## Two cleanup variants

| Variant | What gets deleted | Command |
|---|---|---|
| Only unnamed leftovers (`dangling`) | Untagged images no container uses, mostly old versions that a newer pull replaced. | `docker image prune -f` |
| All unused images (`all`) | Every image no container uses, including tagged versions you may keep for a rollback. | `docker image prune -af` |

When cleaning up by hand, **Only unnamed leftovers** is preselected. A newly
created rule starts with it too. Rules that already existed keep deleting all
unused images, and so do API calls that do not name a variant.

## Superseded images and update rules

When you pull an image whose tag now points to a new digest (for example
`nginx:latest`), the old copy loses its tag. As long as a container still uses
it, it stays on the server. The **Images** section in a server's *Containers* tab lists it as
**superseded**; the tag shows "+N older", the count of all superseded copies of
that repository. They disappear with **Clean up unused** or the `docker-prune`
rule, as soon as no container runs on them.

Two rules do what Watchtower does:

| Rule | What happens |
|---|---|
| `docker-compose-update` | Projects with an available update: `docker compose pull && up -d` in the project directory, then `docker image prune -f` (untagged images only). |
| `docker-container-update` | Running standalone containers with an available update: pull the image, recreate the container with the same configuration (ports, volumes, environment, network, restart policy, permissions), then remove the old image. |

For a container update the old container is first only renamed
(`NAME.lcm-old`). If renaming, creating or starting fails, the old one runs
again under its old name. It is removed only once the new one runs. If a
container `NAME.lcm-old` already exists, LCM stops with an error before stopping
anything.
LCM leaves containers started with `--rm` untouched and says so in the job,
because Docker removes them as soon as they stop. Recreate them without `--rm` if
LCM is to update them.

- The selection (command) is optional: empty means all affected projects resp.
  containers of the group; a name restricts the rule to that one.
- Only **running** containers are updated; stopped ones are left alone.
- The recreated container gets a new ID. The configuration comes from
  `docker inspect` and is passed unchanged to the Docker API. Special cases such
  as the host PID namespace or GPU access are not tested - check them on a test
  server first.
- The container rule needs `curl` on the server (access to the Docker socket)
  and runs in full mode only. On servers with
  [restricted sudo](/en/guides/ssh/#restricted-mode) LCM skips it and names the
  reason in the job: the restricted user may not start `curl` through `sudo`,
  and without root access to the socket there is no recreating.
- From LCM 2.4 the Compose rule also runs in restricted mode, and so do the Compose update,
  the image pull and the cleanup in the *Containers* tab. LCM hands Docker the
  project directory and the Compose files as arguments instead of changing into
  the directory, so it works even when the restricted user may not enter it.
- Both rules respect the switch "Do not apply Docker updates".

## Server switches: watch instead of intervene

Under **Server settings → Operation** (section *Docker*) there are two switches that take a server
out of LCM's Docker operations. Both are **off** by default; nothing changes
until someone turns them on.

### Do not apply Docker updates

LCM no longer pulls new image versions on this server - neither manually
(compose update, image pull, "update all images") nor through a rule
(`docker-update-unused`). The actions are rejected, and a rule running across
a group skips the server with a note in the log instead of failing.

The cleanup rule (`docker-prune`) also skips the server entirely, so older
versions stay available for a rollback. You can still clean up there by hand.

**Monitoring stays complete:** inventory, available updates and the image CVE
scan keep running. What is switched off is the applying, not the looking - you
still see what would be pending.

Intended for servers whose containers are maintained elsewhere: a separate
CI/CD pipeline, a vendor handling maintenance, or an environment with fixed
maintenance windows. An update from LCM is not misconfigured there - it is
simply not wanted.

### Ignore CVEs from container images

Findings from this server's container images stay out entirely: they do not
count towards status or alerts, and they do not appear in the **security
overview** - not even through its *Origin* filter ("Container images only").

:::caution[The switch overrides the exceptions]
It also covers containers marked as **CVE-relevant** and those reachable from
the network **past the host firewall** - which would otherwise
[count automatically](#docker-and-the-host-firewall-ufw). Whoever does not
want to see a server's findings at all means all of them; the responsibility
for that sits visibly with the person flipping the switch.
:::

The findings remain in the **server's own CVE report**. That is deliberate:
the context is unambiguous there, the switch sits right next to it, and you
should be able to see what you are hiding. The overview across all servers
goes quiet; the truth about the individual one stays within reach.

Useful when the images come from a vendor whose contents you are not
responsible for - and when the alternative would be ignoring a permanently red
list. An inventory nobody looks at any more is worse than one that honestly
states it is not being examined.

## Docker and the host firewall (ufw)

Docker puts its forwarding rules in the `nat/PREROUTING` chain - **before** the
`INPUT` chain where ufw filters. A container port published with `-p 3001:3001`
is therefore reachable from outside **even when ufw is active and does not
allow it**. This is not a bug but intentional: Docker wants published ports to
work.

LCM detects this and **qualifies the firewall display** accordingly: next to
"Firewall: Active" the server overview then shows a notice listing the affected
ports and their containers. **LCM does not intervene** - whether a port should
be public is an operational decision and differs per container.

In addition, externally reachable containers **automatically count towards the
CVE assessment**. Docker findings otherwise only count when a container is
explicitly marked as CVE-relevant (see [status calculation](/en/guides/status/)) -
a container reachable from the network is the strongest candidate for that.

### Actually closing a port

Three ways, with different costs:

**1. Bind to loopback (recommended for internal services).** The cleanest
per-case fix: the port is only reachable locally, with a reverse proxy in front.

```yaml
# docker/docker-compose.yml
ports:
  - "127.0.0.1:3001:3001"   # instead of "3001:3001"
```

**2. The `DOCKER-USER` chain (for differentiated rules).** Docker traverses this
chain before its own rules and never touches it. A common rule set is
[`ufw-docker`](https://github.com/chaifeng/ufw-docker). Note: the rules
reference **container IPs**, not host ports - they must be maintained as the
stack changes.

```sh
iptables -I DOCKER-USER -i <external> -p tcp --dport 3001 -j DROP
```

**3. `iptables: false` in `/etc/docker/daemon.json` - not recommended.** Docker
then manages no iptables rules at all. This breaks container egress NAT and
inter-container communication unless you rebuild the entire rule set yourself.
Docker explicitly advises against it.

:::tip[Measure first]
Whether and how strongly the effect occurs on a given system depends on the
Docker version. An `iptables -t nat -L DOCKER -n` on the host plus a port scan
from outside shows the actual state in two minutes.
:::

## Running LCM itself with Docker

LCM can also run **as** a container (not to be confused with the
Docker monitoring of the managed servers). See
[Installation](/en/getting-started/installation/) and
[Packaging](/en/reference/packaging/) for Dockerfiles, a Compose example, and all
hardening flags.
