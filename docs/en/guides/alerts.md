---
sidebar:
  order: 18
title: Alerts & Notifications
description: Rule-based alerts (disk, CVEs, heartbeat …) with severity, cooldown, and delivery via email or webhook (e.g. Microsoft Teams).
---

LCM periodically evaluates monitoring criteria and notifies on
exceedance through configurable channels. The evaluation runs as a
system-global schedule - **fixed at every 30 minutes**; like the other core
functions the interval is not configurable.

## Notification channels

Under *Settings → Notifications* you create channels. A channel is referenced
by alert rules and is protected against deletion as long as a rule uses it.

- **Email (SMTP)** - a dedicated outbox per channel (host, port,
  encryption, sender, recipients; password stored encrypted). You pick the
  **encryption**: *TLS* (encrypted from the first byte, usually port 465),
  *STARTTLS* (mandatory, usually port 587; if the server does not offer it,
  nothing is sent) or *None* (usually port 25; the password and the content
  cross the network in plain text, only use it in trusted networks). The
  **sender** may carry a display name, such as `LCM <lcm@example.com>`. The
  same options apply to the email sending under *Settings → General*.
- **Webhook** - HTTPS POST to a target URL, either as **generic JSON**
  (for your own automations) or in **Microsoft Teams format** (Adaptive
  Card). For Teams, create a workflow "When a Teams webhook request is
  received" and paste its URL into LCM. The URL is a secret - it is stored
  encrypted and never shown again; HTTPS is mandatory (HTTP only for
  localhost testing).
- **System email (default mailer)** - the managed channel of the
  [default email delivery](#default-email-delivery-system-mailer): no
  configuration of its own, recipients are the admin addresses configured
  there. Toggle it under *Settings → General*.

If you change a channel's type, the SMTP server (host, port, encryption) or the
SMTP user, enter the password or URL again. That way the stored secret never
goes to a different destination.

The same applies to the system mailer under *Settings → General*.

### Webhook target on your own network

A public service like Teams brings its own certificate - for a receiver on
your internal network you have to provide one yourself. Two points are not
negotiable:

- **HTTPS is mandatory.** `http://` is only accepted for `localhost`,
  `127.0.0.1` and `::1`; a target on the LAN must be `https://`.
- **The certificate is verified.** LCM does not disable the check. A
  self-signed certificate the LCM host does not trust results in failure -
  even if the receiver is reachable.

For your own receiver that means: issue a certificate that carries **the IP
address (or name) as a SAN**, and install the issuing CA on the **LCM host** -
not on the receiver.

```bash
# On the LCM host: mark your own CA as trusted
sudo cp my-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
sudo systemctl restart lcm
```

The restart is required because the service reads the certificate store at
startup. Verify before creating the channel - if this fails, the webhook will
too:

```bash
curl https://<receiver>:<port>/   # without -k: must complete without certificate errors
```

:::tip[Press "Test" before building rules]
Every channel has a **Test** button that sends a sample message. It reports the
target system's error in plain text - far quicker than waiting for a real alert
and wondering why nothing arrives.
:::

## Default email delivery (system mailer)

Independent of the alert channels, *Settings → General* holds the
**default email delivery**: the system outbox for transactional mail -
**password-reset links**, **invitation links** for new users, and notices to
the admin recipients. A checkbox additionally offers it as a notification
channel (see above); the "Send test message" button verifies the saved
configuration.

For users to use the self-service reset ("Forgot password?" on the login
page), their account needs an **email address**. The reset link is valid for
1 hour and single-use; the endpoint never reveals whether an address exists
(no user enumeration) and is rate-limited per client IP.

## Alert rules

Under *Settings → Alerts*. Each rule binds a criterion to a channel
and optionally to **server groups** (without a selection it applies to all
servers) - so thresholds can be set with different strictness per
infrastructure. Several groups can be selected at once; a server in more than
one selected group is still evaluated only once.

| Type | Trigger |
|---|---|
| **Disk space low** | usage reaches the percentage threshold |
| **Disk space forecast** | the linear extrapolation exceeds the limit within the deadline |
| **Vulnerabilities (CVE)** | CVE findings from the configured minimum severity |
| **Pending updates** | number of open package updates exceeds the threshold |
| **No contact (heartbeat)** | last server contact is more than *n* hours ago |
| **Reboot required** | the system itself requests a reboot after an update (e.g. a new kernel) - a plain yes/no criterion without a threshold |
| **APT cache unreachable** | one of the [APT caches](/en/guides/apt-cache/) does not respond; the message names each affected one. Stays silent while no cache is configured under *Settings → APT cache* |
| **Deep scan with findings** | the last [deep scan](/en/guides/deep-scan/) produced warnings or critical findings (hardening/misconfiguration or a kernel reboot gap) - a plain yes/no criterion without a threshold |
| **CrowdSec LAPI unreachable** | one of the central CrowdSec LAPIs does not respond or rejects the stored machine login; the message names each affected one. Applies only to the LCM host and stays silent while no LAPI is stored under *Settings → CrowdSec* |
| **CVE database outdated** | the vulnerability database of the CVE scanner is older than 48&nbsp;hours or was never downloaded. This matters because an old database reports no error but returns outdated results - from the outside that looks like “no vulnerabilities”. Applies only to the LCM host |
| **System backup overdue** | automatic backups are enabled, but the newest backup is older than **twice the interval** - or none exists at all. Deliberately measures the outcome instead of individual failed attempts: however the backup went missing, the missing state is what gets reported. Applies only to the LCM host |
| **Early warning: new findings** | open findings of [early warning](/en/guides/security-cve/#early-warning-osv) from the configured minimum severity. Malicious packages always fire; findings acknowledged under *Security* no longer fire until they reappear after being fixed, are rated higher or become known as exploited |
| **Certificate renewal failed** | the last run that issues or renews a [certificate at Let's Encrypt](/en/guides/zertifikate/#lets-encrypt-acme) failed. The message names the reason, the alert stays until a run succeeds, and LCM retries hourly. A plain yes/no criterion without a threshold. Applies on the LCM host only |
| **Action failed** | LCM can no longer act on a server: updates fail, the connection is lost, rules or the CVE scan fail, or package runs silently stopped (stand-still). Fires **immediately** when a capability category fails, reports the return to normal as an **all-clear** (severity *info*) and sends a reminder once the cooldown has passed while the failure persists. Each category is debounced on its own. A busy dpkg lock only counts from the second consecutive failure. The stand-still alerts on the red level only (Settings → General); the yellow level stays a traffic-light hint. The message names category, error class and hint, **never the raw output** of the server |

## Examples per alert type

All examples are created as a rule under *Settings → Alerts*. Where no
threshold is given, the built-in default applies.

- **Disk space low** - "Root partition getting tight": threshold **85%**,
  group *Databases*, severity *warning*. Without a threshold the default
  **90%** applies.
- **Disk space forecast** - "Filling up soon": deadline **7 days**, all servers,
  severity *warning*. The linear extrapolation from the
  [storage history](/en/guides/monitoring/) warns before the disk actually
  fills up (default deadline: 10 days).
- **Vulnerabilities (CVE)** - "Critical gaps immediately": minimum severity
  **critical**, all servers, severity *critical*. A second, looser rule with
  minimum severity **high** just for the group *Production* (default: `high`).
- **Pending updates** - "Patch backlog": allowed number of open updates
  **0** (any pending update fires), group *Production*. More generous for
  staging, e.g. **20**.
- **No contact (heartbeat)** - "Server went quiet": timeout **6 hours**, all servers,
  severity *critical* (default: 24 hours).
- **Reboot required** - "Kernel waiting for reboot": no threshold, group
  *Production*, severity *warning*. Fires as soon as a server itself requests a
  reboot after an update.
- **APT cache unreachable** - no threshold; only meaningful if at least one
  cache is configured under *Settings → APT cache*.
- **Deep scan with findings** - "Report hardening findings": no threshold, severity
  *warning*. Fires as soon as a deep scan yields warnings or critical findings.
- **Action failed** - "Server can no longer be maintained": no threshold, all
  servers, severity *critical*. The cooldown is the reminder interval (e.g.
  1440 minutes for a daily reminder).

## Severity & cooldown

Each rule has a **severity** (*Urgency* in the interface) and a **cooldown**
(in minutes): the most recent alert per (rule, server) debounces further
notifications, so that no alert spam arises. **`0` means “no cooldown”**: every
evaluation (every 30&nbsp;minutes) reports again. New rules start with
**360&nbsp;minutes (6&nbsp;h)** as a visible default value. Triggered alerts land in the **alert history**
(including delivery status); it is cleaned up after the log retention period.

If delivery fails, LCM tries again with the same alert at most three times: at
the next evaluation, then no earlier than one and four hours after the alert, and
only as long as the condition persists and the cooldown is running. A delivery
that is cut off by an LCM restart counts as failed and is retried the same way.
Malicious packages reported by the early warning have a cooldown of their own per
server.

## Interplay

The alert evaluation uses the same data as the monitoring - among them the
CVE findings from the [CVE scan](/en/guides/security-cve/) and the
[storage history](/en/guides/monitoring/). No duplicate collection is
therefore needed; alerts are the notification layer over the existing inventory.
