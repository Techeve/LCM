---
sidebar:
  order: 17
title: Backups
description: Create, download, and restore encrypted, portable .lcmbak archives.
---

LCM backs up its **own** state into an encrypted, portable archive. A backup
contains everything that makes up an instance - it can be fully restored on a
**fresh** instance.

## What's in the archive

An `.lcmbak` is an encrypted ZIP. It bundles:

- the **database snapshot** (consistent SQLite snapshot),
- the **master key** (`lcm.key`) - without it the at-rest encrypted
  fields would be unreadable,
- the **configuration** (`config.json`),
- the **TLS certificate**.

The passphrase stored in "Passphrase for scheduled backups" is part of the
archived database only if the archive is encrypted with exactly that passphrase.
With recipient keys, your own passphrase from the dialog, or a passphrase from
the environment or a credential it is left out - whoever opens the archive does
not learn it.

It is encrypted in one of two ways - the *Encrypted with* column of the backup
list shows which:

| Mode | How | Needed to restore |
|---|---|---|
| **Recipient keys** (recommended) | [age](https://age-encryption.org), X25519: the archive is encrypted to one or more **public** keys. No secret lives on the server. | the **private** key of one recipient |
| **Passphrase** | scrypt derivation + AES-256-GCM. | the passphrase |

:::caution[No key, no restore]
LCM cannot recover a private recipient key or a passphrase. Without it a
backup cannot be restored - keep it somewhere that outlives the backup
(password manager, vault, two people).
:::

An archive can be downloaded with the `backups:manage` permission, in the
browser or with an API key that may **read and write**. A read-only key sees the
list and status but gets no archive (403, `auth.key_read_only_backup`).

![Backup settings: automatic backup, created archives, restore](./img/backups-settings.png)

## Create a backup now

Under *Settings → Backups*, **"Back up now"** immediately produces an archive.
The passphrase field is in the confirmation dialog. If it stays empty, the same
order applies as for scheduled backups (recipient keys, otherwise the stored
passphrase); a typed passphrase wins and encrypts exactly this archive with it. LCM takes a
**consistent** snapshot of the database (`VACUUM INTO`) for this - so a backup
can be created while running.

## Recipient keys (recommended)

With recipient keys the scheduled backup needs **no secret on the server**:
the public key is enough to encrypt, the private key stays with you. Whoever
takes over the host gets the archives - but not the key to them.

1. Under *Settings → Backups* click **"Generate key pair"**. LCM shows the
   private key (`AGE-SECRET-KEY-1…`) **exactly once** and stores it nowhere -
   put it into your password manager now.
2. The public key (`age1…`) is then in the recipient list; **Save** makes it
   effective. Several recipients are allowed, one per line - each of them can
   restore later.
3. The badge switches to **"Recipient keys set"**; the passphrase is no longer
   used from now on (it stays stored and applies again once the list is
   empty; it can be removed, see below).

A key pair can equally be generated with the `age-keygen` tool - the format
is the same; then enter only the public part. An archive can also be opened
with the private key without LCM:

```bash
age -d -i key.txt lcm-backup-20260910-033000.lcmbak > backup.zip
bsdtar -xf backup.zip        # Debian/Ubuntu: apt install libarchive-tools
```

The ZIP inside the archive is compressed with zstd. The large database fields
are stored encrypted as Base64; Deflate gains nothing from them, zstd a
quarter. The classic `unzip` does not know this method, `bsdtar` from
`libarchive-tools` does.

## Automatic backups

For automatic backups to run, **exactly two things** are required - both are
shown directly on the *Settings → Backups* page:

1. **"Automatic backups"** is switched on (default: on, every
   24 hours).
2. **A key is configured**: recipient keys (see above) or a passphrase - in
   the "Passphrase for scheduled backups" field (stored encrypted), as the
   systemd credential `backup_passphrase`, or as the environment variable
   `LCM_BACKUP_PASSPHRASE`. An unattended backup cannot prompt for anything;
   without a key the schedule cannot be enabled at all, and an enabled
   schedule found without a key at startup is switched off if nothing has ever
   been backed up (warning in the log).

What is configured is shown on the Backups page as a badge (**"Recipient keys
set"** / **"Passphrase set"** / **"Key missing"**); if both are missing while
automatic backups are enabled, a prominent warning with instructions appears
as well. This is how to set the passphrase via the environment - as a systemd
drop-in (`/etc/systemd/system/lcm.service.d/backup.conf`):

```ini
[Service]
Environment=LCM_BACKUP_PASSPHRASE=a-long-secret
```

then:

```bash
systemctl daemon-reload && systemctl restart lcm
```

Or in Docker Compose:

```yaml
services:
  lcm:
    environment:
      LCM_BACKUP_PASSPHRASE: a-long-secret
```

:::caution
Without recipient keys and without a passphrase, a scheduled backup fails with
a key error - an unencrypted archive is **never** created. Manual backups keep
working (passphrase in the confirmation dialog).
:::

A passphrase stored through the form is removed with **"Remove stored
passphrase"** (API: `DELETE /api/v1/system/backups/settings/passphrase`). This
is rejected while the enabled schedule has no other way to encrypt. Backups
already encrypted with it can still only be opened with it.

Further settings:

- **Interval** (hours) and **retention** (count) - older backups are cleaned
  up automatically.
- **Time of day** - anchors the schedule at a fixed time (server time). If
  the interval divides the day (1, 2, 3, 4, 6, 8, 12 or 24&nbsp;hours),
  backups run at fixed times derived from it - e.g. interval 12&nbsp;h and
  time 03:30 → runs at 03:30 and 15:30. Other intervals run relatively; the
  catch-up watchdog keeps them on track.
- **Directory** - always set and pre-filled with the default
  (`backup_dir` from config.json, otherwise `<data-dir>/backups`). The file only
  provides the default at start; after that the value here in the interface
  applies. It can be
  changed freely - handy for a persistent/external volume; clearing the field
  restores the default on save.
  Existing backups stay in their previous directory and can still be
  downloaded, restored and deleted there; moving the files into the new
  directory yourself works as well. If the previous directory is not
  available, the entries remain until it is back (create it empty if need be,
  then delete).
  For a **custom** folder LCM warns here, and in the log at start
  (`backup.directory-open`), when group or others may write to it. It does not
  change the permissions; on a NAS or share that stays your job. LCM keeps the
  default folder closed itself.

### Overdue backups are caught up

For intervals that cannot be expressed as fixed times of day, the schedule
counts from instance start. So that an instance that
**restarts more often than the interval is long** (e.g. due to regular
updates) still gets backed up, a watchdog checks every few minutes: if the
newest backup is older than the interval (or none exists yet), a backup is
**caught up immediately** - shortly after startup, with no action required. A
fresh manual backup also counts as covering the interval.

### Leftovers of an interrupted run

A backup run creates two intermediate files: a snapshot of the database
(`.snap-…​.db`) and the half-finished archive (`….lcmbak.part`). Normally it
removes them itself. If the service is killed mid-copy, for instance by a
restart, they stay behind - and unlike the finished archive, the snapshot is
**not encrypted**.

LCM therefore clears such leftovers on its own: immediately at start, and after
every backup, there only those older than six hours (a run in progress must
keep its own file). Every removed file is logged with size and date:

```bash
journalctl -u lcm | grep 'leftover file of an interrupted backup'
```

## Restore

Two paths:

1. **From history** - select an earlier backup directly for
   restoration.
2. **From an uploaded archive** - upload an `.lcmbak`, even on a
   **fresh** instance (fresh-instance restore).

The field "Passphrase or private age key" takes whatever the archive was
encrypted with - LCM recognises a key by its `AGE-SECRET-KEY-1` prefix. A
passphrase given for a recipient-encrypted archive is rejected with a clear
message.

:::caution[Check the passphrase after a restore]
If the archive was not encrypted with the stored passphrase, that field is empty
after the restore. The Backups page then shows **"Key missing"** and, with
automatic backups enabled, a warning; scheduled runs fail visibly (job history,
"System backup overdue" alert). Enter the passphrase again under *Settings → Backups*.
:::

### If the key is in `LCM_ENCRYPTION_KEY`

The environment variable `LCM_ENCRYPTION_KEY` takes precedence over the
`lcm.key` from the archive. If it names a different key than the backup, LCM
rejects the restore, because it could not read the database afterwards. The
running state stays unchanged. If the variable was set only after the restore
was prepared, LCM discards it on start and names the reason in the log.

To restore such a backup anyway:

1. Set up a **fresh** instance (empty data directory).
2. Start it without `LCM_ENCRYPTION_KEY` or with the key of the backup.
3. Upload the archive there.

Do not simply change the variable on the running instance: the key then does not
match the [database](#if-the-key-does-not-match-the-database), and LCM does not
start.

:::note
Older backups of installations whose key was only in the variable contain no
`lcm.key`. LCM cannot compare the key for them. Set `LCM_ENCRYPTION_KEY` to the
value used back then before you restore.
:::

### If the key does not match the database

On every start LCM checks that the master key can read the database before it
writes anything. If it cannot, the start is aborted. The database stays
unchanged, and the message in the journal (`journalctl -u lcm` or
`docker compose logs lcm`) names where the key came from. The same applies to
`lcm rotate-db-key` and `lcm credentials init`.

| Where the key came from | What to do |
|-------------------------|------------|
| `LCM_ENCRYPTION_KEY` | correct or remove the variable |
| `lcm.key` | put the right file back; if there is a systemd credential as well, move the wrong file away. If the message says that `lcm.key.new` matches (interrupted `rotate-db-key`), rename that file to `lcm.key` |
| newly created because there was none | put the previous `lcm.key` back and check that the data directory is persistent |

If the key is lost, set up a fresh instance with an empty data directory and
restore a backup there - every archive carries its key.

The restore runs via **staging + apply-on-startup**: LCM stages the
files to be restored and applies them on the next start.
Whether LCM restarts itself for this is controlled by `RestoreAutoRestart` or the
environment variable `LCM_RESTORE_AUTO_RESTART` - sensible only under a
process supervisor (systemd/Docker with a restart policy). If auto-restart is off,
the restore stays prepared and the operator starts manually.

The environment variable takes **precedence** over the UI setting (truthy
values are `1`, `true`, `yes`, `on`). On the orderly restart LCM exits with a
non-zero exit code so that `Restart=on-failure` (systemd) or a Docker restart
policy kicks in:

```ini
[Service]
Environment=LCM_RESTORE_AUTO_RESTART=1
Restart=on-failure
```

A prepared restore is valid for **24 hours**. Until then the page shows it and
offers **Discard**; a later restart discards it and starts with the current
data.

LCM does not take from the backup's `config.json` what only applies to a
particular host: `trivy_path`, `trivy_url`, `trivy_token`, `acme_dns_exec`,
`log_file`, `backup_dir`, `tls_ca_cert`, `tls_ca_key` and `tls_certificates`
stay as they are on the instance you restore into. When moving to a new host,
enter your own values there again.

The **Directory** from *Settings → Backups* stays as well: after the restore LCM
keeps backing up to the folder that was in effect on this server before, not to
the one from the backup. On a fresh server without a database the default
applies (`backup_dir` from config.json, otherwise `<data-dir>/backups`). The
journal names the backup's folder if it differs. If the previous database cannot
be read, the default applies too; enter your folder again in that case.

Every entry in the backup list remembers its folder. From the backup LCM only
takes over folders this server already knew. It clears all other notes, so that
deleting and retention never hit the archives of another server, for example on
a shared network drive. The files of such entries are only searched in the
current directory.

:::tip
After triggering a restore, the UI logs you out automatically -
the session of the old instance is no longer valid afterwards.
:::
