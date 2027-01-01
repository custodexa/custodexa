# Deployment and Upgrade SOP

**English** | [繁體中文](../zh-TW/ops/upgrade-sop.md) | [日本語](../ja/ops/upgrade-sop.md) | [More languages →](../README.md)

> Applies to: Custodexa 1.0. The management script subsection of §2 applies from 1.13.0.
>
> This document covers two things: **the mandatory checks for a new installation** and **the version upgrade procedure for an existing deployment**.
>
> **Read this before upgrading a delegated key deployment (`KEK_PROVIDER=kms`, that is AWS KMS, GCP Cloud KMS or HashiCorp Vault): from this version on, such a deployment no longer restarts unattended.** The credentials for the key custodian are held only in the memory of the current unseal generation and are erased when the system is sealed, so nothing can read them back once the process has ended. **Every cold start therefore comes up sealed and waits for an administrator to be there**: a host reboot, a container recreation, a scaling event, a nightly maintenance window, the upgrade in this document, and the first start after a restore. That person signs in on the unseal page with a local administrator's username and password, checks the custodian shown there against the deployment record, and supplies that provider's credentials again. The process does not exit while it waits, because that state is the design rather than a configuration error. **Deployments in `ui` and `env` mode start exactly as they did before.** What to prepare is in §2.0, what the first start looks like is in §2.5, and what a rollback then needs is in §4.1; the operational limits this creates are in [Deployment Topology Limits](./deployment-topology-limits.md).
>
> Related documents: [Backup and Restore](./backup-and-restore.md), [Deployment Topology Limits](./deployment-topology-limits.md),
> [Rotating the Platform's Own Privileged Credentials](./privileged-credential-rotation.md).
>
> The `docker compose` commands in this document assume a source deployment started with `scripts/quickstart.sh`: the parts of the stack come from the managed block at the end of `.env`, which the script writes from `EXTERNAL_DB_HOST` and `TLS_MODE`. No `-f` flag is needed, whether TLS is built in or carried by your own ingress (`TLS_MODE=external`).
> Run the script once in a folder before you type these commands there; where it has never run, `docker compose` starts no database and no proxy.
> A package deployment is upgraded by its management script (§2, first subsection); for compose commands typed by hand in its folder, see [Backup and Restore §2.3](./backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start).
> When a command in this document contains `-f docker-compose.yml`, leave that option out in a package deployment. The folder has no file of that name, and `COMPOSE_FILE` in its `.env` already names the right one.
> In a source deployment whose `.env` points `COMPOSE_FILE` at another file, such as `docker-compose.dev.yml`, do the opposite: add `-f docker-compose.yml` to every `docker compose` command that lacks it.

---

## Agent disclosure records after an upgrade

The `agent_visibility_exposures` migration starts recording asset identifiers disclosed to agent principals: only the asset IDs actually returned on a filtered list page, and IDs approved for the task executor. Human requests do not populate this table. Records are retained when access is removed; they are disclosure evidence, not a reconstruction of group membership or historical authorization.

For denied references, a missing or soft-deleted asset is `retired`; an existing asset with an exposure record is `revoked`; an existing asset without one is `never_visible`. Only `never_visible` counts toward the breaker, with each ID counted once per window. All three return the same 404.

Pre-upgrade sessions and group history are not backfilled. An ID learned before the upgrade and not subsequently listed again or approved is classified as `never_visible` whenever a reference is denied until an exposure record is created. **This is not limited to the first time window; an administrator can release the incident with a reason.** Release clears the pending marker but does not revive suspended tokens; issue a new token afterward. Keep the exposure table when rolling back by disabling its readers and writers. Notifications use existing webhook/Slack channels with `owner_id`; this does not guarantee personal delivery.


## 1. New installation delivery checklist (mandatory at delivery)

Every item below is **a step the delivery engineer must perform**, not something to consider. The consequence of skipping one is in that item's "if you skip it" note; sign each item off at delivery acceptance.

### 1.1 Apply the compliance baseline values

**The factory defaults favor ease of use, so a new installation without the compliance baseline applied is a non-compliant system.**

The factory values of the security policies exist so the system works as soon as it is installed, not so it is compliant. For example:

| Policy | Factory value | What the policy groups in effect ask for |
|---|---|---|
| Transport enforcement level (RDP, VNC, database, LDAP, syslog, notifications; six keys) | `off` (not enforced) | No level: the clause on transport encryption asks for strong encryption without naming one of the three levels (`off`, `warn`, `strict`). See the last paragraph of this item |
| Global default access policy tier | `open` | `approval` |

**How**: as an admin, open each policy page in turn (security policy, transport security, access control, key management), use that page's **Apply recommended values** menu to fill in the values, and **then press save**. The header of each policy page lists the policy groups in effect, and the menu holds one entry per group plus **Meet every policy at once**:

- **One group**: fills in that group's requirements for the policy keys on that page. A value already stricter than what that group asks for stays as it is, and a value that already meets a requirement of another group in effect is not relaxed either — applying one group never gives up what another one has secured.
- **Meet every policy at once**: for each setting, takes the strictest requirement across every group in effect (the largest value where a requirement is a minimum, the smallest where it is a maximum). Where the PCI DSS group asks for a minimum password length of 12 and the electronic payment baseline asks for 6, for instance, this fills in 12; it never lowers a setting to the more permissive of the two. Where two groups ask for opposite values on the same setting, that setting is **left as it is**: the preview names it and says which two requirements disagree, and the decision is yours.

Either way, the apply shows a preview first. It lists only the settings that would change, each with its current value, the value it would become, and the group that value comes from.

The WinRM credential change channel is **not one of those six keys**: a credential change is a system path rather than a user connection, so it has neither an enforcement level nor a consent gate. Its encryption state (message-layer encryption over http, the certificate verification mode over https) appears only in the `winrm` row of the transport inventory and on the asset risk badge; see the Windows section of §2.5. The same holds for a database account that changes its own password (channel `db_native`): whether that change runs over TLS appears only in the `db_rotation` row of the transport inventory and on the asset risk badge (`db_rotation_unencrypted`), and the `db` row, which counts user connections, is not affected by it.

Confirming a preview only fills in form values, and **nothing takes effect until you press save**; you can revert at any point before saving. The scope of an apply is the policy keys on the current page, so it has to be done page by page and one pass does not cover everything.

**An apply does not raise the six transport enforcement levels.** Neither built-in policy group names a level for them, so they stay at their factory value and the compliance map lists them as awaiting audit judgement, showing the current value. Choosing the level per protocol is a decision you make, and it is part of this checklist item.

> **If you skip it**: the transport enforcement and access control of the new system all sit at their most permissive, with no warning of any kind. The system does not decide for you whether they should be tightened.

### 1.2 Configure the off-box log collector (syslog forwarding), a required companion, not an option

**Where**: System Settings → Security Policies → syslog Log Forwarding.

The audit integrity mechanism (the checkpoint chain) **covers only local integrity while no off-box collector is configured**. It can prove that the records in the database have not been altered, but it cannot counter replacing the local data together with the checkpoints (including rolling the whole database back to an older backup). For such an attack to be discovered there has to be a copy the system itself cannot reach.

While it is not configured, the verification page in the product marks a degraded state at the top and points at that setting; **but that is the product reminding you afterwards, not a check before deployment. This checklist is that check.**

> **If you skip it**: the outward claims of the integrity mechanism have to be narrowed accordingly. On a deployment without a collector configured, you **must not** claim the system can counter an insider with database access swapping records out: the defense there rests on the retention at the collector, and with no collector the defense does not exist.

The transport encryption of the forwarding itself is governed separately by the `transport_syslog_level` policy key (see 1.1).

### 1.3 Check the file permissions on `DATA_PATH`

The backend creates the `audit/keystrokes` folder itself at mode `0700`, so no manual step is needed, but the `audit` folder under `DATA_PATH` has to stay writable by the backend. Keep `audit/keystrokes` at `0700`. The `audit` folder may sit on its own mount, separate from the recordings folder, as long as the backend can write to it.

Under a bind mount, permission settings inside the image do not apply, and the host-side directory permissions are the deployment's responsibility. Recording files contain everything the user typed on the target host. For details, see
[Backup and Restore §3.6](./backup-and-restore.md#36-file-permissions-on-data_path-the-deployments-responsibility).

> **If you skip it**: any local account on the host can read every session recording.

**The recordings directory has one required owner and mode**: `${DATA_PATH}/recordings` is `1000:0` with mode `2770`. guacd writes RDP and VNC recordings as uid 1000, and the backend reads, renames and expires them through group 0; the setgid bit keeps new files in group 0. Owned by anyone else, the directory takes no RDP or VNC recording. Without group 0 on the directory, the backend can neither rename those recordings nor play them back; without the setgid bit, it renames them but cannot play them back, because new files then carry guacd's group 1000. In the source-tree layout, `bash scripts/quickstart.sh --up` sets this before starting the stack. Package `install` prepares it in step 4. By hand, from the deployment directory (put your `DATA_PATH` in place of `$PWD/data`):

```bash
docker run --rm --network none -v "$PWD/data/recordings:/r" --entrypoint /bin/sh alpine/openssl:3.5.4 -c \
  'chown 1000:0 /r && chmod 2770 /r && find /r -mindepth 1 -maxdepth 1 -type f -group 1000 -exec chgrp 0 {} +'
```

The command is safe to repeat and takes effect on a running stack without a restart.

**If you intend to enable offsite evidence storage**, prepare a storage identity dedicated to this system, with permissions no broader than this minimum set:

- **Upload**: write objects under the prefix you specify.
- **Retrieve**: read objects and their metadata.
- **Read the bucket configuration**: so the connection test in the admin interface can report the current versioning and retention settings faithfully. If it cannot be read, that only shows as a warning (**uploads are unaffected**), so whether to grant this one is up to your permission policy.

**No write permission on retention fields is needed**, because the product never sets a retention period on an object. **No delete permission is needed either**: the normal paths never delete remotely, and the only place delete is used is the connection test clearing the probe object it left behind, where a failure is only recorded as a warning. For suggested values for the bucket's own versioning, retention, and lifecycle rules, see
[Backup and Restore §3.7](./backup-and-restore.md#37-suggested-settings-for-the-object-storage-bucket-the-deployments-responsibility).

### 1.4 Replace the factory secrets and remove the initial password

- `JWT_SECRET`: the factory value is a placeholder string; in release mode, detecting that it has not been changed means refusing to start (fail closed).
- `ENCRYPTION_KEY` (needed only for KEK mode A): the shipping default is `KEK_PROVIDER=ui` (the key is never written to disk), and in that mode this key must stay empty; a value in it is a configuration contradiction and the system refuses to start.
  **If you use mode A**, generate 32 characters of material with a CSPRNG and **declare `KEK_PROVIDER=env` explicitly**: with the explicit declaration, material in an unacceptable format means refusing to start, whereas setting only `ENCRYPTION_KEY` without the declaration takes the backward-compatible path for existing deployments, which **deliberately applies no format validation**. A new installation relying on that path gives up this check.
- `ADMIN_INITIAL_PASSWORD`: **remove it from `.env`** once the database initialization is complete.
  While a value in a valid format remains, the system warns about it in the startup log (this one warns, it does not fail closed), but leaving it there means a static credential that stays valid indefinitely.

### 1.5 Confirm the deployment topology

This release **is a single-instance deployment**. Before delivery, confirm the architecture plan assumes no multiple instances, no multiple replicas behind a load balancer, and no rolling updates. For details, see [Deployment Topology Limits](./deployment-topology-limits.md).

This release **stops a second application instance started against the same database and asks for confirmation** (for reading the message and recovering, see §2.6b). What that stop guarantees has two boundaries, and both should be conveyed to the customer at delivery:

- It only holds between guard-bearing releases. Older releases without the guard hold no lock, so a mixed-version coexistence is not stopped.
- What it stops is coexistence you are unaware of, not coexistence itself. Once an operator starts with the confirmation code, the two instances run at the same time; the data consequences are owned by whoever confirmed, and what the guard guarantees is that this is recorded (an `audit_logs` event, a metric, and a banner in the admin interface).

### 1.6 Establish the backup procedure and rehearse it once

Delivery does not end with the system installed. Complete these at the same time:

- Set up regular backups per [Backup and Restore](./backup-and-restore.md), and confirm off-machine custody of the KEK material is in place.
- **Record the four fingerprints from the key inventory** (`ENCRYPTION_KEY (KEK)`, `JWT_SECRET`, the export signing key (Ed25519), and the checkpoint signing key (Ed25519)) and keep them with the backups.
- If the KEK uses interface-entry mode, complete the **pre-deployment disclosure** to the customer: losing the material means the data is permanently undecryptable, and the product offers no way to recover it.

### 1.7 Configure the login banner

**Where**: System Settings → Security Policies → Login Notice.

Before a user signs in, the sign-in page shows a passage you wrote, declaring that the system is for authorized users only and that all operations are recorded. The wording of that declaration belongs to your legal and HR functions, and the product presumes no content: **it ships empty, and empty means nothing is shown**.

**How**: fill in the title (optional, up to 120 characters, single line) and the body (up to 2000 characters, line breaks allowed) and press save. Once saved, sign out and open the sign-in page to confirm the banner appears before the sign-in form and that the line breaks look right. The content is **plain text**: HTML markup and links are not interpreted and appear literally. Clearing the body stops it being shown (the title is never shown on its own). Each change leaves an audit record containing the full text before and after.

> **The content is readable by anyone before sign-in**, including people who have not signed in and people with no account. Do not put internal host names, contact extensions, system versions, or anything else meant only for insiders into it.

> **If you skip it**: the sign-in entry point carries no access declaration. When you later want to assert to an unauthorized user that they were notified, there is no identifiable point of notification; the system can prove they signed in, not what they saw before signing in.

### 1.8 Run the deployment verification

Run the five steps in the "deployment verification" section of `docs/QUICKSTART.md` (services up, backend health check, frontend reachable, sign-in path, no fatal in the startup log).

---

## 2. Version upgrade procedure

A package deployment uses `custodexa.sh upgrade` for the formal upgrade path. The numbered manual procedure below remains a reference for an older source deployment and explains the script's checks; it is not a script conversion path. `custodexa.sh` refuses an older git clone tree before writing or stopping services. Plan its move under [Manual migration of an older source deployment](#manual-migration-of-an-older-source-deployment).

### Upgrading with the management script

> Applies to package deployments, from 1.13.0.

Installing the platform on CentOS 7 is not supported. The management script requires Bash 4.4 or later. Check the version with `bash --version`. CentOS 7 ships with Bash 4.2, which does not meet this requirement. The platform can still manage hosts running CentOS 7.

**Before you start**

1. Read §2.0. The checks there that apply to your deployment still apply; the script's preview reminds you of the delegated key preparation (`KEK_PROVIDER=kms`) but does not do it for you.
2. Plan the downtime. Stopping the services ends every session in progress; the preview shows how many connections are open and how long the service is expected to be down. Announce the window and let sessions end.
3. Run the upgrade on the host inside `tmux` or `screen`, so that a dropped SSH connection does not interrupt it.

**Starting it.** Run `sudo /opt/custodexa/custodexa.sh` and choose **Upgrade** in the menu, then the latest version, a version you name, or a package you downloaded (for a host without internet access). The running services are not stopped before you answer the preview; package files may already have been downloaded and verified. For automation the same is available as commands:

```bash
sudo /opt/custodexa/custodexa.sh upgrade                 # only checks for a newer version; changes nothing
sudo /opt/custodexa/custodexa.sh upgrade X.Y.Z           # downloads, verifies and upgrades
sudo /opt/custodexa/custodexa.sh upgrade /path/to/custodexa-X.Y.Z.tar.gz    # SHA256SUMS next to it
```

From 1.14.0, rerunning `get-custodexa.sh` with the existing deployment's `--dir` hands control to its installed `custodexa.sh` without replacing files. Choose Upgrade there or use the installed script's `upgrade` command above.

When the installed script is 1.14.0 or later, the menu asks for an image source after a target is chosen; Enter selects `auto`. On the command line, omitting `--images-from` selects `auto` and tries this host, an offline bundle, GHCR, Docker Hub, then local build. `--images-from source` checks the new package's source checksum, then builds its backend and frontend locally; it is slower, and upstream images, base images and build dependencies still have to be obtained. It is not a fully offline choice and cannot be combined with `--images <bundle>`. A bare `upgrade` is a read-only query and does not accept `--images-from`.

For the first upgrade from a 1.13.x package deployment to 1.14.0, the installed 1.13.x script starts the upgrade and does not accept `--images-from`; its menu does not offer an image-source choice. Run the upgrade without that flag. The 1.14.0 target uses `auto`. After 1.14.0 is installed, later upgrades can choose source building in the menu or with `--images-from source`.

`--yes` answers the confirmations; it does not skip the audit queue check. On a host without registry access, give the image bundle with `--images <bundle>` or load it first with `load`. The installed script only fetches the package, checks it against `SHA256SUMS` and, with `cosign` installed, the signature of `SHA256SUMS`, unpacks it into `releases/<version>/` and hands over to the new version's script, which runs the upgrade. A downgrade, the installed version itself, and an installed version below the new release's minimum source version are refused with exit code 3 and nothing changed; in the last case the screen names the version to upgrade to first.

**What the script does**

| Step | What happens | Manual counterpart |
|---|---|---|
| 1 | Checks: the version rules above, an earlier upgrade that did not finish, free space for the new images, for the backup and, when the database is converted, for the conversion (with `--backup-ref` the script takes no backup, so the backup is not counted); when the database is converted, also that it can be converted (below). With an external database, first the database itself (below) | §2.0 |
| 2 | Obtains and verifies the new images | §2.2 |
| 3 | Preview and confirmation; the running services have not been stopped yet | |
| 4 | Waits up to 120 seconds for the audit queue to reach 0. When the queue cannot be read, it passes only a system that reports itself sealed and was not unsealed since its container started; anything else stops the run with the service still running and nothing changed | §2.3 step 3, §2.4 |
| 5 | Stops backend, guacd and frontend (the database keeps running) and reads the backend log for a drain timeout | §2.3 step 4, §3.1 |
| 6 | Confirms the old instance is gone: 0 connections of the application account. With an external database and no client this time, a warning instead (below) | §2.3 step 5 |
| 7 | Records the snapshot and takes the backup (below) | §2.1 |
| 8 | Converts the bundled database to PostgreSQL 18 when its data is on an older major version; otherwise marked as skipped (external database, or already on 18). See [Converting the bundled database to PostgreSQL 18](#converting-the-bundled-database-to-postgresql-18) | |
| 9 | Points `current` at the new release and prepares the recordings folder | §1.3, §2.5 |
| 10 | Starts the services | §2.5 |
| 11 | Waits up to 180 seconds for the backend to answer its health check | §2.5 |
| 12 | Checks: version, running image IDs, an empty database, `schema_migrations` still containing every earlier row, the counts of `users` and `sessions` unchanged and `audit_logs` not smaller, the four key fingerprints, the single-instance lock, the entry point | §2.5 "The first thing to do after the upgrade", §2.7 |
| 13 | Records the upgrade, removes old images (below) and prints the result | §2.7 |

An empty database at step 12 (the baseline migration in the log, or the user count down from more than one to one or none) stops every service at once, database included, and changes no data folder; the screen says what to check, as in §2.5.

After a successful upgrade the screen lists what is left to people: unsealing, when the master key mode needs it, and the §2.7 checks the script cannot make: audit chain verification, playing a recording from before the upgrade, and a test connection whose commands appear in the audit record. That last check is not optional. Do these before users connect again.

**Old images after the upgrade.** Once step 13 has recorded the upgrade as succeeded, the script removes the backend and frontend images of this product that belong to neither the new version nor the previous one. A deployment then keeps two versions on disk, and `rollback` still finds what it needs. The cleanup covers:

- the repositories the images are obtained from (GHCR and the mirror listed for each image in the release manifest), and the `custodexa-local/backend` and `custodexa-local/frontend` images of a local build;
- the `custodexa/backend` and `custodexa/frontend` tags that a deployment once run from a git clone leaves behind. A host that has gathered old images over earlier upgrades is cleaned at its next successful upgrade.

It never removes the upstream images (PostgreSQL, guacd, nginx, openssl, the PostgreSQL clients), an image that any container uses, running or stopped, the images recorded by `load` or by the last `rollback`, or an image that also carries a tag of another repository, such as one you added yourself. Images are removed one reference at a time and never with force. One that cannot be removed is listed as a warning with the `docker rmi` command to run by hand; the upgrade stays successful. The final screen gives the number of images removed and the space freed, and says nothing when there was nothing to remove. A failed or interrupted upgrade removes nothing, and neither do `install`, `rollback`, `restore` and `load`.

To keep every image, add `--keep-images` to the `upgrade` command; the final screen then says that the cleanup was skipped. The upgrade is started by the script that is installed, so the flag works only when that script is 1.17.6 or later. An earlier script rejects `--keep-images` as an unknown option, so an upgrade it starts always runs the cleanup. Old versions that were removed have to be obtained again before a restore of their backups, see [Backup and Restore §5](./backup-and-restore.md#restoring-with-restore).

**The backup at step 7.** By default the script takes the stopped backup described in [Backup and Restore §3.8](./backup-and-restore.md#38-backups-taken-by-the-management-script-package-deployments): a single backup file in `backups/` that holds the recordings and the script's record as the upgrade found it, and is not encrypted ([The backup an upgrade takes](./backup-and-restore.md#the-backup-an-upgrade-takes)). It asks no questions about the recordings or encryption. On a terminal the script asks first whether it should take this backup, and you can choose your own backup instead, for example a virtual machine or storage snapshot:

- The screen shows when the audit queue was confirmed empty and when the services stopped. Take the snapshot now: it has to start after the stop, and cover the data folder, `.env` and `tls/`; in the external database shape, a backup of the database started after the stop as well.
- Enter the snapshot's name, its start time, and where its restore procedure is written, then confirm with `yes`. A start time before the stop is refused; the services stay stopped and the screen prints the command that starts them again. The script cannot look inside the snapshot.
- Without a terminal, give `--backup-ref <name> --backup-time "YYYY-MM-DD HH:MM" --backup-restore <where>` together. This is accepted only when you stopped the services yourself before the run, after the audit queue check of §2.4: with the services running it is refused. The time has to be after the backend stopped, and the backend log must not show a drain timeout.

**With an external database.** The script backs up the external database as `backup` does ([Backup and Restore §3.8](./backup-and-restore.md#deployments-with-an-external-database)), and step 7 offers both choices. To do that, before the other checks of step 1, the upgrade obtains the target release's PostgreSQL 16, 17 and 18 client images from the same sources as the other images (this host, an offline bundle, a registry), checks them against the target's manifest, and checks the database with them. The first upgrade to 1.16.0 obtains them as well; on a host without registry access, give the target's offline image bundle with `--images <bundle>` or load it first. When the database can be backed up, free space for the backup and the row counts are then checked as for a bundled database.

When the script cannot back up the database this time, because the client images could not be obtained, the server cannot be reached, the release has no client of its major version, or the database has a setting the backup does not support:

- On a terminal, without `--yes`, the upgrade goes on. The preview says why, and step 7 offers only your own backup.
- Without a terminal, or with `--yes`, and without `--backup-ref`, the upgrade refuses with exit code 3 before anything stops, and prints what to do, in order: stop the services with `stop`, which drains the audit queue first; check with `status` that they are stopped; after the stop, start your own backup of the external database, the data folder, `.env` and `tls/` (when the deployment has one), and note when it started; then run the upgrade again with `--backup-ref`, `--backup-time` and `--backup-restore`.
- With `--backup-ref`, the upgrade neither obtains the client images nor checks the database.

Step 6 counts the connections of the application account through the same client, and when some are left it stops as for a bundled database, printing the `psql` command for the external server. Without a client this time (your own backup is the only choice, or `--backup-ref` was given), the script cannot count them: step 6 is marked WARN and the upgrade goes on with the services stopped. Make sure then that no backend on another host, a standby for instance, is connected to the database. Without a client the checks at step 12 also cannot compare the database with its state before the upgrade; make those comparisons yourself (§2.5).

**When it stops**

| Where | State | What to do |
|---|---|---|
| Steps 1 to 4 | The old version runs; nothing changed | Fix the cause the screen names and run the upgrade again |
| Steps 5 to 7 | The services are stopped; version and data unchanged | Start the old version with the command on the screen, or fix the cause and run the upgrade again |
| Step 8 | The database conversion failed or was interrupted | After a failure the old version runs again, nothing was switched and the old data is unchanged: fix the cause the screen names and run the upgrade again. After an interruption, the next `upgrade` says how it continues. Both are described in [Converting the bundled database to PostgreSQL 18](#converting-the-bundled-database-to-postgresql-18) |
| Steps 9 to 12 | The new version is in place | Run `sudo /opt/custodexa/custodexa.sh status` first; it names the step the upgrade stopped at and the log file. To go back, run `sudo /opt/custodexa/custodexa.sh rollback`, as described in [Backup and Restore §5.1](./backup-and-restore.md#51-going-back-to-the-previous-version-after-an-upgrade-by-the-management-script); before trying another upgrade, return to the previous version by completing `rollback` or the `restore` command shown if rollback is refused. Abandoning a rollback with `rollback --revert` returns to the new version, and the upgrade stays refused |

If Ctrl-C or a lost connection interrupts steps 9 to 12, start with `sudo /opt/custodexa/custodexa.sh status` to see the step and the log file, then go back as the table describes. Running `upgrade` again may only tell you the requested version is already installed and direct you to `status`. Interrupted at steps 1 to 4, or at steps 5 to 7 once the old version runs again, the next upgrade starts over with a warning. Every command on these screens carries the full path, the project name and the compose files, so it works from any directory.

**Going back.** To return to the previous version after a successful upgrade, follow the instructions on the final screen. The script checks the upgrade record, unfinished operations, the database and the previous images on this host before suggesting `rollback`. If it cannot confirm that you can go back directly, it shows the `restore` command for the pre-upgrade backup or tells you how to restore it manually. When the new version has not changed the database, `rollback` points the deployment back to the previous version and keeps the data. When the upgrade moved the bundled database to another major version (from 1.23.0, see [Converting the bundled database to PostgreSQL 18](#converting-the-bundled-database-to-postgresql-18)), `rollback` can also go back, but what the new version wrote after it started is not in the database it goes back to. A restore of the backup the upgrade took loses what was recorded after that backup, and so does a `rollback` after the conversion to PostgreSQL 18. Details are in [Backup and Restore §5.1](./backup-and-restore.md#51-going-back-to-the-previous-version-after-an-upgrade-by-the-management-script).

#### When the backend log cannot be read

The management script reads the backend log to confirm that the audit records were written. It does so before it stops the services when the system is sealed, and, in an upgrade, again after the backend has stopped. Check before an upgrade that the log can be read:

```bash
sudo docker logs --tail 1 custodexa-backend
```

Output without an error is fine. The error `configured logging driver does not support reading` means that Docker's logging settings do not let the log be read back, for example with `none`, or with `syslog` and its local cache turned off. Change them before the upgrade; otherwise the upgrade stops, and when the system is not sealed, it stops only after the services have been stopped. The change ends every session, and restarting Docker can also stop other containers on the host, so plan a maintenance window.

1. In Docker's configuration file, usually `/etc/docker/daemon.json`, set `log-driver` to `json-file` or `local`, and remove the `log-opts` that belong to the previous driver. To keep `syslog`, remove `cache-disabled` from `log-opts` instead. If your own compose file sets `logging` for the backend, change it there.
2. If the system is sealed, unseal it. While it is sealed and the log cannot be read, `stop` does not stop the services. If you cannot unseal it, see the end of this section.
3. Create the backend container again, because an existing container keeps its old logging settings. In a package deployment, run these commands one at a time, with your own folder in place of `/opt/custodexa`. The first one asks for confirmation; answer `y`. Restarting Docker can start the services again by itself; continue with the third command.

   ```bash
   sudo /opt/custodexa/custodexa.sh stop
   sudo systemctl restart docker
   sudo bash -c 'cd /opt/custodexa && set -a && . ./current/images.env && set +a && docker compose --project-directory . up -d --force-recreate backend'
   sudo /opt/custodexa/custodexa.sh start
   ```

   In other Compose deployments, restart Docker and run `docker compose up -d --force-recreate backend`.
4. With `KEK_PROVIDER=ui` or `kms`, unseal the system. Then run the `docker logs` command above again.

**When you cannot unseal the system**, for example because the key service cannot be reached, stop the backend container by hand before the first command of step 3:

```bash
sudo docker stop custodexa-backend
```

`stop` then goes on, because the backend is no longer running. This skips the check of the audit records: if the system was unsealed at any time since the backend started, some audit records may not have been written. Once the log can be read, an upgrade can run while the system is still sealed.

#### Converting the bundled database to PostgreSQL 18

> Applies to package deployments that use the bundled database, when upgrading to 1.23.0 or later from a release that runs PostgreSQL 16. A deployment with an external database is not touched: the script does not connect to change an external server, and step 8 is marked as skipped for it.

From 1.23.0 the bundled database is PostgreSQL 18.6; earlier releases ran PostgreSQL 16, whose community support ends in November 2028. A major version cannot be changed by swapping the image, so the upgrade converts the data at step 8. You run the same `upgrade` as always, from the menu or the command line; nothing about the database has to be done by hand. A deployment on a version before 1.17.0 is refused at the start (exit code 3, nothing changed) and the screen names the version to upgrade to first (`upgrade 1.17.0`); upgrade it to 1.17.0 or later, then to 1.23.0.

**What happens at step 8**

- Step 8 runs after the backup of step 7 and before the new version is put in place at step 9, and only when the release being upgraded to carries a newer database major version than the one running now. When the data is already on that version, or the database is external, step 8 is skipped. The services stay stopped through all of it, so the downtime of the upgrade includes the conversion.
- The script takes a new, separate export from the old database server, which is still running, with the PostgreSQL 18 export tool. It does not reuse the database inside the step 7 backup file, so the conversion works the same way with `--backup-ref`.
- It creates a new database in `${DATA_PATH}/postgresql/18/docker`, with the same encoding and collation as the old one and with data checksums turned on, and loads the export in a single transaction that stops at the first error.
- Before the new version starts, it compares the two databases: the row count of every table, the rows of `schema_migrations`, the current value of every sequence, and the encoding and collation must all be equal, and data checksums must report `on`. Then it refreshes the statistics the query planner uses.
- The old database folder `${DATA_PATH}/postgres` is not written to, renamed or deleted by the conversion, including when the conversion fails. The old database server keeps running during the conversion and changes its own files as any running PostgreSQL does; that is not a conversion action.
- The screen shows the current sub-step (export, creating the new database, loading, checking, statistics), the time elapsed and the time estimated, and the size of the data. Do not interrupt it. Interrupting does not damage the old data.

**Space and content checks, before anything stops**

Step 1 makes both checks before any service is stopped. A refusal changes nothing.

- **Free space.** Each write is counted on the file system it lands on, and items on the same file system add up: the backup in `backups/`, the new images in the Docker image storage folder, the new database (the size of the database plus 2 GiB) and the temporary export (the size of the database). When they share a file system, the conversion needs about twice the size of the database plus 2 GiB beyond the backup and the images. With `--backup-ref` the backup is not counted, but the conversion is. When the file system or the free space of any of these places cannot be determined, the upgrade refuses and names the place. The refusal lists, for every file system, what is needed and what is available.
- **Content the script cannot convert.** The upgrade refuses, and names it, when the database has an extension other than `plpgsql`, a custom tablespace, or privileges granted to a role other than the application account, `PUBLIC` and the built-in roles whose names start with `pg_`. The script does not convert such a database; remove the named setting as described in [When the database holds extra settings](#when-the-database-holds-extra-settings), then run the upgrade again.

**Reading the preview.** The preview, shown before anything stops, has a database conversion section. It says that the database goes from PostgreSQL 16 to 18 and why; where the old data stays; the space needed and available on each file system; the estimated time as a range of minutes (the lower figure is the estimate, the upper figure is twice that, and a slow disk can take longer), which is added to the expected downtime; that a failed conversion leaves the version unchanged and the old version running; and the two ways back after the conversion (below). Read the downtime and the space before you announce the window.

**When the conversion fails**

When any sub-step fails, the script does these, in this order: it removes the temporary container; it renames the new database folder to `postgresql.failed-convert-<time>` and keeps it for diagnosis; it deletes the temporary export; it records that the conversion failed and that the stop confirmation, the backup and the snapshot of this run may not be reused; and then it starts the application services of the old version again and waits until they are healthy. The upgrade is recorded as failed at step 8. The screen names the sub-step that failed and why, says that the old version is running again, that the version was not switched and that the old data was not changed, and gives the location of the kept folder and of the log.

It is then safe to run the upgrade again. After fixing the cause, run the same command:

```bash
sudo /opt/custodexa/custodexa.sh upgrade 1.23.0
```

The new run is a fresh upgrade from step 1: it drains the audit queue, stops the services, confirms 0 connections and takes a new backup and snapshot. Nothing from the failed run is reused, because the old version may have accepted writes after it came back. With `--backup-ref`, your own backup has to start after the stop of this new run; the backup of the failed run is refused. When the old services cannot be started again, the script prints the commands to recover them and does nothing by itself.

**When the conversion is interrupted**

A power loss or a killed process during step 8 can leave the temporary container and a half-built folder behind. The next `upgrade` first completes or checks any unfinished folder rename (the script records each rename before it makes it), then decides how to go on, and the screen says which case applies:

- The old services are running, or it cannot be shown that they have stayed stopped since step 5: the whole upgrade runs again: the checks and the preview, then step 4 drains the audit queue, step 5 stops the services and step 7 takes a new backup. The services stop once more.
- The services are stopped and it can be shown that none of them was started since step 5: the upgrade removes the temporary container, renames the half-built folder to `postgresql.partial-convert-<time>`, and runs step 8 again with the backup of step 7.
- The interruption came during the clean-up of a failed conversion: handled like a failed conversion above, as a fresh upgrade from step 1.

Other subcommands refuse while such an upgrade is unfinished and print the same notice. When the script cannot tell which of two folders a rename left in place, it starts no database, shows both paths with their version files and waits for you to check; see [When a data folder rename was interrupted](#when-a-data-folder-rename-was-interrupted).

**What a failed conversion leaves behind.** The `postgresql.failed-convert-*` and `postgresql.partial-convert-*` folders were written only by the temporary conversion container and were never used by the application. They take space, and the space check of the next run counts that space again. While the deployment is on the old version and healthy, the next `upgrade` handles them only when its space check at step 1 comes out short: it lists each with its path and size and, at a terminal, asks whether to remove them first (the default is no), then counts the space again. When the space is enough they are not mentioned and stay where they are. Without a terminal it removes nothing; a refusal for space then lists them and says to run the upgrade again at a terminal to be offered their removal. Once 1.23.0 is running, the same folders can be removed with `db-upgrade --remove-old` (below).

**After the upgrade.** Step 12 also checks that the data folder is PostgreSQL 18, that the server reports version 18 and that the data is in the folder the release names; the checks on migrations, counts and key fingerprints are as before. The final screen says where the old PostgreSQL 16 data is kept and how much space it takes. It stays until you remove it: the script never removes it on its own.

**Going back after the conversion.** There are two ways:

- `rollback` goes back across the database version as long as the old PostgreSQL 16 data folder is still there. It starts the previous version on that folder, exactly as the upgrade left it, and renames the PostgreSQL 18 folder to `postgresql.rolled-back-<time>` and keeps it. When the new version never started, nothing is lost. When it did start, **what it wrote is not in the database after the rollback**: audit records, connection records, the index of recordings (the recording files stay on disk, but the database no longer knows them), and changes to settings and accounts. The preview says so before you confirm; the question defaults to no, and without a terminal `--yes` is required (the warning is still printed).
- `restore` of the backup the upgrade took (the screen gives its path) returns to the same moment, with the same loss.

Upgrading again later converts the old data again; the data kept in `postgresql.rolled-back-<time>` is not merged back. When the old folder has been removed, `rollback` refuses, changes nothing and prints the `restore` command; what that restores is the data of the upgrade, so what was recorded after it is lost. The rules and commands are in [Backup and Restore: Going back across a database major version](./backup-and-restore.md#going-back-across-a-database-major-version).

**Removing the old database folders.** Only you remove them, from the menu (**Database upgrade**) or with these commands:

```bash
sudo /opt/custodexa/custodexa.sh db-upgrade               # shows the database version; offers the removal of kept folders
sudo /opt/custodexa/custodexa.sh db-upgrade --remove-old  # lists the kept folders and removes the ones you confirm
sudo /opt/custodexa/custodexa.sh status                   # database version, data location, checksums, kept folders
```

The list shows the full path, version and size of each kept folder: the old `postgres/` (when it is not the current data folder), `postgresql.before-convert-*`, `postgresql.rolled-back-*`, `postgres*.before-restore-*` (kept by a restore), `postgresql.failed-convert-*`, `postgresql.partial-convert-*` and a `*.removing-*` folder whose removal was not finished. A kept old database is offered for removal only when all of these hold: the current data is on the release's database version and the database is healthy; the last upgrade was settled as successful; the new version has started at least once; and no upgrade, rollback or restore is unfinished. When one does not hold, the screen says which and removes nothing. Removal asks for a confirmation word at a terminal and `--yes` without one. Before you confirm, the screen states that removal cannot be undone, that once the previous version's data is removed `rollback` can no longer go back to the previous version (only the backup the upgrade took can), and where that backup is. The folder is renamed to `<name>.removing-<time>` and then deleted; an interrupted removal shows in the next `status` and can be run again. The failed-conversion folders have lighter conditions: the deployment is healthy, nothing is unfinished except a step 8 recorded as failed, and the folder is not the data folder of the current or the previous version.

**The menu.** With the bundled database, the main menu has **Database upgrade** as item 8, between loading an offline image bundle and Help (Help moves to 9). Items 1 to 7 and 0 keep their numbers, and with an external database the menu has no such item. The item runs `db-upgrade`. On 1.23.0 it says the database is already the newest version this release supports, because the conversion already ran as step 8; the entry is there for later releases. With an external database it only says that the database is yours to manage and ends with exit code 0. When the data is newer than the program, it refuses and says to upgrade the program.

##### When a data folder rename was interrupted

The script renames a whole database data folder in a few places: it sets the new database aside after a failed conversion, keeps the PostgreSQL 18 folder as `postgresql.rolled-back-<time>` on a rollback, and renames a folder before it is removed. Each rename is written to `state.json` before it is made and marked done after it. When a run is cut off between the two, the next command that starts the database (`upgrade`, `rollback --resume`, `rollback --revert`, `start`, a restore) reads that record first. When exactly one of the two folders exists, the script finishes the record itself: with the source still in place it makes the rename, with only the target there it marks the rename done. You see nothing and nothing is asked.

When both folders exist, or neither does, the script cannot tell what happened. It starts no database service, changes no folder, and prints the operation it was doing, both paths, the PostgreSQL version each folder holds (the content of its `PG_VERSION` file) and its size. Starting anyway could create an empty new database in an empty folder, or connect the services to incomplete data. To settle it:

1. Do not rename, move or delete anything yet. Look at the two folders with `ls -ld` and `du -sh`, and read the `PG_VERSION` file in each (in the PostgreSQL 18 layout it is under `18/docker/`). The operation line tells what the folders were for. The complete folder is the one with the expected PostgreSQL version, the plausible size and the newer modification time.
2. When **both** exist: keep the complete one at one of the two paths, and move the other one out of the data folder under a name of your own (do not delete it until you are sure). With exactly one of the two paths left, run the same command again: it makes the recorded rename when the source path is the one left, or marks it done when the target path is.
3. When **neither** exists: the data was moved elsewhere or deleted. Search for a folder holding `PG_VERSION` (for example `sudo find / -maxdepth 9 -name PG_VERSION -not -path '/proc/*' -not -path '/var/lib/docker/*' -not -path '*/base/*' 2>/dev/null`; the data may sit on another disk), put it back at the source or target path of the screen, and run the same command again.
4. When you cannot find complete data, or cannot tell which folder is right, do not guess: restore the backup the upgrade took. The screen prints the command (`sudo /opt/custodexa/custodexa.sh restore <that backup>`); see [Backup and Restore](./backup-and-restore.md).

When the data folder simply has no `PG_VERSION` and no rename is recorded, the same commands refuse with a shorter screen ("The data folder is incomplete"): find the data among the kept `postgresql.*` folders, or restore the backup as above. A new installation, where the folder does not exist yet, is not affected.

##### When the database holds extra settings

This applies when step 1 of the upgrade refused and named an extension, a custom tablespace or a role. The script does not convert such a database, and nothing in this section is done by it: the commands below are run by you, as the database administrator, against the old database, which keeps running while the old version is in place. Run them from the deployment folder; `DB_USER` and `DB_NAME` come from `.env` (see [Backup and Restore §2.3](./backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start)). Replace the names in angle brackets with the ones the refusal printed.

**Back up first.** Removing these settings changes the database, so take a backup you can go back to before the first command:

```bash
sudo /opt/custodexa/custodexa.sh backup
```

**An extension.** List the extensions other than `plpgsql`:

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "SELECT extname, extversion FROM pg_extension WHERE extname <> 'plpgsql'"
```

Remove each one the refusal named. The command refuses when an object of yours depends on the extension, and lists what depends on it; deal with those objects first rather than adding `CASCADE`, which deletes them. When the list above returns no rows, no extension is left.

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "DROP EXTENSION <extension name>"
```

**A custom tablespace.** List the tablespaces other than the two built-in ones, and the objects stored in them:

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "SELECT spcname, pg_tablespace_location(oid) FROM pg_tablespace
   WHERE spcname NOT IN ('pg_default', 'pg_global')" -c \
  "SELECT n.nspname, c.relname, c.relkind FROM pg_class c
   JOIN pg_namespace n ON n.oid = c.relnamespace
   JOIN pg_tablespace t ON t.oid = c.reltablespace
   WHERE t.spcname NOT IN ('pg_default', 'pg_global')"
```

Move everything in the tablespace to the default one, then drop the tablespace. Moving rewrites the files of each table and locks it while it runs, so choose a quiet period. When both lists above return no rows, no custom tablespace is left.

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "ALTER TABLE ALL IN TABLESPACE <tablespace name> SET TABLESPACE pg_default" -c \
  "ALTER INDEX ALL IN TABLESPACE <tablespace name> SET TABLESPACE pg_default" -c \
  "ALTER MATERIALIZED VIEW ALL IN TABLESPACE <tablespace name> SET TABLESPACE pg_default" -c \
  "DROP TABLESPACE <tablespace name>"
```

**A role other than the application account.** List the roles, other than the application account and the built-in roles whose names start with `pg_`, that hold a privilege on an object of the application's schemas (a table or sequence, a column, a schema, a function, a type, a large object, a foreign server), a default privilege (`ALTER DEFAULT PRIVILEGES`) or the database. This is the same test the upgrade applies:

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "WITH us AS (SELECT oid FROM pg_namespace
     WHERE nspname NOT IN ('pg_catalog', 'information_schema') AND nspname NOT LIKE 'pg\_toast%')
   SELECT DISTINCT r.rolname FROM (
     SELECT relacl AS acl FROM pg_class WHERE relnamespace IN (SELECT oid FROM us)
     UNION ALL SELECT a.attacl FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
       WHERE c.relnamespace IN (SELECT oid FROM us)
     UNION ALL SELECT nspacl FROM pg_namespace WHERE oid IN (SELECT oid FROM us)
     UNION ALL SELECT proacl FROM pg_proc WHERE pronamespace IN (SELECT oid FROM us)
     UNION ALL SELECT typacl FROM pg_type WHERE typnamespace IN (SELECT oid FROM us)
     UNION ALL SELECT defaclacl FROM pg_default_acl
     UNION ALL SELECT lomacl FROM pg_largeobject_metadata
     UNION ALL SELECT srvacl FROM pg_foreign_server
     UNION ALL SELECT datacl FROM pg_database WHERE datname = current_database()
   ) s CROSS JOIN LATERAL aclexplode(s.acl) a
   JOIN pg_roles r ON r.oid = a.grantee
   WHERE a.grantee <> 0 AND r.rolname !~ '^pg_' AND r.rolname <> current_user"
```

For each role, make sure nothing still signs in with it, then hand the objects it owns to the application account, revoke its privileges and drop it. `DROP OWNED` also removes the role's default privileges and revokes its privileges in the current database only; when `DROP ROLE` reports that the role still holds privileges in another database, run the same two statements before it against that database (change `-d`). When the list above returns no rows, no such role is left.

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "REASSIGN OWNED BY <role name> TO CURRENT_USER" -c \
  "DROP OWNED BY <role name>" -c \
  "DROP ROLE <role name>"
```

**Run the upgrade again.** Once the three lists are empty, run the same command as before:

```bash
sudo /opt/custodexa/custodexa.sh upgrade 1.23.0
```

**If you do not want to remove them.** Keep the settings on a database server you manage yourself: move the deployment to an external database with [Backup and Restore §5.4, Switching to an external database](./backup-and-restore.md#54-switching-to-an-external-database), then upgrade as a deployment with an external database, which the script does not touch (step 8 is skipped).

### Manual migration of an older source deployment

An older deployment rooted in a git clone cannot be installed or upgraded in place by `custodexa.sh`. The script refuses it before changing files or services. Choose one of these planned paths: coordinate a manual migration after checking the topology and backups against this SOP, or install the release package in a separate clean directory and manually restore using [Backup and Restore](./backup-and-restore.md). Neither path is an automatic conversion, and neither is a command sequence supplied by the management script.

1. Record the running version, target version, database shape, storage paths and image availability. Check that the target accepts the source version and database schema before scheduling a cutover.
2. Plan downtime and prevent both environments from writing to the same database. Stop the old application services and confirm all sessions and the audit queue have drained before taking a consistent backup.
3. Back up the database, recordings, audit files, `.env` and `tls/` from the same stopped point. Record external database and storage locations separately, and keep the KEK material, other key custody and restore instructions available. Do not treat exported evidence artifacts as part of the routine backup.
4. For the clean-directory path, verify and install the package in a different deployment directory. Stop its application services before restoring data. Adapt paths and deployment settings to the chosen topology; do not reuse the old tree's compose commands as package commands.
5. Restore with the relevant database and file procedure in [Backup and Restore](./backup-and-restore.md), then check version compatibility, schema migrations, row counts, key fingerprints, recordings and the public entry point before reopening service. Keep the old instance stopped throughout.

The exact file, database and compose commands depend on the old version and deployment topology. Validate the sequence in an isolated copy before applying it to a running deployment. A package deployment that was converted by an earlier release remains a package deployment; its existing state and backups are still read.

### 2.0 Decide on the rollback plan, confirm the prerequisites, and run the pre-upgrade checks

**There is exactly one rollback path when an upgrade fails: restore the backup** (procedure in section 4). The cost is losing all data produced after the last backup, so decide the backup point and the downtime window accordingly, and do not discover halfway through an upgrade that there is no way back.

**A rollback needs two things, and misses without either: the pre-upgrade backup, and the old version's images.**
The backup is §2.1; the images are the easy square to miss, because the two images this project builds, backend and frontend, are referenced as `custodexa/*:latest`, and building the new version, or loading its delivered image files, overwrites that tag, after which the old image has no name to reach it by.
From 1.13.0 these two images are also published to GitHub Container Registry, with a Docker Hub mirror (see "Prebuilt images" in the [README](../../README.md#prebuilt-images)), but the compose files in the repository do not reference the published images: a deployment that follows this SOP still gets them from a build of the source tree or from delivered image files. If you build the images yourself, see the tag-aside step in §2.2; if you deploy delivered images, confirm first that you still hold the old version's image files.
The guacd service is not built by this project: from 1.13.0 the compose files reference the official `guacamole/guacd:1.6.0` image by version and digest, so its old image keeps its own name. When images are delivered as files, the delivered set includes that official image as well.

> **What this section applies to**: the database schema of `Custodexa 1.0` starts from a single baseline (`20260816_schema_baseline`) and evolves through **incremental migrations** (the seventy-four in this release are listed in §2.5 below). This section therefore applies to version changes within the 1.0 baseline generation, that is, to deployments whose database has had that baseline applied.
>
> If the database's `schema_migrations` table contains version values this release's code does not recognize while the baseline has not been applied, the backend refuses to start (see §2.6). Treat such an upgrade across baseline generations as a new installation plus a data migration project; the scope and tooling of that migration have to be agreed separately with the delivering party and are outside this SOP.
>
> Confirm your source version before planning the upgrade.

> **What the single-instance guard guarantees**: as of this release, a second application instance started against the same database is stopped and asked to confirm (§2.6b). That mutual exclusion **only holds between guard-bearing releases**: older releases without the guard hold no lock, so on the first upgrade from a release without the guard, the new release acquiring the lock **does not mean** the old one has stopped. Step 5 of §2.3 is the first-upgrade check that exists for exactly this, and it must not be skipped.

#### Before upgrading to 1.31.0

**Make sure no deployment job is in progress before you start the upgrade.** The upgrade stops the version that is installed now, so this one stop still works the way that version does. The way 1.31.0 stops takes effect from the next stop. On the **Account deployment** page, check that no job is **Running**, and do not submit new jobs, including jobs submitted with an API token, until the upgrade is complete.

The page lists only the jobs that you submitted and the jobs with at least one host whose bastion service account you may manage, so let someone who may manage it on all assets check. A job stays **Running** while hosts are queued. To shorten the wait, open the job, choose **Cancel … queued hosts**, and wait for the hosts in progress to finish. Only the person who submitted the job, or someone who may manage bastion service accounts in the whole system, can cancel it. You can retry the canceled hosts after the upgrade.

**Also check that the backend log can be read.** The upgrade stops when it cannot. The command and the steps are in [When the backend log cannot be read](#when-the-backend-log-cannot-be-read).

If an earlier version stops while a deployment job is finishing, the audit records of that last step can be stored without a signature. **Integrity Verification** on the **Operation Logs** page then counts them as mismatched. A record belongs to this case only if all of these are true:

- Its time falls within a stop of the service. Compare it with the line 「收到關閉訊號，開始優雅關閉」 in the backend log.
- It has no signature, and its key version (`key_version`) is 0.
- It records the end of work on a host, for example the result of setting up, removing or deploying a service account, and there is a deployment job for the same time.

These records cannot be signed afterwards, so verification keeps listing them as mismatched after the upgrade. Write down the time of the stop, the job number and the record numbers as the explanation. Investigate a record that meets only some of these points like any other mismatch.

From 1.31.0, the audit records of deployment jobs that finish while the service stops are signed. In rare cases, other work that runs past the time limit for stopping can still leave a record without a signature. The backend log then usually has a line with 「金鑰已收回，稽核列沒有簽章」. Match it by action, resource and time, and investigate a record without a matching line like any other mismatch.

In 1.31.0, when you select **Seal** on the **Key Management** page, the records of actions in the last few seconds before the seal can be stored without a signature. This includes logins and page views, not only deployment jobs. **Integrity Verification** counts them as mismatched, and they cannot be signed afterwards. The records themselves are kept. For each one, the backend log has a line with 「金鑰已收回，稽核列沒有簽章」, which you can match by action, resource and time.

To make this less likely, seal when nobody else is using the system and no job is in progress, and wait 10 seconds after you open the **Key Management** page before you select **Seal**. If you only want to stop the service, stop it directly. You do not need to seal it first.

Sealing can fail if another background task is stuck at that moment, for example while it waits for the database. The state then shows **Sealed (faulted)**, and unsealing again does not succeed. Clear the cause first, for example make sure that the database responds, then restart the backend and unseal as usual. 1.30.x has the same limit.

#### Upgrading to 1.31.0

One new migration runs. `20261231_executor_host_item_debug_info` adds the column `debug_info` to `executor_host_job_items`, with an empty text as its default. It has no data step. Once it is applied, going back means restoring the pre-upgrade backup (§4.1), as described under "Upgrading to 1.30.0".

**From a release before 1.30.0,** also read the sections of the releases in between; their migrations run in the same upgrade. If the upgrade also converts the bundled database to PostgreSQL 18, going back works as described under "Upgrading to 1.24.0". Before you go back to 1.28.x or earlier, follow [Going back to a release before 1.29.0](#going-back-to-a-release-before-1290).

- **A new check on hosts is on by default.** When the platform signs in to a host to create, redeploy or remove a bastion service account and cannot get root, it can run a few read-only commands there to find out why. Read [When the platform cannot get root](#when-the-platform-cannot-get-root) to see the commands and the records they leave. If your hosts are monitored strictly, finish or cancel all deployment jobs before the upgrade, because hosts still in the queue continue after it. Then turn the check off before you submit the next job.
- **Two values change for integrations that read deployment jobs or audit records.** The failures are the same as before; only these values differ:
  - The reason code is now `EXECUTOR_HOST_ESCALATION_DENIED`, no longer `EXECUTOR_HOST_ESCALATION_UNAVAILABLE`, when sudo works for the sign-in account but its rules do not cover the command the platform needs. The old code is still used when the reason is not known, so handle both.
  - A job item that fails after sign-in but before the platform has root now has `connect` in `failed_step`, no longer `host`. In `steps`, the result of `connect` is now `failed`, no longer `ok`, and there is no entry for `host`. The step in the audit record of the end of the work on the host changes in the same way. **`connect` therefore no longer means only that the host could not be reached or refused the sign-in. Use the reason code to tell these cases apart.** Items that failed before the upgrade keep the old values.

Before the upgrade, check that the backend log can be read, as described in [When the backend log cannot be read](#when-the-backend-log-cannot-be-read).

**Going back.** Restore the backup made before the upgrade (§4.1, §4.2). Do not start an earlier release on the upgraded database. An earlier release does not delete debug info, so it would stay there longer than 30 days, until you upgrade again. If the backend stops while a host is being checked, an earlier release also marks that host as **Interrupted** instead of showing the failure that was already found, and leaves on the platform a service account that the job had just set.

#### Upgrading to 1.30.0

Two new migrations run. `20261225_executor_token_access` adds columns that may be empty to `host_account_scans`, `assets`, `executor_host_jobs` and `executor_host_job_items`, rebuilds the constraint on the inventory state in `host_account_scans`, and adds one constraint to `executor_host_job_items`. `20261226_executor_bulk_operations` adds one column that may be empty to `executor_host_jobs` and extends the constraint on its actions. They have no data step and rewrite no row. Once either is applied, going back means restoring the pre-upgrade backup (§4.1): `custodexa.sh rollback` stops nothing, exits with code 3 and prints the `restore` command or, for example when you made the backup yourself, directions to the manual procedure. The exception for an upgrade that also converted the bundled database to PostgreSQL 18 is the one described under "Upgrading to 1.24.0".

Do these before the upgrade:

1. Find the accounts and API tokens that lose access to some hosts, and adjust their roles. The next three sections explain how.
2. Review the read-write API tokens you already have. After the upgrade, a token whose read-write roles include the permission to manage bastion service accounts or to inventory host accounts can make the platform connect to hosts, without being created again. Read [What a read-write token can make the platform do](./deployment-topology-limits.md#what-a-read-write-token-can-make-the-platform-do), and revoke the tokens that should not have this.
3. When you come from 1.29.0, we recommend that no deployment job is running when you start the upgrade. Shortly before, open **Assets → Account deployment** and look for jobs marked **Running**. The page lists only jobs with hosts whose bastion service account you may manage, so let someone who may manage it on all assets look.
   - Wait until these jobs end. To shorten the wait, open the job, choose **Cancel … queued hosts**, and wait for the hosts in progress to finish. Only the person who started the job, or someone who may manage bastion service accounts in the whole system, can cancel it. You can retry the canceled hosts after the upgrade.
   - A host that is still in progress when the services stop is marked **Interrupted** at the next start. The platform does not repeat it, and the work on the host may be partly or fully done. After the upgrade, open the job and check the result of each interrupted host. When the job has ended, use **Retry…**.
   - Hosts that are still queued stay in the queue, and the platform continues with them after the upgrade.

   When 1.29.0 stops, a host in progress can use up the time for writing the remaining audit records. If records could not be written, the upgrade stops and the screen says what to check.
4. Check that the backend log can be read. The upgrade reads it to confirm that the audit records were written when the backend stopped. The command, and what to do when the log cannot be read, are in [When the backend log cannot be read](#when-the-backend-log-cannot-be-read).

   The upgrade stops in these three cases, and the services stay stopped:

   - The backend log cannot be read. If the system is sealed, the upgrade stops before it stops the services, and they keep running.
   - The backend did not finish stopping in time and was ended by force. The screen then says only that stopping the services failed; some audit records may not have been written.
   - Audit records could not be written to the database while the backend was stopping.

   The upgrade has not changed the database at that point. Start the old version with the command on the screen, remove the cause, and upgrade again. With `--backup-ref` the screen shows only the reason: start the old version with `sudo /opt/custodexa/custodexa.sh start`, and take a new snapshot after you stop the services again.

**What callers of the API see.**

- **Confirming the hosts of a shared credential.** When you set or replace a bastion service account with a shared credential, the total to confirm now also counts hosts that are still waiting in unfinished deployment jobs. A script that works out this number itself can be refused with 409. The response holds the correct number.
- **Host messages.** Requests with an API token no longer receive the message a host returned. In the job items and in the service account of an asset, `diagnostic` is always an empty string and `diagnostic_expired` is always `false`, so neither shows whether there was a message. The step and the reason code are still there.
- **A valid token from an address that is not allowed** now receives 403 `AUTH_API_TOKEN_SOURCE_NOT_ALLOWED` instead of 401. See [When an API token is refused because of its source address](./deployment-topology-limits.md#when-an-api-token-is-refused-because-of-its-source-address).

**Assets whose address an API token set before the upgrade carry no mark of it.** Their first connection raises the new alert "Host key first recorded via API token" only when an API token starts that connection.

##### Who can no longer act on hosts they cannot view

From 1.30.0, test sign-ins, host account inventories and deployment jobs also require that the account can view the asset. An account or API token can view an asset in these cases only:

- The account is a super administrator or an auditor. An API token needs that role among its selected roles.
- It has a role with asset viewing that is assigned for selected nodes, and the asset is in those nodes. **Asset viewing assigned to the whole system does not count.**
- The account has a connection grant for the asset.
- The account is an approver, and the asset is in its approval scope.

These assignments are affected, whether they are made directly or through a user group:

- A custom role with the permission to manage bastion service accounts or to inventory host accounts, but without asset viewing.
- A custom role with one of these permissions and with asset viewing, assigned to the whole system.
- The built-in asset administrator assigned to the whole system. Only inventories are affected, because this role cannot manage bastion service accounts.

| Action | After the upgrade, on an asset the account or token cannot view |
|---|---|
| Start a test sign-in, or read its latest result | 404, the same as for an asset that does not exist |
| Start an inventory, or ignore or reopen a finding | 404, the same as for an asset that does not exist |
| Pre-check a deployment job | The asset is counted as unavailable. The response does not say which one it is |
| Submit or retry a deployment job | One such asset is enough to refuse the whole job. The response holds only the number |

These accounts could not open the asset or read its inventory in 1.29.0 either, and their asset list does not show it. The change therefore mainly affects scripts, API tokens and Terraform. In 1.29.0, API tokens could already read the latest test sign-in result and ignore or reopen findings, so automation that does this can stop working. Setting or clearing a service account, and viewing or canceling a job, work as before.

##### Finding the affected accounts and API tokens

Run this query on the 1.29.0 database. It only reads, and its result holds no token value or hash. Save it as `executor-access-check.sql` in the deployment folder:

```sql
WITH RECURSIVE actions (permission_key, by_login, by_token, token_needs_write) AS (
  VALUES ('asset:executor-manage', 'Login test, host jobs', 'Read last login test result', false),
         ('account:discover', 'Host account inventory', 'Ignore or reopen inventory findings', true)
), grants AS (  -- roles each active account holds now, directly or through a group
  SELECT ur.user_id, 'user' AS kind, ur.user_id AS subject_id, NULL AS group_name, ur.role_id, ur.scope_kind FROM user_roles ur
  UNION ALL
  SELECT m.user_id, 'user_group', ug.id, ug.name, gr.role_id, gr.scope_kind
  FROM user_group_roles gr
  JOIN user_groups ug ON ug.id = gr.user_group_id AND ug.deleted_at IS NULL
  JOIN user_group_members m ON m.user_group_id = ug.id
), counted AS (  -- roles that count: all of them for a login session (token_id 0), only the selected ones for a token
  SELECT g.*, 0::bigint AS token_id, a.permission_key FROM grants g CROSS JOIN actions a
  UNION ALL
  SELECT g.*, t.id, a.permission_key
  FROM api_tokens t
  JOIN api_token_roles tr ON tr.api_token_id = t.id
  JOIN grants g ON g.user_id = t.user_id AND g.role_id = tr.role_id
  CROSS JOIN actions a
  WHERE t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
    AND t.restore_generation = (SELECT restore_generation FROM authz_state WHERE id = 1)
    AND (tr.level = 'read_write' OR NOT a.token_needs_write)
), role_perms AS (
  SELECT r.id AS role_id, p.permission_key FROM roles r JOIN role_permissions p ON p.role_id = r.id
  WHERE r.deleted_at IS NULL AND r.builtin_key IS NULL
  UNION ALL
  SELECT r.id, k FROM roles r CROSS JOIN unnest(ARRAY['asset:view', 'account:discover']) k
  WHERE r.deleted_at IS NULL AND r.builtin_key = 'asset_admin'
), tree AS (  -- every node with everything below it
  SELECT id AS root, id FROM asset_groups WHERE deleted_at IS NULL
  UNION ALL
  SELECT t.root, c.id FROM tree t JOIN asset_groups c ON c.parent_id = t.id AND c.deleted_at IS NULL
), node_assets AS (
  SELECT DISTINCT b.subject_kind, b.subject_id, b.role_id, an.asset_id
  FROM role_binding_nodes b JOIN tree t ON t.root = b.node_id JOIN asset_nodes an ON an.node_id = t.id
), can_act AS (
  SELECT c.user_id, c.token_id, c.permission_key, a.id AS asset_id
  FROM counted c JOIN role_perms p USING (role_id, permission_key) CROSS JOIN assets a WHERE c.scope_kind = 'global'
  UNION
  SELECT c.user_id, c.token_id, c.permission_key, n.asset_id
  FROM counted c JOIN role_perms p USING (role_id, permission_key)
  JOIN node_assets n ON n.subject_kind = c.kind AND n.subject_id = c.subject_id AND n.role_id = c.role_id
  WHERE c.scope_kind = 'nodes'
), can_see AS (
  SELECT DISTINCT c.user_id, c.token_id, c.permission_key, n.asset_id
  FROM counted c JOIN role_perms v ON v.role_id = c.role_id AND v.permission_key = 'asset:view'
  JOIN node_assets n ON n.subject_kind = c.kind AND n.subject_id = c.subject_id AND n.role_id = c.role_id
  WHERE c.scope_kind = 'nodes'
), sees_all AS (
  SELECT DISTINCT c.user_id, c.token_id, c.permission_key
  FROM counted c JOIN roles r ON r.id = c.role_id AND r.deleted_at IS NULL
  WHERE c.scope_kind = 'global' AND r.builtin_key IN ('super_admin', 'auditor')
), affected AS (
  SELECT x.user_id, x.token_id, x.permission_key, count(*) AS assets,
         count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM asset_nodes an WHERE an.asset_id = x.asset_id)) AS without_node
  FROM can_act x JOIN assets a ON a.id = x.asset_id AND a.deleted_at IS NULL
  WHERE NOT EXISTS (SELECT 1 FROM can_see s WHERE (s.user_id, s.token_id, s.permission_key, s.asset_id) = (x.user_id, x.token_id, x.permission_key, x.asset_id))
    AND NOT EXISTS (SELECT 1 FROM sees_all s WHERE (s.user_id, s.token_id, s.permission_key) = (x.user_id, x.token_id, x.permission_key))
  GROUP BY 1, 2, 3
)
SELECT u.username AS account,
       CASE WHEN f.token_id = 0 THEN 'login session' ELSE 'API token' END AS used_through,
       COALESCE(t.name, '') AS token_name,
       CASE WHEN f.token_id = 0 THEN a.by_login ELSE a.by_token END AS action,
       f.assets AS assets_blocked,
       f.without_node AS of_which_in_no_node,
       (SELECT string_agg(DISTINCT r.name
                 || CASE WHEN c.group_name IS NULL THEN ' (assigned directly' ELSE ' (through group ' || c.group_name END
                 || CASE c.scope_kind WHEN 'global' THEN ', all system' ELSE ', selected nodes' END
                 || CASE WHEN EXISTS (SELECT 1 FROM role_perms v WHERE v.role_id = r.id AND v.permission_key = 'asset:view')
                         THEN ', includes asset view)' ELSE ', no asset view)' END, '; ')
        FROM counted c JOIN role_perms p USING (role_id, permission_key) JOIN roles r ON r.id = c.role_id
        WHERE (c.user_id, c.token_id, c.permission_key) = (f.user_id, f.token_id, f.permission_key)) AS roles_allowing_it
FROM affected f
JOIN users u ON u.id = f.user_id AND u.deleted_at IS NULL AND u.active AND u.kind = 'human'
JOIN actions a USING (permission_key)
LEFT JOIN api_tokens t ON t.id = f.token_id
ORDER BY 1, 2 DESC, 3, 4;
```

Run it from that folder. `DB_USER` and `DB_NAME` come from `.env` (see [Backup and Restore §2.3](./backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start)). With an external database, run the file with your own client.

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "${DB_USER:?}" -d "${DB_NAME:?}" \
  < executor-access-check.sql
```

Each row is one account, signed in or using one API token, with one kind of action and the number of assets on which it can be refused after the upgrade. No rows means that nothing has to be adjusted.

| Column | Meaning |
|---|---|
| `account` | The account name. For `API token`, the owner of the token |
| `used_through` | `login session`: the person signed in. `API token`: a personal API token |
| `token_name` | The name of the token; empty for a login session |
| `action` | `Login test, host jobs`: start or read a test sign-in, and pre-check, submit or retry a deployment job. `Host account inventory`: start an inventory, ignore or reopen a finding. `Read last login test result` and `Ignore or reopen inventory findings`: the same actions as far as API tokens could already use them in 1.29.0 |
| `assets_blocked` | The number of assets on which the action works in 1.29.0 and can be refused after the upgrade |
| `of_which_in_no_node` | How many of these are in no node. Changing role assignments does not help for them |
| `roles_allowing_it` | The roles that allow the action. In parentheses: assigned directly or through which group, for the whole system or for selected nodes, and whether the role includes asset viewing |

- **Handle every row on its own.** An account can be fine while one of its tokens is affected, for example when the token was created without the role that gives the viewing.
- **The query can list too many assets, but not too few.** It does not subtract connection grants and approval scopes. To check a row, sign in as that account and look at the asset list, or call `GET /api/v1/assets` with that token: the assets that are listed are not affected.
- **For `Ignore or reopen inventory findings`, that list is not enough**, because it also counts read-only roles. Check that the token's role with asset viewing is read-write, or that the account has a connection grant or an approval scope for those assets.
- **Tokens that are revoked, expired or ended by a restore, and accounts that are disabled or deleted, are not listed.** Run the query again if you enable an account or change roles, groups or nodes before the upgrade.

##### Adjusting the role assignments

Use the first way unless a token is hard to replace. A role marked `no asset view` can only be fixed the first way.

| | 1. Add a role that has only asset viewing, assigned for nodes | 2. Change the existing role to an assignment for nodes |
|---|---|---|
| Condition | None. Keep the existing assignment | The role includes asset viewing and has no permission that works only for the whole system |
| Other permissions of the role | Unchanged | Limited to the same nodes |
| Deployment jobs that others started | As before. Retrying also needs viewing for every target | Can no longer be canceled or retried, unless another assignment to the whole system gives the permission to manage bastion service accounts |
| Existing API tokens | Do not get the new role. Create the token again with both roles, both read-write if it has to change anything | Tokens with this role do not have to be created again |

When only a token is affected and its owner already has a role that gives the viewing, create the token again and select that role as well. No assignment has to change.

Check these three points, because an assignment for nodes does not cover them:

- **Every top-level node needs its own assignment.** An assignment to a top-level node covers everything below it, but there is no single node above them all.
- **A top-level node created later is not covered** until you assign the role for it.
- **An asset in no node, shown under Ungrouped, is never covered.** Put it in a node first. A connection grant also makes it visible, but lets the person connect to it.

Then run the query again.

**Going back to 1.29.0.** The only way is to restore the backup made before the upgrade (§4.1, §4.2). **Do not start an earlier release on a database that 1.30.0 has migrated**, even if the changes look small: it does not know everything the new version writes, and it continues the deployment jobs that are still waiting. What was done on hosts does not go back with the database. Before you restore, [export the lists](#before-a-restore-or-a-rollback-keep-records) of what was done since the backup. Afterward, [compare each host](#after-restoring-a-database-backup) on them. Import files with the column `executor_credential_id` are refused by 1.29.0; use the earlier template.

#### Upgrading to 1.29.0

Six new migrations run. `20261221_system_alert_skipped_channels` adds one column that may be empty, `skipped_channels`, to `system_alert_details`. `20261222_executor_host_jobs` creates three tables with their indexes for preparing hosts: `executor_host_provisions`, `executor_host_jobs` and `executor_host_job_items`. It also rebuilds one constraint on `credential_job_authorizations` so that the table accepts these jobs. `20261224_executor_host_source_mode`, `20261224_executor_host_item_account_origin`, `20261224_executor_host_item_provision_origin` and `20261224_executor_host_item_provision_ref` adjust only those three new tables, which are still empty in an upgrade from an earlier release. No existing row is rewritten. Once they are applied, going back means restoring the pre-upgrade backup (§4.1): `custodexa.sh rollback` stops nothing, exits with code 3 and prints the `restore` command or, for example when you made the backup yourself, directions to the manual procedure. The exception for an upgrade that also converted the bundled database to PostgreSQL 18 is the one described under "Upgrading to 1.24.0".

**Review which system security alerts each channel queues.** Before this upgrade, the push threshold applied only to general alerts. After the upgrade, the same setting also applies to new system security alerts, and existing settings stay unchanged. An enabled channel set to **Medium and high** skips low alerts. One set to **High only** skips low and medium alerts. Skipped alerts are still recorded on the Alerts page, and the threshold does not affect syslog forwarding or deliveries already queued.

Two exceptions apply. **Alert severity changed** is queued for every enabled channel. **Notification channel changed** is queued for each readable destination of the changed channel before and after the change, regardless of its threshold. Other enabled channels use their own thresholds.

To keep queuing system security alerts of every severity, open **System Settings → Notification Channels** before upgrading. Edit each affected channel, set **Alerts to push** to **All alerts**, and save. This also includes all severities of general alerts. Lowering the threshold later does not queue previously skipped alerts.

**Review file downloads in RDP and VNC sessions before upgrading.** Users can now download files in these sessions when the security policy **Download files from asset** is on, which is the default. If you do not want that, turn the policy off first. It also covers SFTP, K8s and query result exports, so new downloads there are refused as well.

**Decide where the RDP Shared files are kept.** They used to be in memory, inside the guacd container. After the upgrade they are plain-text files on the host, in `${DATA_PATH}/rdp-shared`. The platform tries to delete them when the session ends. After an abnormal end or a failed deletion, files can stay in the folder.

- To keep them in memory, set `RDP_SHARED_PATH=rdp-shared-memory` in `.env` before upgrading.
- To use a separate encrypted partition, set `RDP_SHARED_PATH` to the absolute path of a new folder on it. The folder must be used only for Shared, and must not overlap with other data or a backup source. The backend changes its owner and mode.
- If you keep the default, run `df -h` on the disk that holds `DATA_PATH`. By default, with less than 5 GiB free after the upgrade, new RDP sessions have no Shared drive and cannot upload. Free up space, or change `RDP_SHARED_MIN_FREE`.

**Check these points as well.**

- **Files in Shared are lost during the upgrade**, because the guacd container is recreated. Ask users to save what they need first.
- **VNC**: the backend must be able to reach the file transfer port of the target host.
- **Your own reverse proxy**: check its buffering and timeouts for the download path.
- **Your own compose file**: add the new mount to both `guacd` and `backend`, and `RDP_SHARED_DIR` to `backend`. Without them RDP uploads still work, but there are no RDP downloads.

The settings, the proxy requirements and the compose snippet are in [File transfer in RDP and VNC sessions](./deployment-topology-limits.md#file-transfer-in-rdp-and-vnc-sessions).

**After the upgrade**, open an RDP session, upload a small file, and download it again. Windows hosts, and browsers other than headless Chrome, have not been verified yet, so try the ones your users work with.

**If you go back to the previous version**, it uses the `/tmp` of the guacd container again and does not know the new folder. **Before you stop the services**, ask users to save the files they still need from Shared, and confirm that they have, because stopping can delete them. Then stop the services, check which folder is actually mounted, especially if you set `RDP_SHARED_PATH`, and list its contents. Delete them only after you confirm that all of them can go (§4.2). With `rdp-shared-memory` there is no folder to clear. Do the same when you uninstall.

**The platform can now prepare hosts for the bastion service account.** The upgrade itself changes nothing on any host, and service accounts already configured keep working. Before you deploy to a host, read [Preparing hosts for the bastion service account](#preparing-hosts-for-the-bastion-service-account). If you go back to an earlier release later, the accounts deployed since the upgrade stay on the hosts while the platform loses their records. Follow [Going back to a release before 1.29.0](#going-back-to-a-release-before-1290) first.

**When the platform rotates an SSH key and finds the old public key line on the host, the new line now keeps its restrictions**, such as `from=`. This applies to every account whose SSH key the platform rotates. If the old line is not found, or the new public key is already in the file, this is not guaranteed. After rotating, check the hosts where the restriction matters. A restriction that was lost in a rotation before the upgrade does not come back by itself; see [Restricting source addresses](#restricting-source-addresses).

#### Upgrading to 1.28.0

Two new migrations run. `20261201_webauthn` creates two tables with their indexes: `webauthn_credentials`, which holds the passkeys that accounts register, and `webauthn_challenges`, which holds the short-lived steps of registering and using a passkey. It changes no existing table and has no data step, and its `Down` always returns a refusal error. `20261201_passkey_admin_alert_mark` adds one column that may be empty, `passkey_admin_alerted_at`, to `users`; it has no data step and rewrites no row. Once they are applied, going back means restoring the pre-upgrade backup (§4.1): `custodexa.sh rollback` stops nothing, exits with code 3 and prints the `restore` command for the upgrade backup. The exception for an upgrade that also converted the bundled database to PostgreSQL 18 is the one described under "Upgrading to 1.24.0".

- **Nothing changes for existing accounts at the upgrade.** No account has a passkey after the upgrade, so which accounts need a second step at sign-in, and how they complete it, stays as before. Passkeys are a second-step method next to the authenticator app, and appear only when people register them on their profile page or at the enrollment step.
- **Deployments that cannot use passkeys yet.** Passkeys can be used only when `PUBLIC_BASE_URL` is an https address whose host is a domain name, or an address whose host is `localhost`. A host name without a dot, such as `https://bastion`, does not count as a domain name. With an empty value, an http address with any other host, or an IP address as the host, nothing about passkeys is offered: the profile page says that passkeys cannot be used on this system and why, the enrollment step at sign-in offers only the authenticator app, and `GET /auth/passkeys` reports `available` false with the reason in `unavailable_reason`. The backend reads the value when it starts. Settle the host name before people register passkeys: each passkey is tied to the host name it was registered under, and changing it later makes every registered passkey unusable ([Deployment Topology Limits](./deployment-topology-limits.md#passkeys-and-the-public-address)).
- **Accounts that can manage users keep an authenticator app.** An account whose effective permissions include `user:manage` cannot register a passkey before it has an authenticator app, cannot disable or reset its authenticator app while it has passkeys, and is offered only the authenticator app at the enrollment step, whatever the multi-factor policy is set to. Such an account that had no second factor before the upgrade is affected only when it tries to add one.
- **A new system security alert.** `passkey_only_admin` (default severity medium) is raised for an account that holds `user:manage` and has passkeys but no authenticator app, which can happen when the permission is granted after the passkeys were registered. A check every 10 minutes raises it once each time an account enters that state; the user list marks such an account for as long as it stays in that state.
- **What API callers see.** The sign-in response gains `mfa_methods`, the second-step methods the account can use at that moment, and `mfa_unavailable_reason`; a sign-in response that asks for enrollment gains `enrollment_methods` and, for an account that has to use the authenticator app, `enrollment_totp_required`. `totp_enabled` still refers to the authenticator app only, and the account in the sign-in response, `GET /auth/me`, `GET /users` and `GET /users/:id` gains `passkey_count`. `POST /users/:id/mfa/disable` now also removes every passkey of the account and its passkey steps in progress, and returns `passkeys_removed`. The audit row of a sign-in completed with a second step carries `mfa_factor` (`totp` or `passkey`), and the passkey's name when one was used. The passkey endpoints accept only a person's sign-in; personal API tokens and agent credentials are refused.
- **Do not start an earlier release on a database that 1.28.0 has migrated.** An earlier release does not know passkeys, so an account whose only second factor is a passkey would sign in with its password alone. The supported way back does not have this problem: the upgrade backup holds no passkey, and after the restore each account has the second factors it had before the upgrade. Passkeys registered after the upgrade are lost with it, and their owners register them again once you upgrade again.

#### Upgrading to 1.27.0

Four new migrations run. `20261120_notification_delivery_layer` creates the table `notification_messages`, which holds the content of command alerts and system events, adds columns, constraints and indexes to `system_alert_outbox`, which from this release holds the deliveries of every kind of notification, and adds the Slack app type and four columns to `notification_channels`. Its one data step copies the severity of each delivery already in `system_alert_outbox` from its alert. `20261121_notification_delivery_last_failed` and `20261121_notification_delivery_ended_at` each add one column that may be empty to `system_alert_outbox`, with no data step. `20261121_targeted_notification` adds two columns, a constraint and an index to `notification_channels` for sending review notifications to individuals, and two columns, two constraints and an index to `system_alert_outbox` for deliveries addressed to a person; it rebuilds the constraint on the reasons a delivery ends and the index the background process uses to pick due deliveries, and has no data step. The deliveries of system security alerts are kept with their alert records, so the duration of the first migration grows with the number of rows in `system_alert_outbox`; count it into the downtime window. The first and the last migration have no `Down`: once it is applied, going back means restoring the pre-upgrade backup (§4.1).

- **Stop every instance of the earlier version before the new version starts; a rolling upgrade is not supported.** An earlier version still running against the migrated database delivers notifications by its own rules: it sends command alerts and system events itself, so receivers can get them twice, and it marks deliveries abandoned 72 hours after they were queued. Stop the standby and any instance on another host or under another compose project that connects to the same database (§2.3 step 5 and step 6 of the management script count the application account's connections for this). If the new version is stopped by the single-instance guard (§2.6b), another instance is still running: stop that instance instead of confirming past the guard.
- **Deliveries queued before the upgrade.** System security alert deliveries still pending keep their destination, delivery identifier and attempt count, and continue under the new rules. Earlier versions retried as often as every 10 minutes for up to 72 hours, so a delivery to a channel that had been failing for a long time can already have 48 attempts or more: the first rounds after the start mark those abandoned, up to 100 per round with a round every 2 seconds, and each affected channel raises at most one "Notification delivery abandoned" notice in 24 hours. Expect several abandoned deliveries at once for a channel that was failing at the time of the upgrade. Command alerts and system events that the earlier version held only in memory are lost when it stops, as before; after the upgrade they are kept in the database.
- **What changes in delivery.** A delivery is abandoned after 48 attempts, about 70 hours after its first failure, instead of 72 hours after it was queued; command alerts and system events are retried the same way instead of three times within seconds, and their deliveries are listed per channel. Webhook and Slack Incoming Webhook channels still follow redirects, but at most 5 instead of 10, and a redirect to http from https, or to an address with a transport risk the saved address does not have, now counts as a failed attempt. The full rules are in [Deployment Topology Limits](./deployment-topology-limits.md#system-security-alerts-and-notification-channels).
- **What webhook receivers see.** The existing fields of the three payload shapes keep their names, types and meaning, and every shape gains a top-level `notification` object. One value changes because it was wrong before: the `management_role_granted` alert raised by a change to a role definition no longer carries the role name as `recipient` and carries `other_holder_count` instead. The notices for rejecting or revoking a single item of a connection request gain the parameter `item_asset_name`, the asset of that item (`asset_name` stays the request's asset). So does the notice for an approval that does not cover every item of the request, with the asset of the first item it approved; it also carries `approved_item_count` when it approved more than one item and `pending_item_count` when items are still waiting. Alerts that a credential rotation job stopped or failed were sent in the command alert shape (`event` `command_alert`, a sentence in `alert.rule_name` and the details in `alert.command`); they are now system events with `event` `credential_rotation_alert`, a machine code in `params.kind` (`authz_stopped`, `plan_failed`, `recovery_verify`, `candidate_abandoned`, `cleanup_pending`, `restart_interrupted`, `plan_reauth_incomplete`, `schedule_reauth_required`, `host_identity_stopped`) and the details in `params.detail`. A receiver that recognized these alerts by `rule_name` has to read `event` and `params.kind` instead. Names in system event parameters are login account names, resolved when the notice is assigned to the channels.
- **Sending review notifications to individuals is off after the upgrade.** It can be turned on for only one Slack app channel at a time and needs extra Slack permissions; the conditions and limits are in [Deployment Topology Limits](./deployment-topology-limits.md#system-security-alerts-and-notification-channels). It can be turned on only for a Slack app channel whose address has the host `slack.com`, unless the deployment lists other hosts in `NOTIFY_DM_EXTRA_HOSTS`; channels that do not send to individuals are not subject to this check.
- **Links.** Notifications carry a link to the related page only when `PUBLIC_BASE_URL` is set to an address without user information, query string or fragment, and without whitespace or the characters `<`, `>` and `|`. Otherwise they are sent without links and the startup log says so.
- **Checkpoint grace period.** Alert batch review, new in this release, can take up to 30 seconds to commit. If `AUDIT_CHECKPOINT_GRACE_SECONDS` is set below 30 seconds, raise it to 30 or more before reviewers use batch review; the default of 30 seconds needs no change. The reason and what verification reports otherwise are in [Deployment Topology Limits](deployment-topology-limits.md#checkpoint-grace-and-transactions-that-write-audit-records).

#### Upgrading to 1.26.0

One new migration runs, `20261118_api_token_role_level`. It adds two columns with default values: `level` on `api_token_roles` and `levels_recorded` on `api_tokens`. It has no data step and rewrites no row, and both tables are small. Once it is applied, going back means restoring the pre-upgrade backup (§4.1): `custodexa.sh rollback` stops nothing, exits with code 3 and prints the `restore` command for the upgrade backup. The exception for an upgrade that also converted the bundled database to PostgreSQL 18 is the one described under "Upgrading to 1.24.0".

- **Existing API tokens keep working as before.** Every role granted to a token created before the upgrade stays read-write, and the token lists label such a token as created before the upgrade. From 1.26.0 each granted role is set to read-only or read-write when a token is created, and read-only is the default on the screen. A request that creates a token with `role_ids` still grants every listed role as read-write; `roles` names a level for each role. A token whose granted roles are all read-only is refused with 403 `AUTH_API_TOKEN_READ_ONLY` on any endpoint that changes data.
- **Do not start an earlier release on a database that 1.26.0 has migrated.** An earlier release does not know the levels and treats every granted role as read-write, so a read-only token would be able to change data. The supported way back does not have this problem: the upgrade backup holds no token created after the upgrade, and a restore by the management script ends every API token that existed before the restore. If an earlier release has to run on the migrated database, revoke every token that has a read-only role first.
- **Codes and limits that API callers see.** These responses change:
  - Creating a user with a name that is taken returns 409 instead of 400. The code stays `CONFLICT_USERNAME_EXISTS`.
  - Creating a user with an email address that another account uses returns 409 `CONFLICT_EMAIL`, the same as when a user is edited; it used to return 500. Addresses are compared without regard to case.
  - When two requests create the same user name, the same email address or the same custom role name at the same moment, or rename two custom roles to the same name, the request that loses gets the 409 above instead of a 500.
  - Saving or deleting a custom role that someone else changed in the meantime returns 409 `ROLE_DEFINITION_VERSION_CONFLICT`. `ROLE_DEFINITION_CONFLICT` now means only that the name is taken.
  - Deleting a shared credential that is still attached returns the same 409 `RULE_CREDENTIAL_IN_USE` with the standard `error` field added; `code`, `assets` and the count of assets outside the caller's scope stay at the top level.
  - `page_size` on the asset list and the user list is capped at 1000. A larger whole number is lowered to 1000 and the response reports the value that was applied, so a caller that asked for more in one page has to read the following pages. A value that is not a whole number, including one too long to be read as a number, falls back to the default of 20, as before.
- **Public key fingerprints of private keys.** The account rows of an asset and shared credentials report the public key fingerprint of a private key written or replaced after the upgrade. A private key stored before the upgrade has no fingerprint, and connections with it are unaffected; the exception is a key the platform generated for a bastion service account, which had a fingerprint before and keeps it. A DSA private key is accepted and works as before but never has a fingerprint, because its public key cannot be confirmed from the private key itself. Setting the same private key again records it; like any secret a person sets, this creates a new secret version and raises the system alert "Custom secret used". The fingerprint a shared credential reports is that of its current version, and during or after an interrupted rotation an account row of one asset can report a different one; the account row tells which key that asset uses.
- **Private keys are checked more strictly when they are set.** A private key whose public half does not match its private half is refused as an invalid private key. Keys already stored are not checked again.

#### Upgrading to 1.25.0

One new migration runs, `20261115_user_group_name_live_unique`. It replaces the unique index on user group names, `idx_user_groups_name`, with one that counts only groups that have not been deleted. It has no data step and rewrites no row; deleted groups keep their names. The new index is looser than the one it replaces, so existing data cannot stop the upgrade, and the user group table is small, so building it takes a moment. Once it is applied, going back means restoring the pre-upgrade backup (§4.1): `custodexa.sh rollback` stops nothing, exits with code 3 and prints the `restore` command for the upgrade backup. The exception for an upgrade that also converted the bundled database to PostgreSQL 18 is the one described under "Upgrading to 1.24.0".

- **Names of deleted user groups.** After the upgrade, the name of a deleted user group can be given to a new group. The new group gets its own identifier, and the grants revoked when the old group was deleted stay revoked. A name that an existing group holds is still refused with 409 `CONFLICT_USER_GROUP_NAME_EXISTS`. After a return to 1.24.0 from the upgrade backup, the name of a deleted group is refused again.
- **API tokens and stored credentials.** After the upgrade, an API token whose granted roles allow attaching credentials can attach credentials already stored in the system, and a token created on 1.24.0 gains this without being recreated. Every such attachment raises a system alert that goes to every enabled notification channel. Review the roles granted to existing tokens before you upgrade.
- **Identifiers after a restore.** A restore takes the identifier counters back to the time of the backup together with the data. A record created after the backup is gone after the restore, and the next record of the same kind can receive the identifier it had (exercised with user groups). If a tool outside the system keeps identifiers, such as the state file of a declarative configuration tool, compare its records with the system after a restore before you apply anything with it.

#### Upgrading to 1.24.0

One new migration runs, `20261113_api_tokens`. It creates the two tables of personal API tokens, `api_tokens` and `api_token_roles`, and adds two columns that may be empty, `api_token_id` and `api_token_name`, to `audit_logs`, with an index on them. It has no data step: nothing is backfilled, existing audit rows keep the two columns empty, and sign-in, agents and connections work as before. Adding the columns does not rewrite `audit_logs`, but building the index reads every row of it, so its duration grows with the audit data held; count it into the downtime window. Its `Down` always returns a refusal error, so once it is applied, going back means restoring the pre-upgrade backup (§4.1). The one other way back is for an upgrade that also converted the bundled database to PostgreSQL 18: `custodexa.sh rollback` then returns to the previous version on the PostgreSQL 16 data folder that upgrade kept and runs no `Down` (see [Converting the bundled database to PostgreSQL 18](#converting-the-bundled-database-to-postgresql-18)). That backup holds no API tokens, so tools set up with tokens after the upgrade need new ones once you upgrade again.

- **API tokens and later restores.** Restoring a backup with the management script ends every API token created before the restore, and its owner creates a new one. Restoring by hand revokes them with one more statement at its stop point ([Backup and Restore §5](./backup-and-restore.md#restoring-by-hand)).
- **API tokens and account actions.** Resetting a password and a lock after failed sign-ins leave an account's API tokens working; revoking them, or disabling or deleting the account, stops them ([Deployment Topology Limits](./deployment-topology-limits.md#personal-api-tokens-and-account-actions)).

#### Upgrading to 1.23.0

Several features validate their input more strictly in this release, and some actions need a permission they did not need before. Read the items below before you upgrade and act on the ones that apply to your deployment.

- **The bundled database moves from PostgreSQL 16 to 18 (package deployments with the bundled database).** The upgrade converts the data at step 8 and keeps the old data folder. Plan for the downtime of the conversion and for extra free space of about twice the size of the database plus 2 GiB; the preview shows both before anything stops. The old data stays until you remove it, and `rollback` can still go back to 1.22.x on it, losing what the new version wrote. A deployment older than 1.17.0 has to be upgraded to 1.17.0 or later first. The procedure, the failure cases and the removal are in [Converting the bundled database to PostgreSQL 18](#converting-the-bundled-database-to-postgresql-18). A deployment with an external database is not affected.
- **Source deployments and the database.** The bundled database of a source deployment is PostgreSQL 18 from this release, kept in `data/postgresql`. `scripts/quickstart.sh` stops and starts nothing when `data/postgres` still holds older data and the new folder is empty. Move the data once by hand with [Quickstart §8](../QUICKSTART.md#8-moving-a-source-deployment-to-postgresql-18).
- **The upgrade adjusts `.env` once (package deployments).** From 1.23.0 the form of a deployment comes from two lines of `.env`: `EXTERNAL_DB_HOST` for the database and `TLS_MODE` for the web entry. When you upgrade from 1.22 or earlier, step 9 rewrites `.env` once, and the preview of the upgrade lists the change before anything stops. The `COMPOSE_FILE` and `COMPOSE_PROFILES` lines outside the managed block are removed, `TLS_MODE` becomes `external` for a deployment that ran with its own ingress, and the managed block at the end of the file is written. Nothing else in `.env` changes. The form of the deployment stays the same: the same containers keep running by name, a database on an external server keeps being used, and the bundled data folder is not touched. This was exercised for upgrades from 1.22.0 in each of the four forms (bundled or external database, built-in TLS or your own ingress) and from 1.17.9 with an external database and its own ingress. The file is rewritten through a temporary file and a single rename, so an interrupted upgrade leaves `.env` either as it was or fully rewritten.
- **When the upgrade stops for the form.** If `.env` lists the external database but `EXTERNAL_DB_HOST` is empty, the upgrade stops before anything is stopped. It prints the address recorded for the deployment when the record holds one; a deployment installed with 1.22 or earlier has no recorded address, so the screen says so and you put the address of your database server in `EXTERNAL_DB_HOST`. If `.env` names an external database while the deployment runs the bundled one, or the reverse, it stops with exit code 3 and changes nothing. Fix the line and run the upgrade again.
- **Going back to 1.22.x.** `rollback` puts the managed block back to the layout of the version you return to; every other line of `.env` stays as it is, and the services keep their names.
- **A backup taken by 1.22.x restores with the 1.23 script.** After a restore of the backup of a deployment that ran with its own ingress, `start`, `backup` and `upgrade` work, and `TLS_MODE` is `external`.
- **Source deployments.** The two overlay files are no longer shipped. `scripts/quickstart.sh` translates a `COMPOSE_FILE` line that lists them the next time it runs, and prints every change ([Quickstart §7](../QUICKSTART.md#7-the-database-on-a-separate-server-external-database)). Start with `bash scripts/quickstart.sh --up` instead of a bare `docker compose up -d`.

- **Offsite storage on Google Cloud Storage: key and endpoint rules.** A key entered for the GCS provider must be a service account key: `type` is `service_account`, `client_email`, `private_key` and `token_uri` are present, and `token_uri` is `https://oauth2.googleapis.com/token`. The connection test, saving, confirming a generation switch and the first-time configuration from the environment all apply this rule, and a key that does not meet it is refused with `VALIDATION_OFFSITE_GCS_CREDENTIAL_INVALID`, which names the field and never the value. When a configuration carries no explicit key (the key field is left empty and the current generation does not hold a stored key, or the key is cleared), the endpoint must be empty or a host under `googleapis.com`; otherwise the same four entries refuse it with `VALIDATION_OFFSITE_GCS_ENDPOINT_NEEDS_CREDENTIAL`. A deployment that reaches GCS through a non-Google address has to enter a service account key.
- **What to do for offsite storage before you upgrade.** Open the current offsite storage generation. If it stores a key that is not a service account key, or whose `token_uri` is not the value above, enter a valid service account key. If it relies on the default credential chain and sets an endpoint outside `googleapis.com`, either enter a service account key or set the endpoint back to empty. Until then, uploads and retrievals on the current generation fail, and uploads appear through the existing upload failure status. Retrieval from a retired generation is not subject to the new endpoint rule; the key rule and the other access conditions still apply to it, so a retired generation whose stored key does not meet the key rule cannot be retrieved.
- **Connection requests need a standing connect permission.** To submit a connection request, the requester must already hold a standing connect permission on every requested asset, and when the request names an executor, the executor must hold it too. A standing permission is a connect permission within its validity window that was not issued by an approved request; permissions held through a user group or an asset node count. A request that does not meet this is refused with 403 `RULE_ACCESS_REQUEST_CONNECT_REQUIRED`, and the asset list shows no request entry for such an asset. Under the `reason` and `approval` policy segments a standing connect permission still does not connect without a request; it only qualifies the holder to request. Before you upgrade, grant connect permission to the users and agents that still need to connect through requests.
- **Requests that are open or approved at upgrade time.** Temporary grants issued before the upgrade stay valid until they expire, and you can end one earlier with the existing early revocation of a request. A pending request whose requester or executor holds no standing connect permission can still be rejected, withdrawn or left to time out, but approving it is refused with the same error code.
- **Automatic approval stays within the standing accounts.** An item approved automatically in the `reason` segment, and an agent item in the `open` segment, is limited to the accounts that the connecting principal holds through its standing connect permissions. An item that names no accounts is approved for those accounts only. An item that names an account outside them is not approved automatically: it stays pending for manual review, so the response to a request in the `reason` segment can now be `pending`. Break-glass tickets are limited to the same accounts. An approver also cannot approve or reject a request whose executor is an agent that approver owns, in addition to the existing rule for requests submitted by an agent they own.
- **Configure approvers for those assets.** Manual review needs an approver whose scope covers the asset. For assets in the `reason` segment, and for assets in the `open` segment that agents connect to, including assets that belong to no node, configure approver scopes, and confirm that the number of approvers is still at least `access_request_min_approvals` after the requester, the executor and the owner of an executing agent are excluded. If no approver can decide an item, the request stays pending until `access_request_pending_timeout_hours` passes and then expires.
- **Resetting an authenticator needs the current code.** `POST /auth/mfa/setup` on an account that already has MFA enabled now needs the current verification code in `code`. A missing code is refused with `RULE_MFA_CURRENT_CODE_REQUIRED` and a wrong code with `RULE_MFA_INVALID_CODE`. First-time registration is unchanged. A user who no longer has the authenticator asks an administrator who holds `user:manage` to disable MFA for the account (`POST /users/:id/mfa/disable`) and then registers a new one. After a reset with the current code, the new authenticator's first code has to be a later one than the code just used, so wait for its next code before enabling it.
- **Directory sign-in matches existing accounts regardless of English letter case.** A directory user who signs in with a user name that differs from the stored one only in English (ASCII) letter case now reaches the existing account, and no second account is created. A sign-in that differs in any other way, such as extra spaces or full-width characters, is refused; the user should sign in with the name as it appears in the directory. If one directory user exists as more than one account whose names differ only in letter case, consolidate them in three steps. First, pick one account to keep and confirm that it is enabled. Second, move the direct grants and the user group memberships that are still needed from the other accounts to the kept account (directory group mappings are recomputed for the kept account at its next sign-in). Third, delete the other accounts. Disabling them is not enough: while another account of the same name is disabled or locked, the user cannot sign in, and when several directory accounts exist and none matches the letters typed, sign-in is refused. Deleting an account keeps its audit history and recordings. A local or external-identity account whose name differs from a directory user's only in letter case also stops that directory user's first sign-in.
- **Two new results on the checkpoint verification page.** `rows_hidden` (shown as "Hidden records") appears for an interval when audit log rows inside it are marked as deleted. The system never deletes audit log rows, so such rows are shown on the Audit Logs page. Keep an off-site copy of the data, investigate through your usual process, and do not rely on that range as audit evidence until it is explained. Scheduled content verification opens an event for it like any other content failure. `trim_unverified` (shown as "Trimmed without signature check") appears in the chain report when earlier trim records state that segments were trimmed without a signature check, and the number of segments is shown. It is a disclosure only: the overall status can still be `passed`, no event is opened, and it stays displayed. From this release, a trim first verifies the checkpoint signatures, the purge proofs and the anchor at the chain head, and does nothing in that round when one of them fails to verify; the page then shows that trimming is paused. Investigate the checkpoint it points to; trimming resumes at the next scheduled run once verification passes.
- **Agent commands go one line at a time.** `run_command` accepts one command line per call. A command that contains a line break or another control character (a tab included) is refused with `VALIDATION_BAD_REQUEST`, so an agent that sent several commands in one call has to send them as separate calls. When a person pastes several lines into a terminal and one of them matches an enabled blocking rule, none of the lines are sent, and the terminal shows `RULE_COMMAND_BLOCKED_MULTILINE`.

#### Upgrading to 1.22.0

One new migration runs, `20261105_keystroke_records`. It creates one table (the metadata of keystroke records, one row per session) with three indexes, and has no data step: nothing is backfilled, no existing table changes, and existing data, assets and connections work as before. Its `Down` always returns a refusal error, so once it is applied, going back means restoring the pre-upgrade backup (§4.1).

- **Who can view keystroke records after the upgrade.** The built-in auditor role holds the new permission to view keystroke records, so its holders can view them as soon as the upgrade completes. The permission only takes effect when the role is assigned system-wide. If you do not want your current auditors to have it, move them to a custom role that does not include it before you upgrade.
- **Where the records are stored, and backups.** Keystroke records are encrypted files in the `keystrokes/` subfolder of the audit directory (`audit/keystrokes` under `DATA_PATH`), created by the backend at first use. They are inside `audit.tar.gz` and so go into every backup, the pre-upgrade backup of §2.1 included; they cannot be left out the way recordings can. The text can include a password the user typed, so keep backup files at the matching protection level; see the keystroke records note in [Backup and Restore §4](./backup-and-restore.md#4-disaster-recovery-prerequisites-for-encryption-keys-read-before-deployment).

#### Upgrading to 1.21.0

Six new migrations run. They add three tables with their indexes, columns on `asset_accounts` and `change_secret_records`, and one index on an existing table, with no data step: existing rows take the column defaults, and existing assets, accounts and connections work as before. Once they are applied, going back means restoring the pre-upgrade backup (§4.1).

- **Transport risk of change records (`20261102_db_account_rotation`).** The migration adds one column, `transport_risk`, to `change_secret_records` (not null, default an empty string). It has no data step, so every existing record keeps the empty value, which means the record was not marked, and it has no `Down`. A database asset keeps an unset change channel after the upgrade: nothing changes a database password until an administrator sets the channel `db_native` on that asset explicitly. The only visible difference is the skip reason of an existing plan's database assets, which changes from "protocol not supported" to "change channel not configured"; it appears in the first rotation report after the upgrade.
- **Host account inventory (`20261102_host_account_inventory`).** The migration adds two tables, `host_account_scans` (inventory runs) and `host_account_findings` (the latest result for each host account of each asset), with their indexes. It only creates tables, with no backfill, and changes no existing table; both tables are empty after the upgrade. It has no `Down`.
- **Purpose of asset accounts (`20261102_asset_account_purpose`).** The migration adds one column, `purpose`, to `asset_accounts` (`login` or `executor`), which every existing row gets as `login` through the column default, and a partial unique index that allows at most one undeleted bastion service account per asset. It has no data step, so every existing account stays a login account and connections continue as before. Its `Down` is not a production rollback method (§4.1).
- **Executor source of asset accounts (`20261103_asset_account_executor_source`).** The migration adds one column, `executor_source`, to `asset_accounts`; every existing row gets an empty string through the column default, which the read endpoint treats as "not recorded". It has no data step and no backfill, so existing accounts and connections are unaffected. Its `Down` is not a production rollback method (§4.1).
- **Execution method of change records (`20261103_change_secret_execution_method`).** The migration adds four columns to `change_secret_records`: `execution_method` (not null, default `self`), `executor_account_id`, `executor_username` and `executor_credential_id`, which keep a snapshot of the bastion service account a change went through. It has no data step, so every existing record reads as a change the account made itself, and it has no `Down`. Nothing changes how existing assets are handled until an administrator sets a bastion service account on an asset.
- **Sign-in test results of the bastion service account (`20261103_executor_login_checks`).** The migration creates one table, `executor_login_checks`, which keeps the latest sign-in test result of each service account (one row per account; a new test overwrites it). It holds no secret and no remote output. It has no data step and no backfill, so the table is empty after the upgrade and existing assets and connections are unaffected. It has no `Down`.

#### Upgrading to 1.18.0: the permission model migration

Eighteen new migrations run. The first, `20261016_authz_permission_model`, adds structure (a built-in template mark on `roles`, a scope kind on `user_roles`, and the tables `user_group_roles`, `role_binding_nodes` and `authz_state`), plus a short data step on the four built-in roles. Its duration does not depend on how much audit data the deployment holds; the data step reads the role, role-assignment and account tables to build the report below. The second, `20261017_permission_state_attestation`, adds structure only, with no data step: the table `permission_state_events`, empty attestation columns on `audit_checkpoints`, the restore generation and the record of the last restore on `authz_state`, and an issue generation column on `refresh_tokens`, `agent_tokens` and `asset_authorizations`. The third, `20261017_permission_state_event_integrity`, adds two columns to `permission_state_events` for a per-record integrity code, with no data step. The fourth, `20261017_role_definitions`, adds a definition version column and a template source column to `roles`, the table `role_permissions` (empty after the upgrade), and two locked role templates, `identity_admin` and `security_admin`, which nobody holds. The fifth, `20261018_system_security_alerts`, adds structure only, with no data step: a new alert kind on `command_alerts` and the tables `system_alert_details`, `system_alert_outbox` and `system_alert_severity_overrides`. The sixth, `20261019_asset_host_key_address`, adds the dialled address and a reset mark to `asset_host_keys` and fills in the address of the existing records. The seventh, `20261020_mapping_observation_times`, adds the table `user_channel_observations` and fills a row for each account and sign-in channel that holds grants from an external group mapping or has the existing group snapshot, with the later of the snapshot time and the moment of the upgrade where the channel holds mapping grants, and the snapshot time otherwise. The eighth, `20261018_checkpoint_v4_attestation`, adds structure only, with no data step: a starting-point column and an index on `audit_checkpoints`, which also loses its separate attestation signature column, and three columns on `audit_checkpoint_trims`. The ninth, `20261022_credential_job_authorization`, adds the table `credential_job_authorizations` and columns on the tables of credential-change plans, batches, rotations, candidates and rotation members; its data step records an initiator from the audit trail for each enabled scheduled plan and pauses the plans for which none is found (§2.5b). The tenth, `20261023_credential_recovery_alert`, adds structure only, with no data step: a column on `change_secret_candidates` and on `credential_rotation_members` that records when the alert for the limited verification was raised (§2.5b). The eleventh, `20261024_system_alert_delivery_key`, adds a random delivery identifier column to `system_alert_outbox`, gives each delivery already queued one, and adds a unique index on it; the queue is normally empty at upgrade time. The twelfth, `20261025_host_key_mismatch`, adds the table `asset_host_key_mismatches` with a unique index on the asset and the presented fingerprint, with no data step and no change to `asset_host_keys`. The thirteenth, `20261026_security_policy_floor_raises`, adds one table and has no data step of its own (see the retention floor bullet below). The fourteenth, `20261027_credential_host_identity`, adds a trust generation to `asset_host_keys`, identity columns to the candidate credentials and to the rotation members of credential changes, a sent marker to rotation members, and the table `credential_host_identity_confirmations`; its one data step writes the sent marker for rotation members that were already under way (see the host identity bullet below and §2.5b). The fifteenth, `20261028_user_release_guidance`, adds one table that records which users have closed the release guidance card, with no data step and no change to any existing table (see the release guidance bullet below). The sixteenth, `20261029_credential_ownership`, adds an ownership kind and an owner node to `credentials` and the table `credential_impact_confirmations`; its one data step sets the ownership of each existing credential that has none yet (see the credential ownership bullets below). The seventeenth, `20261031_change_secret_scope_columns`, adds two columns to `change_secret_batches` and one to `credential_job_authorizations`, with no data step (see the change-secret scope columns bullet below). The eighteenth, `20261101_scoped_template_builtin_keys`, widens the allowed built-in key values on `roles` by two, with no data step (see the built-in key bullet below). What to know before you start (the check, the data step and the report concern the first; the fourth to the eighth have their own bullets below, and the ninth and the tenth are covered in §2.5b, the fourteenth in its own bullet below and in §2.5b, the sixteenth in the credential ownership bullets below, the seventeenth in the change-secret scope columns bullet below, and the eighteenth in the built-in key bullet below):

- **A check runs before anything is written.** For each of the four built-in role names (`admin`, `auditor`, `user`, `approver`) the database must hold exactly one live row, or no row at all. A role with no row is created from the factory seed. A role that survives only as a soft-deleted row, or that has more than one live row, stops the migration: nothing is applied, the backend stops at start-up with an error that names the role, and the database keeps its previous shape. Restore the role row and start again, or restore the pre-upgrade backup.
- **The migration and its version record are one transaction.** Any failure, including the report comparison below, undoes the whole migration, so a failed start leaves nothing half applied. After you correct the cause, the next start evaluates the migration from the beginning. The data step can be repeated without changing the database; the structure statements run once, guarded by the applied-version record.
- **What the data step changes.** It marks the four built-in role rows as built-in templates. It does not add, remove or rewrite any user's role assignment. It computes a report before and after, and if the two differ the whole migration is undone.
- **The migration report.** It lists, for each built-in role, how many assignments exist (all, how many come only from an external group mapping, and how many come from both an external group mapping and an administrator's assignment), the number of local administrators, every other role name with its assignment count, the number of assignments that point at a deleted or missing role, and the built-in roles created by this run. It contains no times and no environment data, so the same data yields the same text. It is stored in `authz_state.model_migration_report` and printed once to the backend log with the prefix `[AuthzModelMigration] report=`.
- **Rehearse it before the production upgrade.** Restore the pre-upgrade backup (§2.1) into an isolated environment, never onto the production database, start the new version against it, and keep the report it produced. The rehearsal tells you in advance whether the check passes. After the production upgrade, compare the report it stored with the rehearsal's. The two match when the role data is the same as at backup time; a difference means assignments, roles or account states changed in between and is worth reading, not a failure of the upgrade. The product does not compare the two for you; the comparison is yours to do.
- **What the role definitions migration leaves alone.** Every role that exists at the upgrade, every role assignment of a user or a user group, and every external group mapping stay as they were, and the two new templates are assigned to no one. A super administrator can create, copy, edit and delete custom roles on the role management page and through the API. The two templates and custom roles are assigned under the same rules as the roles that existed before: on an account's Roles and scope tab, through a user group, or through an external group mapping (a custom role reaches a mapping only through a user group). The form that creates an account, and the role list API `GET /api/v1/roles`, still offer only the roles that existed before the upgrade.
- **A name conflict stops it, before anything is written.** If any role row, a soft-deleted one included, already uses the name `identity_admin` or `security_admin`, nothing is applied, the backend stops at start-up with an error that names the role, and the database keeps its previous shape. Remove the conflict and start again, or restore the pre-upgrade backup.
- **It checks its own result, and there is no report of it to keep.** Inside the same transaction, the migration computes a digest of the existing roles and of every direct and group role assignment before and after its changes; if the two differ, the whole migration is undone. The comparison is not printed or stored and needs nothing from you. The rehearsal above covers this migration too: a rehearsal start that completes shows that the name check passes on your data. Unlike the first migration, there is no report of this one to compare with the production run.
- **System security alerts start empty.** `20261018_system_security_alerts` lets `command_alerts` hold alerts that the system raises about itself, which belong to no session and no rule, and creates three tables: the details of each such alert, a delivery queue with one row per destination (the destination address and signing secret are stored encrypted), and per-type severity overrides. The upgrade raises no alert and queues no delivery, and existing alerts are not changed. Re-adding the two constraints on `command_alerts` checks its existing rows, so this may take longer as that table grows; nothing is rewritten.
- **Existing host key records get their address.** `20261019_asset_host_key_address` adds `host`, `port` and `reset_pending` to `asset_host_keys`, with an index on the address, and fills `host` and `port` of each existing record from its asset, including assets that have been deleted. A record whose address cannot be worked out is left empty. If the asset's protocol has no SSH connection, the address is filled in on the first matching connection after the protocol is changed back to SSH; if the asset no longer exists, the address stays empty. Fingerprints, public keys and the asset each record belongs to are not changed. Its duration grows with the number of host key records, at most one per asset.
- **The last group reading per sign-in channel.** `20261020_mapping_observation_times` creates `user_channel_observations`, which keeps, for each account and sign-in channel, when the account's groups were last read. It fills a row for every account and sign-in channel that holds roles or user group memberships granted by an external group mapping, and for the channel of the existing group snapshot. For a channel that holds mapping grants, the time it records is the later of the snapshot time and the moment of the upgrade, so the limit below counts from the upgrade and the upgrade itself withdraws nothing; a snapshot channel without mapping grants keeps the snapshot time. An account with neither a mapping grant nor a snapshot gets no row. When a later sign-in on a channel cannot read the account's groups, the roles and user group memberships granted by that channel's mappings are kept while the last reading is within the security policy `mapping_revalidation_hours` (12 by default, 0 for no limit) and withdrawn after that; an account with no row counts as never read. A sign-in whose token carries a marker that the group list is too long to include counts as not read. Identity providers such as Microsoft Entra ID do this when an account belongs to too many groups (more than 200 for OIDC tokens). A token with neither the group claim nor such a marker, or a directory entry without the group attribute, counts as an account that belongs to no group: that sign-in withdraws the roles and user group memberships granted by the channel's mappings at once, and `mapping_revalidation_hours` does not delay it. Before the upgrade, sign in on a test machine with an account that holds roles from a mapping and check that it still has them afterwards; if they are withdrawn, have the identity provider or directory send the groups before you upgrade. If some accounts' group lists are too long to include and those accounts must keep their roles beyond the limit, set `mapping_revalidation_hours` to 0. Roles and memberships an administrator assigned are not affected. The migration changes no rule, support or role row, and its duration grows with the number of accounts.
- **Running them again changes nothing.** A restart, or running the migrations again on the same database, after the upgrade or after a restore, leaves roles, assignments and their sources, the restore generation and the migration report as they were.
- **Sign-ins survive the upgrade.** The restore generation starts empty, and with an empty generation the sign-in signing key is `JWT_SECRET` as before, so the upgrade does not end any sign-in. Only a restore of a backup sets a new generation ([Backup and Restore §5](./backup-and-restore.md#restoring-with-restore)). One exception follows from the security policy `mapping_revalidation_hours` (12 by default): a sign-in of an account that holds roles or user group memberships from an external group mapping lasts at most that many hours from when it started, and the limit also applies to sign-ins from before the upgrade, at their next token renewal. Where "Web session max hours" was longer than 12 or set to 0, such a sign-in older than 12 hours ends at its first renewal after the upgrade, and the person signs in again through the source ([Deployment Topology Limits](./deployment-topology-limits.md#roles-granted-from-an-external-identity-source-when-a-change-there-takes-effect)).
- **From the first checkpoint that carries the attestation, the permission state is attested.** That is normally the first checkpoint sealed after the upgrade. When the permission state cannot be read at that moment, the checkpoint is still sealed, without the attestation; the backend logs it and reports the read failure as a failure event, and the attestation starts at a later checkpoint, once the state can be read. From the first attested checkpoint on, each checkpoint also signs a summary of the permission state, which also covers the definition of every role that is not a built-in template (its definition version, the template it was started from and its permission keys, never its name or description; there are none right after the upgrade), and each later change of a permission is recorded with it; a change made in the database outside the application is reported as a failure event only from then on ([Deployment Topology Limits](./deployment-topology-limits.md#what-the-products-roles-do-not-reach-the-host)). The attestation is part of the checkpoint's own signed content (payload version `cp-agg-v4`): removing or altering it makes that checkpoint fail verification. The first attested checkpoint is a trusted starting point only when every checkpoint already on the chain passes verification and nothing else on the chain shows an earlier attestation; when the chain was already reporting a failure before the upgrade, the comparison starts as one that cannot be completed, and one super administrator reset is needed (the chain was already raising an alert). Checkpoints sealed before the upgrade are not rewritten, and the checkpoint pages show the same fields as before; the checkpoint list of the API adds `perm` to checkpoints sealed after the upgrade.
- **No local administrator, or assignments that point at nothing.** The upgrade does not stop on them; the report shows them (above). Correct them before you rely on backups: a backup taken while the data has no local super administrator, or an assignment, membership or mapping that points at something missing, is marked as not usable for a restore, and `restore` refuses it ([Backup and Restore §3.8](./backup-and-restore.md#38-backups-taken-by-the-management-script-package-deployments)). The product creates no administrator and repairs no assignment by itself. When the migration itself finds no local super administrator, or an assignment that points at a deleted or missing role, it says so at the time of the upgrade: the backend log gets a line starting `[AuthzModelMigration] WARN`, the closing screen of the script's upgrade shows a Permissions row as a warning, and once the service is up the backend writes one audit row (resource `role`, status `failure`, `permission_model_upgrade_warning`) with the counts, a statement that later backups cannot be restored, and the remedy. A new installation has no accounts at the time of the migration (the initial administrator is created right after it), so a missing local super administrator alone does not raise this warning there; an assignment that points at nothing is still reported. The statement that later backups cannot be restored is the cautious reading. `restore` refuses data with no local super administrator, an assignment that points at a role that does not exist, and a built-in role that is deleted or present more than once. An assignment that points at a role that still exists but has been deleted, other than a built-in role, is counted by the warning and is not by itself a reason for `restore` to refuse. Whether a given backup can be restored is what the `authz.refs` line of its `snapshot.txt` and the checks of `restore` say, not the warning. The audit row is written when the service starts; if the process stops before that, the log line and the stored migration report remain. Nothing is blocked. To give a local account the super administrator role, use the administration pages; if nobody can sign in to do it, it is a database change, which your own change management has to record.
- **Retention floor.** `20261026_security_policy_floor_raises` creates one table that records which retention values were raised. It changes no existing table and has no `Down`. The raising itself is not done by the migration but by a step at every start, before the retention jobs start: a data retention setting (operation log, command stream, alert records, recordings) stored as 1 to 6 days becomes 7, and checkpoint retention, when it is above 0 and below 7 and covered one of the raised settings, becomes 7 as well, so that a relation that held keeps holding. Each change is written to the audit log (`retention_floor_raised`) and to that table with the key, the old and new value and the reason, and raises no alert. Nothing is lowered and 0 stays 0, so after the upgrade data is kept as long as before or longer. Because the step runs at every start, a restored backup that holds 1 to 6 is raised again at its next start.
- **It does not repair settings that already conflicted.** If checkpoint retention was already shorter than a data setting, or a data setting was 0 while checkpoint retention was not, that stays as it was and the start does not fail. The start-up log lists each such pair still not covered (lines that begin with `[SecurityPolicy]` and name the settings), and lists separately a pair that became covered only because checkpoint retention was raised. Until you correct them on the security policy page, any save that touches a retention setting is refused by the existing cross-setting check, and checkpoint pruning stays skipped. Read the start-up log after the upgrade.
- **Host identity of credential-change work (`20261027_credential_host_identity`).** The migration adds structure and one data step, and has no `Down`. It adds a trust generation to every host key record (existing records start at 1), identity columns to candidate credentials and rotation members, a sent marker to rotation members, and the table `credential_host_identity_confirmations`, which is empty after the upgrade. The generation is raised by the application, in the same transaction as the change that causes it: adopting a different key, resetting a record, or the first connection after a reset that presents a different key. The database does not raise it, so a change made to host key records by any other means, including an older version of the service that is still running, does not raise it. The data step sets the sent marker, to the time of the upgrade, on rotation members that were already under way and show evidence of a send: members that are Changing, Changed, unverified or In place; members whose account has a change record that ended Unverified or Success (in a rotation that gives each host its own secret, a record of the same credential made since the rotation started; in a rotation that gives all hosts one new secret, a record of the same target version); and, in a rotation that gives all hosts one new secret, members whose account has a candidate credential. It records no host identity: work that existed before the upgrade stays without a recorded identity. Its effect on that work is described in §2.5b.
- **Stop every old instance before the upgrade.** The trust generation is raised only by the new version of the service, and the single-instance guard (§2.6b) does not prevent a second instance from running once it has been confirmed past. So before the upgrade, stop every instance of the old version: the standby, and any instance on another host or under another compose project that connects to the same database (§2.3 step 5 and step 6 of the management script count the application account's connections for this), and let credential-change work that is in the middle of a step finish first, so that no rotation member is Changing when the services stop. If the new version is stopped by the single-instance guard, another instance is still running: go back and stop that instance instead of confirming past the guard. When the new version starts and finds signs of another instance, it raises the system alert `concurrent_instance_detected` (once per start, together with an audit entry for the single-instance guard): either the start was confirmed past the guard, or a query found connections of other instances that carry the guard. If you see it, stop the other instance. The detection recognises only instances that carry the guard; it cannot tell an older version from a second instance of the same version, and when the write fails, or the query fails and the start was not confirmed past the single-instance guard, it leaves a line in the backend log and nothing else. Do not read a missing alert as evidence that no other instance is running.
- **Accepted risk: a host key change made on an old version during mixed running.** If someone adopts or resets a host key on an old version while the new version runs against the same database, and credential-change work is under way at the same time, the system cannot see that the trust in that host has changed, and it does not prevent this. A key that changes to a different one is still caught by the comparison of fingerprints; the exposed case is a key that changes and comes back to the recorded one. The measure is the one above: stop the old instances before the upgrade.
- **Accepted risk: a rotation member whose earlier send left no trace.** For a rotation member that was under way before the upgrade, the migration marks a send only where it finds evidence of it. If the member did send its secret, but its state and the change records no longer show it (the records were past their retention or their write failed at the time), and the identity of the host is changed afterwards and the member is run again, the system treats it as not yet sent and binds it to the new identity. The system does not prevent this. It needs all four conditions at once: the send before the upgrade, no remaining evidence, a changed host identity, and a re-run.
- **A recommendation, not a prerequisite.** We recommend that, before the upgrade, you let rotations that are under way reach their place or abandon them. The upgrade does not depend on it, and a rotation that is still open at the upgrade continues as described in §2.5b.
- **Release guidance.** `20261028_user_release_guidance` creates one table, `user_release_guidance`, which holds one row for each user and guidance version once that user closes the guidance card. It changes no existing table, fills nothing in and has no `Down`. The table holds personal preferences only: a restored backup brings back the closed state as it was at the time of the backup, and the cost is that the card shows once more. Because nothing is filled in, every user sees the 1.18.0 guidance card at the top of the dashboard at the first sign-in after the upgrade. Closing it is saved on the server under that user, so it stays closed in another browser and on another device. A closed card can be opened again from What's new in the user menu; that shows it for the current visit and does not change the saved state.
- **What the guidance card shows.** The card lists what changed in this release and what to do next, and shows only the parts that apply to the signed-in user, judged by which pages that user can open (a user who can only connect sees the basic note alone). A user who holds the security policy management capability also sees two pieces of retention information on the same card: the retention values raised at the upgrade (the item, and the days before and after; when one item was raised more than once, only its latest record is listed), and the data retention that checkpoint retention does not currently cover (0 is shown as permanent retention). The first is a record of the upgrade, not the current settings; the second follows the current settings; when both are empty that area is not shown.
- **Notification channels moved.** Notification channels are now managed on their own page, Notification Channels, under System Settings, and are no longer a tab on the Alerts page; that page needs only the channel management capability. The Alerts menu entry now appears for a user who holds any one of: viewing alert records (`audit:view`), alert rule management (`alertrule:manage`) or system alert management (`systemalert:manage`). A user who holds only the channel management capability no longer sees Alerts, is taken to the dashboard when opening `/alerts` directly, and reaches the channels page from System Settings. The channels themselves (name, URL, secret, enabled state) are not affected by the upgrade.
- **Once applied, you cannot point the management script back at the previous version.** None of the eighteen migrations offers a production downgrade path. The script's rollback refuses to return to the version before, names the migration when it can read the database (otherwise it says the database could not be read), and prints the restore command. A release cannot list a version before 1.18.0 as one it can go straight back to: building such a release stops, and `rollback` disregards such a listing. The only way back is to restore the pre-upgrade backup (§4). Going back to a release before 1.18.0 also requires replacing the sign-in signing secret (`JWT_SECRET`) and ending long-lived sign-ins. The `restore` command that `rollback` prints runs with the scripts of the installed version and does both itself ([Backup and Restore §5.1](./backup-and-restore.md#from-1180-or-later-to-a-version-before-it)); going back by hand, follow [Rotating the Platform's Own Privileged Credentials §7](./privileged-credential-rotation.md#7-jwt_secret). Changing `JWT_SECRET` alone does not end browser sign-ins that continue through stored refresh tokens, so those have to be revoked as well.
- **Credential ownership (`20261029_credential_ownership`).** The migration adds two columns to `credentials` (the ownership kind and the owner node), an index on them, and the table `credential_impact_confirmations`, which is empty after the upgrade. Its one data step gives every credential that has no ownership yet one: each existing shared credential becomes Global, and each dedicated credential becomes owned with its asset. A credential that already has an ownership is left as it is, so the step can be repeated. The migration changes no secret, no secret version, no binding and no asset, so connections continue as before. It touches only the credentials table, so its duration depends on the number of credentials and not on the volume of audit or session data. It has no `Down`.
- **Change-secret scope columns (`20261031_change_secret_scope_columns`).** The migration adds two columns to `change_secret_batches` (the ownership kind and the owner node of the shared credential a single-password batch creates) and one column to `credential_job_authorizations` (the mount bound of a credential-target plan). Every existing batch gets the Global ownership kind and every existing authorization row an empty bound through the column defaults, which is the behavior before the upgrade. It has no data step, changes no plan, batch, rotation or candidate, and has no `Down`.
- **Built-in key values (`20261101_scoped_template_builtin_keys`).** The migration only relaxes one constraint: the check `roles_builtin_key_check` on `roles` now also accepts `asset_admin` and `authz_admin` as built-in key values, in addition to the six it allowed before. It has no data step, writes no role row, changes no assignment, and has no `Down`.
- **What Global means after the upgrade, and what does not happen by itself.** A shared credential owned by Global can be managed and attached only by principals who are not limited to nodes (a super administrator, or someone whose assignment covers the whole system). An administrator whose role is assigned for some nodes only does not see it in the credential library; in the asset drawer, an account that uses it is shown as using a credential outside that administrator's scope. Nothing moves to a node on its own: an administrator with the right to do so reassigns each shared credential to a node, one at a time or in a batch, and from then on administrators whose credential permissions are assigned on that node, or on a node above it, can manage it. Assets that already use the credential are not affected. Do not plan the upgrade on the assumption that credentials are assigned to nodes automatically.
- **Check before you start.** Run `SELECT count(*) FROM credentials WHERE scope NOT IN ('dedicated','shared')` against the database; it must return 0. The data step fills only those two scopes, so a row with any other value would be left without an ownership. If the result is not 0, stop and deal with those rows first; the migration does not guess.
- **Rehearse it and compare the report.** Restore the pre-upgrade backup (§2.1) into an isolated environment (never onto the production database), start the new version against it, and keep the backend log. The data step prints one line, once, that starts with `credential_ownership_migration_report` followed by four counts: `shared_to_global`, `dedicated_to_asset`, `already_set` and `dedicated_not_single_binding`. It contains counts only. Compare the line from the production upgrade with the rehearsal's, field by field. The two match when the credentials are the same as at backup time; a difference means credentials changed in between and is worth reading, not a failure of the upgrade. The product does not compare the two for you. On the next start of the same database the line does not appear again, because the migration is already recorded as applied.
- **The migration checks its own result.** After filling in the ownership it counts again inside the same transaction; if the counts differ from what the first count predicted, the whole migration is undone and the backend does not start. Correct the cause and start again.
- **Dedicated credentials that do not have exactly one binding.** `dedicated_not_single_binding` counts dedicated credentials that are not deleted and whose number of undeleted bindings is not one. They do not stop the upgrade; they are only reported. A dedicated credential with no binding is visible only to principals who are not limited to nodes, and only they can handle it. A dedicated credential with two or more bindings is visible to an administrator limited to nodes when any of its bound assets is in that administrator's scope, and whether that administrator can manage it is decided by the asset of its earliest binding. We recommend that a principal who is not limited to nodes review these credentials one by one after the upgrade.
- **One behavior to expect.** A role granted to an account that is already signed in takes effect on its next request, without waiting for the token to be renewed or for the next sign-in. The check that requires administrators to enroll in multi-factor authentication still happens at sign-in.

##### Two new built-in roles: asset administrator and authorization administrator

After the upgrade the Roles page lists two more built-in roles, **Asset administrator** and **Authorization administrator**. Both are locked templates and both can be limited to nodes when assigned. They are added when the service starts, after the schema migration, as one data step that is logged with the prefix `[ScopedTemplateSeed]` (a `mode=dry-run` line, then a `mode=apply` line).

Nobody holds them after the upgrade. Existing roles, custom roles and assignments are not changed, so nobody gains or loses access by upgrading. The built-in user and approver roles still take effect only when assigned to the whole system.

If a role already uses one of the stored names `asset_admin` or `authz_admin`, or a row with the same identity holds different content, the service still starts but neither role is added, and the log line names the conflict (`conflicts` and `conflict_detail`). If the cause is an editable custom role that only holds one of those names, rename that role and restart the service; the two roles are added at the next start. Renaming does not clear a conflict on the built-in identity itself, a deleted row, or a row whose version or permission rows differ: existing rows are left unchanged, and no missing template roles are added until the conflicts are resolved in the database.

##### Change in the codes that external API callers see

From 1.18.0 a refusal for lack of permission is always HTTP 403 with the single code `AUTH_PERMISSION_DENIED`, and the body no longer carries `required_permission` or a role parameter. The earlier denial codes for missing capability, including `AUTH_ROLE_REQUIRED`, are no longer returned by any endpoint. Other validation, business-rule and target-scope errors keep their own codes as set out in each endpoint's specification. An integration that branches on those codes or on `required_permission` has to branch on HTTP 403 and `AUTH_PERMISSION_DENIED` alone after the upgrade; check such integrations before upgrading.

#### Linux hosts deployed with 1.12.2 or earlier

On these hosts the recordings directory is normally the one Docker created at the first start, `root:root 0755`, where RDP and VNC sessions leave no recording while SSH recording works. Set the directory once as described in §1.3. Run on its own, the command there takes effect at once on the running stack, with no restart and no unseal, and it can go before or after the upgrade. `sudo bash scripts/quickstart.sh --up` sets the directory too, but it also builds the images from the current source tree and starts the stack: after the source tree has been updated for an upgrade, it recreates the containers whose images changed, like any upgrade, and a `KEK_PROVIDER=ui` deployment has to be unsealed again.

#### Upgrading to 1.11.1

- **One data migration runs**, `20260923_agent_lateral_rule_pattern`. It changes no schema and touches a single row: the factory rule that blocks lateral movement by an automated operator. An installed copy of that rule which no administrator has edited is updated to the newer pattern. It matches against the raw command line without shell parsing, so a blocked name in an argument position also trips it (`man ssh`, `which nc`, `ls /usr/bin/ssh`), while reading a path such as `~/.ssh` no longer does; a copy an administrator has edited keeps its own pattern. Its duration does not depend on how much data the deployment holds.

#### Upgrading to 1.10.0

Four things in this release change what an upgrade involves; each has its own place further down.

- **One new migration**, `20260913_kek_topology`, which creates a single-row table for the delegated key topology (§2.5). It creates that table and touches nothing else, so its duration does not depend on how much data the deployment holds.
- **Delegated key deployments (`KEK_PROVIDER=kms`) stop at the unseal page after this upgrade and after every later restart.** The check below is the one to plan against; `ui` and `env` deployments upgrade as they did before.
- **`.env` keeps two delegated keys**, `KEK_PROVIDER` and `KEK_KMS_PROVIDER`. The rest of the delegated settings are read into the database once at the first startup and are then set on the key management page. Leave the old lines in `.env` until that first startup has run and the rollback plan is settled; point 2 and point 3 of the check below say what each one does.
- **The backend container runs with a reduced set of capabilities and resource limits**, supplied by the compose files that ship with the release. A deployment that orchestrates the backend itself supplies them; the list is in [Deployment Topology Limits](./deployment-topology-limits.md).

#### Pre-upgrade check: delegated key deployments (`KEK_PROVIDER=kms`)

Nothing in this check applies to `ui` or `env`; those two start after the upgrade exactly as they did before.

**1. Arrange for a person to be there at the end of the upgrade.** The system comes up sealed and stays sealed until someone unseals it. That person needs three things at that moment, and obtaining any of them afterwards is downtime:

- **A local administrator account and its password.** While the system is sealed, an account provisioned from a directory or an identity provider cannot be authenticated, because the external authentication path is assembled only after unseal. Confirm before the upgrade that at least one local administrator account exists and that someone can sign in as it.
- **The credentials for the custodian**: the AWS access key id and secret access key, the contents of the GCP service account key file, or the Vault role secret or token. They are in no backup, no database table and no file on the host, so they come from whoever issues them.
- **The deployment record of the topology**, to compare against what the unseal page shows: the custodian, the address, the role identifier and the key.

**2. What `.env` loses.** Only `KEK_PROVIDER` and `KEK_KMS_PROVIDER` still take effect. `KEK_KMS_REGION`, `KEK_KMS_KEY_ID`, `KEK_VAULT_ADDR`, `KEK_VAULT_ROLE_ID` and `KEK_VAULT_SECRET_ID` do not. **Do not remove them from `.env` before the upgrade**: the non-secret ones among them are what the first startup reads in, and they are also what a rollback needs (§4.1).

**3. What the first startup reads in.** While the topology has not been set in the database yet, the first startup after the upgrade takes the non-secret values from the environment once and writes them into the database:

| `KEK_KMS_PROVIDER` | Read in from `.env` | Where the key reference comes from |
|---|---|---|
| `aws` | `KEK_KMS_REGION` | The `kek_id` on the existing key rows; nothing to prepare |
| `vault` | `KEK_VAULT_ADDR`, `KEK_VAULT_ROLE_ID`, and `KEK_KMS_KEY_ID` as the Transit key name | The same |
| `gcp` | Nothing, because GCP has no editable topology field | The same |

Four properties of that step matter here. It **never reads `KEK_VAULT_SECRET_ID` and never stores it**; supply the role secret on the unseal page instead. It is **idempotent and overwrites nothing** that is already in the database. It **does not block startup when it fails**, and the values are then entered by hand on the key management page. And **a value that does not pass the current validation is not read in** — a Vault address that is not an `https://` origin is the usual one — with the log saying so rather than storing half a destination. The startup log also lists the keys in `.env` that no longer take effect, **by name only and never by value**.

**4. The unseal page asks for a username and password first, in every mode.** This is new for `ui` and `env` as well as for delegated deployments, and the administrator's own account is what it checks. Two limits belong in your security assessment before the upgrade:

- **While the system is sealed only the username and password are checked; the one-time code is not.** Its seed is protected by the data key, which cannot be unwrapped while sealed, so requiring it would mean having to unseal before being able to unseal. **This step is therefore not two-factor and must not be recorded as such.** What stands behind it: the unseal endpoints' own per-source backoff and time-limited cooldown, the source ranges in `SEAL_UNSEAL_ALLOWED_CIDRS`, responses that do not distinguish a wrong password from an unknown account, a line in the backend log for every attempt, and an authorization context that lasts ten minutes and re-checks on each use that the account is still an active administrator. **An account already locked is refused here too**; what this step does not do is add to the failed-attempt count or lock the account itself, because the account lockout policy belongs to the stage that exists only after unseal.
- Compared with the previous version this is a net gain rather than a loss: a delegated unseal used to be triggered with a bearer token alone.

**5. A rollback afterwards needs the topology back in `.env`.** The settings have moved into the database, and the older version does not read the `kek_topologies` table. Read §4.1 before you decide the rollback plan, not after.

#### Pre-upgrade check: deployments serving over plain http

Whether the web session refresh cookie is stored only over https is decided by the security policy
**"Keep sign-in only on https connections"** (System Settings → Security Policies → "Sessions and Accounts"), whose factory value is on. This policy is not new in this release, **deployments on v1.0.4 already have it**; the table below is the seeding rule at the first startup while it **has no value yet**:

| `.env` at the first startup after the upgrade | Initial policy value |
|---|---|
| `AUTH_REFRESH_COOKIE_SECURE=true` or `false` present | Taken as is |
| Not set, `PUBLIC_BASE_URL` is `https://…` | On |
| Not set, `PUBLIC_BASE_URL` is `http://…` | Off |
| Neither present | On (the factory value) |

**If you serve over http, set `AUTH_REFRESH_COOKIE_SECURE=false` in `.env` before the upgrade.** Sign-in behavior after the upgrade then matches what it was before.

**But your deployment probably already has a value** (for an existing deployment, if it ever started with `AUTH_REFRESH_COOKIE_SECURE` or `PUBLIC_BASE_URL`, the seeding happened then), and in that case changing `.env` has no effect at all; see the note at the end of this section. **To confirm the current state, look at the actual value of that switch on the security policy page, not at `.env`.**

Not setting it does not make the system unusable: the service starts normally and connections are established normally. The cost is that the browser does not store the refresh cookie, so a user's sign-in state lasts at most 15 minutes (the lifetime of the access token), after which their next action takes them back to the sign-in page and whatever they were looking at is interrupted. The sign-in page tells the user that sign-in state is not kept over this http connection; when an administrator signs in at that same http address, a matching notice appears at the top of the security policy page.
**The system never changes this policy on its own.**

**If you only notice after the upgrade, there is no need to touch the deployment files again**: sign in as admin, turn off "Keep sign-in only on https connections" on System Settings → Security Policies and save, and the next cookie issued uses the new value with no restart needed.

Deployments serving over https do not need this item; leaving the policy on is the correct setting.

> This policy accepts seeding from `.env` only while it has no value. Once it has been seeded, or once someone has saved on the security policy page, changing `.env` has no effect at all, and adjustments always go back to the security policy page.

> **You confirmed the policy is off, yet the sign-in page still says "This site is opened over http, so sign-in state is not kept (re-login every 15 minutes)."**: that notice is shown by the frontend on three **local** conditions (the page was opened over http, this tab has never refreshed successfully, and the refresh finally failed), and **it does not look at the policy's actual value**. So a brand-new browser (or a private window) opening the sign-in page for the first time sees it even with the policy off. **Always judge the current policy state by the switch on the security policy page**; if it stops appearing after a successful sign-in, this is what happened, and there is no configuration problem to chase.

#### Pre-upgrade check: the external ports and the built-in TLS proxy when upgrading to 1.4.0

The production compose of 1.4.0 has a built-in TLS-terminating reverse proxy (the `tls-init` and `tls-proxy` services), so the external entry point changes. Four things to handle before the upgrade:

- **The external ports become 443 (https) and 80 (http)**, and frontend and backend no longer publish host ports. A host already running something on those ports takes a different pair: set `TLS_HTTPS_PORT` and `TLS_HTTP_PORT` in `.env` (8443 and 8088 are the usual choice) before the upgrade, and the external address then carries the port. Firewall rules, user bookmarks, and the SSO callback URL (`PUBLIC_BASE_URL`) all have to match the new external address.
- **The http port only redirects**: anything arriving on the http port gets a 301 to the external https port, and no content is served there.
- **`TRUSTED_PROXIES` covers the built-in proxy**: with it unset, every request is attributed to the proxy's own address, which is what the audit log records and what the sign-in rate limit counts against. The source-tree `bash scripts/quickstart.sh` and package `custodexa.sh install` fill it in with the Docker subnet for the built-in form; deployments with their own ingress put that ingress address here instead.
- **Stop the proxy container you started yourself first**: a reverse proxy started by hand per the older guide is not in the compose lifecycle, `docker compose down` does not stop it, and leaving it up makes it contend with the built-in proxy for ports and certificate files. Stop and remove it before the upgrade.
- **Deployments with their own ingress set `TLS_MODE=external`** in `.env` before the upgrade (a release before 1.23.0 took an overlay file for this) and start with `bash scripts/quickstart.sh --up`; the built-in proxy does not start and frontend gets its external http port back (80 by default, changed via `HTTP_PORT` in `.env`). Two settings then belong to your ingress: forward the Host header with the port people actually connect to (the backend compares `Origin` against `Host` to recognise a same-origin request, and a `Host` without the port makes an authenticated request look cross-origin), and set `TRUSTED_PROXIES` to the ingress address.

The certificate source is decided by `TLS_MODE` in `.env`: `selfsigned` (the default) generates a local CA and a server certificate at first startup, landing in `tls/` under the project directory; `provided` requires `tls/fullchain.pem` and `tls/privkey.pem` to be in place first, and a missing file fails explicitly at the initialization step with the proxy not starting. `tls/` holds private keys and the local CA and is within backup scope (see [Backup and Restore §2.1](./backup-and-restore.md)).

### 2.1 Pre-upgrade backup (required, not skippable)

Take a **stopped backup** per [Backup and Restore §3.2](./backup-and-restore.md#32-recommended-procedure-service-stopped-best-consistency).

The pre-upgrade backup has to be a stopped backup; a no-downtime backup is not acceptable, because what you restore when an upgrade fails has to be a consistent point in time, not one where the database and the recordings are a few minutes apart.

Confirm at the same time:

- The backup files are readable, which is step 6 of [Backup and Restore §3.2](./backup-and-restore.md#32-recommended-procedure-service-stopped-best-consistency) (`pg_restore --list` and `tar -tzf` inside the container, so the machine you operate from needs no PostgreSQL client).
- The KEK material is in hand: `.env` for mode A, the unseal material for mode B, and for mode C the custodian credentials plus a local administrator account, both of which the unseal at the end of the upgrade needs (see the delegated pre-upgrade check in §2.0).
- The four fingerprints from the key inventory have been recorded (`ENCRYPTION_KEY (KEK)`, `JWT_SECRET`, the export signing key (Ed25519), and the checkpoint signing key (Ed25519)).
- **The row counts of a few business tables have been noted down**, for the "this is the same data" check in §2.5 after the upgrade:

  ```bash
  docker compose exec -T postgres \
    psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
    "SELECT 'users', count(*) FROM users
     UNION ALL SELECT 'sessions', count(*) FROM sessions
     UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs"
  ```

### 2.2 Build verification (before deploying the new images)

**This applies to those who build the images themselves**: the step needs the full source tree (`docker-compose.yml` and the Dockerfiles are all in the build scope). If you deploy delivered images and have no source tree, this step does not apply; skip to §2.3.

> **A deployment that is a `git clone` of the source, updated in place: move the tree to the release tag first.**
> This is the layout of the QUICKSTART installation. The new version's source, compose file included, arrives by checking out its release tag in the same directory, before the image tag-aside and the build below. The service keeps running meanwhile; the running containers are not affected until §2.5.
>
> ```bash
> git status --short               # must print nothing: no modified tracked file
> git fetch --tags origin
> git checkout v<new version>      # the release tag, e.g. v1.13.0
> git status --short --ignored     # expect only ignored entries: `!! .env`, `!! data/`, `!! tls/` and the like
> ```
>
> `.env`, `data/` (the default `DATA_PATH`) and `tls/` are ignored by git, so the checkout leaves them exactly as they are. If the first `git status` lists a modified tracked file (a compose file or template edited by hand, for instance), deal with it before the checkout: `git checkout` refuses to switch while such a file differs between the two versions, and carries your edit along silently when it does not. Keep local changes in a compose override file of your own rather than in the shipped files.

> **When the new source tree is in a different directory, deal with the relative paths in `.env` first.**
> The data locations of the production compose file (`postgresql`, or `postgres` before 1.23.0; `recordings`; `audit`; `exports`; and `rdp-shared` from 1.29.0) are by default all **bind mounts** under `${DATA_PATH:-./data}`, **not named volumes** (the only named volume is the optional in-memory Shared drive); and `docker compose` resolves relative paths against **the directory the compose file is in**.
> So after copying an existing deployment's `.env` verbatim into a new source tree in a different directory, `DATA_PATH=./data` (the template's factory value) means **the empty, not-yet-existing data directory under the new directory**, not the original data.
> The service comes up as usual, treats this as a new installation, and runs the baseline from scratch, **with no error message of any kind**: the system cannot tell "this is a new installation" from "you attached the wrong directory."
>
> **What to do**: before the upgrade, change `DATA_PATH` in `.env` to an **absolute path** (`DATA_PATH=/opt/custodexa/data`, for instance), or confirm it still points back at the original data directory from the new one. Check every other path setting in `.env` that starts with `./` or `../` the same way. Updating source and images in place in the original directory is unaffected.
>
> `COMPOSE_PROJECT_NAME` offers no protection: what it isolates is the naming of containers and networks, not where bind mounts land. If you do attach the wrong one, see "the first thing to do after the upgrade" in §2.5 for how to notice before any damage is done.
>
> **Carry `tls/` over to the new directory as well**: the built-in TLS proxy keeps its certificate material in `tls/` under the project directory, not under `DATA_PATH`, and a new directory without it makes `TLS_MODE=selfsigned` issue a fresh self-signed CA on startup, so every client that trusted the old CA loses that trust at the moment of the upgrade. Copy the directory across, or unpack the `tls` archive from the §2.1 backup into the new tree:
>
> ```bash
> cp -a /opt/custodexa/tls /opt/custodexa-new/
> # or, from the pre-upgrade backup:
> tar -xzf "custodexa-tls-${STAMP}.tar.gz" -C /opt/custodexa-new
> ```

> **A build overwrites the tag of the same name: save the current images aside first, or there will be nothing to roll back to.**
> Both images this project builds are referenced as `:latest` (`custodexa/backend:latest`, `custodexa/frontend:latest`), so as soon as the new build runs, the two currently running images have no name to reach them by. The rollback procedure (§4.2 step 2) needs exactly those. Run this **before the `build` below**:
>
> ```bash
> for img in backend frontend; do
>   docker tag "custodexa/${img}:latest" "custodexa/${img}:pre-upgrade"
> done
> docker images | grep pre-upgrade    # only go on to the build with both lines present
> ```
>
> guacd needs no such step: the build does not touch it, and the image the old version uses stays on the host under its own name.
>
> The same applies if you deploy delivered images: **keep the old version's image files**, rather than relying on `:latest`.

From the project root, run one real build of every build target of the production compose file. If any target fails, do not deploy:

```bash
docker compose -f docker-compose.yml --profile bundled-db --profile builtin-tls build
```

**Always pass `-f docker-compose.yml` explicitly**: if the local `.env` sets `COMPOSE_FILE`, without the flag you may build something other than the production targets. The two profiles are named because the frontend belongs to a profile and is not built without one. The production and development image names are separate (`custodexa/*:latest` versus `custodexa/*:dev`), so building the production images does not overwrite the development ones.

After a successful build, check one more property that only the production images have: **no executable shell interpreter exists inside the backend image** (which structurally closes the escape surface of the database CLI):

```bash
for sh_path in /bin/sh /bin/ash /bin/bash /usr/bin/sh; do
  docker run --rm --entrypoint "$sh_path" custodexa/backend:latest -c true 2>/dev/null \
    && echo "FAIL: ${sh_path} is still executable"
done
```

It passes only with **no `FAIL` output at all**; a FAIL means the image just built does not meet this release's runtime environment prerequisite.

The production backend image deliberately contains no `/bin/sh`. To open a shell inside the running backend container for troubleshooting, use `docker exec -it custodexa-backend /bin/busybox sh`.

**This step is mandatory after changing a Dockerfile, `.dockerignore`, or a compose build section.**

#### When you change a base image version, the license documentation has to change with it

All shipping bases are pinned to concrete versions: `alpine:3.24.1` and `nginx:1.31.3-alpine3.24` in the Dockerfiles, `guacamole/guacd:1.6.0` (with its digest) and `postgres:18.6-alpine3.24` in the compose files.
Section 3 of `THIRD-PARTY-LICENSES.md` promises publicly to provide the corresponding source for the GPL and LGPL components inside those images, and "corresponding" presumes the version can be named. Once a base floats, the promise cannot be kept.

So **changing the version on any `FROM` line, or on the guacd `image:` line of the compose files, requires updating the following in the same commit**:

1. The version table in `THIRD-PARTY-LICENSES.md` §3.1. All three columns have to be read again, not just one: the pinned value in the Dockerfile or compose file, the measured value of `/etc/alpine-release` inside the image, and the number of GPL and LGPL packages. The commands to measure (run once per image, replacing `<img>` with `custodexa/backend:latest` and so on):

   ```bash
   cid=$(docker create <img>)
   docker cp "$cid":/etc/alpine-release - | tar -xO
   docker cp "$cid":/lib/apk/db/installed - | tar -xO \
     | awk '/^P:/{p=substr($0,3)} /^L:/{if (substr($0,3) ~ /GPL/) print p}' | wc -l
   docker rm "$cid"
   ```

2. The aports branch name in `THIRD-PARTY-LICENSES.md` §3.2. When Alpine's major version moves, `3.24-stable` becomes a different branch, and source links pointing at the old branch stop working.
3. The release archive in §2.8 (a new version means a new listing, and the three-year period of the old version does not end because of an upgrade).

> **Redo the license inventory after changing a base.** Run your existing SBOM or license scanning tools (`syft` plus `grype`, or `trivy`, for instance) once against each of the three images the production stack runs from: backend, frontend and guacd. The criterion is that every package has at least one OSI-approved license option, confirming the new base introduced no package that fails it.
>
> **Whatever tool you use, it will not check whether the documentation above is in step; that part is manual.**

### 2.3 Stopping the service

**Choose a low-traffic period.** The reason is in section 3: graceful shutdown has two residual gaps, and the lower the traffic, the fewer audit rows are affected.

The order before stopping:

1. **Stop new connections from arriving** (block them at the frontend reverse proxy layer, or announce a maintenance window).
2. **Wait for sessions in progress to end**, or terminate them deliberately as operations judgment dictates. When upgrading to 1.18.0, also let credential-change work that is in the middle of a step finish: the rotation page of each credential should show no member as Changing (the other instances to stop first are described in the upgrade notes of §2.0).
3. **Confirm the audit queue has drained, while the backend is still running.** The check reads the metric from inside the backend container, so it has to come before the stop in step 4. The command for the default setting is below; the variant for a set `METRICS_TOKEN` and how to read the value are in §2.4.

   ```bash
   docker compose exec -T backend \
     wget -qO- http://localhost:8080/metrics | grep custodexa_audit_queue_depth
   ```

4. Stop the application services and leave the database running: `docker compose stop backend guacd frontend` (which sends SIGTERM and takes the graceful shutdown path). postgres stays up because step 5 reads the connection count from it; `up -d` in §2.5 handles it with the rest. A plain `docker compose stop` stops postgres too, and the query in step 5 then fails with `service "postgres" is not running`.
5. **The check for the first upgrade to a guard-bearing release** (mandatory when the source version has no single-instance guard; doing it on every later upgrade does no harm). The guard **offers no protection in this window**: the old release holds no lock, so the new one will certainly acquire it. Both items have to hold before moving to §2.5:
   - `docker compose ps` shows no backend running. If an instance was ever started on another host, or under another compose project (production and development side by side, for instance) pointing at the same database, check every one of them.
   - The application account has 0 connections on the database (`DB_USER` and `DB_NAME` come from `.env`; for how to obtain them, see
     [Backup and Restore §2.3](./backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start)):

     ```bash
     docker compose exec -T postgres \
       psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
       "SELECT count(*) FROM pg_stat_activity
        WHERE datname = current_database() AND usename = current_user
          AND pid <> pg_backend_pid()"
     ```

     `pid <> pg_backend_pid()` excludes this psql's own connection. **Non-zero means the old instance is still there, or its session has not been reclaimed, and you must not deploy**: go find it, stop it, and check again until it reads 0.
   - How to read it: **the new release acquiring the lock is not evidence that the old one has stopped.** The evidence for this step is only the two items above.

### 2.4 Confirm the audit queue has drained before stopping

**When to run it**: at step 3 of §2.3, while the backend is still running. Once step 4 has stopped the backend, the command has no container to run in.

The metric `custodexa_audit_queue_depth` exposes the current depth of the asynchronous audit write queue.

**This endpoint cannot be reached from outside** (see the first point below), so the way to read it is from inside the backend container:

```bash
# When METRICS_TOKEN is empty (the default)
docker compose exec -T backend \
  wget -qO- http://localhost:8080/metrics | grep custodexa_audit_queue_depth

# When METRICS_TOKEN has a value (a missing or wrong token always returns 401 with no metrics in the body)
docker compose exec -T backend \
  wget -qO- --header="Authorization: Bearer <token>" http://localhost:8080/metrics \
  | grep custodexa_audit_queue_depth
```

- **Endpoint**: `/metrics`, on the backend's own HTTP service (8080 inside the container).
  **It is deliberately not under `/api`**: the production edge proxies only `location /api` and `/ws`. Together with the production compose file publishing only nginx's port 80 and not the backend's 8080, this endpoint is reachable only inside the compose network in a default deployment and cannot be reached from outside.
  If you attach the backend to a directly reachable internal network of your own (for Prometheus scraping), reading it from there with `curl -s http://<backend>:8080/metrics` works too. The supported ways to collect it, from the same host or from another one, are in [Deployment Topology Limits: collecting the operational metrics](./deployment-topology-limits.md#collecting-the-operational-metrics-metrics).
- **Authentication**: when the `METRICS_TOKEN` environment variable is non-empty, `Authorization: Bearer <token>` is required; when it is empty the endpoint is exposed without authentication (the security of which rests on the edge not proxying it).
- **Criterion**: prefer to stop once the value is `0`. Since this release the shutdown path drains the queue itself (see §3.1), so a non-zero value at the moment of SIGTERM no longer means those rows are lost; it means the shutdown will spend part of its budget writing them. Waiting for `0` keeps the shutdown short and avoids the fallback file.
- **This metric exists only once the system is unsealed.** In the sealed state `/metrics` still answers, but it carries only the seal state and single-instance guard groups, and `grep` finds no `custodexa_audit_queue_depth`. **That is not a broken metric; it is asynchronous audit not being up yet** (it belongs, with the other business components, to stage 2, which is assembled only after unseal).
  Deployments using `KEK_PROVIDER=ui` (mode B) hit this in particular: backend returns to the sealed state on every restart, including after the routine backup in [Backup and Restore §3.2](./backup-and-restore.md#32-recommended-procedure-service-stopped-best-consistency).
  **In the sealed state there is no audit queue to drain**; unseal first, then do this check.

> **The boundary of this metric**: it reads the length of the queue itself, meaning how many rows have not yet been taken by a worker.
> **A value of 0 does not mean every audit row has been written to the database**: a worker may still hold a batch that has not been flushed. The shutdown path flushes those batches and drains whatever is still queued (§3.1); what this check buys you is a shutdown that finishes quickly and cleanly, without touching the fallback file.
>
> Also: the queue exists only while asynchronous audit is enabled. In synchronous mode writes block until they complete, and this metric is always 0.

### 2.5 Deploy the new version

```bash
docker compose -f docker-compose.yml pull    # updates the upstream images only (postgres, guacd, tls-init, tls-proxy)
docker compose -f docker-compose.yml up -d
```

**Before running the two lines above, carry the export artifacts over once if the backend container being replaced had no mount for them.** The production compose file mounts the export directory (`EXPORT_ARTIFACT_PATH`, `/var/lib/custodexa/exports` inside the container) at `${DATA_PATH}/exports`, so artifacts survive this and every later container rebuild. A backend container created from a compose file without that mount keeps its artifacts inside the container, and `up -d` discards them together with it. Report artifacts are what this step is really about: their retention period can run to years, while evidence packages expire after 24 hours. The backend container stopped in §2.3 still exists, so copy the artifacts out of it now (`DATA_PATH` obtained as in [Backup and Restore §2.3](./backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start)):

```bash
docker inspect custodexa-backend --format '{{range .Mounts}}{{println .Destination}}{{end}}'
# only when /var/lib/custodexa/exports is NOT listed above:
mkdir -p "${DATA_PATH:?}/exports"
docker compose -f docker-compose.yml cp backend:/var/lib/custodexa/exports/. "${DATA_PATH:?}/exports/"
```

When `/var/lib/custodexa/exports` is already listed, the artifacts are on the host and there is nothing to copy. The copies keep their `0600` mode, and the backend sets the directory to `0700` when it starts. They include evidence packages with decrypted plaintext, so treat that directory as described in [Backup and Restore §4](./backup-and-restore.md#4-disaster-recovery-prerequisites-for-encryption-keys-read-before-deployment). With offsite storage enabled, completed artifacts also have a remote copy within their retention period either way.

**`pull` leaves the two images this product builds untouched.** The compose file marks `custodexa/backend` and `custodexa/frontend` with `pull_policy: never`, so compose does not fetch them from a registry by default. A pull forced on the command line (`docker compose pull --policy always`, `up -d --pull always`) still makes compose try to fetch them, so do not use such flags for these images. `up -d` starts the image of that name already present on the host and builds one from the source tree only when none exists; it does not rebuild an image that is already there. The new version's images therefore come from the §2.2 build, which has to have run before this step. If you deploy delivered images without a source tree, load the new image files first; `up -d` then starts the loaded images.

The guacd service has no build section. Its image is the official `guacamole/guacd:1.6.0`, referenced with a digest, so `pull` fetches exactly that image content and nothing newer.

Database migrations run automatically when the backend starts. **The startup log is the only basis for judging whether the migrations succeeded**, so do not declare the upgrade complete without reading it. The server writes these log lines in Traditional Chinese, and they are reproduced verbatim below so you can match them.

When upgrading to a version that **introduces no new migration** (the database has had the baseline and every existing increment applied), the log reads:

```
開始執行 database migrations...
  跳過已執行的 migration: 20260816_schema_baseline (schema_baseline)
所有 migrations 都已執行，無需更新
```

**When upgrading to a version that introduces new incremental migrations**, each one applied adds a line `執行 migration: <version> (<name>)`, and that increment is applied within a single transaction. A missing line means that increment **did not run** (usually because the source version already contained it), which is not an anomaly. The log lines for this release's seventy-four increments read verbatim:

```
  執行 migration: 20260824_audit_export_jobs (audit_export_jobs)
  執行 migration: 20260825_evidence_offsite (evidence_offsite)
  執行 migration: 20260826_source_ip_forensics (source_ip_forensics)
  執行 migration: 20260826_db_query_console (db_query_console)
  執行 migration: 20260903_security_policies_value_text (security_policies_value_text)
  執行 migration: 20260903_rotation_evidence_report (rotation_evidence_report)
  執行 migration: 20260904_windows_local_account_rotation (windows_local_account_rotation)
  執行 migration: 20260905_account_batch_rotation (account_batch_rotation)
  執行 migration: 20260906_credential_library (credential_library)
  執行 migration: 20260906_credential_library_contract (credential_library_contract)
  執行 migration: 20260908_role_state_checkpoint (role_state_checkpoint)
  執行 migration: 20260908_group_role_mapping (group_role_mapping)
  執行 migration: 20260909_policy_groups (policy_groups)
  執行 migration: 20260913_kek_topology (kek_topology)
  執行 migration: 20260921_alert_rule_direction (alert_rule_direction)
  執行 migration: 20260921_agent_audit_actions (agent_audit_actions)
  執行 migration: 20260921_identity_agent_principal (identity_agent_principal)
  執行 migration: 20260921_principal_integrity (principal_integrity)
  執行 migration: 20260921_access_request_items (access_request_items)
  執行 migration: 20260921_access_request_item_decisions (access_request_item_decisions)
  執行 migration: 20260921_agent_audit_ledger (agent_audit_ledger)
  執行 migration: 20260921_agent_breaker_alert (agent_breaker_alert)
  執行 migration: 20260921_agent_visibility_exposures (agent_visibility_exposures)
  執行 migration: 20260921_agent_subject_rules (agent_subject_rules)
  執行 migration: 20260922_agent_session_token_name (agent_session_token_name)
  執行 migration: 20260923_agent_lateral_rule_pattern (agent_lateral_rule_pattern)
  執行 migration: 20260924_agent_tool_call_args_retained (agent_tool_call_args_retained)
  執行 migration: 20260924_sensitive_reveal_alert (sensitive_reveal_alert)
  執行 migration: 20260929_notification_channel_min_severity (notification_channel_min_severity)
  執行 migration: 20260930_identity_group_mappings (identity_group_mappings)
  執行 migration: 20261012_daily_review_signoff (daily_review_signoff)
  執行 migration: 20261016_authz_permission_model (authz_permission_model)
  執行 migration: 20261017_permission_state_attestation (permission_state_attestation)
  執行 migration: 20261017_permission_state_event_integrity (permission_state_event_integrity)
  執行 migration: 20261017_role_definitions (role_definitions)
  執行 migration: 20261018_system_security_alerts (system_security_alerts)
  執行 migration: 20261019_asset_host_key_address (asset_host_key_address)
  執行 migration: 20261020_mapping_observation_times (mapping_observation_times)
  執行 migration: 20261018_checkpoint_v4_attestation (checkpoint_v4_attestation)
  執行 migration: 20261022_credential_job_authorization (credential_job_authorization)
  執行 migration: 20261023_credential_recovery_alert (credential_recovery_alert)
  執行 migration: 20261024_system_alert_delivery_key (system_alert_delivery_key)
  執行 migration: 20261025_host_key_mismatch (host_key_mismatch)
  執行 migration: 20261026_security_policy_floor_raises (security_policy_floor_raises)
  執行 migration: 20261027_credential_host_identity (credential_host_identity)
  執行 migration: 20261028_user_release_guidance (user_release_guidance)
  執行 migration: 20261029_credential_ownership (credential_ownership)
  執行 migration: 20261031_change_secret_scope_columns (change_secret_scope_columns)
  執行 migration: 20261101_scoped_template_builtin_keys (scoped_template_builtin_keys)
  執行 migration: 20261102_db_account_rotation (db_account_rotation)
  執行 migration: 20261102_host_account_inventory (host_account_inventory)
  執行 migration: 20261102_asset_account_purpose (asset_account_purpose)
  執行 migration: 20261103_asset_account_executor_source (asset_account_executor_source)
  執行 migration: 20261103_change_secret_execution_method (change_secret_execution_method)
  執行 migration: 20261103_executor_login_checks (executor_login_checks)
  執行 migration: 20261105_keystroke_records (keystroke_records)
  執行 migration: 20261113_api_tokens (api_tokens)
  執行 migration: 20261115_user_group_name_live_unique (user_group_name_live_unique)
  執行 migration: 20261118_api_token_role_level (api_token_role_level)
  執行 migration: 20261120_notification_delivery_layer (notification_delivery_layer)
  執行 migration: 20261121_notification_delivery_last_failed (notification_delivery_last_failed)
  執行 migration: 20261121_notification_delivery_ended_at (notification_delivery_ended_at)
  執行 migration: 20261121_targeted_notification (targeted_notification)
  執行 migration: 20261201_webauthn (webauthn)
  執行 migration: 20261201_passkey_admin_alert_mark (passkey_admin_alert_mark)
  執行 migration: 20261221_system_alert_skipped_channels (system_alert_skipped_channels)
  執行 migration: 20261222_executor_host_jobs (executor_host_jobs)
  執行 migration: 20261224_executor_host_source_mode (executor_host_source_mode)
  執行 migration: 20261224_executor_host_item_account_origin (executor_host_item_account_origin)
  執行 migration: 20261224_executor_host_item_provision_origin (executor_host_item_provision_origin)
  執行 migration: 20261224_executor_host_item_provision_ref (executor_host_item_provision_ref)
  執行 migration: 20261225_executor_token_access (executor_token_access)
  執行 migration: 20261226_executor_bulk_operations (executor_bulk_operations)
  執行 migration: 20261231_executor_host_item_debug_info (executor_host_item_debug_info)
```

`20260825_evidence_offsite` creates the two offsite storage tables (the settings generation table and the custody ledger) and adds two columns each to sessions and export jobs. **It is purely additive, with no data backfill and no codec dependency**, so its duration is independent of how much data you hold.
**Its Down is irreversible for data tracking**, and the ledger listing has to be exported before a rollback; see §4.

`20260826_source_ip_forensics` creates tables and adds columns, and additionally performs a **cold-start backfill** (working out the source addresses each account has already been seen from, out of the full session history and successful sign-in records), so that addresses already visible at the time of the upgrade do not trigger a new source address alert. The backfill's duration grows with the volume held in `sessions` and `audit_logs`, so count it into the downtime window; before the real upgrade, a trial run on a replica environment with comparable data volume is recommended, so the window can be set from a measured duration.

`20260826_db_query_console` adds columns to three existing tables (the allowed database list on assets, the console marker on sessions, and eleven result fact columns on the command audit table), plus three value range constraints and three indexes.
**It only adds columns, with no data backfill**, and every column carries a default, so its duration is independent of the volume held.
**Its `Down` is lossy**; read §4.1 before a rollback.

`20260903_security_policies_value_text` widens the value column of the security policy table from a fixed length to unlimited (the body of the login banner needs it). **It is a pure type widening, with no data conversion and no backfill**; existing policy values are untouched and its duration is independent of the volume held. It creates no table and adds no column, so **the only visible signal after the upgrade is that startup log line above**.

`20260903_rotation_evidence_report` creates the data layer for rotation evidence reports: one column added to each of three existing tables (asset accounts, credential change plans, and export jobs, plus two indexes), and one new report schedule table. **It is purely additive with no data backfill**, and the added columns are all defaulted or nullable, so its duration is independent of the volume held. **Its `Down` is lossy**; read §4.1 before a rollback.

`20260904_windows_local_account_rotation` adds six credential change channel columns to the asset table (channel, WinRM connection method, port, certificate verification mode, CA certificate, and the SSH port used for credential changes), and creates no table, index, or constraint. **It only adds columns, with no data backfill**: after the upgrade the channel column is empty (meaning derived from the protocol, so ssh assets keep their existing credential change path and the rest keep not changing credentials), and the other five are nullable, so its duration is independent of the volume held. **Its `Down` is lossy**; read §4.1 before a rollback.

`20260905_account_batch_rotation` creates the data layer for account-centric batch credential changes: one new batch table (with an index on the account name), a batch reference column on the credential change record table (with an index), and two columns on the pending credential table (the batch reference and the shared credential group the pending credential joins once it is verified). **It is purely additive with no data backfill**: every added column carries a default or is nullable, existing records and pending credentials are marked as coming from a plan (which is what they are), and its duration is independent of the volume held. The batch table stores no password. **Its `Down` is lossy**; read §4.1 before a rollback.

`20260906_credential_library` moves login secrets out of the account rows and into a credential of
their own: it creates four tables (the credential, its immutable secret versions, one rotation, and
that rotation's per-host members) with their indexes, adds two columns to asset accounts (which
credential this host logs in with, and which version it is currently using), two to credential
change plans (the target kind and the target credential), and three snapshot columns each to the
change records and the pending credentials. **In the same transaction it converts the existing
rows**: every surviving asset account gets a credential of its own, and those that held a secret
also get version 1 of it. Accounts left behind by assets removed before the upgrade are converted the
same way and then retired together with their credential in the same transaction, so they do not appear
in the credential library; their ciphertext is kept. The ciphertext is moved as it is, not decrypted and re-encrypted, so no
key is needed at this point. Its duration grows with the number of asset accounts, which in a
typical deployment is far smaller than the session and audit volume. **It is not idempotent**: if
any step fails the whole transaction is rolled back and the database is exactly as it was before,
and it can be run again once the cause is fixed — **that rollback is the migration's own
transaction, not a way back from the upgrade**; the product has no rollback entry point, and going
back means deploying the old version's images and restoring the pre-upgrade backup. **Its `Down` is
lossy**; read §4.1 before planning any way back.

`20260906_credential_library_contract` takes down what no longer has a reader: the two ciphertext
columns on asset accounts (login secrets now live in the credential's secret versions), the shared
group column on the pending credentials and on the batches (sharing is now expressed by the
credential itself), and the index on the account group column. **It is a separate version rather
than an addition to the previous one**, because the previous one has already been applied on
databases that carry it, and appending statements to an applied migration would leave the code
declaring a shape the database does not have. It drops columns only, with no data conversion, so
its duration is independent of the volume held. **Its `Down` is lossy**; read §4.1 before planning
any way back.

`20260908_role_state_checkpoint` adds four nullable columns to the audit checkpoint table, so that a
checkpoint also notarizes the role assignments in force at that moment (a hash of the snapshot, the
snapshot, a count, and whether it reconciled). It creates no table, index, or constraint. **It only
adds columns, with no data conversion and no backfill**, so its duration is independent of the volume
held. **Checkpoints notarized before the upgrade stay empty**, which is the honest statement that those
periods do not cover role assignments; they are not backfilled, because writing today's snapshot into
a past checkpoint would sign, on history's behalf, a claim history never made. **Its `Down` is
lossy**; read §4.1 before planning any way back.

`20260908_group_role_mapping` adds the data layer for mapping external directory or identity provider
groups onto roles in this system: a source column on the user-role association (whether a role was
assigned by an administrator, granted by a group mapping, or both), two new tables (the mapping rules
an administrator maintains, and the mapping facts each login path recomputes), a group membership
attribute name on the directory settings, three group observation snapshot columns on the account
table, and a group claim name plus three claim mapping columns on the identity provider settings,
together with six foreign keys and three indexes. **It is purely additive with no data backfill**:
every added column is nullable or carries a default, so its duration is independent of the volume
held. **Existing rows on the user-role association are all defaulted to "assigned by an
administrator"**, which is what they are — before this column existed there was no other way for a
role to be granted. **Every one of the new configuration columns means "not configured, behaviour
unchanged" while it is empty**: an empty group attribute name or group claim name means this
deployment does not let external groups decide roles, and the three claim mapping columns fall back
to the parsing already in use. A deployment that configures none of them behaves exactly as it did
before the upgrade. **Its `Down` is lossy**; read §4.1 before planning any way back.

`20260909_policy_groups` adds the data layer for policy groups and the compliance map: four new
tables (a policy group, the clauses in it, each clause's requirements on individual security
settings, and the organization's notes and manual confirmations) plus one unique index. **It creates
tables only**: it touches no existing table, adds no column, converts nothing and backfills nothing,
so its duration is independent of the volume held. The built-in groups' content is written by a seed
at startup, not by the migration, and the four tables are empty until then. A deployment that opens
none of the new pages behaves after the upgrade exactly as it did before. **Its `Down` is lossy and
part of that loss cannot be restored**; read §4.1 before planning any way back.

`20260913_kek_topology` creates one single-row table for the delegated key topology: the custodian,
its address, the Transit key name, the AppRole role identifier and the service region, together with
who last changed them and when. The custodians' secrets are not in it and are in no other stored
place. **It creates one table**: it touches no existing table, adds no column and backfills nothing,
so its duration is independent of the volume held. The table is empty until the first startup reads
the non-secret values out of `.env` (§2.0) or an administrator sets them on the key management page.
**Its `Down` is lossy**; read §4.1 before planning any way back.

`20260921_alert_rule_direction` adds a direction column to the alert rules (input or output, with a
value range constraint). Existing rules all take the default, input, so they keep matching what is
typed exactly as before. In the same step it inserts the two built-in output rules (possible card
numbers and private key headers in output), skipping any name that already exists. **It backfills
nothing and rewrites no existing rule**; the alert rule table is small, so its duration does not depend
on how much data the deployment holds. **Its `Down` is lossy**; read §4.1 before planning any way back.

`20260921_agent_audit_actions` widens the action column of the audit log from 20 to 32 characters, so
that the longer action names of the automated operator channel fit. **It is a pure type widening, with
no data conversion and no backfill**; existing audit rows are untouched. Under PostgreSQL's usual
behaviour, a type widening like this typically does not need to scan or rewrite existing rows, so its
duration is typically independent of the volume held. **Its `Down` refuses to run**; see §4.1.

`20260921_identity_agent_principal` gives accounts a kind (a person or an automated operator), an owner
reference that an automated operator must have and a person must not, and the time a probe breaker
tripped and is awaiting release. It creates the agent token table (named, expiring tokens stored only
as a hash, with who created and revoked each one, a revocation note, and the time and reason it was
suspended) and adds two reference columns to sessions (the token a session was opened with, and the
access request it belongs to). **Existing accounts all become persons and existing sessions keep both
references empty; nothing is backfilled.** Under PostgreSQL's usual behaviour, adding a constraint scans
the table's existing rows to check them, so this may take longer as the number of accounts and sessions
grows; no existing row is rewritten. **Its `Down` refuses to run**; see §4.1.

`20260921_principal_integrity` rebuilds one partial unique index on the audit failure events and adds
another, so that the principal state integrity check can keep one open failure interval per table it
watches, while every other mechanism keeps at most one. **It changes no column and touches no data**;
its duration follows the size of the audit failure event table, not the session or audit volume.
**Its `Down` refuses to run**; see §4.1.

`20260921_access_request_items` splits an access request into items, one per requested asset. It adds
the account that carries out the request and the closing time to access requests, and creates the item
table (asset, accounts, status, approved window, who decided, revocation, and a snapshot of the access
policy in force) with its indexes. **In the same transaction it converts every existing access request
that is not deleted into exactly one item**, carrying over its status (a request that was revoked,
cancelled or expired becomes a revoked item), approved window and decision; converted items carry an
empty policy snapshot. It then checks that every request got exactly one item; on any mismatch it stops
and the whole transaction is rolled back, leaving the database as it was. The rule that allows only one
pending item per requester and asset is installed after that check. **Its duration grows with the
number of access requests**, which in a typical deployment is far smaller than the session and audit
volume. **Its `Down` refuses to run**; see §4.1.

`20260921_access_request_item_decisions` ties decisions to items: it adds to each item the
authorization ticket it produced and the revocation note, adds an item reference to approval votes, and
rebuilds the one-vote-per-approver rule so that it applies per item, with a separate rule for votes that
carry no item. **In the same transaction it fills these from the existing data**: each item takes the
ticket and note of its request; an item still without a ticket is linked to one only when exactly one
ticket matches its executing account, asset and approved window, and is left empty rather than guessed
when several match; each existing vote is linked to the item for its request's asset. **Its duration
grows with the number of access requests and votes.** **Its `Down` refuses to run**; see §4.1.

`20260921_agent_audit_ledger` creates the evidence layer of the automated operator channel: three tables
(the tool call ledger, each row carrying an integrity code and key version; the task reports and their
versions; and the probe events, that is, references to assets outside the operator's reach), four
columns on sessions (the kind of actor, on whose behalf, the owner, and the time the session was ended
by a revocation) with a value range constraint, a subject column on alert rules (all, persons or automated
operators), and four columns on audit checkpoints for the tool call range, row count and aggregate hash.
**It is purely additive with no backfill**: existing rules default to all and keep matching everyone as
before, and checkpoints notarized before the upgrade keep the new columns empty. Under PostgreSQL's usual
behaviour, adding the session constraint scans the session table's existing rows to check them, so this
may take longer as the number of sessions grows; no existing row is rewritten. **Its `Down` refuses to
run**; see §4.1.

`20260921_agent_breaker_alert` lets the alert table hold the probe breaker's alert: it widens the alert
kind column from 20 to 32 characters, adds the new kind to its value range, and allows the session
reference to be empty for that kind only. Existing alerts are not changed. Under PostgreSQL's usual
behaviour, widening the column and re-adding the value range constraint scans the alert table's existing
rows to check them, so this may take longer as the table grows; nothing is rewritten. **Its `Down`
refuses to run**; see §4.1.

`20260921_agent_visibility_exposures` creates one table recording, per automated operator and asset,
when the asset was first and last shown to that operator. **It creates a table only and backfills
nothing**, so its duration is independent of the volume held. The record starts at this upgrade and
does not reconstruct what was shown before (see "Agent audit chain: verification and rollback
boundary" below). **Its `Down` refuses to run**; see §4.1.

`20260921_agent_subject_rules` changes no schema. It inserts the two built-in rules that apply to
automated operators only and block the command (lateral movement, and reads of sensitive paths such as
SSH keys and the shadow file, on SSH and Kubernetes sessions), skipping any name that already exists, so
a rule an administrator already keeps under that name is left as it is. Its duration is independent of
the volume held. **Its `Down` refuses to run**; see §4.1.

`20260922_agent_session_token_name` adds one nullable column to sessions: the name of the agent token a
session was opened with, recorded when the session is created. **Existing sessions keep it empty;
nothing is backfilled**, and its duration is independent of the volume held. **Its `Down` does
nothing**; see §4.1.

`20260923_agent_lateral_rule_pattern` changes no schema. It updates the built-in lateral movement rule
to the current pattern only where the stored pattern is still one of the previously shipped factory
values; a rule an administrator has edited is left alone (what the new pattern matches is under
"Upgrading to 1.11.1" in §2.0). It touches at most one row, so its duration is independent of the
volume held. **Its `Down` does nothing**; see §4.1.

`20260924_agent_tool_call_args_retained` adds two columns to the tool call ledger: the original
arguments of a call whose arguments had sensitive spans masked, stored encrypted, and a marker saying the row was recorded with them. The
marker is part of what the row's integrity code covers, and reading the original arguments is a
separate action that is audited before anything is decrypted. **Existing ledger rows keep the
arguments empty and the marker false; nothing is backfilled and no existing row is signed again**, so
its duration is independent of the volume held. **Its `Down` does nothing**; see §4.1.

`20260924_sensitive_reveal_alert` adds one kind to the value range of the alert table: the alert raised
when someone opens protected original content (a clipboard record, or the original arguments of a tool
call) while the security policy that asks for it is on. That policy is off by default, so nothing
changes until an administrator turns it on. Existing alerts are not changed. Under PostgreSQL's usual
behaviour, re-adding the value range constraint scans the alert table's existing rows to check them, so
this may take longer as the table grows; nothing is rewritten. **Its `Down` refuses to run**; see §4.1.

`20260929_notification_channel_min_severity` adds a push threshold column to the notification channel
table, with a value range constraint (`low`, `medium`, `high`). **Existing channels get `low`, which means
all alerts, so every channel keeps pushing exactly what it pushed before the upgrade**; nothing is
backfilled. The channel table holds a handful of rows, so the constraint check is immediate.
**Its `Down` is lossy**; see §4.1.


`20260930_identity_group_mappings` creates the shared external-group dictionary, user-group mapping rules, and per-rule role and user-group support tables. It also adds the manual flag to effective user-group members and links existing role rules to dictionary entries. Existing members are marked manual. Existing role mapping facts gain support from every enabled rule for the same source and role; facts with no such rule are removed and recorded in migration audit. The migration does not advance credential epochs, revoke refresh credentials, or force sign-out. Stop the service and take the required backup before starting the new backend. A failed migration rolls back and prevents startup; repeat runs are idempotent. After startup, review the migration report for over-attributed support and facts removed without a rule. The next successful sign-in recalculates actual group support. Restore the pre-upgrade backup for rollback.

#### The query console (a feature new in this release, the parts that affect upgrade decisions)

This release opens one more **entry point** for existing mysql, postgres, and mssql assets: alongside the original command line connection, a query console can be opened to write statements on screen, see the result table, and export the result as CSV. Six things to know when planning the upgrade:

- **This is a new entry point, not new authorization.** The server-side authorization decision is **exactly the same** as for the command line: the same one-time connection ticket, the same gate sequence table, the same credential unsealing point. Whoever can open a console is whoever already had connection authorization for that asset.
- **The reachable database scope is the same as the command line's for the same account.** The console uses the same asset account, and what it can see and act on is decided by **the account's permissions on the target**; a command line session could always switch to any database that account can see.
- **Result exports are governed by the existing transport policy.** Exports go through the existing file download capability (`file_download_enabled`), so whoever you have downloads turned off for cannot export results; every export that succeeds, is refused, or is interrupted midway leaves an audit record.
- **Assets gain an allowed databases field, empty by default, and empty means no restriction.** The upgrade fills no value for existing assets, so behavior before and after the upgrade is the same. Once filled, it restricts **what the console can execute against** (the tree lists only databases in the list, and it is confirmed again on switching database and before each execution); it is not database-level access control, it does not parse statement content, and it **has no effect at all on command line sessions**.
- **Concurrent console sessions have a cap** (4 per person, 64 globally). At the cap a new console connection is refused and recorded, existing connections are unaffected, and command line sessions do not consume this allowance.
- **Every unit of execution leaves an audit record** (the statement as written, the target database, the final state and reason code, the row count, the duration, and the transaction state afterwards), in the same table as command line records, with the same retention period and the same export. If the record cannot be written, the execution does not run.

**This release also carries a one-time clipboard content encryption conversion** (`content` → `content_enc`): it needs a codec, so it is not part of the stage 1 migrations above but runs **after the KEK is unsealed (stage 2)**, printing on completion the log line
`[ClipboardMigration] 剪貼簿內容加密轉換完成：<N> 筆既有列已回填，明文欄已移除`.
The conversion uses "does the `content` column exist" for idempotency (a restart after the upgrade does not rerun it), and a failed backfill rolls the whole segment back and keeps the plaintext column (fail closed). **It does not run before the KEK is unsealed**, so with interface-entry mode (mode B) it is only reached once the unseal is done.

**This release also carries a one-time credential secret conversion**, and it runs **after the KEK
is unsealed (stage 2)**, not with the stage 1 migrations above. It does two things in one
transaction: it re-binds the column identity of the ciphertext that stage 1 moved into the secret
version table, and it then decides, by comparing the decrypted values, which of the existing
implicit sharing relationships are genuinely the same secret. Both need a key, which is why neither
can be in stage 1. On completion the log prints
`[CredentialSecretConversion] 完成：改綁密文 <N> 筆、合併共用 <M> 組、標記待處理 <K> 組`
followed by `[PostUnsealMigration] credential_secret_conversion 完成`.

**Confirm those two lines before declaring the upgrade complete.** A failure rolls the whole segment
back, writes no completion marker, and is retried on the next start — but **it does not stop the
service from coming up**. Each failed attempt also writes an audit row (resource `credential`, action
`migration`, status failure) naming the stage it stopped at and how much is left to convert, so a failed
upgrade is still discoverable afterwards; the error text itself stays in the startup log. Until it has succeeded, the moved ciphertext is still bound to its old
column identity, so connections to managed assets fail to obtain their credentials, loudly and
visibly. The usual cause is the key not being available; fix that and restart, and the conversion
runs again. Its idempotency is a marker row in `schema_migrations`
(`20260906_credential_secrets_converted`), not a column shape, so a restart after a successful run
does not repeat it.

Credentials whose group could not be proven identical are left as they were and marked for
attention: their note is prefixed with `[MIGRATION_GROUP_MISMATCH:<group>]`, which shows on the credential's
detail and can be cleared by an administrator, and one audit row is written per group (resource
`credential`, action `migration`) listing the credential ids and why the group was left alone, whether
the secrets themselves differ or only the credential's attributes do (account name, secret type,
authentication method, protocol family), which is how to find them: the
credential library's search box matches names and account names, not notes. Those hosts keep working; the mark says that the system could not confirm they share one
secret, not that anything is broken.

#### Rotation evidence reports (a feature new in this release, the parts that affect upgrade decisions)

This release adds a report that can be produced on a schedule: taking the asset accounts registered in the system as its population, it states each account's applicable number of days, the last successful credential change, the days remaining, and the status, for auditors to check against. Seven things to know when planning the upgrade.

- **The upgrade changes no existing behavior.** The new security policy key ships at 0 (off), the day override column on credential change plans defaults to 0 (use the global value), and with no schedule no report is produced. The "My exports" tab of the download center and the existing export behavior are untouched.
- **The backend image grows by about 21 MB.** The report PDF needs a font set that renders Traditional Chinese and Japanese correctly, and that font is compiled into the backend binary, so the image grows accordingly (about 20.6 MiB measured). Allow for it in pull times and disk quota.
- **One more menu item and one more download center tab.** The report page sits under the "Audit" group and is visible only to roles that hold `audit:view` (the built-in super administrator and auditor templates do); the download center gains a "Rotation reports" tab listing report artifacts. The position, name, and path of existing menu items are unchanged.
- **The download rules for reports differ from those for evidence packages, deliberately.** An evidence package is bound to its requester in person (because it contains recordings and clipboard plaintext); a report contains no recording, no clipboard content, and no credential material, its content is entirely a projection of facts already open to auditors, and a scheduled report has no natural person requester to bind to, so **anyone with audit view permission can list and download it**. The rules for evidence packages are untouched. Every download leaves an audit record as usual.
- **Report artifacts and evidence package artifacts land in the same directory** (`EXPORT_ARTIFACT_PATH`, default `/var/lib/custodexa/exports`), and **the backup scope is unchanged**: that directory is still not a backup target. The facts a report states all come from the database (accounts, credential change records, policy settings), and the backup contains those facts; producing it again gives a new report, with a new production time and a new signature, not the same document.
  What differs is the retention period: evidence packages are fixed at 24 hours, while a report's retention period comes from the schedule (1 to 3650 days), so peak usage of that directory is higher than before the upgrade. Count it into your disk planning.
- **Report artifacts live in the backend container's export staging directory, and disappear on a container rebuild while no volume is mounted.** The default compose configuration mounts neither a volume nor a bind mount for that directory, and a container rebuild (including the upgrade steps in this SOP) clears the artifacts in it. To have reports actually last for the retention period set on the schedule, mount that directory as a volume or a bind mount, or enable offsite storage; with neither, the retention period only holds while the container lives. Starting with 1.13.0 the default compose configuration mounts this directory at `${DATA_PATH}/exports`; when upgrading from an earlier version, move the existing artifacts out once as described in §2.5.
- **The report has two boundaries in what it states, and auditors should know them before reading it.** First, the population contains only asset accounts **registered in the system**; the system does not probe target hosts. Second, the "shared credential" marker comes from the credential library: an account is marked shared when it logs in with a shared credential, whether that credential was created by an administrator, produced by a batch change, or merged by this release's one-time conversion from accounts proven to hold the same secret; accounts whose grouping could not be proven are not marked (§2.5). Both points are written on the report's own scope note.

#### Windows local account credential change (a feature new in this release, the parts that affect upgrade decisions)

This release lets Windows hosts registered as rdp (and Windows hosts registered as ssh) be covered by credential change plans: an asset gains a "credential change channel" setting, the channel being either WinRM (NTLM authentication, message-layer encryption) or SSH to PowerShell, and the credential change command is always PowerShell's `Set-LocalUser`, acting on local accounts only. Four things to know when planning the upgrade.

- **The upgrade changes no existing behavior.** After the upgrade the channel column is "not configured": ssh assets change credentials over the existing SSH path as before, rdp assets keep not changing credentials (when a plan covers one it is recorded as skipped, with the reason being no credential change channel configured), and other protocols are unchanged. To change credentials on a Windows host, an administrator has to configure the channel on that asset's form; nothing is enabled automatically.
- **The backup scope is unchanged.** The channel settings (including an uploaded CA certificate) live in the asset table in the database and travel with the database backup in §2.1; there is no new location and no new environment variable.
- **The backend container has to be able to make outbound connections to the target host.** The WinRM channel connects to the target's 5985 (http) or 5986 (https) port (an asset can set another port), and the SSH channel connects to the target's SSH port (22 by default for an rdp asset, configurable). The credential change transport **does not read proxy environment variables and does not follow HTTP redirects**, so a network topology that requires a proxy or a redirect to reach the target cannot connect.
- **A few more fields in the frontend, with no path changes.** The rdp section of the asset form gains a "credential change channel" block (and the ssh section gains a "Windows OpenSSH" switch); the asset dropdown on a credential change plan lists only assets with a channel configured; execution records gain a "channel" column showing the credential change channel currently configured on that asset, rather than the one taken at execution time (the record itself does not store the channel, so if an administrator changes the channel afterwards, old records show the new value). No menu item and no API path is added.

##### Prerequisites on the Windows target

Below is the state the target host has to be in. Every line corresponds to a mechanism this product actually exercises; settings this product does not use are not listed.

| Item | Requirement | Why |
|---|---|---|
| WinRM service and listener (WinRM channel) | Enabled, for example `Enable-PSRemoting -Force` (add `-SkipNetworkProfileCheck` on a machine whose network profile is Public); the firewall permits 5985 (http) or 5986 (https) | The product establishes a session against that listener over WS-Management |
| `LocalAccountTokenFilterPolicy` (WinRM channel) | The DWORD under the registry key `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` set to `1` | A credential change signs in with the credentials of the account being changed. Without this, a local administrator account other than the built-in Administrator receives a UAC-filtered restricted token on a network sign-in, and the WinRM service refuses at session creation, so the credential change command is never sent; that run is recorded as failed (the reason code follows the form of the target's refusal, either credentials rejected or the session could not be established), the candidate is cleared, and the system does not retry. This product's automated regression is always run on a host with this set to `1`, and the actual outcome without it has not been measured. Whether the SSH channel, whose token is created by the OpenSSH service, is affected by this setting has not been verified in this release; setting it on the same host is recommended either way |
| `WSMan:\localhost\Service\AllowUnencrypted` | **Leave at the default `false`**; do not turn it on for this product | The product applies NTLM message-layer encryption to every message, and the default configuration works. If a target accepts only unencrypted requests, the product refuses to connect and records "WinRM encryption unavailable"; it does not fall back to plaintext |
| `WSMan:\localhost\Service\Auth\Basic` | **Leave it off** (some versions default it on; check) | The product does not use Basic, and the transport refuses to send any request carrying a Basic header; leaving it on is only one more attack surface |
| `WSMan:\localhost\Service\Auth\Negotiate` | Leave at the default, on | The NTLM handshake goes through the Negotiate header; turning it off on the target simply means no connection, with no fallback path |
| The account whose credentials change | A local account, a member of the local Administrators group; the account name follows the Windows local account rules (length 1 to 20, none of `" / \ [ ] : ; \| = , + * ? < >`, no leading or trailing whitespace), and names containing non-ASCII characters or `@` work as usual | The account signs in with its own credentials and changes its own password; the account name is validated locally against the same rules before anything is sent, and one that fails is recorded as failed without touching the remote host. Domain accounts (`DOMAIN\user`) are not supported in this release |
| PowerShell with `Set-LocalUser` (the `Microsoft.PowerShell.LocalAccounts` module) | Available; Server 2012 R2 and earlier do not have this command and are not supported in this release | The credential change command is `Set-LocalUser`, executed by the 64-bit `powershell.exe` (the module is unavailable in a 32-bit host) |
| OpenSSH Server (SSH channel) | Enabled with the SSH port permitted; the default shell may be cmd or PowerShell | The command calls `powershell.exe -NoProfile -NonInteractive -EncodedCommand` explicitly and does not depend on the default shell. The host key is recorded through the existing trust-on-first-use mechanism: the first connection to an address that has no earlier record is trusted and recorded. After that, if the host presents a key that differs from the record (for example after the asset is moved to another address or the host is reinstalled), password changes and rotations stop until a super administrator resets the host key of that asset. Trust on first use cannot tell whether the host reached on that first connection is the intended one |

**`TrustedHosts` does not need to be configured.** `WSMan:\localhost\Client\TrustedHosts` is a client-side setting on the initiating Windows machine, used to let a Windows client use Negotiate against a non-domain host; this product's client is not Windows and does not read that setting, so requiring it would only be one more change with no effect on the outcome.

##### The three certificate verification modes for https (5986)

When the WinRM channel uses https, a server certificate verification mode has to be chosen on the asset. There is no default, and it cannot be saved empty:

| Mode | Behavior | Inventory and badge |
|---|---|---|
| `system` | Verifies the target certificate against the trust anchors of the backend container's operating system | No risk |
| `ca` | Trusts only the CA certificate uploaded on that asset (PEM, checked as parseable on save); a listener certificate issued by an internal CA goes here | No risk |
| `insecure` | Does not verify the certificate | Marked `winrm_tls_insecure` |

http (5985) has no TLS, the payload still carries NTLM message-layer encryption, and the inventory and badge mark it `winrm_http_ntlm`. An https connection whose certificate is not trusted **is never downgraded automatically** to `insecure`: that credential change fails before the command is sent and is recorded as failed (the session could not be established, the remote host is untouched, and the candidate is cleared), changing the mode means going back to the asset form, and the system does not retry on its own.
The minimum TLS version is 1.2. You provide the target's listener certificate (which needs the Server Authentication usage); the product does not sign one for you.

##### Boundaries when reading credential change records (know these before auditing them)

- The new password and the current password are delivered only over standard input, never on a command line and never in script text; but they exist briefly in plaintext in the PowerShell process memory on the target, which follows from the `Set-LocalUser` interface.
- The semantics of the three record states match the Linux path: failed means the remote host definitely did not change, unverified means the remote state is unknowable (the candidate is kept and the system retries), and success means a separate connection with the new password verified it (a fixed retry sequence of three: immediately, after 2 seconds, then after another 5 seconds). The dividing line is whether the credential change command was sent: a failure before it is sent (cannot connect, session creation timed out (WinRM 30 seconds, SSH dial 10 seconds), certificate not trusted, credentials rejected) is always failed with the candidate cleared; only an interruption or timeout after it is sent (the command's 90 seconds, the same for both channels) is unverified.
- The credential change script verifies itself on the target: right after setting the new password it verifies locally on that host that the new password can sign in, and if it cannot, it changes the password back on the spot. When the script leaves the host, the host is on either the verified new password or the original one; the run that changed back is recorded as failed (the reason being the target's self-verification failed and it rolled back, the candidate is cleared, and the host is still on the original password), and the extreme case where changing back also failed is recorded as unverified (the reason being the target's self-verification failed and the rollback failed, the candidate is kept, and the system retries).
  When the host's local verifier is unavailable (the script calibrates it with the original password first, and does not trust it if the calibration fails), the script neither self-verifies nor rolls back, and the credential change outcome is decided by the reconnection verification in the previous point.
- The script's outcome is taken from the result marker it prints on standard output, not from the exit code the host shell reports, and the record semantics are the same for both channels (WinRM and SSH). A run where the marker is not received and the script exited non-zero, or where the marker's value is not in the contract table, is recorded as unverified (the reason being the remote state is unknowable, the candidate is kept, and the system retries); it is not recorded as failed.
- While a candidate is kept, later credential changes for the same account are skipped as "candidate awaiting verification." Once you have confirmed the host is still on the original password, an administrator can clear that candidate on the "unverified credentials" tab of the credential change plan page, after which credential changes resume; clearing is irreversible, and if the host is in fact on the new password, after clearing it can only be reset through an out-of-band route such as the host console.
- Only one WinRM request is in flight at any moment (serialized process-wide), so batch credential changes do not run in parallel; each account on each host is handled in turn.
- This product's automated regression for the Windows credential change path runs over the loopback network on a single Windows Server host (which is both client and target). Cross-host network topologies, internal CA certificate chains, and hosts on Server 2012 R2 or earlier are outside its range; before going live, trigger a plan manually against one representative host and confirm the record is success (item 10 of §2.7).

#### Changing Linux and Unix account passwords through the bastion service account (new in this release, the parts that affect upgrade decisions)

When an asset has a bastion service account configured, password changes that target an account (change plans and batch changes whose secret type is password, over the SSH channel for Linux and Unix hosts) are carried out by the service account: the platform signs in as the service account and changes the target account's password. The target account no longer needs a working sudo rule or a valid old password. Key rotation, Windows hosts, whole-credential changes of a shared credential, and the other paths that change a credential as a whole behave as before: the account signs in with its own old secret and changes itself.

- **What to set up on the target host.** From 1.29.0 the platform can set up a key-based service account for you; see [Preparing hosts for the bastion service account](#preparing-hosts-for-the-bastion-service-account). When you prepare the host by hand, three ways are supported, chosen by the service account itself. (1) The service account is `root`: nothing to configure. (2) A key-based service account: allow it to run the password-change program as root without a password, for example `custodexa-exec ALL=(root) NOPASSWD: /usr/sbin/chpasswd`. (3) A password-based service account: allow it to run the same program as root and let sudo ask for a password, for example `custodexa-exec ALL=(root) /usr/sbin/chpasswd`. The platform runs the program directly and never through a shell, so this single rule is all that is needed.
- **What this rule means.** The rule can change the password of any account on the host, root included. Granting it is equivalent to handing the service account root. The product does not claim to restrict what the service account does, and it does not detect the service account being used outside the platform.
- **Password-based service accounts.** The platform first tries the rule without a password and sends the service account's password only when the host asks for it. The host's sudo must check the service account's own password. If sudo is set to check another password (for example root's or the target user's), or is connected to another verification such as a one-time password, a failed check makes sudo read the next line, which contains the new password, as another password attempt. Use a key-based service account in those environments.
- **Shared password-based service accounts.** Every change signs in to the host with the same password, and elevation sends it again. If any one host is compromised, the attacker can obtain the password at the next change and use it to sign in to every other host that mounts the same credential. When one credential is shared across hosts, use a key generated by the platform.
- **Failures never fall back.** If the service account cannot sign in, is not allowed to run the program, has no usable secret, or the target account does not exist, the record says so and names the service account; the platform does not retry with the target account's old password. Skipped runs (the service account is being rotated itself, or was replaced during the run) are handled by the next run.
- **Rotating the service account itself.** A password-based service account is rotated with the same single `chpasswd` rule; a key-based one only rewrites its own `authorized_keys` and needs no sudo. From 1.29.0, the new public key keeps the restrictions of the old line when that line is found on the host. After rotating, check the hosts where the restriction matters; see [Restricting source addresses](#restricting-source-addresses).
- **Reading the sudo rules during an inventory.** When an asset has a service account, the host account inventory signs in as the service account instead of the default account. A `root` service account needs nothing more. A service account that is not `root` can read the account and group lists as before, but cannot read the sudo rules unless the host has one more rule that only reads them, for example `custodexa-exec ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d` (a password-based service account uses the same rule without `NOPASSWD:`; take the path of `tar` from `command -v tar` on the host). With the arguments written exactly as shown, this rule can only read `/etc/sudoers` and `/etc/sudoers.d`. Without it the inventory still completes, and its result is marked as possibly incomplete instead of claiming that no rule was found. Copy the arguments exactly as shown. Do not omit the arguments, do not use wildcards, do not add SETENV, and do not keep TAR_OPTIONS through env_keep or disable env_reset. Any of these lets the account run tar with arbitrary options, which is equivalent to giving it root.
- **Test sign-in.** On the asset's service account section, **Test sign-in** signs in to the host as the service account and runs the password-change program once with no account in its input, so no password is changed. It reports whether the sign-in works and whether the account may run the program, and for a service account that is not `root` whether the sudo rules can be read. The host's login log and sudo log show this run. Repeated failures in a short time, especially with a password-based service account, can trigger the host's account lockout setting; the platform limits the rate of test sign-ins together with inventories started as the service account, but it cannot know the host's lockout threshold. A host whose fingerprint does not match the record is refused before any credential is sent.
- **Upgrade impact.** Assets without a service account change nothing. Once one is configured, password changes that target accounts on that asset go through the service account, and a failure does not fall back to the account changing itself. Records gain an execution-method column and a snapshot of the service account.
- **The backup scope and the upgrade steps are unchanged.** The new columns are in an existing table, and the sign-in test results are in one new table of the same database.

#### Preparing hosts for the bastion service account

From 1.29.0, the platform can prepare Linux hosts that it manages over SSH: it creates the bastion service account, installs its public key and writes its sudo rules. This is the recommended way. For Unix hosts, and for Linux hosts that do not meet the requirements below, prepare the account by hand as described at the end of this section.

You can do this in the web interface. From 1.30.0, a personal API token can also set up a service account, test its sign-in, and start, view, cancel or retry deployment jobs. Before you give a token this ability, read [What a read-write token can make the platform do](./deployment-topology-limits.md#what-a-read-write-token-can-make-the-platform-do).

##### What each action does

| Action | What happens |
|---|---|
| **Create on the host** | Creates the account, installs the platform's public key and writes the sudo rules. If the host already has an account with the same name that is not from this deployment, it stops and changes nothing. |
| **Take over this account** | For one host at a time. Adds the platform's public key and sudo rules to an account that already exists. Its password and other keys stay. |
| **Redeploy** | Writes the current public key and the sudo rules again. An account that is missing on the host is created again. **On an account the platform created, all other keys are removed.** On an account that was taken over, they stay. |
| **Remove from host** | Removes the rule file the platform wrote and the platform public keys it can identify. A rule file whose content does not match stays on the host. **It can also delete the account with its home folder, whichever source the asset shows.** Check the account on the host and back up its data first; see [Removing the account from a host](#removing-the-account-from-a-host). |
| **Attach a shared credential** | Sets the service account of several assets on the platform, with one credential from the library. Writes nothing to the hosts; see [Using a shared key you already have](#using-a-shared-key-you-already-have). |
| **Clear** | Changes only the platform. The account, key and rules stay on the host, and **Remove from host** is no longer available for it. |

An account the platform creates is named `custodexa-exec` unless you choose another name. It has no usable password, and its home folder is open only to itself. The platform also tries to turn off the password and account expiry set for it on the host itself; hosts with an expiry policy have not been verified. Its comment field holds `Custodexa executor` and an identifier. The platform recognizes the account by this field, so do not edit it.

The sudo rules are in `/etc/sudoers.d/custodexa-executor`. The paths are looked up on each host:

```
custodexa-exec ALL=(root) NOPASSWD: /usr/sbin/chpasswd
custodexa-exec ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d
```

The first rule is equivalent to root. The second only reads the sudo settings for the inventory.

**Redeploying resets an account the platform created.** Only the platform's public key stays in `.ssh/authorized_keys`, and `.ssh/authorized_keys2` is deleted, so keys you added yourself stop working. The home folder permissions, the password field and the expiry settings are written again. Use this account only for the platform. If someone signs in to it with another key, give them another way in before you redeploy.

**Only a check that fails before the first write guarantees an unchanged host.** The platform first checks the host, then writes the account, the public key and the sudo rules in that order. Once writing has started, a failure can leave part of the work done; see [When a job fails](#when-a-job-fails). After a successful write, the platform tests the sign-in, and runs an inventory if you selected it.

##### Deploying to one host or to many

Read the requirements and the notes on the sign-in account below first.

For one host:

1. In **Assets**, open the asset. In its **Bastion service account** section, choose **Create on the host**.
2. Under **Sign in to the host as**, choose an existing account that is root or can use sudo. Check the account name. Under **Where the key comes from**, choose **Create a key for this host** or a shared key.
3. If you need them, select **Only allow sign-in from the platform's source addresses** and **After the test sign-in passes, take an inventory of this host's accounts**.
4. Choose **Start**. Progress and the result appear in the same section. The work goes on if you close the asset.
5. Check that **On the host** shows **Created by the platform** and **Deployed**, and that the test sign-in passed.

If the job stops because the account name exists, the section offers **Take over this account**. Read [Taking over an existing account](#taking-over-an-existing-account) before you use it, or start again with another name.

For many hosts:

1. In **Assets**, select up to 500 hosts, then choose **Bastion service account**.
2. Under **What to do**, choose **Create on hosts**, and choose the key and the options. **Each host's default account** is used to sign in.
3. Choose **Next: pre-check**. Read how many hosts will run, why others are skipped, and how many are connected to for the first time. This check uses platform data only.
4. Choose **Next: confirm and submit**, and submit. The job page under **Account deployment** shows the result of each host.
5. Correct the cause on the hosts that failed, then choose **Retry…** on the job page. A batch does not take over existing accounts. Handle those hosts one at a time from the asset.

##### Using a shared key you already have

If your team has already prepared the same account on many hosts, or wants to use one key for all of them, store the key once and attach it to the assets. Attaching sets the bastion service account on the platform only. It writes nothing to the hosts.

1. In the **Credential library**, create a shared credential for SSH with the account name and the private key. A password also works.
2. Attach it in one of these ways:
   - **Together with new assets.** In the import file, enter the ID of the credential in the column `executor_credential_id`. The column is optional and only for `ssh` assets. The account name comes from the credential. The import does not connect to any host and starts no job, and if one row fails, nothing is created. The row number in an error message is the one the spreadsheet shows, also when the file has empty rows.
   - **To assets you already have.** In **Assets**, select up to 500 hosts, choose **Bastion service account**, then **Attach a shared credential**. Hosts that already have a bastion service account are skipped, not overwritten. **After attaching, run the test sign-in and inventory** is selected by default. Clear it if the accounts are not ready on the hosts.
3. Confirm the total number of hosts that will use the credential. The number includes the hosts that already use it and those waiting in other jobs. If it changes before you submit, nothing is written and you confirm the new number.
4. Continue according to the state of the hosts:
   - The account is ready: choose **Test sign-in and inventory only** for the hosts that have not been tested yet.
   - The account does not exist yet: choose **Redeploy**, and the platform creates it with this key. This needs a private key whose public key is stored in the credential, and an account name of up to 32 lowercase letters, digits, hyphens and underscores that starts with a letter or an underscore. For any other credential, prepare the account by hand.

Both ways need the permission to manage bastion service accounts for the target assets, and the permission to attach the credential. If a permission covers only some nodes, an import needs at least one node it covers for every asset that fills in the column. This applies to each of the two permissions. Otherwise the whole import is refused.

- **The credential opens every host it is attached to.** Anyone who obtains it can use it on all of them. A key for each host limits this to one host.
- **The test sign-in connects to the hosts.** On a host without a recorded fingerprint, the platform records the one it sees and signs in with this credential; see [The sign-in account](#the-sign-in-account). With a password, the password itself is sent.
- **A refused password stops the job only after five hosts in a row**, counted in the order they finish. The hosts still waiting are then not attached. A host that signs in, or that cannot be reached, starts the count again, so in a mixed batch many more hosts can receive a wrong password. If a directory service checks the account for all hosts, the refusals can add up there and lock the account. Try a few hosts first, and check the password before you retry.

##### Host requirements

- **Programs.** `sudo`, `visudo`, `chpasswd`, `tar`, `flock`, `timeout` and the usual account tools (`useradd`, `usermod`, `chage`, `userdel`, or the BusyBox versions) are installed. Basic system tools such as `awk`, `sed`, `stat` and `readlink` are needed too. `timeout` must support `-k`, and `mv` must support `-T`. The BusyBox in Alpine 3.13, 3.14 and 3.15 lacks at least one of them. `/run` or `/root` must belong to root and be writable. When a program is missing, the job stops, and the host's message names it.
- **sudo settings.** `/etc/sudoers` includes `/etc/sudoers.d`, that folder belongs to root, and `visudo -cf /etc/sudoers` reports no error.
- **Owner of the program paths.** `chpasswd`, `tar`, and every folder on the way to them must belong to root, and neither the group nor others may write to them. If a part of the path is a symbolic link, the link itself must belong to root, and the file or folder it points to must meet the same conditions. Otherwise whoever can write there could replace the program and become root through the passwordless rule. The platform stops in that case. Correct the owner and permissions, then retry.
- **Free names, for a new account.** No account, group or home folder with the chosen name exists, and the place for home folders can be written to. If the host also takes accounts from a directory service, check that the directory has no account with that name.
- **SSH server settings.** `AllowUsers` and `AllowGroups` let the service account in, and `AuthorizedKeysFile` still points to `.ssh/authorized_keys` in the home folder. Otherwise the account is created but its test sign-in fails.

These settings on the sign-in account's sudo are not supported: a second factor, `noexec`, `requiretty`, and a default target user other than root. A startup file that waits for input, such as one line in `.bashrc`, also stops the deployment. For the sudo rule the account needs, see [When the platform cannot get root](#when-the-platform-cannot-get-root).

The following have **not been verified**. Do not plan on them as supported:

- Real hosts, physical or virtual. All tests so far ran in arm64 containers
- SELinux in enforcing mode, on CentOS 7 and on any other host
- Hosts with password or account expiry policies
- x86_64 hosts

##### Tested distributions

Creating the account, the test sign-in and removing the account all passed on each of these. The tests ran in arm64 containers, not on physical or virtual machines, and the account used to sign in had passwordless sudo. x86_64, SELinux in enforcing mode and account expiry policies were not covered.

| Distribution | Version | Architecture | Result |
|---|---|---|---|
| CentOS | 7 | arm64 | Passed |
| Rocky Linux | 9.9 | arm64 | Passed |
| AlmaLinux | 8.10 | arm64 | Passed |
| Oracle Linux | 9.9 | arm64 | Passed |
| Amazon Linux | 2023 | arm64 | Passed |
| Amazon Linux | 2 | arm64 | Passed |
| Ubuntu | 24.04 | arm64 | Passed |
| Ubuntu | 22.04 | arm64 | Passed |
| Ubuntu | 20.04 | arm64 | Passed |
| Debian | 12 | arm64 | Passed |
| Debian | 11 | arm64 | Passed |
| openSUSE Leap | 15.6 | arm64 | Passed |
| Alpine Linux | 3.20.10 | arm64 | Passed |

A distribution or version that is not in this table has not been tested. Try it on one host before you use it on more.

##### The sign-in account

The platform signs in to the host with an existing account to do this work. It uses the asset's default account. When you work on a single host, you can choose another account of that asset. A batch always uses each host's default account. The account must be root or be able to use sudo. If the platform has its password, sudo may ask for that password. If the platform has only its key, sudo must work without a password. The platform does not change this account.

- **The first connection sends its secret.** When the platform has no fingerprint for a host, it records the one it sees and signs in at once with the account's password or key. A password is therefore sent to whatever answers at that address. The check before you submit shows how many hosts this applies to. Make the first connection from a trusted network, and confirm the addresses first. If a recorded fingerprint does not match, the platform refuses before sending any secret.
- **Wrong passwords count toward lockout.** Each action sends the password to sudo at most once, but the host may count one wrong password as two failures. On a host with a low lockout threshold, two failed actions can lock the account. Check the password before you retry.
- **Try a shared account on one host first.** When many hosts use the same sign-in account, confirm the password on one host before you submit the whole batch. A job stops by itself when the five hosts that finished most recently all failed on authentication. A host in between that succeeds or cannot be reached starts the count again. These failures count: the sign-in was refused, sudo refused the password, or a test sign-in with a password was refused. A test sign-in refused with a key does not count. Stopping cancels only the hosts still waiting, and up to two more may be in progress. If every host is refused from the start, up to seven hosts are reached. If some hosts succeed first, the total is higher. If a directory service locks the account centrally, these failures may add up.
- **An account without sudo rights leaves a trace.** The host records an unauthorized sudo attempt and, depending on its settings, may notify its administrator. The check before you submit does not connect to the host, so it cannot tell you this in advance.
- **sudo input and output logging.** If the host records sudo input, the log keeps the whole script the platform sent, including the service account name, its public key, its identifier and any source addresses. When sudo asks for a password, the password goes to sudo itself and is not in this log.
- **Do not rename this account on the platform while a job is running.** The platform may sign in with the new name while the audit record shows the old one.

##### Restricting source addresses

You can limit the service account's key to the platform's addresses. Enter them in **Security Policies → Platform source addresses to hosts**, up to 16 IP addresses or ranges, as the hosts see them. Before writing the restriction, the host checks that the platform's current address is on the list, and stops if it is not.

**The risk.** When a host sees the platform come from a new address that is not on the list that host has, this key can no longer sign in there. Password changes through the service account and inventories stop on that host. A new address inside a range already on the list is not affected.

- **Before a planned change**, add the new address to the policy, then redeploy to the restricted hosts and choose **Apply the current list**. Saving the policy alone changes nothing on the hosts.
- **To recover afterward**, update the policy, then redeploy with the original sign-in account and choose **Apply the current list**. The restriction does not apply to the sign-in account. While you use the restriction, keep that account on the hosts and on the platform.

**After rotating a key, check the hosts where the restriction matters.** From 1.29.0, when the platform rotates an SSH key and finds the old public key line on the host, the new line keeps its options, such as `from=`. This applies to every account whose SSH key the platform rotates, not only to the service account. If the old line is not found, or the new public key is already in the file, this is not guaranteed.

**A restriction that was lost before the upgrade does not come back by itself.** If you had restricted a key on the host yourself and it was rotated before the upgrade, check its line in `authorized_keys`. Restoring it by deploying again applies only the platform's current source list. This does not restore other options you set by hand, or restrictions that differed between hosts. For the service account, first make sure that the list matches what you intended, then deploy to the host from the asset and choose **Apply the current list**. If the account was set up before the upgrade and already exists on the host, you also have to choose **Take over this account**; read [Taking over an existing account](#taking-over-an-existing-account) first. If the list does not match, if you cannot deploy, or for any other account, have the host administrator add the restriction again.

**Replacing the service account is not a rotation.** The restriction is not carried over. Choose it again when you deploy the new one.

##### Taking over an existing account

The account keeps its password and all its keys. Everyone who can already sign in to it can then become root without going through the platform, and the platform's recordings and audit do not show it. This also applies when you take over root or a system account. Before you take over an account, check who can sign in to it. To avoid this, create a new account under another name.

##### Removing the account from a host

**A removal can delete the account with its home folder and everything in it, whether the asset shows Created by the platform or Taken over.** Before you remove, check which account is on the host now and who uses it, and back up the data you need. Do not use a removal to find out what an account is.

- **The comment field is only a hint.** `getent passwd <account name>` prints the account's line. A comment field that starts with `Custodexa executor` does not prove that the account belongs to this deployment. If the command prints nothing or is not available, that proves nothing either.
- **The source shown on the asset may be out of date.** For example, an account that was taken over may have been deleted on the host and then created again by the platform.

During a removal, the platform compares the whole comment field with its record. It also checks that no other account shares the ID or home folder, that nothing is mounted under the home folder, and that no program is running as the account. It compares the ID and home folder with the record only when the asset shows **Created by the platform** and the record holds them. Unless one of these checks actually finds a difference or a conflict, expect the account to be deleted. If the comment field does not match and the asset shows **Taken over**, the platform still removes the rule file it wrote and the public keys it can identify. A rule file whose content does not match stays on the host, and the job can still show success, so have the host administrator check it. If the account is already gone, a home folder it left behind can still be deleted. Files outside the home folder and the account's scheduled tasks are not cleaned up.

Two cases need a step from you:

- **Accounts that were taken over: check the remaining keys.** The platform tries to remove the public key in its deployment record and the one in use now, as far as it can identify them. Earlier public keys can stay, even if no rotation result mentioned them. Also when the job shows success, open `.ssh/authorized_keys` in the account's home folder on the host. Delete only the lines that you can confirm belong to the platform. Keep the others and have the host administrator find out. If the account or the file is no longer on the host, there is nothing to check. Do not mistake a new account with the same name for the original one.
- **An account deleted on the host, then a redeployment that was interrupted.** The host may already have a new account that the platform created. With either source, a removal can delete it with its home folder. It stops with "The account on the host is not the same one (its ID differs)" only when the recorded ID really differs from the one on the host. The new account may have the same ID, or no ID may be recorded. Check the account on the host and back up its data, redeploy until it succeeds, confirm the source that **On the host** then shows, and only then remove. If the redeployment stops because the account is no longer the one that was taken over, have the host administrator find out whose account it is first.

##### Using another name for a deployed account

**Do not change the account name on the platform after the account is on a host.** A change in the credential library applies only to the platform, and the host keeps the account under the old name:

- The platform signs in with the new name, so password changes through the service account and inventories normally fail.
- The asset still shows the earlier test result and **Deployed**. Neither is updated by the change of name.
- **Redeploy** normally stops before it writes anything, because the rule file on the host belongs to the old name.
- **Remove from host** does not remove the account with the old name, its public key or its rules. While the rule file for the old name is still there, the job normally fails and the platform keeps its settings. The message is "The sudo rule file on the host belongs to another account or was edited", or "No account with the current name was found on the host, but something is left behind". The second message does not mean that the account with the old name is gone. The first message can also appear for an account that was never renamed, when `/etc/sudoers.d/custodexa-executor.prev` holds a file that the platform did not write for this account. In that case, have the host administrator deal with that file, and do not change the name.
- **Remove from host can also show success** and clear the setting on the platform, for example when the rule file is no longer there or is an empty file owned by root, or when an account that was taken over was given a name that another account on the host already has. The account with the old name and its public key can still be on the host.

Until this is settled, the platform's public key and the sudo rules for the old name can stay in effect on the host.

To use another name:

1. If the name has already been changed, change it back to the one on the host. Then run **Test sign-in** (shown as **Test again** when there is already a result) and check that it passes. If you cannot change it back, or the test does not pass, stop here and follow the steps below.
2. Choose **Remove from host**. Read [Removing the account from a host](#removing-the-account-from-a-host) first.
3. When the removal has succeeded, choose **Create on the host** and enter the new name. Check that the test sign-in passes.

An account that was taken over normally stays on the host after step 2. The host administrator decides what to do with it.

**If you cannot go back to the old name:**

1. Keep the setting on the platform. Do not use **Clear** yet. If a removal has already cleared it, continue with step 2. The platform may then have no public key to compare with, so leave every line that you cannot confirm to the host administrator.
2. Have the host administrator check the account with the old name, its `authorized_keys` and the rule file. Follow [Withdrawing access by hand](#withdrawing-access-by-hand), and use the old name wherever it says the account name. Do not delete anything whose owner you cannot confirm.
3. Create the account with the new name only after that procedure is complete and the asset no longer lists the old setting. While the rule file for the old name is still there, a deployment with the new name stops.

##### When a job fails

- **"Writing to the host failed: …".** Writing had started, so the account, the public key or the rules may already have changed. Read the host's message, and check the account, its `authorized_keys` and the rule file on the host. Correct the cause, then retry.
- **"Interrupted: the result on the host is unknown", or a message that the host timed out, was too slow or was asked to stop.** The work may be partly or fully done. Retry; the platform checks the host before it continues.
- **The service restarted while an inventory was still running.** The job only starts the inventory; the inventory then runs on its own. A restart interrupts it, and **Retry…** does not start it again. After a restart, check the inventory result on the asset. If it was interrupted, start another inventory there.
- **"Stopped: API token no longer valid".** The job was started with an API token that has been revoked or has expired, or its account can no longer be used. The hosts still waiting were canceled, and the platform did not connect to them. Have someone with the permission choose **Retry…**, or submit the hosts again with another token.
- **Too many attempts in a short time.** Test sign-ins and inventories for the same host and account name share a limit. Repeating an operation within a few minutes can reach it. In a job that creates or redeploys, the work on the host is already done at that point. A **Test sign-in and inventory** job does not write to the host at all. Wait a few minutes, then retry.
- **The host refuses connections for a while.** OpenSSH 9.8 and later has a protection that refuses a source for a while after several failed sign-ins from it in a short time. Some distributions turn it on by default, such as Oracle Linux 9 and Rocky Linux 9. In a test on Oracle Linux 9.9 (OpenSSH 9.9p1), sign-in worked again after about 20 seconds. With the default values, it lasts at most 10 minutes for one source. The platform shows only "Could not reach the host", and a password or key change may show "Signing in to the target with the current credential failed". The credential may still be correct. First look for `penalty` in the host's sshd log. If it is there, correct the account or key, wait a while, then retry. If this happens often, the host administrator can consider exempting the platform's address with `PerSourcePenaltyExemptList` in `sshd_config`. That source is then no longer covered by this protection.
- **Where you retry matters.** **Retry…** on the job page continues with the test sign-in and the inventory when the host step succeeded and the platform still has the same service account. If the job applied the source list and the test sign-in was refused, it writes to the host again. **Retry this host** on the asset redeploys an account that is already deployed, so it also writes to the host again.
- **The service account was replaced, renamed or cleared after the job was submitted.** If the host already had a service account when the job was submitted, the job works only on that account. This also applies to a job that continues an unfinished creation, and to a creation once it has set up the account on the platform. If it finds a replacement or a new name before it connects, it stops for that host without connecting or changing anything there. If the account was cleared, the host is normally skipped, and the account is not created again. Rotating the password or key does not count as a change. Except for a removal, **Retry…** still refers to the earlier account, so the job stops for that host again. To work on the current account, or to create one again, submit a new job. A job that attaches a shared credential is different: if the account was cleared before you choose **Retry…**, the credential is attached again. For a removal, retrying asks you to confirm again and then uses the current account.
- **"A leftover temporary file sits next to the host's account files".** This can happen on BusyBox hosts when an account tool was killed. While the file is there, no password can be changed and no account created on that host. Have the host administrator make sure that nothing else is editing accounts, delete the file named in the host's message (for example `/etc/passwd+`), then retry.
- **A shared key left in the credential library.** If you chose to create a shared key and the host step failed on every host, the key stays in the library. Retrying the same job uses it again. A new job creates another only if you choose **Create a shared key** again. An administrator decides whether to delete it. Before deleting it, make sure that no host in the job shows an unknown result, and that you will not retry the job.

##### When the platform cannot get root

The platform does its work on a host by running `sh` as root through sudo. If the sign-in succeeds but sudo does not allow this, the job stops at the step **Connect as root**. The script that does the work has not been sent at that point.

For some of these failures, the platform then runs a few read-only commands on the same connection to find out why. This is the setting **Security Policies → Bastion accounts on hosts → Check why root is not available**. It is on by default.

**Which commands run.** The first group reads the identity after sign-in and the versions of sudo, the system and the kernel:

```
env LC_ALL=C sh -c 'echo; echo CXP_SYSTEM_BEGIN; echo "uid $(id -u 2>/dev/null)"; echo "path $(command -v sudo 2>/dev/null)"; sudo -V 2>/dev/null | { IFS= read -r l; printf "%s\n" "sudo $l"; }; { while IFS= read -r l; do case "$l" in ID=*|VERSION_ID=*) printf "%s\n" "os $l";; esac; done; } 2>/dev/null </etc/os-release; echo "kernel $(uname -sr 2>/dev/null)"; echo CXP_SYSTEM_END'
```

The second group asks sudo what its rules allow. It runs only if `env LC_ALL=C sudo -n -v`, which the platform uses while trying to get root, succeeded in the same attempt and the first group finished:

```
env LC_ALL=C sh -c 'echo; echo CXP_RULES_BEGIN; l=$(sudo -n -l 2>/dev/null); c=$?; echo "list $c"; if [ "$c" = 0 ]; then sudo -n -l sh >/dev/null 2>&1; echo "sh $?"; sudo -n -l su >/dev/null 2>&1; echo "su $?"; sudo -n -l su - >/dev/null 2>&1; echo "su- $?"; printf "%s\n" "$l"; fi; echo CXP_RULES_END'
```

- No password is sent, and nothing is tried twice. The commands do not write files, but sudo and SSH may add records of their own, as described below.
- Nothing is checked when the reason is already clear, for example when sudo needs a password or refused the one the platform sent. Nothing is checked either when the connection does not respond normally.
- A job checks at most 20 hosts. A retry is a new job, so it can check up to 20 hosts again.
- Both groups together have 10 seconds, and a host with less than 15 seconds left in its own time limit is not checked. **The limit applies only to the platform's side.** The platform closes the connection, but a `sudo -l` that is waiting for a directory service may keep running on the host for a while.

**What the host records.**

- **More sessions of the same account.** Each group opens another session on the connection, so the host's SSH log and command monitoring may show them. The startup files of the login shell run again each time. If the SSH settings force a command for this account, the forced command runs again too. Turn the check off if running them again could cause a problem.
- **sudo records.** The attempt to get root leaves the usual sudo records, and possibly an email to the administrator, whether the check is on or off. What the check adds depends on the sudo version and settings. We measured it in containers.
  - **Default `verifypw` and `listpw`.** On Debian 12 (sudo 1.9.13p3) and AlmaLinux 8 (sudo 1.9.5p2), the check added nothing to the sudo log, emails, timestamp files or lockout count. On Alpine 3.20 (sudo 1.9.15p5), it added nothing to the sudo log or timestamp files.
  - **CentOS 7 (sudo 1.8.23).** This version also logs each question about the rules, so the check adds up to four ordinary entries per host, such as `COMMAND=list /bin/su`. With `mail_always` on, each entry also sends an email. The timestamp files and lockout count stayed the same.
  - **`verifypw` set to `never`, when the account needs a password.** The check leaves one more failed sudo attempt in the host's log and may send one more email to the administrator. It also updates the account's sudo timestamp file. The lockout count stayed the same (not measured on Alpine).
  - **`listpw` set to `always`.** The effect is the same as in the previous item, even if the rule for the account has `NOPASSWD`. The debug info then cannot say what the rules allow.
  - **Not tested:** other distributions, x86_64 systems, and accounts or sudo rules from a directory service.
- **Hosts with `noninteractive_auth`.** When this sudo option is on and the platform has only a key for an account that needs a password, each `sudo -n` counts as a failed authentication. The attempt to get root already uses `sudo -n`, so this happens even with the check off. If `verifypw` or `listpw` was changed as well, the check may add one more failure.

**Turning it off.** Turn the setting off and save. The change takes effect from the next host; a check that has already started finishes. The reason for a failure is still shown, but it may be less specific.

**What is stored.** Open **Show debug info** on the host in the job to see it.

- With the setting on or off: the platform version, the action, the step and reason code, whether the platform used a key or a password, exit codes, the number of password prompts, the time taken, and the type of sudo response.
- If the response is not of a known type and the platform had not started to send a password: up to 200 characters of it. The account, host names and addresses the platform knows, and text that looks like a key, are masked first. Other internal information may remain, so read the text before you share it.
- If the host was checked: whether the account is root, whether sudo is in a standard path, the versions, whether the rules allow `sh` and `su`, and whether they set `noexec`. The rules themselves and the full output are not stored.

Debug info is deleted 30 days after the work on the host ended. Only people who may manage the bastion service account of that host can see it. It is not given to API tokens and is not written to audit records or the backend log. A database backup keeps the debug info it contains for as long as you keep the backup; the 30 days do not apply there.

**Exporting a whole job.** To give the debug info of many hosts to the people helping you, download it as one JSON file.

1. Wait until the job has ended, then open it. The button is there for jobs that create, redeploy or remove the account on the host.
2. Select **Export debug info…**. If the button is not available, the reason is shown next to it.
3. Check the number of hosts for each reason, then select **Export**. The file is named `custodexa-job-<job number>-debug.json`.
4. Open the file and read it before you share it. Look at `sudo_message_excerpt` first: it holds text reported by the host.

- The file contains only hosts that you may manage and whose debug info has not been deleted. `exported_count` is the number of hosts in the file, and `excerpt_count` is how many of them have text reported by the host.
- Hosts are listed by item number (`item_id`), in the same order as in the job. The file has no asset names, addresses or account names. To find the host, look for the item number next to **Show debug info** in the job.
- For each host, `reason_code` is the reason, `cause` is the more specific reason if there is one, and `debug_info` holds the values listed under "What is stored". All fields are described in the [API specification](../API_SPEC.md), under the debug info export of deployment jobs.
- An entry in the operation logs records who exported which job, and how many hosts. It is written before the file is sent, so there can be an entry even if you did not receive the file. If it cannot be written, there is no file.
- API tokens cannot export.
- A file you have downloaded is not deleted after 30 days. Delete it when you no longer need it.

**Before you allow `sh`.** Being able to run `sh` through sudo means **full root access**, for anyone who can use this account and not only for the platform. If the rules leave out `sh` on purpose or set `noexec`, ask the host administrator for the reason first. If it cannot be allowed, use another sign-in account.

**Writing the rule.** The host administrator adds this line with `visudo -f`, in a file of its own under `/etc/sudoers.d` whose name has no dot:

```
<sign-in account> ALL=(root) NOPASSWD: /bin/sh
```

Use the path of `sh` on that host. When several rules match a command, sudo uses the last one, so a later rule can cancel this line. The line does not lift a `noexec` set in `Defaults`. To check the result, sign in to the host with this account and run the command below. It should print `0` without asking for a password.

```
sudo -n sh -c 'sh -c "id -u"'
```

**Hosts that set `verifypw`.** If sudo on the host has `verifypw` set to `any` or `never`, a missing password can be shown as **Signed in, but could not get root**. A missing password is the likely cause in either of these cases:

- The debug info says that the rules allow `sh` and does not mention `noexec`.
- `verifypw` is `never`, and the debug info shows **Could not be determined** for the sudo rules. This happens when the account has no passwordless rule.

Add the account's password in the credential library, or use the rule above.

**Vendor appliances.** Before you change sudo rules or add an account on an appliance, ask the vendor whether this is allowed and whether it affects the warranty or support.

##### Before a restore or a rollback: keep records

After a database restore or a rollback, the platform may no longer have a record of some accounts. Before you start, note these for every host with a service account:

- From the **Bastion service account** section of the asset: the account name. From its **On the host** row: the source, the state and, if shown, the time of the last deployment. The row is hidden while a job is running. Leave out what is not shown.
- From the host: the whole line that `getent passwd <account name>` prints, and the content of `/etc/sudoers.d/custodexa-executor`.

**These notes only show whether something has changed since you wrote them down.** They do not prove who created the account.

Also export two lists for the time since the backup, while the current version still has its data. The first holds the hosts of the deployment jobs. The second holds the assets created since then, imported ones included, and the assets whose bastion service account was set or changed. Run the commands in the deployment folder, and replace the time with that of the backup, including the time zone. `DB_USER` and `DB_NAME` come from `.env`. With an external database, run the queries with your own client.

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -v since='2026-01-31 02:00+00' \
  -U "${DB_USER:?}" -d "${DB_NAME:?}" > host-jobs-since-backup.csv <<'SQL'
COPY (
  SELECT j.id AS job, j.action, j.created_at AS submitted_at, j.initiated_by_name AS submitted_by,
         a.name AS asset, a.host, COALESCE(e.username, j.account_name) AS service_account,
         i.status, i.reason_code, i.started_at, i.ended_at
  FROM executor_host_jobs j
  JOIN executor_host_job_items i ON i.job_id = j.id
  LEFT JOIN assets a ON a.id = i.asset_id
  LEFT JOIN asset_accounts e ON e.id = i.executor_account_id
  WHERE j.created_at >= :'since' OR i.updated_at >= :'since'
  ORDER BY j.id, a.name
) TO STDOUT WITH (FORMAT csv, HEADER);
SQL

docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -v since='2026-01-31 02:00+00' \
  -U "${DB_USER:?}" -d "${DB_NAME:?}" > assets-since-backup.csv <<'SQL'
COPY (
  SELECT a.name AS asset, a.protocol, a.host, a.port, a.created_at AS asset_created_at,
         e.username AS service_account, e.created_at AS service_account_set_at,
         p.origin, p.state, p.deployed_at
  FROM assets a
  LEFT JOIN asset_accounts e ON e.asset_id = a.id AND e.purpose = 'executor' AND e.deleted_at IS NULL
  LEFT JOIN executor_host_provisions p ON p.asset_account_id = e.id
  WHERE a.deleted_at IS NULL AND (a.created_at >= :'since' OR e.updated_at >= :'since')
  ORDER BY a.name
) TO STDOUT WITH (FORMAT csv, HEADER);
SQL
```

In the column `action` of the first list, `provision` means create or take over, `attach` means attach a shared credential, and `verify` means test sign-in and inventory only. Keep both files outside the folders that a restore replaces. They hold host names, addresses and account names, but no passwords or keys.

##### Withdrawing access by hand

Use this when the platform cannot remove the account, when it refuses after its checks, or when the asset still shows **Not ready**. Withdraw only the access. **Keep the account and its home folder.**

1. Make sure that the administrators have another way to sign in to the host and to get root, and try it. If other automation still uses this account, tell its owners first, because their work can be interrupted.
2. In the account's `authorized_keys`, delete only the lines that you can confirm are the platform's public key. Compare them with **Get public key** on the asset. A line with restrictions has options such as `from=` in front of the key. If the key has been rotated, an earlier public key of the platform may also be there, and it differs from **Get public key**. Keep every line that you cannot confirm, and have the host administrator find out.
3. Delete `/etc/sudoers.d/custodexa-executor` only if you can confirm that the platform wrote it for this account. The file then holds exactly the two rules shown above, with this account name. If you cannot confirm it, keep the file and have the host administrator find out where it came from. For an account prepared by hand, delete only the rules that you can confirm were added for this purpose.
4. Check the settings with `visudo -c`. If the asset still lists the account, use **Clear** there only after this check passes and it is known whom every line and rule from steps 2 and 3 belongs to. After **Clear**, the platform no longer has the public key and the deployment record of this account on the asset to compare with. While anything is still open, keep the setting on the platform.

Other keys and passwords of the account keep working. If the account itself has to go, the host administrator finds out whom it belongs to and handles it under their own procedure.

##### After restoring a database backup

The hosts keep their current state, while the platform goes back to the time of the backup. Use the [two lists you exported before the restore](#before-a-restore-or-a-rollback-keep-records), and compare every host that was deployed, removed or redeployed after that time. Compare hosts whose result was failed, interrupted or in progress too, because part of the work may have been done:

| After the backup, the host was | What you see | What to do |
|---|---|---|
| Deployed | The platform has no record of the account. Creating it again stops because the name already exists. | Have the host administrator confirm whose account it is. If the platform may use it, choose **Take over this account** on that asset. The public key from before the restore stays in `authorized_keys` until you delete it. If nobody can confirm it, keep the account and do not take it over; see [Withdrawing access by hand](#withdrawing-access-by-hand). |
| Removed | The platform still lists the account, and its sign-in fails. | Check on the host whether an account with this name exists now, and whose it is. If there is none, redeploy to create it again, or use **Remove from host** to clear the record. A home folder left behind can be deleted at that point, so back up its data first. |
| Only given a service account on the platform, by import or by attaching a shared credential | The platform has no record of the service account, and an imported asset is missing. The host has not changed. | First check which version runs after the restore, and whether the credential is still in the library. If it is not, create it again. **It can get another ID**, so check its name, account name and current ID before you use it. Import only the assets that are missing. On 1.30.0, put the current ID in the import file, or select the credential and attach it again. On 1.29.0, use the earlier import template, then set the bastion service account on each asset. |
| Given a new key or source restriction | The sign-in may fail, or the restriction shown differs from the host. | Compare the account on the host with your notes. If it has changed, have the host administrator find out why before you redeploy. For an account that was taken over, also check `authorized_keys` for lines that are no longer needed. |

##### Going back to a release before 1.29.0

Going back restores the backup made before the upgrade (§4.1). Service accounts configured after that backup disappear from the platform, along with the keys generated for them. On the hosts, the accounts, public keys and passwordless rules stay, and the earlier release has no **Remove from host**.

Before you go back, first [keep the records](#before-a-restore-or-a-rollback-keep-records). Then go through the hosts deployed since the upgrade: check each account and back up its data as described in [Removing the account from a host](#removing-the-account-from-a-host), and use **Remove from host**. Where the platform cannot remove the account, follow [Withdrawing access by hand](#withdrawing-access-by-hand) before you go back, while **Get public key** still works.

##### Preparing the account by hand

Use this when the platform cannot do it. The three supported kinds of account and their sudo rules are described under "Changing Linux and Unix account passwords through the bastion service account" above. For a key-based account:

1. In the asset's **Bastion service account** section, choose **Set** and configure a key-based account. Then use **Get public key**.
2. Create the account on the host and add that public key to its `authorized_keys`.
3. Put the two rules shown above in a file under `/etc/sudoers.d`, with your account name and the paths on that host. Check the file with `visudo -cf /etc/sudoers.d/<file name>`.
4. Make sure that the main settings load that file: `/etc/sudoers` must include `/etc/sudoers.d`. If it does not, the file has no effect; have the host administrator add the include line, or add the two rules to `/etc/sudoers` with `visudo`. Then check all settings with `visudo -c`.
5. Run **Test sign-in** on the asset. It shows whether the account can sign in and run the program.

Accounts named `cx-exec` after earlier examples need no change. The platform has no deployment record for an account prepared by hand, so it cannot remove it from the host. When you no longer need it, follow [Withdrawing access by hand](#withdrawing-access-by-hand). The account and its home folder stay on the host.

To let the platform maintain the account, it must be key-based and **Get public key** must work. In the **On the host** row, choose **Deploy to host**, select **Take over this account**, choose **Start deployment**, and confirm with **Take over and deploy**. This is done one host at a time. It needs a name of up to 32 lowercase letters, digits, hyphens and underscores that starts with a letter or an underscore.

#### Startup logs related to offsite storage (new in this release)

**The line that decides whether the feature is running.** With no current storage settings generation (never configured, or offsite storage stopped in the admin interface), the log has only this line and the upload worker is not started at startup. It starts once an administrator completes the offsite storage settings in the admin interface, with no restart needed:

```
[OffsiteUploader] 目前無現行離機儲存設定世代，暫不啟動上傳 worker（完成設定後即時啟動）
```

Seeing this line means this deployment is not making new uploads right now. It **does not mean the feature is broken**, and it does not affect retrieval of historical objects.

**Reading the first-time configuration (seed).** The `OFFSITE_*` keys in `.env` are read once at first startup and written into the database. It needs to encrypt credentials, so it runs **after the KEK is unsealed** (with mode B it is only reached once you unseal). Four possible outcomes:

| Log | Meaning | What to do |
|---|---|---|
| `[OffsiteSeed] 已自 env seed 一列離機儲存設定（…）；其後的變更請於系統設定的離機儲存頁進行，改動 .env 不再生效` | The settings were written into the database | Make all later adjustments in the admin interface |
| `[OffsiteSeed] offsite_profiles 已有 N 列，不 seed（標記為已評估）；執行期沿用資料庫中的設定` | The database already had settings, and `.env` was skipped | Nothing |
| `[OffsiteSeed] env 的離機儲存設定有矛盾（…）：不寫入設定、不寫標記，下次啟動重試；離機設定亦可直接於管理介面完成` | The configuration in `.env` does not hold together (credentials only half filled in, for instance) | Fix `.env` and restart, or complete the configuration in the admin interface. **The service starts as usual**: the first-time configuration is a convenience, and the main service is not tied to it |
| `[OffsiteSeed] OFFSITE_GCS_CREDENTIALS_FILE 指向的檔案不存在或不可讀（…）` | The credentials file cannot be read inside the container | As above |

**The marker means "the assessment is done," not "data was created"**: an actual write, `.env` not being configured, and the table already being non-empty all write the marker; only infrastructure failures and configuration contradictions do not (leaving it to be retried at the next startup).
**Once the marker is written, `.env` takes no part in any runtime decision.**

> **The marker is restored along with the database backup**, so "marker present, settings table empty" is a genuinely possible state (after restoring to some intermediate point in time, for instance). The outcome of that state is **not configured**, and `.env` is not seeded again: **it can only be configured again through the admin interface.** Do not modify the database, and do not try to clear the marker.
> Conversely, "settings table non-empty, marker absent" only writes the marker and does not overwrite the existing settings. See
> [Backup and Restore §4.4](./backup-and-restore.md#44-disaster-recovery-prerequisites-for-object-storage-credentials).

**Reading a failed health check.** At startup the system checks that every storage generation in the custody ledger is present in the settings table. When they do not match, the backend refuses to start, with a message beginning

```
離機保管帳冊的儲存設定世代對不到設定表（資料損壞，多半是部分還原或手動改資料庫）：…
```

and naming the generations that do not match and the object count of each (**with no endpoint or credential information**).
**This is a signal of data corruption, not a configuration problem**: the correct response is **to restore a complete backup**.
**Do not patch it by inserting rows by hand**: a generation created that way will not have the right credentials, and all that does is turn "cannot retrieve" into "believed retrievable, actually holding the wrong credentials."

A brand-new empty database instead shows the baseline actually running, printing the number of DDL statements and built-in alert rules created.
**If what you see is a refusal-to-start message, stop and read §2.6.**
**If what you see is `CRITICAL：單實例鎖由另一個資料庫工作階段持有`, stop and read §2.6b**: the migration lines do not appear, because the guard decides before the migrations.

#### The first thing to do after the upgrade: confirm you got the data you had

**Upgrading an existing deployment should not show the baseline actually running in the log.** Seeing these two lines means the backend received an **empty data directory** and is building a database as if this were a new installation:

```
  執行 migration: 20260816_schema_baseline (schema_baseline)
  baseline schema 已建立：<N> 條 DDL、<M> 條內建告警規則
```

**Stop immediately**: `docker compose stop`, do not sign in, do not let users in, and make no writes. The cause is almost always the square described in §2.2: `DATA_PATH` in `.env` is a relative path while the new source tree is in a different directory. The original data is still in the original directory with not a bit touched; point `DATA_PATH` back at it (or make it absolute) and start over, and simply delete the empty data just created under the wrong directory. Only carrying on begins accumulating new data in the wrong directory.

**This failure has no error signal**: the backend starts normally, `/health` returns ok, and the frontend comes up too, only with nothing in the database. All five of the first items in §2.7 pass.
(Deployments using interface-entry mode (mode B) have one indirect signal: an empty database has no existing KEK, so the screen asks to **initialize** a KEK rather than to unseal. If you see that, do not initialize; go back and check `DATA_PATH` first. Modes A and C do not even have that signal.)

The equivalent check without reading the log, both lines run once each:

```bash
# 1. Are the rows that existed before the upgrade still there
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
  "SELECT version FROM schema_migrations ORDER BY version"

# 2. Do the business row counts match the numbers noted before the backup in §2.1
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
  "SELECT 'users', count(*) FROM users
   UNION ALL SELECT 'sessions', count(*) FROM sessions
   UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs"
```

How to read it: **the second is decisive**: one user, zero sessions, and a handful of audit rows means an empty database. The first supports it: a deployment that has been unsealed at least once has, besides the migration versions, **runtime marker rows** in `schema_migrations` (four in this release: `20260804_ldap_env_seeded` and `20260825_offsite_env_seeded`, the idempotency markers for the env-to-database first-time configuration of the directory integration and of offsite storage; `20260906_credential_secrets_converted`, the marker for the one-time credential secret conversion in §2.5; and `20261030_approver_scope_management_key`, the marker for the one-time start-up step that gives custom roles holding the approver scope management permission the requester-type management permission as well; **none of them are migrations**), which a brand-new database does not have before its first unseal.

> The order here cannot be reversed: **confirm you got the right data first, then do the rest of the verification in §2.7.**
> §2.7 verifies whether the new version runs correctly; it will not tell you whether what it runs on is your data.

#### The first start after the upgrade on a delegated deployment (`KEK_PROVIDER=kms`)

The containers come up, `/health` answers, and **every business route answers 503 because the system is sealed**. That is the expected outcome of this upgrade, not a fault to diagnose. Finish it like this:

1. **Check the startup log for the two lines about the delegated settings.** One reports which values were read from `.env` into the database; the other lists the keys that no longer take effect. Neither prints a value.

   ```bash
   docker compose logs backend | grep KEKTopology
   ```

   No line at all means either that the topology was already set in the database, or that `.env` held none of the non-secret keys. Nothing has to be read in for the unseal to work; the next step shows what the system actually holds.

2. **Open the unseal page** at `https://<address>/unseal` (or on `SEAL_UNSEAL_BIND_ADDR` when the separate listener is configured), and sign in with a local administrator's username and password.

3. **Check the custodian the page shows against your deployment record**, item by item: the custodian, the address, the role identifier, the region and the key. **If it does not match, stop and enter nothing**; the values are changed on the key management page, and a change you did not make is visible there in the change history and the alerts. If the page reports that the settings cannot be read, do not proceed either; read the status again first.

4. **Supply that provider's credentials** and submit. The system tries the current key with them before accepting; a failure at this step is reported as one of three distinguishable causes, the custodian being unreachable, the credentials being refused, or the key not belonging to this deployment. If instead the initialization times out, **do not resubmit the form**: the page queries the status, and only offers to submit again once the backend reports itself sealed with the cleanup complete.

5. **Confirm the state**, then carry on with §2.7:

   ```bash
   curl -sk https://<address>/api/v1/seal/status
   ```

The credentials are not kept for the next start. **Whatever brings the process down next, this sequence runs again**, which is what §2.0 asked you to plan for.

### 2.5b Scheduled credential-change plans after the upgrade

Scheduled credential-change plans, batches, rotation resumes and candidate retries now run as a recorded **initiator**, and **the initiator's current permissions are checked again before each target, each rotation member step and each candidate retry starts**. If the initiator has lost the permission, that piece of work does not start, the remote host is not touched, and an alert and an audit entry are attempted. Alerts are de-duplicated, so their count is not an exact tally of stopped jobs; use the plan, candidate and rotation lists to see what is stopped. Work that has already passed the check is not cut off midway: it finishes its normal safety steps, and the next check stops anything new. Some stopped work also does not wait for a manual action. A candidate or rotation member that is still waiting for a retry, or was sent but not yet verified, is looked at again on its normal schedule, and if the permission is back by then it continues on its own; a plan checks again at its next scheduled run. If you want such work to stay stopped, do not restore the permission until you have dealt with it.

- **What the upgrade does to existing plans.** For every plan that is enabled and has a schedule, the upgrade looks in the audit trail for a user who still exists, is active and is a regular user: first among the most recent successful edits of the plan (a limited window), then among plan-creation records matched by plan name (also limited). That user is recorded as the initiator. This is not a search of the full history, and it does not check that the user holds the rotation permission. Plans with a recorded initiator are not paused for lack of one, and schedules and enabled flags are never changed; each run is still checked against the initiator's current permissions. After the upgrade, check who each plan now runs as and look at its first run. Saving an edit to a plan makes the person who saves it the initiator of the schedule; a manual "run now" applies to that run only.
- **Plans without an identifiable initiator are paused, not deleted.** A plan for which no such user is found stays on the plan list with its schedule and enabled flag intact but does not run. The upgrade does not run anything itself; when the service starts, one high-severity alert lists the paused plans. Open the credential-change plan page and use the banner button to take them over: the plans then run as you, and each run is still checked against your current permissions.
- **Candidate credentials and rotations created before the upgrade have no initiator, and the way to take them over depends on what they are.** The background runner never sends anything for them: it stops, raises an alert (de-duplicated per candidate) and keeps the candidate. An unretried candidate is marked abandoned 24 hours after it was created and is then handled outside the platform. (1) An ordinary candidate that does not belong to a rotation in progress: a person who holds the credential-change permission uses the retry action on the candidate list. That retry is checked against the person's current permissions and recorded under their name, the candidate is re-checked against that person from then on, and the retry fixes the target as it is at that moment; if the binding or the asset no longer exists it is refused. (2) A member of a rotation that was in progress at the upgrade: the retry action on the candidate list does nothing for these. Open the credential's rotation and use the Retry action on that member. The action is shown for members that are Failed or Changed, unverified; while the rotation is still running, also for members that are Abandoned or Queued; and in a rotation abandoned after a host was changed, for every member not yet on the new secret whose host is still bound (in a rotation that gives each host its own secret, only members whose new secret is still kept; members it had certainly not reached before the abandon are left out). A member that is Waiting to retry has no action yet: at its next scheduled attempt it stops for lack of an initiator and becomes Failed, and the action then appears. The platform checks the person's current credential-rotation permission against the credential's owner, as for any credential change ([Rotating the Platform's Own Privileged Credentials §13.8](./privileged-credential-rotation.md#138-credential-changes-by-an-administrator-limited-to-some-nodes)): a person who holds it through an assignment covering the whole system passes, and a person who holds it only for some nodes passes when the credential's owner is within that scope. A dedicated credential is owned with its asset; a shared credential is owned by Global after the upgrade until someone reassigns it to a node ([Upgrading to 1.18.0](#upgrading-to-1180-the-permission-model-migration)), and until then only a person with the permission across the whole system can take its rotation over. The check concerns the credential's owner, not each host the credential is attached to, and a shared credential can be attached to hosts outside the person's scope, so review the rotation's hosts yourself before retrying. In one step it records the person as the rotation's initiator in a new entry and writes an audit entry. If the audit entry cannot be written, nothing is taken over and the remote host is not touched: the member stops with the reason that the permission could not be determined, its candidate is kept and an alert is raised; run it again once audit logging works. A person without the permission is refused in the same way, with nothing taken over or sent. In both cases a member that was sent but not verified keeps that state, any other member shows Abandoned, and a person with the permission can still run it while the rotation is running or after it was abandoned with hosts changed (with the same exception for a rotation that gives each host its own secret). Once one member has been taken over, the whole rotation runs as that person: its other members waiting for a retry or for verification continue on their own schedule, and queued members still need the Retry action. If no host in the rotation has been changed yet, you can instead use Abandon this round: the credential returns to idle and a new change can be started. After a host has been changed, abandoning leaves the credential out of sync; the abandoned rotation stays on the credential's page, so finish it there member by member. Do not delete the candidate or edit the database by hand: the candidate may hold the only copy of the secret the host has accepted.
- **Rotation hosts that were being changed when the service stopped.** Stopping the service for the upgrade, or for any other reason, while a rotation host is being changed leaves the remote result unknown. At the next start, before any schedule runs, each such member is marked Changed, unverified with the reason that the service restarted: its candidate secret is kept, nothing is sent to the host, an audit entry is written in the same step and an alert is raised for it. While the rotation is still running, the retry schedule may log in to it with the new secret on the usual backoff, after the usual permission checks; you can also Retry it on the credential's rotation. Either way it only logs in with the new secret to verify it and does not send the change again. If it still cannot be verified 24 hours after the rotation started it becomes Failed, and from then on only a Retry moves it, sending the change again. If the audit entry cannot be written, the member is left as it was, the alert says so, and the next start tries again.
- **A job stops when the host's identity is no longer the one it dealt with, and only that job stops.** The first time a candidate credential or a rotation member exchanges host keys with its target, before it authenticates, it records the host identity it met: the transport (SSH or WinRM), the host key record, the algorithm, the fingerprint and the record's trust generation. For a WinRM target there is no host key, so only the transport is recorded. Before each later attempt, during the connection, and in the transaction that records the result locally, the job is compared with the host's current host key record. If the record was replaced, adopted again, deleted, or reset (whether or not it has since been recorded again), or the transport changed, that job stops: its candidate credential is kept, and a stop never adopts the new host key, which stays an action on the host key records. A stop can come before the connection is made, at the host key check during the connection, or at the final local commit. In the last case the verification login with the new credential has already succeeded on the host, but nothing is recorded locally; the audit entry says whether the new credential had already been used to log in. Other jobs stop on their own comparison, and a job that has not yet exchanged host keys with its target records whatever identity is current when it first connects.
- **What a stopped job looks like.** A stopped job follows its usual retry schedule and the usual 24 hours from creation, and a stop does not restart them; each retry is stopped again by the same comparison until the identity matches. A rotation member and a candidate credential are both shown with the reason that the host identity could not be confirmed, and the candidate credential is kept. One audit entry (operation `host_identity_stop`, status denied) is written for each job and each distinct identity state, so repeated retries in the same state add no entry. It carries the identity the job recorded, the current one, where the job stopped and whether the new credential had already been used to log in; it holds no secret and no public key. After that entry is committed, one notification of high severity goes through the existing stop notification channel; it is best effort. A stop raises no persistent system alert of its own. The persistent alert is the one raised when the host key record itself is adopted or reset (`host_key_record_changed`); it covers the trust change, while the stop entries cover the affected jobs, so not every job has a persistent alert of its own.
- **Work created before the upgrade has no recorded identity.** A candidate credential from before the upgrade, and a rotation member whose send is marked (see the host identity bullet in the upgrade notes of §2.0), stops at its next attempt for lack of a recorded identity, in the same way and with the same entry. A rotation member that has no sent marker is treated as work not yet sent and records an identity at its first exchange. The upgrade writes no identity for existing work, so that no identity is recorded without having been seen. Such work is released only by the confirmation described in the next bullet; the platform never fills in an identity for it on its own. Two cases need a first step. For a rotation member from before the upgrade, the first time a person confirms it the platform fixes the target as it is when the confirm button is pressed, records that in the audit entry of the confirmation, and compares against it from then on as for any other member. For a candidate credential from before the upgrade, first press the ordinary Retry on the candidate list once: the platform fixes the target as it is when that Retry runs and opens the confirmation, and then you confirm it. Accepted risk: if the target of such work was changed after the secret was sent and before that point (the confirm button for a rotation member, the ordinary Retry for a candidate credential), fixing the target as it is then cannot detect it, so before confirming, check yourself that the address and account are the ones the new secret was sent to.
- **Confirming a stopped job by hand: one job at a time, verification only.** A person who holds the credential-change permission can confirm a stopped job from the retry action of the candidate credential or of the rotation member, after reading the identity the job recorded (empty for work created before the upgrade) beside the host's current one. The confirmation names the current host key record (transport, record, algorithm, fingerprint and trust generation), and it is accepted only if that is still what the host has now and no reset is waiting to be recorded. The person is checked against current permissions on the same basis as an ordinary retry, and the confirmation is not accepted, with nothing recorded, when the permissions are missing, when the target of the job has been changed since it was created (for work from before the upgrade, since the target was fixed as described in the previous bullet), or when it is not made by a signed-in person (the background runner cannot confirm). If the job recorded a different key than the one being confirmed, the confirmation must explicitly accept the different key; a job with no recorded identity has no earlier key to differ from. Confirming does not adopt or reset any host key: it can only name a record the platform already trusts. After the confirmation is recorded the platform logs in once, as a single verification, with the candidate secret. It does not change the password again, generate a secret, remove an old key or roll back, it does not touch any other member of the rotation, and it does not change who the rotation runs as. The 24 hours from creation are not restarted. If the verification fails, the candidate or member is kept and can be confirmed again, and the reason is on the item. If it succeeds, the result is recorded locally; a rotation member that had already run out of time (Failed or Abandoned) is put in place by a successful verification of this kind. Each confirmation writes one audit entry (operation `host_identity_confirm`, status success) in the same step as the confirmation record, with the identity the job recorded, the identity confirmed, who confirmed, whether a different key was accepted, and that it is verification only and the deadline is not reset; if that entry cannot be written, nothing is confirmed and the remote host is not touched. A confirmation record that was never completed, for example because the service stopped in between, is closed as unknown at the next start and is not replayed; confirm again. Three kinds of stop cannot be confirmed: the transport changed (SSH to WinRM or back), the host has no key record, or a reset is waiting to be recorded. For the transport, set the asset's change channel back to the one in use when the secret was sent, and retry. For work that cannot be confirmed, a candidate credential is cleared and a new change is started, and a rotation is abandoned and started again, since clearing only the candidate copy of a member leaves it stopped by the same comparison.
- **Taking over paused plans checks your permissions per plan.** The takeover button re-checks each paused plan, in the same step as the takeover, against your current permissions on that plan's targets: account rotation on its assets for a plan that targets accounts, credential rotation on the credential for a plan that targets a credential. A plan you can see but lack the permission for is not taken over and stays paused; the response lists it under `skipped_plan_ids`. A plan you cannot see on the plan page is not taken over and does not appear in the response. The audit entry for a plan taken over is written in the same step as the takeover: if it cannot be written, that plan is not taken over, stays paused, is listed under `skipped_plan_ids`, and an alert is raised for it. The audit entry for a skipped plan is attempted separately, so rely on the plan list and `skipped_plan_ids` rather than on counting audit rows. The rest of the plans are not held back.
- **One narrow exception when the initiator has lost the permission.** If a change has already been confirmed as sent to the remote host, stopping completely would leave the account on a secret the platform has not recorded. In that case only, the platform may still log in to the same target with the candidate secret and record the result locally; it does not change the password again, generate a secret, add targets, remove an old key, roll back, or try the old value. It applies only while all of these hold: the change was confirmed as sent; less than 24 hours have passed since the candidate or rotation was created; the target (address, channel, binding, account and credential reference) is the same as when it was created; and a host key record still exists. If any of these does not hold, the candidate is kept and handled outside the platform. It also applies only while the host identity the job recorded when it first exchanged host keys with the target is still the identity of the host's current host key record (see the bullets above; for a WinRM target, which has no host key, only the transport is compared); a job that recorded none is not eligible, and neither is one whose host key was replaced, adopted again, reset or deleted since. The audit entry is written before the result is committed, and if it cannot be written nothing is committed. An alert is raised when a candidate or rotation member first enters this verification, once for each; a later job on the same account raises its own. If the platform cannot record or read that the alert was already raised, it raises it again rather than skip it, so this alert can repeat. Retries keep the existing pace (starting at 5 minutes, capped at 1 hour, ending 24 hours after creation) and neither a restart nor a manual retry restarts the 24 hours. For an SSH key change whose old public key is still on the host, the platform does not remove the old key; the record is marked and an alert asks an authorized person to remove it. Candidates and rotation members created before the upgrade carry no target fingerprint and are not eligible for this exception.
- The database upgrade and the initiator backfill copy no data out of the system and read or write no secrets. Later runs, manual retries and the limited verification do unseal candidate secrets and contact remote hosts, as described above.

### 2.6 If the backend refuses to start and reports unrecognized versions in `schema_migrations`

This is a deliberate fail-closed behavior of 1.0, and the database itself is not damaged.

**What the message looks like** (excerpt):

```
拒絕啟動：資料庫的 schema_migrations 內有 N 筆本版程式碼不認得的 migration 版本：…
  本版本以單一 schema baseline（20260816_schema_baseline）作為 schema 的唯一事實源，壓縮前的逐條 migration 已不存在，因此**不提供既有資料庫的就地升級路徑**。
```

**What it means**: this database was created **before** the baseline generation, and this release's code cannot read the shape of its schema.

**The decision happens before any write**: by the time you reach this point not a bit of the database has been touched. That is deliberate: letting the baseline run against an existing database would at best abort on a table conflict, and at worst write the seed data twice, silently doubling the alert rules.

**What to do**:

1. **Development environments**: rebuild an empty database.
2. **Production environments**: the workable path is a new installation on a new empty database, and migrating the existing data is project work. Stop here and confirm with the delivering party; do not try to work around it yourself.
3. **Never delete rows from `schema_migrations` by hand to get past this check.**
   The baseline's table creation statements are unconditional (no `IF NOT EXISTS`), so the first `CREATE TABLE` collides with an existing table and aborts, leaving a database that is **neither the old version nor the new one**, after you have destroyed the one table that could tell which version it is.

> **A normal situation that is easy to misread**: besides the baseline, `schema_migrations` also holds **runtime idempotency markers** written by modules (currently the only one is the LDAP env-to-database seed marker). These are **not** migrations, and the fail-closed decision already excludes them, so their presence does not trigger a refusal to start.

### 2.6b If the backend is stopped and reports that the single-instance lock is held by another database session

This is this release's single-instance guard, and the database itself is not damaged. What the guard guarantees is that a second instance will not run without your knowing, not that there will be no second instance; "what confirming means" at the end of this section says so again.

**What the message looks like** (excerpted from a real run on 2026-08-25; `pid`, the times, and `code` differ with every conflict):

```
[InstanceGuard] 等待既有實例釋放單實例鎖（第 1/5 次，2s 後重試）
…
[InstanceGuard] 等待既有實例釋放單實例鎖（第 4/5 次，2s 後重試）
CRITICAL：單實例鎖由另一個資料庫工作階段持有。本版不支援多實例部署，本實例未啟動服務。
  持鎖者：application_name=custodexa-instance-guard pid=8510 backend_start=2026-08-25T10:04:22.2442Z code=55bd875b8d97
  風險：兩個實例同時執行會造成金鑰快取、匯出工作、錄影落地與封存期留痕的資料問題（見 docs/ops/deployment-topology-limits.md）。
  處置 (a)：若確認另一實例仍在執行：先停止它，再重啟本實例（無需任何設定）。
  處置 (b)：若確認無其他實例在執行（例如持鎖者是主機當機後殘留的工作階段）：開啟本實例的守衛攔下頁 /instance-guard，以管理員帳密重打確認碼 55bd875b8d97 後確認，不需重啟；腳本化替代路徑為設定環境變數 INSTANCE_GUARD_ACK=55bd875b8d97 後重啟。兩者都會寫入稽核事件並在管理介面顯示橫幅，直到鎖由本實例取得。
  澄清：這不是資料庫損毀；本次啟動未由本實例執行 migration 或任何資料寫入；INSTANCE_GUARD_ACK 綁定上列指紋，持鎖者變更後失效；確認後兩實例並存造成的資料問題由確認者承擔，守衛只保證此事被記錄。
```

**What it means**: there is another session in the database holding this system's single-instance lock. The guard cannot tell a live instance from a leftover session, so it hands the judgment to you. The waiting lines before it are deliberate: when a previous process has just exited, the database takes a few milliseconds to reclaim its session, so the guard waits 5 times at 2 seconds each (about 10 seconds), and prints this passage only if the lock is still held afterwards.

**The decision happens before any write**: this instance ran no migration and wrote nothing to the database. It does not exit; it stays in the guard's halted mode, retries the lock every 15 seconds, and opens a listener that serves only the health check, the seal status and the halt page's two endpoints. Every other path answers 503 while it is halted.

**Where to act: `https://<address>/instance-guard` on that host.** The halt page needs no sign-in and is reachable under the same source restriction as the unseal page (`SEAL_UNSEAL_ALLOWED_CIDRS`, when set). It shows the lock holder's fingerprint, the confirmation code for this conflict, and the two choices below, and it follows the guard's state on its own: when the lock is released, the instance takes it at the next retry and the page turns to "started", with no restart.

**How to read the lock holder line**:

| Field | Meaning |
|---|---|
| `application_name=custodexa-instance-guard` | The holder is the guard connection of a guard-bearing instance. An empty value or another name means the holder is not this system's guard connection, which is outside this section; hand it to the database administrator |
| `pid` | The process id of the holding session inside postgres, **not** the application process id inside the container |
| `backend_start` | When that session was created. Much earlier than now, with no live instance to be found, is the typical look of a leftover session |
| `code` | The confirmation code: the first 12 characters of the hash of the three fields above. A different holder means a different code |

If that line instead says the holder's details could not be obtained (`無法取得持鎖者細節（pg_stat_activity 查詢失敗或無權限），降級確認碼為 code=…`): the guard cannot see the holder. A degraded code is not bound to a particular session, only to the fact that it could not be seen; after starting with it, the audit event's `holder.fingerprint_source` is `unavailable`. At the same time, check whether the application account's read permission on `pg_stat_activity` has been changed.

**What to do (choose one; nothing in either requires any operation on the database)**:

1. **Another instance is still running**: stop it, then restart this one. Nothing has to be set, because the lock is released as soon as the previous instance stops. Check every host this system could have been started on and every compose project pointing at the same database (the development and production compose files are each a project, and starting both means two instances).
2. **You have confirmed no other instance is running** (you looked in all the places above, and the holder is a leftover session): confirm on the halt page. Tick the statement that you have checked on the host itself that the other instance is not running and will not restart by itself, retype the confirmation code the page shows, enter an administrator's account and password, and submit. All three are required. The code is checked against the holder at the moment you submit, so a holder that changed while you were filling the form makes the submission fail and the page offers the new code. Wrong administrator credentials are refused as well, and after five credential failures the page stops accepting submissions for five minutes; that count lives in the halted process only and nothing about it is written to the database. Once the submission is accepted the page shows "starting", the service port is briefly unresponsive while the migrations and the rest of the startup run, and the page then turns to "started" and offers the way to sign in. No restart, and nothing to edit in `.env`.

   The startup log shows
   `CRITICAL：以守衛攔下頁的確認啟動：單實例鎖仍由 … 持有；本實例將照常執行 migration 與服務；此確認已記錄（actor=… actor_source=page）`,
   followed by the normal migration and listener lines. The `overridden` audit row carries that administrator account, and the guard's `reason` is `ack_page`.

   **The scripted alternative**, for a recovery driven by a script or on a host where the page is not reachable: put the code from the message into `.env` and restart.

   ```bash
   # add one line to .env; the value comes from code= in the message and is valid for this conflict only
   INSTANCE_GUARD_ACK=55bd875b8d97
   ```

   ```bash
   docker compose -f docker-compose.yml up -d backend
   ```

   The startup log should then show
   `CRITICAL：以 INSTANCE_GUARD_ACK 啟動：單實例鎖仍由 … 持有；本實例將照常執行 migration 與服務；此確認已記錄（actor=operator via env）`,
   followed by the normal migration and listener lines, with `reason=ack_startup`. **Once the start succeeds, the line can be removed from `.env`** with no further restart: it is valid for that one conflict only, and leaving it is inert (a later conflict-free start just prints one line, `INSTANCE_GUARD_ACK 已設定但本次未偵測到衝突，未使用；建議自環境移除`).

**What confirming means (read this through before you confirm, on either path)**:

- The confirmation is bound to the holder fingerprint in that message. As soon as the holder changes (another instance came up, or the leftover was reclaimed and a new holder appeared), the code stops being valid. On the page the submission is refused and a new code is offered; with the environment variable the guard halts the start again and prints a new code, the message gains a line, `提供的 INSTANCE_GUARD_ACK 與目前持鎖者指紋不符（持鎖者已變更），請以上列 code 重新確認`, and no audit event is written. So neither path can be left set permanently to turn the guard off.
- Every confirmed start writes an `audit_logs` row: `resource=instance_guard`, `status=failure`, with details containing `event=overridden`, `ack`, the holder fingerprint (`holder.*`), this instance's `instance.hostname`, `pid`, and `started_at`, and the confirmer. With interface-entry mode (mode B) this row reaches the database only after unseal, though its timestamp is still the moment of the start.
- **Who the row names depends on the path.** A confirmation on the halt page names the administrator account that was verified, records the page as the source, and carries the number of credential failures that preceded it. `actor="operator via env"` means **the system does not know who set it**: an environment variable cannot identify a natural person, so on that path who set it and when is owned by your change management, and belongs on the change ticket.
- After a confirmation the guard **stops nothing at all**: migrations run, the service opens, background jobs run. If your judgment was wrong and the other instance really is alive, two instances write the same database at the same time, and the data problems listed on the message's risk line **will occur; the guard does not prevent them**, and they are owned by whoever confirmed.
- An instance started with a confirmation retries acquiring the lock every cycle (15 seconds). Until it succeeds, the admin interface shows every signed-in user a persistent banner, "This instance started with an acknowledgement code; another database session still holds the single-instance lock", with the confirmer on its second line (administrators additionally see the fingerprint and the confirmation code), and the metric `custodexa_instance_guard_overridden` is 1. The leftover session is reclaimed by postgres according to the operating system's TCP keepalive (the postgres container sets nothing of its own, so the Linux default of roughly 2 hours applies); after that the guard acquires the lock on its own, the banner disappears, and `audit_logs` gains an `event=regained` row carrying the same `reason` as the acknowledgement (`ack_page` from the guard page, `ack_startup` from the environment variable). **No restart is needed.**
- If another instance really is running and you chose option 2, that instance's banner shows "Detected 1 other instance connected to the same database." That is how it comes to know, and it is not an error.

**An optional diagnostic: is the holder a live instance or a leftover?** (not required for recovery; neither option above needs it)

Joining `pg_locks` and `pg_stat_activity` on the lock key is the authoritative query, and `application_name` is only supporting evidence. Run it as the application account (`DB_USER` and `DB_NAME` come from `.env`; for how to obtain them, see
[Backup and Restore §2.3](./backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start)):

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c "
SELECT a.pid, a.usename, a.application_name, a.backend_start, a.state, a.state_change
FROM pg_locks l
JOIN pg_stat_activity a ON a.pid = l.pid
WHERE l.locktype = 'advisory'
  AND l.classid = 1869900645 AND l.objid = 1795162116 AND l.objsubid = 1
  AND l.granted
  AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database());"
```

- `classid` and `objid` are the guard lock key `0x6F746B656B000004` split into two 32-bit integers; `objsubid = 1` is the fixed value for a 64-bit advisory lock.
- **The `l.database = …` line must not be omitted.** `pg_locks` is a cluster-wide view while advisory locks are per database, so without that filter a session holding the same key in another database is taken for the holder (measured inside compose on 2026-08-25: querying from the maintenance database found the holder in the `custodexa` database).
- How to read it: a `backend_start` earlier than the last normal stop you know of, with no live instance to be found on any host, means a leftover, so take option 2; finding a live instance means option 1.
- Column visibility (**measured on postgres 16.15, not a documented guarantee**: the official documentation only says many columns are NULL for sessions of other roles, without listing them): when the holder and the querier are the same application account, every column is visible; when the holder belongs to another role, `application_name` is visible while `backend_start` is NULL, in which case the guard substitutes `-` for that field in the fingerprint and the confirmation code is still bound by `pid` and `application_name`. `state` and `state_change` for sessions of other roles have not been measured here and may be NULL. If your postgres version differs, go by the actual output.
- Permissions: `pg_locks` is readable by every role; `pg_stat_activity` shows every column for sessions of your own role, and only existence and general attributes for other roles. If the query is refused (`permission denied`) or the columns are all empty, run it with an operations account or hand it to the database administrator. **Do not widen permissions for this**: **`pg_signal_backend`, `pg_read_all_stats`, and superuser must not be granted to the application account.**
- This passage is a diagnostic, not a remedy. When you are done, go back to the two options above. **Do not terminate database sessions**: the guard's recovery path does not need it, and what you terminate may be a live instance on another host.

> **A normal situation that is easy to misread**: a halted container stays up, and `docker compose ps` shows the backend running while no service answers. That is the halted mode, not a half-started service: business paths answer 503 and only the halt page works. It is also why the passage is printed once instead of over and over.

### 2.7 Post-upgrade verification

Run the five steps in the "deployment verification" section of `docs/QUICKSTART.md`:

1. `docker compose ps` — all services up and postgres healthy.
2. `docker compose exec backend wget -qO- http://localhost:8080/health` — the backend health check (backend publishes no port, and `/health` is not on an nginx proxy path, so it goes from inside the container).
3. `curl -I http://localhost/` — the frontend is reachable.
4. The sign-in path works.
5. `docker compose logs backend | tail -30` — no fatal in the startup log; every release fail-closed message appears here. The single-instance guard is here too: a normal upgrade should show one line,
   `[InstanceGuard] 單實例鎖狀態=held hostname=… pid=… started_at=… db_session_pid=…`,
   and if you see `CRITICAL：單實例鎖由另一個資料庫工作階段持有`, read §2.6b.

Then three more checks specific to an upgrade:

6. **The four fingerprints in the key inventory match what they were before the upgrade** (an upgrade should change no key; a changed fingerprint means something else happened).
   The env side of the inventory has four items: `ENCRYPTION_KEY (KEK)`, `JWT_SECRET`, the export signing key (Ed25519), and the checkpoint signing key (Ed25519). **Compare all four**: comparing only the first three would not reveal the checkpoint signing key having been replaced.
7. **Audit chain verification** passes, with no unexpected break in the sequence.
8. Spot-check that a session recording that existed before the upgrade plays back. **Both a local source and an offsite source count as a pass**: a session whose local copy was cleared per the retention settings is fetched from object storage instead (with a download wait on first playback, and retrieval always verifies the hash before delivery).
   Deployments with offsite storage enabled should also glance at the "Offsite storage" page on the admin side: the settings summary and generation state as expected, and no abnormal buildup in the failure list.
9. **Run one end-to-end audit verification for real**: create a test connection (SSH or database), run a few recognizable commands, then confirm in the audit interface that **those commands really appear for that session**.
10. **Deployments with a Windows credential change channel configured**: trigger a credential change plan manually against one representative host and confirm the record is success.
    A failed with "the session could not be established" means it could not connect before the command was sent, so check the target's WinRM or SSH reachability and certificate settings first; unverified means the remote state is unknowable after the command was sent and the candidate will be retried by the system, which is not a sign of a failed upgrade.

> **Item 9 must not be skipped.** A successful backend start **does not imply** that auditing still works; they are different mechanisms. A start only verifies that the program runs and the migrations are applied, while the existing design on an audit write failure is **not to interrupt the connection** (so that an audit fault does not become users being kicked off). So if connections work and operations work but the audit records are empty, that is a problem in the audit write layer, and **no error message will tell you**; running it for real is the only way to find it.

> When verifying the production stack on a development machine, add an explicit `-f docker-compose.yml` to every command above (overriding `COMPOSE_FILE` in `.env`).

#### Daily review sign-off after upgrading to 1.17.0

Two checks for deployments upgrading from a release before 1.17.0.

1. **Confirm the business time zone.** Daily review now cuts each day at 00:00 in a business time zone, set by the security policy `daily_review_timezone` ("Daily review business time zone", in the Log Retention and Review section of the security policy page). The upgrade fills it with the time zone detected on the server at that moment: the `TZ` environment variable if it names a loadable zone, then the zone that `/etc/localtime` points to, otherwise `UTC`. A container started without `TZ` usually ends up with `UTC`. If that is not the time zone your organization reviews in, change it. A change takes effect from the next date, never the current one; sign-off records that already exist keep the time zone and day boundaries they were signed with. Days before the upgrade are cut with the detected value and are marked as having an inferred time zone; changing the setting now does not re-cut them.
2. **Review the pending days whose enabled state is presumed.** The upgrade rebuilds the on/off history of daily review from the policy change records in the audit log. Where it cannot prove the state, because those records were purged under the retention settings, two adjacent records do not line up, or the rebuilt history disagrees with the current value, it treats the feature as enabled for that stretch, starting no earlier than the date this database was first installed. Days with an existing sign-off record always count as enabled on the strength of that record. With the feature enabled, open the Daily Review tab of the Operation Logs page: the presumed days are listed as pending and marked as presumed. They count toward the sign-off statistics, and while the feature is enabled they appear in the overdue reminder. Most are past the on-time deadline, so signing one is a late sign-off and requires a delay reason. Write down what actually happened, for example that the enabled state of that day could not be confirmed from records after the upgrade and the day's events were reviewed afterwards. The presumed mark stays on the sign-off record.

### 2.8 Recording GPL corresponding source at release time (for those who distribute images)

**Who this applies to: anyone who hands self-built images to a third party** (this project's publisher, and anyone who builds and then redistributes). It does not apply to those who deploy only inside their own data center and deliver no images.

The images contain GPL and LGPL binaries from the base image (Alpine). `THIRD-PARTY-LICENSES.md` §3.2 fulfills the corresponding source obligation **by pointing at the upstream source** (GPLv3 §6(d) and the last part of GPLv2 §3), and that approach holds only if you can point out **which source the binaries in this version of the image correspond to**.

So recording these two things at each release is enough (a few KB each, a few seconds):

```bash
VERSION=<the tag being released>
mkdir -p "release-archive/$VERSION"

# 1. The full package listing of the two images this project builds (with versions); this listing defines which packages "corresponding source" corresponds to
for img in custodexa/backend custodexa/frontend; do
  cid=$(docker create "$img:$VERSION")
  docker cp "$cid":/lib/apk/db/installed - | tar -xO > "release-archive/$VERSION/${img##*/}-apk-installed.txt"
  docker rm "$cid"
done

# 1b. guacd is the unmodified upstream image. Record it only when you deliver it yourself together with
#     the two images above (image files for an offline installation, for instance); a deployment that
#     pulls it from upstream receives it from upstream, not from you.
cid=$(docker create guacamole/guacd:1.6.0)
docker cp "$cid":/lib/apk/db/installed - | tar -xO > "release-archive/$VERSION/guacd-apk-installed.txt"
docker rm "$cid"

# 2. The corresponding aports commit (the anchor that pins the version; branches move on, commits do not)
#    3.24-stable corresponds to the Alpine base of the backend and frontend images, and 3.18-stable
#    to the upstream base of guacd (see "Deployment Topology Limits"), needed whenever you record 1b.
#    Miss one and that image has no nameable corresponding source.
for br in 3.24-stable 3.18-stable; do
  git ls-remote https://gitlab.alpinelinux.org/alpine/aports.git "refs/heads/$br" \
    >> "release-archive/$VERSION/aports-refs.txt"
done
```

The images this project publishes from 1.13.0 also carry an SPDX SBOM attestation per release, listing the packages in each image and their versions (see "Prebuilt images" in the [README](../../README.md#prebuilt-images)); the listing above is the copy you keep in your own archive.

**Why those two are enough**:

Upstream source availability for Alpine is quite solid: aports keeps every `*-stable` branch from 2014 onwards (with naming unchanged for years), package indexes of EOL branches remain accessible, and distfiles only accumulate and are never pruned (sampling a branch that has been EOL for about five years, package source was still fully downloadable).
So pointing out which version corresponds to which source is enough, and you do not have to hoard the source yourself.

A known availability risk (not a compliance gap): Alpine makes no written commitment about a retention period, and `distfiles.alpinelinux.org` is currently a single host, with the official mirrors not carrying the distfiles path.
If your risk appetite requires the evidence to be self-contained, see below.

**If your risk appetite requires holding a copy yourself** (a regulated industry requiring self-contained evidence, for instance), the suggested scope is **mirroring only the distfiles tarballs of GPL and LGPL packages plus a snapshot of that version's APKBUILD**, with the retention period tied to "that image tag is still downloadable" rather than a fixed number of years.
**But it must not be described publicly as a commitment to provide the source on request for three years**; that would voluntarily upgrade a lighter obligation (which can end when distribution ends) into a heavier one (three years from the last distribution, and not ending when distribution does).

## 3. The effect of stopping on asynchronous writes in progress

**Sending SIGTERM takes the graceful shutdown path, and the audit worker flushes the batch it holds.**
That much holds; it is not an empty statement.

But there are **two residual gaps** the operator has to know about:

### 3.1 The queue is drained at shutdown, with a time limit

When the worker receives the shutdown signal it first drains **the rows still waiting in the queue**, flushing them in batches, and then flushes the batch it holds. Rows that were queued when SIGTERM arrived are written before the process exits.

The drain runs inside the shutdown budget (§3.2). If the database does not respond in time, shutdown does **not** wait indefinitely: it stops taking rows, writes whatever is still queued to the audit fallback file when file fallback is enabled (otherwise those rows are counted as lost), increments `custodexa_audit_dropped_total` by that count (label `fallback_file` or `discarded`), logs the exact number of rows that were not confirmed written, and exits with a non-zero code. Rows that a worker had already handed to the database when the limit hit are reported separately as "not confirmed"; whether the database committed them cannot be known from the outside, so treat them as unwritten unless you verify.

What to do with that log line: when file fallback is enabled, the rows are in the fallback file under the audit fallback path and can be reconciled after the upgrade; when it is disabled, the count in the log is the number of audit rows lost, and the upgrade record should say so.

The check in §2.4 remains the way to make this a non-event: a queue that reads `0` at SIGTERM has nothing to drain.

### 3.2 Shutdown budget: 5 seconds for listeners, at least 4 seconds for the rest

Shutdown runs in two stages with separate budgets. The HTTP listeners (the separate unseal listener, if any, and the main listener) get up to 5 seconds to finish in-flight requests. The stage 2 resources, including the audit drain described in §3.1, then get **whatever remains of that 5 seconds or 4 seconds, whichever is longer**. A listener that uses up its whole budget therefore cannot starve the audit drain.

File downloads in RDP and VNC sessions are stopped at the start of the shutdown, so the shutdown does not wait for whole files to be sent. Waiting for them to stop and record their results uses the same 5 seconds. A download that had started is normally recorded as **Download incomplete**. One that had not started may have no entry, and a result that could not be written in time may be missing or appear later as **Download result unknown**. Users have to start these downloads again.

The worst case is about 9 seconds in total. Keep the container stop grace period at the default 10 seconds or higher; a shorter grace period cuts into the audit drain first.

When a stage runs out of its budget the service **records a message and exits with a non-zero exit code** (the remaining resource wind-down is not skipped, and the non-zero code takes effect only at the very end).
A non-zero exit code is a fact supervisors and CI need to know, **and a fact the operator needs to see** as well:

```bash
docker compose logs backend | tail -20   # look for 「關閉過程有未完成項目」 and 「稽核佇列排空逾時」
```

「關閉過程有未完成項目」 means some step did not finish within its budget; it appears for a listener or a background task that timed out as well as for the audit drain. 「稽核佇列排空逾時」 is the line that concerns audit rows: it carries the counts described in §3.1 (rows not confirmed written, rows written to the fallback file, rows a worker still held, rows lost). If only the first line appears, the audit drain finished, and what ran out of time was a listener or a background task. The log lines before it name the one that did not finish.

### 3.2b The effect of stopping on offsite uploads (with offsite storage enabled)

Offsite uploads are asynchronous writes like the audit queue, but **their residual gap is milder than §3.1's**: there is no "lost permanently at the moment of the stop" square here, because the state is in the custody ledger in the database rather than in an in-memory queue.

- **Items being uploaded when the service stops**: that upload is interrupted, and once the lease held by the ledger row expires it **returns to pending** automatically and is picked up again by the new version's worker. Re-uploading means re-uploading the same key with the same content, so the overwrite is harmless.
- **Items not yet uploaded**: they stay pending, **the local copy is still there** (it is not cleared before the retention policy expires), and they upload as usual once the service is back.
- **Sessions that end during the downtime**: their recordings stay local, and the backfill scan after the next start picks up the evidence accumulated during that period in one batch.

**The cost has the same shape as §3.1's**: during the downtime the local copy is the only copy of those recordings, so the exposure window grows during the downtime. That is a fact, not a defect. The one thing that really needs attention: **when the downtime window is long, confirm first that the pending upload count on the offsite storage page is not abnormally large**, which usually means a batch of failed uploads was already accumulating before the stop.

### 3.3 Operational suggestions

- Stop during a low-traffic period.
- Block new connections first, then wait for the queue to reach zero.
- After stopping, check the exit code and the log and confirm there is no timeout message.
- Even with all of the above there may still be a very small loss; that is a known boundary of this release's shutdown path.

### 3.4 Losing the single-instance lock at runtime: reading the log, the banner, and the audit event

This section has nothing to do with stopping; it is here because, like §3.2, it concerns exit codes: **the guard has no exit code of its own, and losing the lock at runtime does not make the process exit.**
The three signals of a lost lock are the log, the banner in the admin interface, and `audit_logs`; `/health` is unchanged and no request is refused because of it.

Every 15 seconds the guard queries `pg_locks` on its own pinned connection to confirm the lock is still held by that session (with a 5-second query timeout), so **the upper bound on detection latency is about 20 seconds**. On finding it not held, or on a query error, the guard enters `lost`: it discards the old connection, pins a new one, `custodexa_instance_guard_held` goes to 0, `custodexa_instance_guard_lost_total` increments by 1, an `audit_logs` row is written (`event=lost`, `reason=…`), and then it **keeps serving**, retrying the acquisition every 15 seconds with no limit. A successful reacquisition returns it to `held`: `held` goes to 1, an `event=regained` row is written (with `unheld_for_ms`), and the banner disappears at the interface's next poll (within 60 seconds).

**The log lines** (`grep '\[InstanceGuard\]'` pulls them out; `reason=` has four values):

```
[InstanceGuard] CRITICAL：單實例鎖已失守（reason=<reason> lost_total=<n>）；本實例繼續服務、每週期重取，不阻擋任何操作
[InstanceGuard] CRITICAL：重取單實例鎖失敗（reason=contention）：鎖由另一個工作階段持有 [<持鎖者指紋>]；本實例繼續服務、下一週期再試
[InstanceGuard] 重取單實例鎖失敗（reason=db_unreachable，可重試；本行每分鐘至多一次）: <錯誤>
[InstanceGuard] CRITICAL：守衛無法驗證或重取單實例鎖（reason=<permanent|unknown>）；本實例繼續服務、下一週期再試: <錯誤>
[InstanceGuard] 已重新取得單實例鎖（自 <前一狀態：lost 或 overridden> 起未持鎖 <n> ms，reason=<失守前的 reason>）；告知解除
```

| `reason` | Meaning | Banner text | Next step |
|---|---|---|---|
| `contention` | Another session took the lock; the log and the event carry its fingerprint (`holder.*`). The most common source: another instance came up in the gap while this one had lost the lock | This instance has lost the single-instance lock: the lock is held by another session | Go find that instance across your hosts. If it should not exist, stop it and this instance reacquires the lock at the next cycle; if it is the one to keep, stop this instance. For the period while both are writing the database, the data consequences are as in "what confirming means" in §2.6b |
| `db_unreachable` | The connection to the database was lost (a postgres restart, a network event, a query timeout). Every request needing the database is failing anyway at that point, and this line is just the guard seeing it too. The reacquisition failure log is at most one line per minute; when the event cannot be written to the database it goes to the JSONL fallback file | This instance has lost the single-instance lock: the database connection was lost | Deal with the database connection itself. Once it is back the guard reacquires automatically, with no restart needed |
| `permanent` | The database returned a permission or object error (the application account's permission on `pg_locks` or `pg_stat_activity` was withdrawn, SQLSTATE `42501`, for instance). One CRITICAL line per cycle, not throttled | This instance has lost the single-instance lock: the guard cannot verify the lock (permission or object error) | Check whether the application account's permissions on the database were changed, and look at the SQLSTATE at the end of the log line. Once fixed the guard reacquires automatically |
| `unknown` | An error that cannot be classified; handled as for `permanent` | This instance has lost the single-instance lock: reason unknown | Read the error text at the end of the log line, and hand it to the database administrator or report it. The guard keeps retrying |

`reason=ack_page` and `reason=ack_startup` are not a lost lock; they are the state of option 2 in §2.6b, started with a confirmation and not yet holding the lock, on the halt page and through the environment variable respectively. The `regained` event carries the same reason.

**How to query `audit_logs`**: on the audit page, filter the resource by "Instance Guard", or query `resource = 'instance_guard'` directly. Three events:

| `details.event` | `status` | When | Fields of its own |
|---|---|---|---|
| `overridden` | `failure` | At the moment of a start with a confirmation | `ack`, `holder.*`, and the confirmer: the verified administrator account with the page as its source (plus the credential failures that preceded it), or `actor="operator via env"` on the environment-variable path |
| `lost` | `failure` | On entering `lost` at runtime | `reason`; with `contention`, also `holder.*` |
| `regained` | `success` | On returning to `held` from `lost` or `overridden` | `unheld_for_ms`, `reason` (the reason before the loss) |

Each carries `instance.hostname`, `pid`, and `started_at`, plus `db_session_pid` and `lost_total`; none carries a connection string, password, host address, or `client_addr`.
`overridden` and `lost` being recorded as `failure` means "mutual exclusion does not hold," not "the process is broken": filtering on `failure` finds every moment the lock was lost.
The events go through asynchronous audit (at most once), and when the database cannot be written they go to the JSONL fallback file; delivery is not claimed to be guaranteed. Events occurring before the stage 2 audit service is connected at startup are buffered in the process, **up to 16**, with the oldest dropped beyond that; this affects only the first few seconds of a start and is not reached under normal conditions.

**The banner**: when the state is not `held`, or when the holding instance detects other guard-bearing instances connected (`custodexa_instance_guard_peers` greater than 0, with a separate log line, `偵測到 <n> 個其他守衛版實例連線至同一資料庫`, at most once every 10 minutes), the admin interface shows every signed-in user a persistent banner with no dismiss button; the interface polls `GET /api/v1/seal/status` every 60 seconds to update it. Inside the banner an administrator sees the holder fingerprint, the confirmation code, this instance's hostname and process id, and what to do (from `GET /api/v1/instance-guard`, with each view leaving a read audit record). Once the state is back to `held` with no peer connections, the banner disappears on its own.

**What the guard will not do** (do not wait for it when reading these): it does not refuse requests, does not pause background jobs, does not exit the process, and does not terminate other database sessions. Writes between the loss and your intervention are not blocked, which is a deliberate trade-off in this release: automatic blocking on a misjudgment would leave you unable to recover.

---

## 4. Rollback path

A package deployment, including one converted by an earlier release, goes back with [Backup and Restore §5.1](./backup-and-restore.md#51-going-back-to-the-previous-version-after-an-upgrade-by-the-management-script), using the backup the script took. The considerations in §4.1 and §4.3 apply to it as well; the steps in §4.2 are for a `git clone` deployment upgraded by hand.

**Before going back, let unverified candidates of database self-change converge.** A version from before `20261102_db_account_rotation` does not know the change channel `db_native`: it rejects saving such an asset, and a plan run records those assets as "change channel not configured". It also does not recognize the host identity binding of a database self-change. An unverified candidate of such an asset (its record shows `unverified`) is therefore stopped there as a transport change and left for manual handling. Before going back, let each of those candidates reach success or failure on the current version, by the system retry or by a manual verification, so that no database account is left on a password the old version cannot confirm.

### 4.1 The only means of rollback is restoring a backup

To go back to an older version after an upgrade, you deploy the old version's images and then restore the pre-upgrade backup; the procedure is §4.2.

This release's database has the schema baseline (`20260816_schema_baseline`) and the seventy-four increments after it.
Thirty-two of them are listed here (`20260824_audit_export_jobs`, `20260825_evidence_offsite`, `20260826_source_ip_forensics`,
`20260826_db_query_console`, `20260903_security_policies_value_text`,
`20260903_rotation_evidence_report`, `20260904_windows_local_account_rotation`, `20260905_account_batch_rotation`, `20260906_credential_library`,
`20260906_credential_library_contract`, `20260908_role_state_checkpoint`,
`20260908_group_role_mapping`, `20260909_policy_groups`, `20260913_kek_topology`,
`20260921_alert_rule_direction`, `20260921_agent_audit_actions`, `20260921_identity_agent_principal`,
`20260921_principal_integrity`, `20260921_access_request_items`, `20260921_access_request_item_decisions`,
`20260921_agent_audit_ledger`, `20260921_agent_breaker_alert`, `20260921_agent_visibility_exposures`,
`20260921_agent_subject_rules`, `20260922_agent_session_token_name`, `20260923_agent_lateral_rule_pattern`,
`20260924_agent_tool_call_args_retained`, `20260924_sensitive_reveal_alert`,
`20260929_notification_channel_min_severity`, `20260930_identity_group_mappings`, `20261012_daily_review_signoff`,
`20261115_user_group_name_live_unique`).

The other forty-two increments are not in the list above because none of them offers a production downgrade path: the eighteen migrations of 1.18.0 (`20261016_authz_permission_model`, `20261017_permission_state_attestation`, `20261017_permission_state_event_integrity`, `20261017_role_definitions`, `20261018_system_security_alerts`, `20261019_asset_host_key_address`, `20261020_mapping_observation_times`, `20261018_checkpoint_v4_attestation`, `20261022_credential_job_authorization`, `20261023_credential_recovery_alert`, `20261024_system_alert_delivery_key`, `20261025_host_key_mismatch`, `20261026_security_policy_floor_raises`, `20261027_credential_host_identity`, `20261028_user_release_guidance`, `20261029_credential_ownership`, `20261031_change_secret_scope_columns`, `20261101_scoped_template_builtin_keys`), the six migrations of 1.21.0 (`20261102_db_account_rotation`, `20261102_host_account_inventory`, `20261102_asset_account_purpose`, `20261103_asset_account_executor_source`, `20261103_change_secret_execution_method` and `20261103_executor_login_checks`), the migration of 1.22.0 (`20261105_keystroke_records`), the migration of 1.24.0 (`20261113_api_tokens`), the migration of 1.26.0 (`20261118_api_token_role_level`), the four migrations of 1.27.0 (`20261120_notification_delivery_layer`, `20261121_notification_delivery_last_failed`, `20261121_notification_delivery_ended_at` and `20261121_targeted_notification`), the two migrations of 1.28.0 (`20261201_webauthn` and `20261201_passkey_admin_alert_mark`), the six migrations of 1.29.0 (`20261221_system_alert_skipped_channels`, `20261222_executor_host_jobs`, `20261224_executor_host_source_mode`, `20261224_executor_host_item_account_origin`, `20261224_executor_host_item_provision_origin` and `20261224_executor_host_item_provision_ref`), the two migrations of 1.30.0 (`20261225_executor_token_access` and `20261226_executor_bulk_operations`), and the migration of 1.31.0 (`20261231_executor_host_item_debug_info`). A database that has applied them cannot be taken back by pointing the management script at the previous version; restore the pre-upgrade backup (see "Upgrading to 1.18.0", "Upgrading to 1.21.0", "Upgrading to 1.22.0", "Upgrading to 1.24.0", "Upgrading to 1.26.0", "Upgrading to 1.27.0", "Upgrading to 1.28.0", "Upgrading to 1.29.0", "Upgrading to 1.30.0" and "Upgrading to 1.31.0" in §2.0). Going back to a release before 1.18.0 also needs `JWT_SECRET` replaced and long-lived sign-ins revoked, as described there.

**The `Down` of an incremental migration is not a production rollback method**, which is this product's consistent position and does not change as versions come and go: `Down` restores **structure**, not data. Whatever was in the columns and tables it drops has no second source afterwards; on a later upgrade those columns reappear empty, which looks like they came back while in fact it is a new, empty structure. The only option that belongs in a rollback plan is **restoring the pre-upgrade backup**. The specific cost of each is below.

The baseline's `Down` always returns a refusal error. What it creates is **the entire database schema**, so running its `Down` would drop every table, taking users, assets, authorizations, and audit evidence with it, rather than restoring some older schema shape; so that path always errors and points the way back at restoring a backup.

**`20260824_audit_export_jobs` has a `Down` and it drops that table** (which holds only the state of export jobs, with neither artifacts nor audit evidence in it, which is why `DB_SCHEMA.md` calls it discardable and reversible; that means **dropping the table loses no evidence**, not that it can serve as a rollback method). It likewise **has no production entry point**: `RollbackMigration` is called only by tests anywhere in the tree, and dropping the table restores nothing to its pre-upgrade shape.

**The `Down` of `20260825_evidence_offsite` is irreversible for data tracking.** It drops the offsite custody ledger and the settings generation table, and with them two things: which bucket and key hold the remote copy of which recording and what its hash was at upload time, and which credentials are needed to retrieve which object. **Remote objects do not disappear with a rollback** (the product never deletes remotely), so after a rollback those objects become **orphans**: the things are still there, but the system does not recognize them.

Deployments that have used offsite storage **must export the ledger listing before a rollback and keep it with the backup set**:

```bash
docker compose exec -T postgres \
  pg_dump --data-only -t offsite_objects -U "${DB_USER:?}" -d "${DB_NAME:?}" \
  > "custodexa-offsite-ledger-$(date +%Y%m%d-%H%M).sql"
```

Two more consequences of a rollback to know first:

- **Recordings whose local cache copy has been cleared cannot be played on the old version**: the old version has no offsite retrieval path, and the local file has already been cleared per the retention settings. Before the rollback, confirm how many are affected and tell the people concerned, either on the "Offsite storage" page on the admin side or with a one-line count:

  ```bash
  docker compose exec -T postgres \
    psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
    "SELECT count(*) FROM offsite_objects WHERE state = 'local_purged'"
  ```

- **Object storage does not roll back with the restore**: restoring the database adds and removes no remote object. Cleanup of the remote copies belongs to the deployment's lifecycle rules anyway, and a rollback does not change that.

**Reconciling on a later re-upgrade** (rolling back and then upgrading again): run `Up` first to recreate the two tables, and **before starting the service** load the previously exported listing back in, and the correspondence between the ledger and the remote objects reconnects as a whole, **with zero re-uploads**. If the listing is lost there are two cases: where the local file is still there, the backfill scan queues it again and **re-uploads the same key** (same content, harmless overwrite), reconnecting it; where the local file has been cleared it cannot be reconnected, and those remote objects are orphans. Reconcile them against the custody chain events in the audit record and the object listing in the bucket, and do not try to recreate ledger rows by hand.

**The `Down` of `20260826_source_ip_forensics` restores only structure, not data, and is for development databases only.**
It drops the entire account source address baseline (`user_source_ips`), drops each user's allowed source ranges (`users.allowed_cidrs`), and deletes the existing `new_source_ip` alert rows (without which the old CHECK constraint cannot be added back).
After a later upgrade those lists are empty and the baseline is empty: **source restrictions silently disappear, and every address is judged new again.**
**The production rollback method for `20260826_source_ip_forensics` is deploying the old version's images and restoring the pre-upgrade backup** (§4.2), not running this `Down`.

**The `Down` of `20260826_db_query_console` is lossy and is for development databases only.** The two kinds of things it drops differ in nature:

- **Policy**: the allowed database list on assets. Dropping it silently lifts the restriction, and after a later upgrade every asset is back to unrestricted, with no signal on screen that such a list ever existed. The list itself is cheap to rebuild, but **nobody will know that it needs rebuilding**, which is the more dangerous part.
- **Audit evidence**: the final state, reason code, target database, row count, duration, and event identifier of every query console execution unit in the command audit table. Once dropped there is **no second source to recover them from**: the transcript recording is a reading surface derived from the same batch of events, not the source of the facts, and its content is not sufficient to reconstruct these columns either. The statement as written stays in its original column, but the answer to "did this statement actually take effect" disappears wholesale.

So **before a rollback, confirm the pre-upgrade backup contains the whole `session_commands` table**. A complete logical backup contains it anyway (the backup procedure in §2.1 is a complete backup), so all there is to do here is confirm it once before restoring:

```bash
docker compose exec -T postgres \
  pg_restore --list < "<the pre-upgrade backup file>" | grep 'TABLE DATA public session_commands'
```

**The production rollback method for `20260826_db_query_console` is likewise deploying the old version's images and restoring the pre-upgrade backup** (§4.2).

**The `Down` of `20260903_security_policies_value_text` narrows the value column back to a fixed length and is for development databases only.**
If any stored value already exceeds that length, the database errors outright and the whole transaction rolls back. Its production rollback method is likewise deploying the old version's images and restoring the pre-upgrade backup (§4.2).

**The `Down` of `20260903_rotation_evidence_report` is lossy and is for development databases only.** It drops four things:

- **The report schedule definitions** (the whole table): name, schedule, scope, retention days, and language, with no second source once dropped.
- **The account group column**: in this release it is transitional, read only by the one-time conversion in §2.5; the shared credential marker now comes from the credential itself (see the `Down` of `20260906_credential_library` above). Dropping it loses the record of which accounts were created by copying from another, and **it is not registered retroactively**, because that relationship was only recorded at the moment of creation.
- **The day overrides on credential change plans**: dropping them silently lifts the overrides, every plan goes back to the global value, and there is no signal on screen that those overrides ever existed.
- **The kind column on export jobs**: once dropped, the two kinds of artifact are mixed in one list with no way to tell them apart, and the kind branch of the download authorization stops working too.

**Its production rollback method is likewise deploying the old version's images and restoring the pre-upgrade backup** (§4.2).
The report artifacts themselves need no special preservation: they are derivatives that can be produced again, the facts are all in the database, and you can produce another one after the restore.

**The `Down` of `20260904_windows_local_account_rotation` is lossy and is for development databases only.** It drops the six credential change channel columns on the asset table, that is, each Windows host's credential change channel, WinRM connection method, port, certificate verification mode, uploaded CA certificate, and SSH port for credential changes.
After a later upgrade those columns reappear empty and every asset is back to "not configured" and derived from the protocol: **rdp assets stop having their credentials changed, with no signal on screen that a channel was ever configured on them.** Its production rollback method is likewise deploying the old version's images and restoring the pre-upgrade backup (§4.2).

**The `Down` of `20260905_account_batch_rotation` is lossy and is for development databases only.** It drops the batch table (every batch's summary counts and who started it, with no second source once dropped) and the batch reference columns on credential change records and pending credentials: after a later upgrade every record and pending credential is back to "from a plan," and **the shared credential group a pending credential was meant to join is gone**, so a credential verified after the restore is no longer marked as shared even though the same password is in effect on the other hosts of that batch. Its production rollback method is likewise deploying the old version's images and restoring the pre-upgrade backup (§4.2). Batches run after the upgrade are lost when the backup is restored; the credentials they set on the target hosts are not, so **export the batch list (account name, mode, per-host results) before rolling back** if you need to know which hosts share a password.

**The `Down` of `20260906_credential_library` is lossy and is for development databases only.** It
drops the four credential tables and the two columns on asset accounts. With the tables go every
shared-credential relationship and the whole history of secret versions; with the columns goes the
answer to "which credential does this host log in with, and which version is it on", and that answer
has no second source. The conversion the `Up` performed has no reverse. **The production way back is
deploying the old version's images and restoring the pre-upgrade backup** (§4.2), not running this
`Down`. Credentials created and shared-credential changes made after the upgrade are lost when the
backup is restored; **the secrets those changes set on the target hosts are not**, so if you need to
know which hosts were sharing one secret at that point, export the credential list and its bindings
before rolling back.

**The `Down` of `20260906_credential_library_contract` is lossy and is for development databases
only.** It puts the four dropped columns back as empty shells and recreates the group index, and
**restores no data**: what those columns held was gone the moment they were dropped, so after a later
upgrade they come back empty. Its production way back is likewise deploying the old version's images
and restoring the pre-upgrade backup (§4.2).

**The `Down` of `20260908_role_state_checkpoint` is lossy and is for development databases only.** It
drops the four columns, and with them the role assignment snapshot on every checkpoint; afterwards
all checkpoints are back to not covering role assignments, and a later upgrade gives you no baseline
again until the next notarization. Its production way back is likewise deploying the old version's images and
restoring the pre-upgrade backup (§4.2).

**The `Down` of `20260908_group_role_mapping` is lossy and part of that loss cannot be restored, and
it is for development databases only.** Three things go with it, and they are not equivalent:

- **The mapping rules an administrator entered have no second source.** They are typed in one at a
  time on the External group mappings page, and nothing else in the system holds a copy. **Export them
  before any rollback** and keep the export with the backup set:

  ```bash
  docker compose exec -T postgres \
    pg_dump --data-only -t group_role_mappings -U "${DB_USER:?}" -d "${DB_NAME:?}" \
    > "custodexa-group-role-mappings-$(date +%Y%m%d-%H%M).sql"
  ```

- **The source column on the user-role association is dropped**, so which roles an administrator
  assigned and which ones only an external group granted stops being recorded. All role rows go back
  to the older, source-blind meaning, and **the local administrator count starts counting accounts
  again whose administrator role came only from a group mapping** — an account whose administrator
  role disappears at its next sign-in, if the group changes.
- **The mapping facts go too**, but those are rebuildable: each account's next sign-in recomputes
  them. What Down removes is structure — the source column, the mapping facts and the rules — not
  the role rows themselves. A role an account obtained through a mapping stays with it after the
  downgrade as an ordinary assignment; it does not lapse on its own. To take such a role back, an
  administrator has to remove it by hand.

The group observation snapshot columns and the directory and provider configuration columns simply
return to "not configured", which loses nothing that matters — the snapshots are diagnostic data
rewritten at the next sign-in. Its production way back is likewise deploying the old version's images
and restoring the pre-upgrade backup (§4.2). **Mapping rules created after the upgrade are lost when
the backup is restored**, so if you have added any, export them as above before rolling back and enter
them again after a later upgrade.

**The `Down` of `20260909_policy_groups` is lossy, part of that loss cannot be restored, and it is
for development databases only.** It drops the four policy group tables outright. The built-in
groups' content comes back on the next startup, because a seed writes it; **the policy groups an
organization built itself, the clauses in them, and every note and manual confirmation have no
second source**, and a rollback loses them for good. There is no dedicated export endpoint for
them; what covers them is the pre-upgrade backup, which is a complete logical backup (§2.1) and
therefore contains all four tables. **Before rolling back to a version that predates policy groups,
export the self-built groups and the notes** and keep the export with the backup set:

```bash
docker compose exec -T postgres \
  pg_dump --data-only -t policy_groups -t policy_clauses -t policy_clause_controls \
    -t policy_clause_annotations -U "${DB_USER:?}" -d "${DB_NAME:?}" \
    > "custodexa-policy-groups-$(date +%Y%m%d-%H%M).sql"
```

**Groups built and notes written after the upgrade are lost when the backup is restored** as well,
for the same reason as everything else created after that point. Its production way back is likewise
deploying the old version's images and restoring the pre-upgrade backup (§4.2).

**The `Down` of `20260921_alert_rule_direction` is lossy and is for development databases only.** It
drops the direction column and its constraint. The rule rows stay, but which of them were output rules
has no second source: a later upgrade brings the column back with every rule set to input, and the two
built-in output rules are not inserted again because their names already exist, so those rules would
be matched against what is typed instead of what is shown. Its production way back is likewise
deploying the old version's images and restoring the pre-upgrade backup (§4.2).

**The `Down` of `20260929_notification_channel_min_severity` is lossy.** It drops the push threshold
column and its constraint, so every channel goes back to pushing all alerts; the thresholds that were set
have no second source, and a later upgrade brings the column back as `low` for every channel. Its
production way back is likewise deploying the old version's images and restoring the pre-upgrade backup
(§4.2). **Write down each channel's threshold first** if you plan to upgrade again later.

**The `Down` of the following ten increments refuses to run and returns an error**:
`20260921_agent_audit_actions`, `20260921_identity_agent_principal`, `20260921_principal_integrity`,
`20260921_access_request_items`, `20260921_access_request_item_decisions`, `20260921_agent_audit_ledger`,
`20260921_agent_breaker_alert`, `20260921_agent_visibility_exposures`, `20260921_agent_subject_rules` and
`20260924_sensitive_reveal_alert`. What they hold is evidence (automated operator principals and their
tokens, the tool call ledger, task reports, probe events, visibility exposures, access request items and
their decisions, breaker and reveal alerts), and removing it is not offered as a way back. Their
production way back is deploying the old version's images and restoring the pre-upgrade backup (§4.2);
before that, keep a separate post-upgrade evidence backup as described under "Agent audit chain:
verification and rollback boundary" below.

**The `Down` of `20260922_agent_session_token_name`, `20260923_agent_lateral_rule_pattern` and
`20260924_agent_tool_call_args_retained` does nothing**: it changes neither the schema nor the data. The
token name snapshots and the encrypted original arguments stay where they are, and the lateral movement
rule keeps its current pattern, because putting the older pattern back would bring back the false
blocks it replaced. Their production way back is likewise deploying the old version's images and
restoring the pre-upgrade backup (§4.2).

**The `Down` of `20261115_user_group_name_live_unique` puts the old index back and is for development databases only.** It has no production entry point, and running it alone does not go back a version: the next start of the service applies the migration again. When one name is on more than one row of the table, deleted rows included, the old index cannot be built; the `Down` then returns an error that names the repeated name and leaves the index, the version record and the rows as they were. Its production way back is likewise deploying the old version's images and restoring the pre-upgrade backup (§4.2).

**A login banner configured after the upgrade is lost when the backup is restored**: that text was written after the upgrade, and the pre-upgrade backup does not contain it. **If you are going to roll back, copy the banner's title and body off the security policy page first** (plain text, into a ticket or a handover document), and put them back after a later upgrade.

**Report schedules created and policy values set after the upgrade are likewise lost when the backup is restored**, for the same reason: the pre-upgrade backup does not contain them. If you are going to roll back, copy off the schedules' names, schedules, scopes, retention days, and languages, along with any newly set asset account credential day policy values (into a ticket or a handover document), and set them again after a later upgrade. Copy the day overrides on credential change plans along with them.

**Credential change channels configured after the upgrade are likewise lost when the backup is restored**: copy each Windows host's channel, WinRM connection method, port, certificate verification mode, and SSH port for credential changes into a ticket, save any uploaded CA certificate as a separate PEM, and set them again after a later upgrade.

The code contains one more internal function, `RollbackMigration`. This release gives it no production-usable entry point, and no product code calls it (the only caller is a test).

A database from across a baseline generation cannot even start the new version (§2.0, §2.6), so that situation is stopped before any data is touched and never reaches a rollback.

**A delegated key deployment (`KEK_PROVIDER=kms`) has one more thing to recover before a rollback: its topology.** From this version the service region, the custodian address, the Transit key name and the role identifier live in the database, in `kek_topologies`, and **the older version does not read that table**. Restoring the pre-upgrade backup does not put them back into `.env` either; a backup restores the database, not the deployment files. So before rolling back:

- **Obtain the topology values from their original custody or from your deployment record and write them back into `.env`** as `KEK_KMS_REGION`, `KEK_KMS_KEY_ID`, `KEK_VAULT_ADDR` and `KEK_VAULT_ROLE_ID`, whichever that provider used. Reading them off the key management page before the rollback is the easiest route, so **do it while the new version is still running**; afterwards that page is on a version that no longer exists on the host. If you never removed those lines from `.env` (§2.0 asked you not to), they are already there and only need checking against the page.
- **The secrets are not recoverable from anywhere on the host**, because they were never in a file: the Vault role secret, the AWS access key pair and the GCP service account key contents have to be obtained again from whoever issues them. The older version reads `KEK_VAULT_SECRET_ID` from `.env`, so that one goes back in as well.
- **Verify the rollback with a full restart and a real unseal**, not with "the service came up". The older version constructs its custodian client from `.env` at startup, so a missing or mistyped value shows up as a deployment that cannot decrypt anything, and the only proof that the values are right is one completed unseal followed by opening an asset that has credentials.

### 4.2 The actual rollback procedure

**A delegated deployment does the `.env` work in §4.1 before step 2.** The topology values have to be in `.env` before the old version starts, because that is the only place it looks for them.

**When rolling back from 1.29.0 or later to an earlier version, first ask users to save the files they still need from Shared, and confirm that they have.** Do this before step 1. Stopping the services ends every session, and the platform then tries to delete its files.

**When rolling back from 1.29.0 or later, export the lists of what was done on hosts since the backup.** Do this before step 1 too, because the restore removes these records from the platform. The commands are in [Before a restore or a rollback: keep records](#before-a-restore-or-a-rollback-keep-records). After the restore, compare each host on the lists as described in [After restoring a database backup](#after-restoring-a-database-backup).

1. Stop all services. **Confirm the guard-bearing release has stopped before the rollback**: `docker compose ps` shows no backend running, and the connection count query in step 5 of §2.3 reads 0. If the rollback target has no guard, the old release holds no lock and old and new coexisting are not stopped; the evidence for this step is only those two items.

   **When rolling back from 1.29.0 or later to an earlier version, clear the RDP Shared files now**, while the services are stopped. The earlier version neither uses nor cleans this folder. First list the contents and confirm that all of them can be deleted. [Before you delete the contents of the Shared folder](./deployment-topology-limits.md#before-you-delete-the-contents-of-the-shared-folder) explains what to look for. With the default location, in the deployment folder:

   ```bash
   sudo find "<DATA_PATH>/rdp-shared" -mindepth 1 -ls | less   # read only; replace <DATA_PATH> with the value in .env
   ```

   Only if everything in the list can be deleted:

   ```bash
   sudo find "<DATA_PATH>/rdp-shared" -mindepth 1 -delete
   ```

   If you are not sure, do not run the second command. Delete only the session folders you have confirmed.

   If `RDP_SHARED_PATH` points to another folder, use that path in both commands. With `rdp-shared-memory` there is nothing to delete on the disk.
2. **Deploy the old version's images and binaries** (do this first; the restored database structure has to be paired with the matching code).

   **If you build your own images: put the old images back on `:latest`.** compose references `custodexa/*:latest`, and the new build in §2.2 has already overwritten those two tags with the new artifacts. Without this step, `up -d` brings up **new code against an old database**, which is exactly the combination the §2.6 fail-closed check exists to stop. Use the tags saved aside in §2.2:

   ```bash
   for img in backend frontend; do
     docker tag "custodexa/${img}:pre-upgrade" "custodexa/${img}:latest"
   done
   docker image inspect custodexa/backend:latest --format '{{.Id}}'   # only go on if this matches the old image ID
   ```

   If you did not save the tags in §2.2 and the old images have already been overwritten, the old version has to be rebuilt before the rollback (run the build once from the old source tree); **no old image means no rollback**. If you deploy delivered images, load the old version's image files again instead and confirm compose references them.

   guacd needs no step here: the old compose file names the guacd image the old version used, and the upgrade left that image on the host. For a rollback to 1.12.x or earlier, that is the guacd image those releases built themselves; if it has since been removed, run the build once from the old source tree.

   **A plain `up -d` starts the images you just put back.** The compose file marks the self-built images with `pull_policy: never`: compose uses the image of that name already present on the host and builds from the source tree only when none exists, so the old images on `:latest` are not rebuilt over, even in a directory holding the new source tree. If you want compose not to build under any circumstance during the rollback, you may add `--no-build` to each `up -d`, including those of the restore procedure in step 4 (`docker compose up -d --no-build postgres`, then `docker compose up -d --no-build`).
3. **When rolling back from 1.4.0 to a release without the built-in proxy, run one `down` with the new compose file first** (`docker compose -f docker-compose.yml down`): the old compose file does not know `tls-init` and `tls-proxy`, so a `down` with it leaves those two containers up, still holding the external http and https ports. **Keep the `tls/` directory, do not delete it**: upgrading again later can then keep the original CA, with no redistribution to client machines. The external entry point returns to the old release's ports, and the firewall rules and `PUBLIC_BASE_URL` change back with it.
4. Restore the pre-upgrade backup per [Backup and Restore §5](./backup-and-restore.md#5-restore-procedure).
5. Run all ten items of the [post-restore verification checklist](./backup-and-restore.md#6-post-restore-verification-checklist) (item 10 applies only with offsite storage enabled).

### 4.3 The cost of a rollback

**Restoring a backup loses all data produced after the backup point**, including the session records, recordings, and audit records from that period. If the system served users for a while after the upgrade before you decided to roll back, the audit trail from that period does not come back.

So:

- The pre-upgrade backup point should be **as close as possible to the moment of the stop** (§2.1 requires a stopped backup for exactly this).
- The post-upgrade verification (§2.7) should be finished **before** service is restored to users. The sooner a problem is found, the smaller the cost of a rollback.

## Sensitive output detection: scope and operational checks

Detection scans only parsed text output from SSH, K8s and database consoles. RDP/VNC graphics, encrypted, compressed or encoded content (including Base64) are outside its coverage. Terminal control sequences are not rendered or removed. Encoding can bypass matching; a match means the output **may contain** sensitive data, and no match does not establish absence. This mechanism raises alerts and does not block or alter delivered bytes.

Output rule additions, disabling and edits take effect for **new sessions**. Sessions already in progress retain the rule set captured at startup. After an upgrade, restore or takeover, check rule direction, enabled state and protocols, then open a new text session to verify the applicable rule set. The installed seed set has 16 rules: 12 original input rules, two agent input/block rules, plus card-number and private-key-header output rules. The builtin card pattern additionally uses Luhn validation; editing that pattern makes it an ordinary regular expression without card validation.

Hits for the same rule and session are aggregated over five seconds; session close flushes the remaining window. Alert records and forwarding retain identifiers, rule, count and time, with an empty command and no matching text or byte offsets. The count is encoded as `o1:<base36 count>` in `reason_code`; webhook payloads also expose `possible_sensitive_output.count`. These are indications of possible sensitive output, not evidence that all output was scanned.

A bounded queue overflow disables scanning for that session without interrupting output. Query the existing audit records for action `output_scan_disabled`, resource `session` and the session's resource ID; `details` contains `session_id` and `reason=queue_overflow`, with no output text. A server log alone is not the audit record. Treat that session's subsequent output as unscanned; inspect the existing evidence under the usual permissions and open a new session after checking load. Scanner failures also leave server logs; absence of alerts is not a successful-scan guarantee.

The shared redaction primitive returns fully replaced text and a replacement count; it is **not connected to a product response path in this release**. Recordings, command records and other evidence are not redacted. Existing retention, access controls and backup/restore procedures continue to apply to their original contents.


### Principal and credential integrity coverage

The verification page reports role assignments, principal kind/owner, and agent credential state separately. After upgrade, the two new rows remain “Not covered” until the first checkpoint containing their snapshots. Detection is not immediate: reconciliation runs during verification, checkpoint sealing, and before token issuance. A mismatch raises one `principal_state_integrity` / `principal_state_mismatch` event per projection, with identifier-only differences and a notification. Issuance continues on mismatch or reconciliation error; errors are logged as unknown and do not change business state. Service-layer projection state rows record actor `system`; the existing HTTP audit rows identify the operator.

Compatibility is one-way: this release verifies old checkpoints, but old releases cannot fully verify the new snapshot keys. Do not remove snapshot keys, re-sign checkpoints, or restore the old single-mechanism failure index. Rollback requires a consistent pre-upgrade backup and the documented restore procedure. The payload version remains the current latest version (v3).


### Agent audit chain: verification and rollback boundary

New checkpoints use payload v3. Verify old v1/v2 checkpoints with their original encoding. The tool-call chain commits to row count, ID range and immutable first-stage fields, including intended content and recording time; results are protected by each row's HMAC, not by the checkpoint aggregate. Pending rows mean "recorded; whether sent and the result are both unknown" and may complete after sealing. A holder of the HMAC key can forge result fields; a successful chain check alone does not prove those results. A row-level HMAC proves that a key holder authenticated that version, not that it is the latest version or reflects what actually executed; anyone with direct database write access can replay an old row.

The terminal seed set contains 16 rules: the original 12 input rules, two output rules and two agent/input/block rules. Existing rows default to subject `all`; authenticated principal kind selects human/agent rules. Unknown kind still matches `all`. Check both agent seeds after migration; their inserts use `ON CONFLICT (name) DO NOTHING` and preserve administrator edits. These text rules cover enumerated forms only; file writes and equivalent operations through other tools still require task-scope and report review. They do not establish complete control of agent operations. An old matcher ignores subject and could apply agent rules to humans. Do not run an old binary against this database.

Before rollback, stop new work and retain a separate, consistent post-upgrade evidence backup: database, recordings, checkpoint signatures and the corresponding versioned HMAC keys. Keep tool-call rows (including pending), report versions, probe events and visibility exposures. Reports sent after task closure do not erase the original missing-report fact. The new breaker alert can have a NULL session_id; old readers cannot safely consume it. Down migrations refuse destructive removal of these records; disabling reads/writes is not a schema downgrade. Restore the pre-upgrade backup with the old images using §4.2. Keep the post-upgrade evidence for verification with a compatible v3 reader; never remove fields, rewrite snapshots, re-sign the chain or manufacture pending results to make old readers pass.

Visibility exposures begin at this upgrade; they do not reconstruct older visibility. An identifier learned before the upgrade and not subsequently listed again or approved is classified as never_visible whenever a reference is denied until an exposure record is created, and can trip the breaker; this is not limited to the first time window. An administrator or owner can release the incident with a reason, but release does not reactivate tokens. Notifications use the existing webhook/Slack channels with owner_id, not a private inbox. Command coverage now reports incomplete and degraded_count independently of retention; zero degraded rows omits both fields and cannot prove that no original commands were lost.

## Agent MCP operations

Create an agent principal with an active human owner. As that owner or an administrator, create a named, expiring agent token; save the one-time plaintext in the operator's secret store. The agent has only the user role and explicitly scoped asset/account grants. Install the `custodexa-mcp` stdio client on the agent's machine from https://github.com/custodexa/custodexa-mcp, either with `go install github.com/custodexa/custodexa-mcp@latest` or as a release binary verified against the `checksums.txt` published with that release. Supply `CUSTODEXA_AGENT_TOKEN` to `custodexa-mcp` through its environment and set `CUSTODEXA_MCP_URL` to the HTTPS `/api/v1/mcp` endpoint. Human JWTs and cookies cannot authenticate this endpoint. The stdio client forwards tool calls; all decisions and evidence writes happen in the service. Never put the token in command arguments or reports.

Whether a task the agent submits waits for a person is decided by the access policy segment of each requested asset, taken from the asset's own `access_policy` when set and otherwise from the `access_policy_default` security policy. An item in the `approval` segment stays pending until an approver whose scope covers that asset decides it. Items in the `open` and `reason` segments are approved at submission, are recorded with `auto_approved: true` and a policy snapshot, and carry no approval votes. Automatic approval never goes beyond the standing accounts of the principal that will connect: an item that names an account outside that scope stays pending for an approver whose scope covers the asset. Under the shipped defaults most assets fall outside `approval`, so a deployment that changes nothing will see agent tasks approve themselves. To require a human decision, set `access_policy` to `approval` on the assets concerned, or set `access_policy_default` to `approval` for the whole deployment; `access_request_min_approvals` then sets how many approvals such a request needs. Decide this before granting an agent its first asset, and state the choice in the runbook: automatic approval is still fully recorded, but it is not a human control.

Rotate by issuing a new named token, updating the operator's secret, starting a new MCP connection and verifying asset visibility, then revoking the old token. There is no in-place token secret rotation or automatic token recovery from backup. Revocation closes sessions created with the old token; a session handle cannot move to a new token or MCP connection. After restore or standby takeover, create new MCP connections and tasks as needed; old in-memory handles and the 60-second idempotency cache do not survive restart. Inspect retained token state and task state before resuming work.

To contain an incident, revoke or suspend the affected token, disable the agent if necessary, and inspect its task, tool-call and HTTP request records. A probe breaker suspends tokens and records an incident. An owner or administrator releases it with a reason; release does not reactivate suspended tokens, so issue a new token afterward. Its count covers one class of reference only: assets that exist and have never been exposed to that agent. A reference to an asset id that does not exist, or to a deleted one, is classified as retired, and a reference to an asset previously exposed to that agent is classified as revoked; both are recorded as events but neither counts toward the trip threshold. Enumerating identifiers at random therefore mostly produces uncounted events, and the breaker should not be presented as general scanning detection. It is a control against repeated reach for real assets outside the agent's scope; cover broader enumeration with alert rules and request rate policy, and read the `class` field on the breaker event list before judging how much a denied reference means. Existing webhook/Slack notifications include `owner_id`; they are not a private inbox or proof of delivery. Visibility exposure history begins at its migration and cannot reconstruct older visibility; verify that boundary before attributing a denied reference to abuse.

Token expiry, the bound task item's expiry and task closure terminate existing sessions and in-flight tools without waiting for the current command to finish. Expiry checks sample current state every 250 ms; that interval is not a completion SLA. Revocation uses the existing termination path (target at most three seconds, with late termination evidence). Termination controls only sessions created by this system, not detached processes or changes already made on the target. During an in-flight request, cancellation closes its session. Between POST requests, client departure cannot be detected immediately: the server closes abandoned handles when its five-minute idle lease expires. Do not describe this as immediate disconnect detection.

`completed` means a prompt was observed again; it guarantees neither command termination nor success. Prompts can be forged and background output can interleave. `timed_out` means the outcome is unknown: inspect subsequent output before retrying. Same-handle idempotency keys suppress repeat writes for 60 seconds; calls without a key can execute again. `needs_input` requires an explicit `send_keys` reset; the service never sends an interrupt automatically. `read_screen` is a line buffer, not a virtual screen. Agent-visible text is masked while recordings and command records retain the original. Masking is rule-driven and enumerated, not a general sensitive-data filter: it applies the enabled alert rules with `direction=output` whose subject kind covers agents and whose protocol list covers the session, and replaces each matched span with a placeholder. Anything no enabled rule matches reaches the agent in full, and the shipped rule set covers two categories, a card-number pattern and a private-key header pattern. Treat the rule list as the definition of what this deployment considers sensitive on the agent channel, review it against the data actually reachable on the granted assets, and add rules for the categories that matter there. Masking never applies to human terminals, recordings or command records.

For evidence, preserve the database, recordings, checkpoints and matching versioned integrity keys. A pending tool row proves recorded intent, not delivery or completion. An unattributable task/handle is rejected before the tool ledger and recorded in that MCP HTTP request's audit row with principal, tool, reason code and time. Command integrity coverage is available only through the Investigation Workbench and batch export; a single-session export has no coverage axis. Zero degraded rows does not prove that no commands were lost. Keep report versions and closed-task timestamps; do not manufacture results for pending calls.

Before upgrade, pause agent dispatch and retain evidence; after upgrade, verify a new MCP connection and token lifecycle.
