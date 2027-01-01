# Changelog

All notable changes to Custodexa will be documented in this file.

## 1.31.0 — debug info for failed host deployments, and fixes for the remote desktop clipboard (2027-01-02)

Schema change. 1.31.0 adds one migration, which adds a column; no existing row is rewritten. A
1.17.x to 1.30.x package deployment upgrades with `custodexa.sh upgrade 1.31.0`.

### What you need to do

Before the upgrade:

- **From 1.29.x or earlier,** the upgrade also runs the migrations of the releases in between. Read
  "What you need to do" in the 1.30.0 notes below, and in the notes of each release in between.
- **From 1.29.0 or later, make sure no deployment job is running.** Check the **Account deployment**
  page, and do not submit new jobs until the upgrade is complete. The page shows only the jobs you may
  see, so let someone who may manage bastion service accounts on all assets check. To shorten the
  wait, cancel the queued hosts and retry them after the upgrade. The version you have now can leave
  the last audit records of a running job without a signature when it stops. See [Before upgrading to
  1.31.0][1310-sop-before].
- **Check that the backend log can be read.** If it cannot, the upgrade stops. Unless the system is
  sealed, this happens only after the services have been stopped. The command and the steps are in
  [When the backend log cannot be read][1310-sop-log].
- **Decide whether the new check on hosts may run.** It is on by default. Depending on the sudo and
  SSH settings of a host, it can add log entries, including a failed sudo attempt, send an email to
  the host administrator, and run a forced command again. To keep it from running at all, finish or
  cancel all deployment jobs before the upgrade. After it, turn off **Check why root is not
  available** in the security policies before you submit or retry a job. See [When the platform cannot
  get root][1310-sop-no-root].
- **Update integrations that read deployment jobs or audit records** if they rely on one of the two
  values listed under "API".
- **Update rules that search or parse the backend log** if they read lines of RDP and VNC sessions.
  See "Escaped text" under "Changes".

After the upgrade:

- **Check the backup files you keep from 1.18.0 or later.** On rare occasions, a backup was made with
  the wrong permission summary. [Restoring by hand][1310-br-hand] has a command that looks for two
  lines in the file. If it prints both, do not use `restore` with this file, even if an earlier script
  accepts it. The data in it is not affected. Make a new backup with this release. If you need the
  data of that time, or the original system is gone, follow the steps in that section, including step
  5a.

### Going back

Do not start an earlier release on the upgraded database. Going back means restoring the backup taken
before the upgrade: what was recorded after it is lost, and changes made on hosts stay.

1. [Keep records of the hosts][1310-records] while 1.31.0 still runs.
2. **If you go back to 1.28.x or earlier,** also follow [Going back to a release before
   1.29.0][1310-back-1290]. Service accounts deployed since the upgrade stay on the hosts, and the
   earlier release cannot remove them. Ask users to save their files from Shared as well.
3. Restore the backup as the final screen of the upgrade says ([details][1310-sop-upgrade]).
   `custodexa.sh rollback` works only if the same upgrade also converted the database to PostgreSQL 18
   and the final screen shows it. It loses the same data.

### New capabilities

These apply to deployment jobs that create, redeploy or remove a bastion service account, when the
platform can sign in to a host but cannot get root.

- **Clearer reasons.** The job can now say that sudo allows `su` but not `sh`, that the rules do not
  allow `sh`, that they set `noexec`, or that the account rejects non-interactive commands. It also
  says what to ask the host administrator.
- **A read-only check on the host.** To find the reason, the platform can run a few read-only commands
  after the failure. It sends no password and checks at most 20 hosts in a job.
- **Debug info for each host.** People who may manage the bastion service account of the host can show
  and copy it. The platform deletes it after 30 days; backups and exported files keep it. The account,
  host names and addresses the platform knows, and text that looks like a key, are masked. Other
  internal information may remain, so read it before you share it.
- **Export for a whole job.** After the job has ended, download the debug info of the hosts you may
  manage as one JSON file. The file lists hosts by item number, without asset names, addresses or
  account names. Text reported by a host can still contain them, so read the file before you share it.
  Each export is recorded in the operation logs.

### Changes

Remote desktop clipboard (RDP and VNC):

- **Text from a remote desktop goes to your clipboard by itself only if you last worked in that
  session.** Clicking in the remote desktop and pressing a copy or cut shortcut there count, except
  for the first click after you return to the browser window. Otherwise your clipboard stays as it is
  and a notice names the tab that has the new text. To take it, select **Get Remote Clipboard** in
  that tab.
- **Text that arrives while you are in another window always waits for Get Remote Clipboard** if the
  session allows copying from the remote desktop but not pasting to it, or if the browser does not
  allow reading your clipboard.
- **The clipboard buttons show what the session allows.** A button for a direction that is not allowed
  is disabled and gives the reason. The settings are the ones the session started with.

Backend log:

- **Clipboard transfers.** Each transfer in an RDP or VNC session adds a line that starts with
  `[Clipboard]`. It has the session number, the direction, the number of bytes and whether the
  platform passed the text on, but never the text. `forwarded=true` does not confirm that the text
  reached the other clipboard.
- **Escaped text.** In the lines of RDP and VNC sessions, text that comes from the browser, the
  graphics gateway or the asset settings is now escaped. Line breaks and invisible characters become
  escape sequences, `[` and `]` become `\x5b` and `\x5d`, and a backslash or double quote gets a
  backslash in front. For example, `CORP\alice` is now `CORP\\alice`. Text longer than 128 bytes
  after that is cut and ends with `...(N bytes)`, where N is the original size in bytes.
- **Unsigned audit records.** A line with `金鑰已收回，稽核列沒有簽章` gives the action, resource and
  time of an audit record that was stored without a signature.

Management script:

- **Backups check their own permission summary** with the same rules as `restore`. If it is
  incomplete, the backup fails and no file is made. Upgrades and restores take their backups the same
  way.
- **`stop`, `rollback` and `upgrade` need a readable backend log while the system is sealed.** Without
  it, the script cannot confirm that the audit records were written, so it leaves the services
  running and says why. An upgrade also needs it when the system is not sealed.

### API

Changed values, in the job endpoints, in `latest_host_item` of `GET /api/v1/assets/:id/executor` and
in audit records:

- **Reason code.** When sudo works for the sign-in account but its rules do not cover the command the
  platform needs, the reason code is now `EXECUTOR_HOST_ESCALATION_DENIED` instead of
  `EXECUTOR_HOST_ESCALATION_UNAVAILABLE`. The old code is still used when the reason is not known, so
  handle both.
- **Step.** When a host fails after sign-in but before the platform has root, `failed_step` is now
  `connect` instead of `host`. In `steps`, the result of `connect` is now `failed` instead of `ok`,
  and there is no entry for `host`. In audit records, `host_action.step` changes in the same way.
  **`connect` therefore no longer means only that the host could not be reached or refused the
  sign-in. Use the reason code to tell these cases apart.**
- Items that failed before the upgrade keep the old values.

New fields and values:

- Job items and `latest_host_item` add `cause`, `debug_info` and `debug_info_expired`, and the job
  summary adds `debug_export`. Requests with an API token do not receive these fields.
- `GET /api/v1/executor-host-jobs/:id/debug-export` returns the debug info of an ended job as a JSON
  file. It does not accept API tokens. If there is nothing to export, the answer is 409
  `RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY` with the reason in `params.unavailable_reason`.
- Audit records add `host_action.probe` for hosts that fail after sign-in but before the platform has
  root. An export has the operation `executor_host_job_debug_export`.
- The security policies add the key `executor_failure_probe_enabled`, `true` by default.
- On the `/api/v1/connect` WebSocket, the server sends a new instruction, `custodexa-clipboard`, for
  RDP and VNC sessions. It says whether the session can send text to the remote clipboard and receive
  text from it. Other clients can ignore it.
- See [deployment jobs][1310-api-jobs] and [the export][1310-api-export] in the API reference (in
  Chinese).

### Fixes

- **Older text from a remote desktop could replace what you had just copied.** This happened when you
  copied text on your computer and then returned to an RDP or VNC session where something had been
  copied in the meantime. **Paste to Remote** then sent the older text. Two cases remain; see "Known
  limitations".
- **Paste to Remote** showed nothing when your clipboard held no text, and could report success in a
  session that does not allow pasting. It now says that the text was sent and what to do if it does
  not appear, or that nothing was sent and why.
- **Audit records of deployment jobs that finish while the service stops are now signed.** Before,
  **Integrity Verification** could count them as mismatched. A host that is still in progress when the
  time limit for stopping is reached is marked **Interrupted** at the next start, with a signed
  record. In rare cases, other work that runs past the limit can still leave a record without a
  signature. Records that an earlier version stored without one stay mismatched; [the upgrade
  guide][1310-sop-before] explains how to recognize them.
- **Checks in the deployment scripts** could, on rare occasions, miss text that was there. A backup
  could get the wrong permission summary, and `restore` could refuse a good backup. The checks in
  backup, restore, rollback, upgrade and quickstart now read their input in full.
- **The steps for restoring by hand** named the database folder that releases before 1.23.0 use. With
  a later release, the database that was already on the host stayed in use, without an error. The
  steps now find the folder of the installed release, and with the bundled database they load nothing
  if the password does not match. The folder name is also corrected in the steps for going back by
  hand and for switching to an external database. Use the guide of this release, also for older
  backups.

### Known limitations

The following have not been verified. Try the ones you use before you rely on them:

- **Remote desktop clipboard:** Windows hosts; RDP was tested with an xrdp host only. Regular browser
  windows, Firefox and Safari; only headless Chrome was tested. The steps in which a browser asks for
  permission to read the clipboard.
- **The check on hosts:** x86-64 hosts, and accounts or sudo rules from a directory service.
- **The steps for a backend log that cannot be read** were followed on a package deployment inside
  a test container. Restarting Docker through systemd, and source deployments, were not tested.
- **Upgrades from releases before 1.30.1,** and upgrades on x86-64 hosts, were not rehearsed for this
  release.

Other limits to know about:

- **Text from a remote desktop can still replace text you copied, without a notice,** in two cases:
  - You copied text on your computer or in a text terminal tab, went back to the remote desktop and
    clicked or copied there, and text that was copied there earlier arrives only then. Remote text can
    take a few seconds to arrive.
  - You copied text, then worked in the remote desktop, and a program there or another person who
    shares that desktop changes its clipboard. This can happen at any time until you work elsewhere on
    the platform page or copy something new on your computer.
- **Long text is cut when you paste it to a remote desktop, without a message.** An RDP session passes
  on the first 131,072 characters, a VNC session the first 262,144 bytes (UTF-8). **Paste to Remote**
  still says that the text was sent. Use **Upload File** for longer text. 1.30.1 has the same limit.
- **Long text with Chinese or other non-ASCII characters can arrive garbled on hosts with an older
  xrdp.** With xrdp 0.9.17 this happened from 16,380 characters, in 1.30.1 as well. Other versions
  were not tested. Upload the text as a file, or paste it in parts of up to 16,000 characters.
- **In RDP and VNC tabs, the notice and the toolbar need a mouse.** The Tab key goes to the remote
  desktop. In a text terminal tab, you can reach the notice with the Tab key.
- **Sealing the system without waiting usually leaves the audit records of the last few seconds without
  a signature.** Opening the **Key Management** page is itself recorded, so this happens even when
  nobody else is using the system. The records are kept, but **Integrity Verification** counts them as
  mismatched. To make this less likely, seal when nobody else is using the system and no job is
  running: open the page, wait 10 seconds, then select **Seal**. To stop the service, you do not need
  to seal it first.
- **Sealing can fail while another background task is stuck,** for example while it waits for the
  database. The state then shows **Sealed (faulted)**, and unsealing again does not succeed. Clear the
  cause, restart the backend, then unseal. 1.30.1 has the same limit.

The known limitations of 1.30.0 still apply.

[1310-api-export]: docs/API_SPEC.md#匯出偵錯資訊
[1310-api-jobs]: docs/API_SPEC.md#專用帳號主機工作-api
[1310-back-1290]: docs/ops/upgrade-sop.md#going-back-to-a-release-before-1290
[1310-br-hand]: docs/ops/backup-and-restore.md#restoring-by-hand
[1310-records]: docs/ops/upgrade-sop.md#before-a-restore-or-a-rollback-keep-records
[1310-sop-before]: docs/ops/upgrade-sop.md#before-upgrading-to-1310
[1310-sop-log]: docs/ops/upgrade-sop.md#when-the-backend-log-cannot-be-read
[1310-sop-no-root]: docs/ops/upgrade-sop.md#when-the-platform-cannot-get-root
[1310-sop-upgrade]: docs/ops/upgrade-sop.md#upgrading-to-1310

## 1.30.1 — code cleanup, no change in behavior (2026-12-27)

No schema change. A 1.30.0 package deployment upgrades with `custodexa.sh upgrade 1.30.1` and
runs no migration. A 1.17.x to 1.29.x package deployment can upgrade straight to 1.30.1; that
upgrade runs the migrations of the releases in between, so read "What you need to do" in the 1.30.0
notes below, and in the notes of each release in between, before you start.

If you already run 1.30.0, there is no need to hurry: this release fixes no fault and closes no
vulnerability.

### What you need to do

- Nothing when you come from 1.30.0.

### Changes

- Code that a static analysis of 1.30.0 marked as harder to maintain is tidied: repeated strings,
  the order of function parameters, and the markup of status messages and one form label in the
  bastion service account screens. The screens, the API and the permissions stay the same.

The known limitations of 1.30.0 still apply.

## 1.30.0 — bastion service accounts through API tokens, imports and shared credentials (2026-12-26)

Schema change. 1.30.0 adds two migrations. They add columns that may be empty and change checks; no
existing row is rewritten. A 1.17.x to 1.29.x package deployment upgrades with
`custodexa.sh upgrade 1.30.0`.

### What you need to do

Before the upgrade:

- **Check that you can restore your backup, and that the deployment host has Bash 4.4 or later.**
  When you come from 1.29.0, `custodexa.sh rollback` cannot take you back. CentOS 7 has an older
  Bash and cannot run the platform, but it can still be a managed host.
- **Find the accounts and API tokens that lose access to some hosts.** Test sign-ins, inventories
  and deployment jobs now require that the account or token can view the asset. Asset viewing
  assigned to the whole system does not count. Run the query in [Finding the affected accounts and
  API tokens][1300-query] and check each match, because it can list too many. For the ones that are
  affected, assign a role with only asset viewing for the nodes they need. A connection grant also
  works, but it lets the person sign in to the host. An existing token does not get a role added
  later: create it again with both roles.
- **Review your read-write API tokens.** A token whose read-write roles include
  `asset:executor-manage` or `account:discover` can use the new abilities below without being
  created again. That includes signing in to hosts and, with the first permission, creating and
  removing accounts on them. Revoke the tokens that should not.
- **Update scripts** that rely on one of the changed responses listed under "API".
- **From 1.28.x or earlier,** the upgrade also runs the migrations of the releases in between. Read
  "What you need to do" in each of those releases' notes below. From 1.22.x or earlier with the
  bundled database, it also converts the database to PostgreSQL 18. From 1.17.x, read [Upgrading to
  1.18.0][1300-sop-1180] as well.

After the upgrade:

- **Check the password rotation channel of SSH and RDP assets that were edited before.** Saving such
  an asset could reset a WinRM or disabled channel, even when only its name was changed. The upgrade
  does not restore the settings.

### Going back

- **The database was not converted:** once either migration has run, restore the backup taken before
  the upgrade ([Upgrading to 1.30.0][1300-sop]).
- **The same upgrade converted the database to PostgreSQL 18:** follow the final screen of the
  upgrade. It shows `rollback` only if it can confirm that this works.

What was recorded after the backup is lost, and changes made on hosts stay. Before you go back,
[write down the state of the hosts and export the two lists][1300-records]; compare the hosts with
them afterwards. Do not start an earlier release on a database that 1.30.0 has migrated. 1.29.0
refuses import files that have the new column.

### New capabilities

#### API tokens for bastion service accounts

- An API token can now set and replace a bastion service account, run the test sign-in, start a host
  account inventory, and pre-check, submit, retry and cancel deployment jobs. It needs the same
  permissions as in the web interface. Read [What a read-write token can make the platform
  do][1300-token] before you hand out such a token.
- **Revoking a token cancels the work that has not started.** The same happens when it expires or
  its account is disabled or deleted. Hosts in progress normally finish. Narrowing the allowed
  source ranges does not stop a job that was already submitted.
- **After revoking, check each host and its inventory.** A host can be shown as successful although
  its inventory was canceled. If the account was disabled or deleted while the platform was removing
  an account that had been taken over, one of the platform's keys can stay on the host. The steps
  are in [After revoking an API token: what to check][1300-revoke].
- Jobs, inventories and the operation log show the API token that started them.
- **Host keys recorded for the first time** are listed on the page of a job, with the address and
  the fingerprint. Compare them with the real hosts. For hosts outside your range, the page shows
  only their number; have someone who manages them check.
- Two new system security alerts, both high by default: "Host key first recorded via API token" and
  "Bastion service account secret supplied via API token". One alert can cover several hosts of a
  job.

#### Shared credentials on many hosts

- **Import.** The asset import has a new optional column, `executor_credential_id`, that sets a
  shared SSH credential as the bastion service account of an `ssh` asset. The import does not
  connect to the host. The credential must not be in use for a sign-in account. You also need the
  permissions to manage bastion service accounts and to attach the credential, both covering the
  asset. One invalid row stops the whole import. Older import files still work.
- **Attach a shared credential** to up to 500 assets at once from the Assets page. Assets that
  already have a bastion service account are skipped. Attaching writes nothing to the hosts, **but
  by default the job then signs in to each host**, and starts an inventory if that succeeds. To
  attach only, clear "After attaching, run the test sign-in and inventory".
- **Try a shared password on a few hosts first.** A job stops only after five hosts in a row refused
  a password, and a host that signs in or cannot be reached starts the count again. If the hosts
  check the account against one directory service, the refusals can lock it. See [Using a shared key
  you already have][1300-shared].

### Changes

- **Assets you cannot view.** A test sign-in or an inventory on such an asset now answers 404. One
  such asset is enough to refuse a job or a retry. For the built-in asset administrator, only
  inventories are affected. Viewing and canceling jobs work as before. Super administrators and
  auditors are not affected; a token needs that role among its selected roles.
- **"First connection" counts only hosts the job will connect to.** Skipped hosts, and removals that
  only clear the setting on the platform, are no longer counted.
- **Operation log.** A host that fails or is skipped after the job was submitted, but before the
  platform connects to it, now has its own entry. Hosts skipped at submission are only counted.
- **The final screen of an upgrade** suggests `rollback` only after it has confirmed that going back
  directly is possible. Otherwise it shows the `restore` command or the manual steps.

### API

Changed responses:

- **Assets the caller cannot view.** Tokens that could read the latest test sign-in result, or
  ignore or reopen an inventory finding, in 1.29.0 now get 404 for such an asset.
- **Host messages are no longer returned to API tokens.** In `latest_host_item` of
  `GET /api/v1/assets/:id/executor`, `diagnostic` is always an empty string and `diagnostic_expired`
  is always `false`. Use the step and the reason code. The items of a job do the same.
- **`acknowledged_host_count` includes scheduled hosts.** When you set the bastion service account
  of one asset with a shared credential, also count the hosts that unfinished jobs have yet to set
  up with it. Otherwise the answer is 409 with the current number in `params.count`.
- **A valid token used from an address that is not allowed gets 403** with
  `AUTH_API_TOKEN_SOURCE_NOT_ALLOWED` instead of 401. `params.source_ip` is the address the platform
  sees. Invalid tokens still get 401.

New for API tokens:

- These endpoints now accept API tokens. Requests that change something need a read-write role:
  - `PUT /api/v1/assets/:id/executor`
  - `POST /api/v1/assets/:id/executor/login-check`
  - `POST /api/v1/assets/:id/account-inventory/scans`
  - all seven endpoints under `/api/v1/executor-host-jobs`
- To cancel a job, a token also has to cover every host that is still waiting.

New fields and values:

- `POST /api/v1/executor-host-jobs` and its pre-check accept the action `attach`, with
  `shared_credential_id`. Send `run_login_check: false` to attach without connecting. When the
  pre-check returns a number in `shared_key_total`, zero included, review it and send it as
  `confirmed_total`.
- The import accepts `executor_credential_id` in each row. When it is used, the preview returns
  `executor_totals`; review it and send all of it as `confirmed_executor_totals`.
- Jobs and inventories add `api_token`. Jobs also add `token_stop` and `first_trust`, their items
  add `inventory_cancelled`, and inventories can have the status `cancelled`. Five new reason codes
  start with `EXECUTOR_HOST_TOKEN_`.
- `GET /api/v1/audit/timeline` adds `params.operation`, `executor_set` or `executor_clear`, to the
  events for setting and clearing a bastion service account.
- `GET /api/v1/system-alert-types` lists `api_token_executor_own_secret` and
  `api_token_host_key_first_trust`.
- See the [API reference][1300-api].

### Fixes

- Editing an SSH or RDP asset without touching its password rotation channel no longer changes the
  channel settings.
- The Investigation Workbench no longer describes setting or clearing a bastion service account as
  creating or deleting the asset. Entries recorded before the upgrade are shown correctly too. The
  operation log was not affected.
- When you add many assets with a CSV file, the page now stops responding for a much shorter time
  before it shows the rows and the result of the check. With 500 assets, the wait went from about
  40 seconds to less than 4 in our test.
- When a CSV file has empty rows or line breaks inside a cell, the row numbers in error messages now
  match the spreadsheet.
- When 1.30.0 is restarted or later upgraded, deployment jobs that are still running no longer use up
  the time for writing the remaining audit records. The upgrade from 1.29.0 still stops the old
  version, so let running jobs finish first.
- The upgrade now stops, instead of continuing, when it cannot read the backend log, when the backend
  was ended by force because it did not stop in time, or when audit records could not be written while
  it was stopping.
- The dialog for rotating a key no longer shows password options and describes what happens to the
  key.
- Windows assets now say that the test sign-in is not supported there, WinRM included, and no longer
  show instructions for Linux sudo rules.
- The operation log calls the cancellation of a deployment job by its name and shows the job number,
  instead of describing it as a withdrawn request.
- On the pages for bastion service accounts, English texts use the singular for one host, and
  Japanese texts use one term for signing in to a host.
- The license notices now include `sqlcmd` and the components it uses.

### Known limitations

The following have not been verified. Try the ones you use before you rely on them:

- **File transfer:** Windows hosts; RDP was tested with an xrdp host only. Regular browser windows
  of Chrome, Edge, Firefox and Safari, and browsers on phones and tablets; only headless Chrome was
  tested. The file panel has not been checked with a screen reader such as VoiceOver.
- **Service account deployment:** physical and virtual hosts, x86-64 hosts, hosts with SELinux in
  enforcing mode, and hosts with password or account expiry policies.
- **When a token becomes invalid during a job:** on a running system, revoking the token, an
  expired token, a disabled account and lost permissions were tried, each with 200 addresses that
  led to 20 containers. A restored backup was covered by automated tests only.
- **The asset import table** has not been checked with a screen reader.

Other limits to know about:

- In a browser window about 1024 pixels wide, the timeline of the Investigation Workbench leaves almost
  no room for the description of each event. Use a wider window.
- With 500 rows in the import table, each key you type in a cell can take one to three seconds to
  appear. For large lists, edit the CSV file instead.
- **The items of a deployment job do not depend on whether you can view the asset.** People who may
  manage the bastion service account of an asset still see its name, address and result there.
- **Assets whose address an API token set before the upgrade carry no mark of it.** The alert about
  the first recorded host key is raised for them only when a token starts that connection.
- Connections without an SSH host key, such as WinRM and databases, do not raise that alert.
- Test sign-ins and inventories with the bastion service account share a limit for each combination
  of host, port and account name. After several in a row, wait a few minutes before you retry.
- **A request that finishes at the very moment the platform stops can be missing from the operation
  log.** An upgrade from 1.29.0 or earlier does not always notice this. Ask users to end their work
  before you upgrade.
- `can_retry` in a job does not guarantee that a retry is accepted.
- The operation log page cannot be filtered by API token. Use
  `GET /api/v1/audit-logs?api_token_id=<token ID>` in a signed-in session; it does not accept API
  tokens.

[1300-api]: docs/API_SPEC.md
[1300-sop]: docs/ops/upgrade-sop.md#upgrading-to-1300
[1300-sop-1180]: docs/ops/upgrade-sop.md#upgrading-to-1180-the-permission-model-migration
[1300-records]: docs/ops/upgrade-sop.md#before-a-restore-or-a-rollback-keep-records
[1300-query]: docs/ops/upgrade-sop.md#finding-the-affected-accounts-and-api-tokens
[1300-shared]: docs/ops/upgrade-sop.md#using-a-shared-key-you-already-have
[1300-token]: docs/ops/deployment-topology-limits.md#what-a-read-write-token-can-make-the-platform-do
[1300-revoke]: docs/ops/deployment-topology-limits.md#after-revoking-an-api-token-what-to-check

## 1.29.0 — bastion service accounts deployed by the platform, and file downloads in RDP and VNC sessions (2026-12-25)

Schema change. 1.29.0 adds six migrations. They add one column to the details of system security
alerts and three tables for deployment jobs, and extend one check on an existing table; no existing
row is rewritten. A 1.17.x to 1.28.x package deployment upgrades with `custodexa.sh upgrade 1.29.0`.

- **From 1.27.x or earlier,** the upgrade also runs the migrations of the releases in between. Read
  "What you need to do" in each of those releases' notes below before you start.
- **From 1.22.x or earlier with the bundled database,** it also converts the database to PostgreSQL
  18.
- **From 1.17.x,** read [Upgrading to 1.18.0][1290-sop-1180] in the upgrade SOP as well.

Going back depends on whether the upgrade converted the bundled database:

- **Not converted:** once the migrations have run, `custodexa.sh rollback` does not switch back.
  Restore the backup taken before the upgrade ([Upgrading to 1.29.0][1290-sop]).
- **Converted:** `rollback` goes back on the PostgreSQL 16 data folder the upgrade kept, as
  described under 1.23.0 below.

Either way, the earlier release does not have what was recorded after the upgrade, and service
accounts deployed since then stay on the hosts. Read [Going back to a release before
1.29.0][1290-back] first, and do not start an earlier release on a database that 1.29.0 has
migrated.

### What you need to do

- **Ask users to save their files outside Shared before the upgrade, and from then on before they
  end a session.** The upgrade does not move existing files, which are lost, and every new session
  starts with an empty Shared drive.
- **Decide where new files in Shared are kept.** The default changes from memory to the host disk,
  in `${DATA_PATH}/rdp-shared`, and the platform does not encrypt them. To keep them in memory, set
  `RDP_SHARED_PATH=rdp-shared-memory` in `.env` before you upgrade; to use another disk, set it to
  the absolute path of a new, empty folder used for nothing else, because the backend changes its
  owner and mode. Exclude the folder you use from your own backups and snapshots.
- **Check the free space on that disk.** With less than 5 GiB free, new RDP sessions start without
  Shared and new uploads to it are refused until 6 GiB is free. `RDP_SHARED_MIN_FREE` changes the
  value, and `0` turns only this check off. The memory option is not checked.
- **Decide whether people may download files in RDP and VNC sessions.** They become available where
  the security policy "Download files from asset" is on, which is the default. If you turn it off
  before the upgrade, downloads from SFTP and K8s and exports of query results stop as well.
- **Prepare VNC assets that have file transfer.** Let the backend, and not only guacd, reach the
  file transfer port of the host. Have the host key recorded and checked before people download:
  without a record, the platform does not check the identity of the host, and downloads do not
  create one. To record it, connect over a trusted network through an SSH asset with the same
  address and port, and compare the fingerprint with the one on the host.
- **Set "Alerts to push" for each channel** in System Settings → Notification Channels before you
  upgrade. It now applies to new system security alerts too: "Medium and high" and "High only" skip
  the ones below that level, and "All alerts", the default, skips none. Changing it later does not
  queue alerts already skipped.
- **Review who holds `asset:executor-manage`, and for which assets.** It now also allows changes on
  the Linux hosts, including the removal of accounts. Super administrators have it, and others only
  through a custom role. Setting up an account with a new key also requires `credential:create`,
  with a shared credential `credential:bind`, and with a new shared key both. Redeploying requires
  neither, and creates the account again if it is missing on the host.
- **Read [Preparing hosts for the bastion service account][1290-hosts] before the first
  deployment.** The upgrade changes nothing on any host, and service accounts already set up keep
  working.
- **Check `authorized_keys` for the accounts whose SSH keys Custodexa rotated before this upgrade.**
  Releases before 1.29.0 dropped options such as `from=` from the rotated line. They also lost the
  end of a file larger than 1 MiB, and could remove the key in use when it was entered again as the
  new one. Compare the file with a backup or your list of approved keys, and have the host
  administrator restore only the entries and options that are still approved. Other keys are missing
  on purpose where you chose the key strategy "Replace all keys". Neither the upgrade nor another
  rotation repairs the file.
- **If you maintain your own compose file,** mount the Shared folder at the same path in `guacd` and
  `backend`, and set `RDP_SHARED_DIR` on `backend` ([compose settings][1290-compose]). If you set
  `RDP_SHARED_MIN_FREE`, pass it to `backend`; guacd has to run as uid 1000. If you leave
  `RDP_SHARED_DIR` unset, RDP uploads still go to the temporary storage of guacd, but they are not
  deleted when the session ends, and RDP downloads are not available.
- **If you run your own reverse proxy,** change it for `/api/v1/sessions/<id>/downloads/<number>`:
  no response buffering, at least 60 seconds between two reads or writes, no limit on response size
  or total time, and no logging of request bodies. The full checklist is in [If you run your own
  reverse proxy][1290-proxy].
- **After the upgrade, try a transfer** with the browsers and hosts your users work with. If you
  turned downloads off, check that they are refused. What has not been verified is listed under
  "Known limitations" below.

### New capabilities

#### Bastion service accounts deployed by the platform

Until now, someone had to create the bastion service account on each host by hand. The platform can
now do it on Linux hosts managed over SSH, by signing in with an account that the asset already has.
That account has to be root or be able to use sudo. The platform does not change it.

- **Create on the host** creates the account, `custodexa-exec` unless you choose another name,
  installs its public key and writes two passwordless sudo rules: one to change passwords, one to
  read the sudo settings for the inventory. The first rule is equivalent to root. If an account with
  that name exists and the platform did not create it for this asset, the job stops and leaves it
  alone.
- **Take over this account** adds the key and the rules to an account that already exists, one host
  at a time. Everyone who can already sign in to that account can then become root without going
  through the platform, so the dialog asks for a confirmation.
- **Redeploy** writes the current public key and the rules again, for example after a host was
  restored. It creates the account if it is missing. On an account that the platform created, it
  removes every other key.
- **Remove from host** deletes an account that the platform created, together with its home folder
  and everything in it. For an account that was taken over, it normally removes only what the
  platform added. It deletes that account and its home folder too if the account disappeared from
  the host and the platform created it again. Check the account on the host and back up its data
  before any removal. **Clear** still changes only the platform.
- **Keys.** The platform creates a key for each host or one key shared by the hosts of a job, or
  uses a shared key from the credential library. For a shared key, confirm the total number of hosts
  that will use it.
- **Source restriction.** A key can be limited to the addresses the hosts see the platform come
  from. Enter up to 16 addresses or ranges in the new security policy "Platform source addresses to
  hosts". The restriction is off unless you choose it. If the platform later connects from an
  address that is not on a host's list, that host refuses the account, so read [Restricting source
  addresses][1290-source] before you use it.
- **Many hosts at once.** Select up to 500 assets on the Assets page and choose "Bastion service
  account". The pre-check does not connect to any host; it shows which hosts the job will process or
  skip, and how many are connected to for the first time. A batch signs in with each host's default
  account.
- **Account deployment**, a new page, lists the jobs with the result of every host. Hosts that
  failed can be retried, and hosts still waiting can be cancelled. A job goes on when you leave the
  page. It stops by itself when the last five hosts to finish all failed on authentication, so that
  a wrong password is not tried on every host.
- **Test sign-in and inventory** can now also be run for many hosts in one job, without writing to
  them.
- **On the host**, a new row in the asset's service account section, shows whether the platform
  created the account or took it over, when it was last deployed, and its source restriction.
- **Records.** Submitting and cancelling a job, and the start and end of the work on each host, are
  in the operation log. When a connection was lost before the host reported a result, the end is
  recorded as "Result unknown" and a retry checks the host first.

Creating the account, the test sign-in and the removal passed on these 13 distributions, in arm64
containers: CentOS 7, Rocky Linux 9.9, AlmaLinux 8.10, Oracle Linux 9.9, Amazon Linux 2023 and 2,
Ubuntu 24.04, 22.04 and 20.04, Debian 12 and 11, openSUSE Leap 15.6 and Alpine Linux 3.20.10. Try
any other distribution on one host first. The requirements for hosts are in [Host
requirements][1290-req].

#### File downloads in RDP and VNC sessions

- **Download File**, next to the upload button, opens a panel that lists the files with their size
  and time, opens folders, and downloads one file at a time. It shows the progress, and a download
  can be cancelled or retried. A folder lists up to 5,000 items, and a very large VNC folder may not
  open; if a file is missing, copy it to a smaller folder and refresh. There is no limit on the size
  of a file.
- In an RDP session, copy the file to Shared on the remote desktop and download it from there. In a
  VNC session, the panel shows the home directory of the file transfer account set on the asset.
- In an RDP session, a file that a program still has open for writing, or that is still changing,
  does not start to download. In a VNC session the platform compares only size and time, so wait
  until the file is finished.
- With the policy turned off, the button is disabled with the reason, and new downloads are refused
  at once in sessions that are already open. Downloads already being sent continue.
- The operation log records the start of each download and its result, with the file name and size,
  and with the SHA-256 of what was sent when it completes. "Download completed" means that the
  platform sent all of the content; it does not prove that the browser saved the file.

#### New system security alerts

- **Alert severity changed**, high by default, is raised when someone changes the severity of a
  system security alert type. It is queued for every enabled channel, whatever its push setting.
- **Low disk space for Shared**, high by default, is raised once when free space falls below
  `RDP_SHARED_MIN_FREE`. Uploads resume when free space reaches 1.2 times that value; people who
  connected without Shared have to reconnect.

### Changes

- **The push setting of a channel also filters system security alerts.** An alert is queued only for
  the enabled channels whose setting includes its severity. It is still recorded on the Alerts page
  and forwarded to syslog when forwarding is configured. There is one exception besides "Alert
  severity changed": "Notification channel changed" is always queued for the changed channel's old
  and new destinations, as long as their settings can be read. Lowering the severity of an alert
  type can therefore stop it from reaching a channel, and the dialog now shows which channels would
  gain or lose it. The detail of an alert lists the channels skipped because of their setting.
- **Files in Shared, including its Download folder, are deleted when the session ends.** Before,
  they stayed until the guacd container was stopped, except that a file placed in Download was
  removed at once when downloads were allowed. After an abnormal end or a failed deletion, files can
  stay on the disk until a later cleanup.
- **Policy changes for downloads apply to open sessions.** Turning "Download files from asset" on or
  off no longer needs RDP and VNC sessions to be reconnected. For uploads, turning the policy off
  takes effect at once, while turning it on still needs a new connection.
- **Operation log.** The Summary column shows the file name for uploads and downloads in RDP and VNC
  sessions. There is a new status, "Result unknown", for work whose outcome the platform could not
  confirm.
- **Inventories and test sign-ins stop if the service account changes while they wait.** This now
  includes a change of its account name, not only a replacement or removal.
- **Stopping the service ends file downloads in RDP and VNC sessions.** Users start them again
  afterwards.

### API

- Deployment jobs: `POST /api/v1/executor-host-jobs/precheck`, `GET` and
  `POST /api/v1/executor-host-jobs`, `GET /api/v1/executor-host-jobs/:id`,
  `GET /api/v1/executor-host-jobs/:id/items`, and `POST /api/v1/executor-host-jobs/:id/cancel` and
  `POST /api/v1/executor-host-jobs/:id/retry`. They require `asset:executor-manage`, and the
  credential permissions listed above.
- Files of a session: `GET /api/v1/sessions/:id/files`, `GET` and
  `POST /api/v1/sessions/:id/downloads`, and `POST` and
  `DELETE /api/v1/sessions/:id/downloads/:transfer`. Only the person who opened the session can use
  them.
- The endpoints above do not accept API tokens or AI agents, so use the web interface for these
  tasks.
- `GET /api/v1/assets/:id/executor` adds `deployment`, when a service account is set, and
  `latest_host_item`.
- The detail of a system security alert adds `skipped_channels`, which is `null` for alerts raised
  before the upgrade.
- `GET /api/v1/system-alert-types` lists `system_alert_severity_changed` and
  `shared_drive_low_space`. In `host_key_mismatch`, `path` can also be `executor_host_provision` or
  `graphics_file_download`.
- Operation log entries can have the status `unknown` and the resource `executor_host_job`.
- A client of your own for RDP and VNC sessions can no longer download through the session's
  WebSocket: `get` is refused whatever the policy says. The message of a refused upload is now a
  reason code.
- The error codes and the reason codes of each host are in the [API reference][1290-api].

### Fixes

- SSH key rotation keeps the options of the old public key line, such as `from=`, on the new line
  when it finds the old one on the host. This applies to every account whose key the platform
  rotates.
- SSH key rotation no longer removes the public key when the new private key is the one already in
  use.
- SSH key rotation stops with an error and leaves the file unchanged when `authorized_keys` on the
  host, or the new content, is larger than 1 MiB.
- Fixed a disconnect that could occur while a file was uploaded in an RDP or VNC session.
- The upload button in an RDP session no longer depends on guacd announcing the Shared drive, which
  it sometimes did not do.
- An upload that fails for another reason is no longer reported as blocked by policy.
- Text typed in the search box beside an open RDP or VNC session no longer goes to the remote host
  as well. If you typed sensitive information there during a session, follow your own procedure for
  replacing credentials.
- Operation log entries, command records and alerts for blocked database statements are now kept
  when they contain characters the database cannot store; those characters are replaced. Before,
  they could be missing, although the statements were still blocked. Missing records are not
  restored; if you rely on that period, compare it with independent logs where you have them.
- Fixed cases where alert details or notification channel edits could refer to the wrong item.
  Review recent alert decisions and channel settings if you switched between items while editing.
- Going back to the release before an upgrade could not finish on some deployments: with an external
  database, a key that is entered by hand and images installed from the offline bundle, the data was
  back and the services ran, but `restore --resume` failed without a reason and backups stayed
  refused. It now finishes. When the database client image is missing, the screen names the bundle to
  load. Giving up such a restore with `restore --revert` failed in the same way after the key was
  entered, and now finishes too.
- When a restore was given up with `restore --revert` and that command had to be run a second time,
  files unpacked from the backup, which can include the private key of the TLS certificate, could
  stay under `/opt/custodexa/restore/`, readable by root only. They are now removed.
  The upgrade does not clean up after an earlier release: when no restore is in progress, delete the
  folders `files-tls`, `files-audit` and `files-recordings` that you find under
  `/opt/custodexa/restore/<time>/revert/`.

### Security

- Private keys that the platform creates for service accounts stay on the platform; only the public
  key is written to the host.
- When a host's key does not match the recorded one, a deployment and a VNC file listing or download
  are refused before any credential is sent.
- A download needs a one-time ticket that is valid for 60 seconds and only in the browser that asked
  for it. If the start of a download cannot be recorded, nothing is sent.
- `axios`, `vue-i18n`, `vite` and `postcss-selector-parser` are updated for published security
  advisories. An installation that runs the released images is not affected by them. If you run the
  development setup, `docker-compose.dev.yml`, and other machines can reach its port 3000, rebuild
  the front-end image after you update: the advisory for `vite` (GHSA-p4f5-76q4-ffq7) allows remote
  code execution on an exposed development server.

### Known limitations

The following have not been verified. Try the ones you use before you rely on them:

- **File transfer:** Windows hosts; RDP was tested with an xrdp host only. Regular browser windows
  of Chrome, Edge, Firefox and Safari, and browsers on phones and tablets; only headless Chrome was
  tested. The file panel has not been checked with a screen reader.
- **Service account deployment:** physical and virtual hosts, x86-64 hosts, hosts with SELinux in
  enforcing mode, and hosts with password or account expiry policies.

Other limits to know about:

- When a deployment connects to a host without a recorded fingerprint, it records the one it sees
  and signs in at once. Make the first deployment to a host over a trusted network.
- Do not change the name of a service account on the platform after it is on a host. A removal then
  does not find the account under its old name, and in some cases can still show success. The steps
  are in [Using another name for a deployed account][1290-rename].
- After removing a service account that was taken over, check its `authorized_keys` on the host.
  Earlier public keys of the platform can still be there.
- The free space check does not stop someone who already has the Shared drive from filling the disk.
  A full disk that also holds the database can stop the platform, so consider a separate partition
  ([When the disk runs low][1290-low]).
- An interrupted download starts over, and whole folders cannot be downloaded.

File transfer is described in [File transfer in RDP and VNC sessions][1290-files], and the upgrade
steps are in the [upgrade SOP][1290-sop].

[1290-api]: docs/API_SPEC.md
[1290-sop]: docs/ops/upgrade-sop.md#upgrading-to-1290
[1290-sop-1180]: docs/ops/upgrade-sop.md#upgrading-to-1180-the-permission-model-migration
[1290-hosts]: docs/ops/upgrade-sop.md#preparing-hosts-for-the-bastion-service-account
[1290-req]: docs/ops/upgrade-sop.md#host-requirements
[1290-source]: docs/ops/upgrade-sop.md#restricting-source-addresses
[1290-rename]: docs/ops/upgrade-sop.md#using-another-name-for-a-deployed-account
[1290-back]: docs/ops/upgrade-sop.md#going-back-to-a-release-before-1290
[1290-files]: docs/ops/deployment-topology-limits.md#file-transfer-in-rdp-and-vnc-sessions
[1290-proxy]: docs/ops/deployment-topology-limits.md#if-you-run-your-own-reverse-proxy
[1290-low]: docs/ops/deployment-topology-limits.md#when-the-disk-runs-low
[1290-compose]: docs/ops/deployment-topology-limits.md#if-you-maintain-your-own-compose-file

## 1.28.1 — Disable MFA signs the account out, and failed second steps name the account (2026-12-03)

No schema change. A 1.28.0 package deployment upgrades with `custodexa.sh upgrade 1.28.1` and
runs no migration. A 1.17.x to 1.27.x package deployment can upgrade straight to 1.28.1; that
upgrade runs the migrations of the releases in between, so read "What you need to do" in each of
those releases' notes below before you start.

### What you need to do

- Tell administrators that **Disable MFA** under Users now signs the account out. See Changes.

### Changes

- **Disable MFA signs the account out.** When an administrator uses **Disable MFA** under Users on
  an account that has an authenticator app or a passkey, the account's existing sign-ins end at once
  and the person signs in again. Before, a browser that was still signed in to the account could add
  a second factor of its own after the account had been cleared. Connections to assets that the
  person already has open stay open, and the account's API tokens keep working. Tokens of AI agents
  that the account owns are suspended and their open sessions end, the same as when an administrator
  resets the account's password. The confirmation dialog now says that the person will be signed
  out.
- **Guidance for security keys.** The Add passkey dialog and the passkey steps at sign-in now say
  what to do when a password manager's prompt appears first, and which choice to pick when the
  browser lists several places to keep the passkey.

### Fixes

- **Failed second steps name the account.** In the operation log, a failed second step at sign-in (a
  wrong code, a passkey that did not verify, a lockout) now carries the account that passed the
  first step. These rows used to have an empty account and had to be matched to the first-step row
  by time and source address. An attempt whose first-step proof is missing, expired or altered is
  recorded without an account, as before.

### Security

- `cross-spawn`, used by the front-end build tooling, is updated to 7.1.2 for GHSA-ghv9-86vm-4v8m
  (command injection on Windows when starting batch files). It runs only when the front end is built
  and is not in the released images.

## 1.28.0 — passkeys as a second step at sign-in (2026-12-03)

Schema change. Upgrading runs two migrations. They add two tables for passkeys and one field to
accounts; no existing value is changed. A 1.17.x to 1.27.x package deployment upgrades with
`custodexa.sh upgrade 1.28.0`. Coming from 1.26.x or earlier, the upgrade
also runs the migrations of the releases in between and, with the bundled database on 1.22.x or
earlier, converts it to PostgreSQL 18, so read "What you need to do" in each of those releases'
notes below before you start, and on 1.17.x also [Upgrading to 1.18.0][1280-sop-1180] in the upgrade
SOP. Once the migrations have run, `custodexa.sh rollback` does not switch back, and going back
means restoring the backup taken before the upgrade ([Upgrading to 1.28.0][1280-sop]). The
exception is an upgrade that also converts the bundled database to PostgreSQL 18, coming from
1.22.x or earlier: there `rollback` goes back on the PostgreSQL 16 data folder the upgrade kept, as
described under 1.23.0 below.

### What you need to do

- Passkeys work only when `PUBLIC_BASE_URL` is an https address whose host is a domain name, or an
  address whose host is `localhost`. A host name without a dot, such as `https://bastion`, does not
  count as a domain name. With an empty value, an http address with any other host, or an IP address
  as the host, nobody can register or use a passkey, and accounts without passkeys sign in as
  before. Check the value before you tell people to register passkeys; the backend reads it when it
  starts.
- Settle the host name first. Each passkey is tied to the host name it was registered under. After
  `PUBLIC_BASE_URL` gets another host name, or a value under which passkeys cannot be used, every
  passkey registered before stops working. People who also have an authenticator app sign in with a
  code and register again. People whose only second step is a passkey cannot sign in until an
  administrator uses **Disable MFA** on their account. This also applies after a standby takeover or
  a restore when the host name in `PUBLIC_BASE_URL` changes; the steps are in [Passkeys and the
  public address][1280-limits], [Standby Takeover][1280-standby] and [Backup and
  Restore][1280-restore].
- An account that can manage users has to keep an authenticator app. It cannot register a passkey
  before it has one, and it cannot turn off or reset its authenticator app while it has passkeys.
  This holds whatever the multi-factor policy is set to, so that an administrator can still sign in
  and help the others after the address changes. Tell your administrators before they try.
- An account with passkeys and no authenticator app that gains the right to manage users is marked
  "Admin without authenticator app" in the user list, raises the new system security alert
  `passkey_only_admin` (medium by default), and has to set up an authenticator app at its next
  sign-in. Check that your notification channels reach the people who should see the alert, and look
  for the mark in the user list before you change the address.
- **Disable MFA** under Users now removes the account's passkeys together with its authenticator
  app. A script that calls `POST /api/v1/users/:id/mfa/disable` gets the number of passkeys removed
  in `passkeys_removed`.
- A client of your own that signs in through the API has to read `mfa_methods` in the sign-in
  response. An account whose second step is a passkey cannot complete it with a code, and the
  passkey step needs a browser.
- Tell people which choice to pick before they register. The window that opens belongs to the
  browser, or to a password manager extension that shows its prompt first, and lists several places
  to keep the passkey. For a security key, a person passes the request on from the password
  manager's prompt, picks the choice for a phone, tablet or security key in the browser's window,
  and touches the key ([Passkeys and the public address][1280-limits]).
- A phone used as a passkey for a sign-in on a computer needs Bluetooth turned on and internet
  access on both. Where the network does not allow that, use security keys.
- Do not start an earlier release on a database that 1.28.0 has migrated. Go back the way the first
  paragraph of these notes describes; the pre-upgrade backup holds no passkey.

### New capabilities

#### Passkeys as a second step at sign-in

- **Signing in.** After the password, an account with a passkey sees "Use security key or phone".
  The browser opens its own window; the person touches the security key or confirms on the phone,
  and is signed in. An account with both a passkey and an authenticator app sees both on the same
  step and uses either one. Local, directory and single sign-on accounts all get the same second
  step.
- **What counts as a passkey.** Security keys, phones, the authenticators built into computers and
  passkeys kept in a password manager are accepted. No make or model is required, and a security key
  without a PIN can be used.
- **Registering.** The Profile page has a passkey list under two-step verification. A person adds
  a passkey, gives it a name of up to 64 characters, and can keep up to ten. Names are unique
  within the account, without regard to case.
- **Confirming it is you.** Adding or deleting a passkey needs a confirmation with something the
  account already has: the current code when it has an authenticator app, otherwise one of its
  passkeys. The first passkey or authenticator app of an account that has neither needs none.
  Setting up an authenticator app on an account that has only passkeys needs a passkey. Renaming
  needs no confirmation. One confirmation covers one action.
- **When something goes wrong.** Closing the browser window or waiting too long changes nothing
  and does not count as a failed attempt. A passkey that fails the check counts toward the same
  lockout as a wrong password or code, and the page says the check did not pass without saying
  why; the reason is in the operation log.
- **Opening the site at another address.** The sign-in page and the Profile page say which address
  to use when the site was opened at an address other than the one in `PUBLIC_BASE_URL`.
- **Passkeys from an earlier address.** They stay on the list, labelled "Registered at a different
  address; can't be used now", and are not offered at sign-in. An account that has one still needs
  its second step.

#### Enrollment when two-step verification is required

- When the security policy requires two-step verification and an account has none, the person
  chooses at sign-in between the authenticator app and a passkey, sets it up, and is signed in. An
  account with only a passkey meets the requirement.
- An account that can manage users is offered only the authenticator app, with the reason.
- On the Security Policy page the policy "MFA enforcement scope" is now named "Two-step
  verification required for". Its values and behaviour are unchanged.

#### For administrators

- **Users.** The user list marks an administrator who has passkeys but no authenticator app. The
  detail page of every account shows its authenticator app state and lists its passkeys with the
  time each was added and last used, and labels the ones that cannot be used at the current
  address. The list is read-only: only the owner adds, renames or deletes a passkey.
- **Disable MFA.** The action appears for an account with an authenticator app or a passkey. Its
  confirmation is worded for how the account signs in and says how many passkeys will be removed.
- **System security alert.** `passkey_only_admin` is raised once each time an account that can
  manage users comes to have passkeys and no authenticator app, within ten minutes. The mark in the
  user list goes away when the account sets up an authenticator app; the alert is handled like any
  other system alert.
- **Operation log.** The list has a Summary column that says in one sentence what happened with a
  passkey: which one was registered and how the person confirmed, a rename with the old and new
  name, a deletion or one that was refused, a sign-in with the second step used, a sign-in that
  passed the first step while the account had no second step it could use, and an administrator
  turning off two-step verification with what was removed. The detail of a failed
  passkey check gives the kind of reason and whether it counted toward the lockout.

### API

- The sign-in response adds `mfa_methods` whenever `mfa_required` is true: the second-step methods
  the account can use at that moment (`totp`, `passkey`). An empty array means that none can be used
  and no session is issued; `mfa_unavailable_reason` then gives the reason, and it is also present
  when every passkey of the account was registered at another address. A response that asks for
  enrollment adds `enrollment_methods`, the choices on offer, and `enrollment_totp_required` when
  passkeys can be used but the account has to use the authenticator app because it can manage users.
  An account that signed in with a passkey and has to add an authenticator app gets
  `mfa_totp_bind_required` with `totp_bind_token` instead of a session, and finishes with that token
  through `POST /api/v1/auth/mfa/enroll/setup` and `POST /api/v1/auth/mfa/enroll/confirm`.
- `totp_enabled` refers to the authenticator app only. The account in the sign-in response and in
  `GET /api/v1/auth/me` adds `passkey_count`; `GET /api/v1/users` and `GET /api/v1/users/:id` add
  `passkey_count` and `totp_required_missing`, and the latter also `passkeys`, each with `id`,
  `name`, `created_at`, `last_used_at` and `usable_now`.
- Second step with a passkey: `POST /api/v1/auth/mfa/passkey/options` and
  `POST /api/v1/auth/mfa/passkey/verify`. Enrollment with a passkey:
  `POST /api/v1/auth/mfa/enroll/passkey/options` and `POST /api/v1/auth/mfa/enroll/passkey/finish`.
- A person's own passkeys: `GET /api/v1/auth/passkeys`, which also reports whether passkeys can be
  used and the address they need; `POST /api/v1/auth/passkeys/register/options` and
  `POST /api/v1/auth/passkeys/register/finish`; `POST /api/v1/auth/passkeys/confirm/options`;
  `PATCH /api/v1/auth/passkeys/:id` and `DELETE /api/v1/auth/passkeys/:id`. These need a person's
  sign-in and are not open to API tokens or AI agents.
- `POST /api/v1/users/:id/mfa/disable` returns `passkeys_removed`.
- `GET /api/v1/system-alert-types` lists `passkey_only_admin`.
- Operation log entries of sign-in and of passkey changes carry `mfa_factor`, `passkey_name`,
  `confirmed_with`, `old_name`, `target_username`, `passkeys_removed`, `totp_cleared` and, for a
  failure, `reason`, where each applies.
- New error codes: `RULE_PASSKEY_UNAVAILABLE`, `RULE_PASSKEY_NONE_USABLE`,
  `RULE_PASSKEY_VERIFY_FAILED`, `RULE_PASSKEY_CHALLENGE_EXPIRED`, `VALIDATION_PASSKEY_RESPONSE`,
  `RULE_PASSKEY_LIMIT_REACHED`, `VALIDATION_PASSKEY_NAME`, `CONFLICT_PASSKEY_NAME`,
  `NOTFOUND_PASSKEY`, `CONFLICT_PASSKEY_ALREADY_REGISTERED`, `RULE_PASSKEY_REGISTRATION_FAILED`,
  `RULE_PASSKEY_CONFIRMATION_REQUIRED`, `RULE_PASSKEY_CONFIRMATION_NOT_NEEDED`,
  `RULE_PASSKEY_CONFIRM_WITH_CODE`, `RULE_PASSKEY_CONFIRMATION_MISMATCH`,
  `VALIDATION_PASSKEY_CONFIRM_PURPOSE`, `RULE_PASSKEY_ADMIN_REQUIRED`, `RULE_PASSKEY_TOTP_REQUIRED`
  and `RULE_PASSKEY_DELETE_FIRST`.

### Fixes

- The SSH library is updated to a version that fixes two denial-of-service issues, in which a
  malicious or compromised target host could stall the connection between the bastion and itself
  (CVE-2026-78662, CVE-2026-56855). DSA keys of asset accounts keep working.
- The authenticator app setup step at sign-in now checks that the sign-in it belongs to is still
  valid before it stores anything.
- Short-lived sign-in state of single sign-on that was never completed is now removed
  periodically.
- On the sign-in page, the text of an error notice no longer runs under its close button.
- In the operation log, long action names are shown in full instead of being cut off.

The request and response details are in the [API reference][1280-api], the conditions and recovery
steps in [Passkeys and the public address][1280-limits], and the upgrade steps in the
[upgrade SOP][1280-sop].

[1280-api]: docs/API_SPEC.md
[1280-limits]: docs/ops/deployment-topology-limits.md#passkeys-and-the-public-address
[1280-standby]: docs/ops/standby-takeover.md#24-passkeys-and-the-standbys-address
[1280-restore]: docs/ops/backup-and-restore.md#passkeys-after-a-restore
[1280-sop]: docs/ops/upgrade-sop.md#upgrading-to-1280
[1280-sop-1180]: docs/ops/upgrade-sop.md#upgrading-to-1180-the-permission-model-migration

## 1.27.0 — one notification queue with Slack direct messages, bulk alert review and daily sign-off (2026-11-24)

Schema change. Upgrading runs four migrations. They add a table for the content of notifications and
fields for deliveries and notification channels; existing values are not changed. The first one also
copies each alert's severity onto the deliveries of system security alerts already held. Because
those deliveries are kept as long as their alert records, the first migration takes longer the more
system security alerts are held; count it into the downtime window. A 1.17.x to 1.26.x package
deployment upgrades with `custodexa.sh upgrade 1.27.0`. Coming from 1.25.x or earlier, the upgrade
also runs the migrations of the releases in between and, with the bundled database on 1.22.x or
earlier, converts it to PostgreSQL 18, so read "What you need to do" in each of those releases'
notes below before you start, and on 1.17.x also [Upgrading to 1.18.0][1270-sop-1180] in the upgrade
SOP. Once the migrations have run, `custodexa.sh rollback` does not switch back, and going back
means restoring the backup taken before the upgrade ([Upgrading to 1.27.0][1270-sop]). With the
bundled database coming from 1.22.x or earlier, `rollback` goes back on the PostgreSQL 16 data
folder the upgrade kept, as described under 1.23.0 below.

### What you need to do

- Stop every instance of the earlier version before 1.27.0 starts, including a standby and any
  instance on another host or under another compose project that uses the same database. An
  earlier version left running sends command alerts and system events by itself, so receivers can
  get them twice, and it marks deliveries abandoned 72 hours after they were queued. If 1.27.0 is
  stopped by the single-instance guard, another instance is still running: stop that instance
  instead of confirming past the guard.
- Deliveries of system security alerts still waiting at the upgrade keep their destination,
  delivery identifier and attempt count, and continue under the new limit of 48 attempts. Earlier
  versions retried as often as every 10 minutes for up to 72 hours, so a channel that was failing
  at the time of the upgrade can already have deliveries that reached that limit. 1.27.0 marks them
  abandoned shortly after it starts, and each such channel raises at most one "Notification
  delivery abandoned" notice in 24 hours.
- Check webhook receivers of your own:
  - Every payload shape gains a top-level `notification` object, described under "One delivery
    queue for every notification". The existing fields keep their names, types and meaning.
  - The `management_role_granted` alert raised by a change to a role definition no longer puts
    the role name in `recipient`. It carries `other_holder_count` instead: the number of other
    people who hold the role, not counting the person who made the change.
  - The notices for approving part of a connection request, or rejecting or revoking one of its
    items, carry `item_asset_name`: the asset of that item, or of the first approved item for a
    partial approval. `asset_name` is the request's asset, as before.
  - Alerts that a credential rotation job stopped or failed arrive as the system event
    `credential_rotation_alert`, with a code in `params.kind` and the details in `params.detail`.
    They used to arrive in the command alert shape, so a receiver that recognized them by
    `rule_name` has to read `event` and `params.kind` instead.
  - Two system events are new: `notification_delivery_abandoned` and
    `targeted_notification_undelivered`.
- Notifications carry a link only when `PUBLIC_BASE_URL` is set to an address without user
  information, query string or fragment, and without whitespace or the characters `<`, `>` and
  `|`. Otherwise they are sent without links and the startup log says so.
- Scripts that manage notification channels through the API:
  - Changing a channel's type clears its stored secret and needs the address in the same request;
    without it the request is refused with 400 `VALIDATION_CHANNEL_TYPE_CHANGE_NEEDS_URL`.
  - A test send that carries a body needs valid JSON, and a `shape`, if given, must be one of the
    three listed under API. Anything else gets 400 `VALIDATION_BAD_PARAMS`. A test send without a
    body works as before.
- Reviewers can now handle alerts they triggered themselves in a batch, after confirming them and
  giving a reason. If a procedure of yours relied on those alerts being reviewed one at a time,
  find them by the mark in their audit entries, described under "Handling daily review alerts in
  bulk".
- `AUDIT_CHECKPOINT_GRACE_SECONDS` defaults to 30 seconds, which needs no change. If it is set
  lower, raise it to 30 or more before 1.27.0 starts; the value is read when the service starts. A
  batch review can take up to 30 seconds to commit. With a shorter grace period its audit entries
  can be committed after a checkpoint has sealed their range, and checkpoint verification then
  reports "Extra records present (human review needed)" ([Deployment Topology Limits][1270-grace]).

### New capabilities

#### Handling daily review alerts in bulk

- In the daily review drawer, a day's unreviewed alerts are grouped by type. Each group shows the
  severity, the number of alerts, how many each person triggered and the time range, and each alert
  shows who triggered it and, where there is one, what it acted on. A command alert also shows the
  command and the asset name. A system alert opens its detail, where it can be handled on its own
  and the previous or next alert of its group opened.
- The whole day, a whole group or single alerts can be selected and handled with one disposition and
  one reason. The bar with the selection and the action stays in view while the list scrolls. When a
  day is done, the drawer points to another day that still has alerts, if one is among the 31
  earliest days awaiting sign-off.
- In the list of days awaiting sign-off, a day with unreviewed alerts states how many and of how
  many types, and its action is "Handle alerts". The list fits a 1024 pixel wide window without
  scrolling sideways.
- A confirmation lists the selected alerts by type with their counts, and the counts per day when
  they come from several days. The reason is required. The alerts go to the server in one request,
  which takes up to 500. An alert that already has a review result keeps it. The result sums up
  the alerts handled by type and lists each one not applied with the reason: it had already been
  handled, by you or by someone else, and as what, or it no longer exists.
- When more than 500 are selected, the first 500 are handled and the rest stay selected. "Handle the
  remaining N" opens the confirmation for the next 500 at most, with the disposition and reason
  filled in; alerts you triggered have to be confirmed again. The alerts beyond the submitted batch
  are not kept across a reload, so select them again after one.
- Alerts you triggered yourself, in a session or by an administrative action, can be part of a
  batch. The confirmation lists them separately by type and count, and asks you to confirm that you
  have looked at them. The server checks that the number you confirmed is the number of alerts in
  the request that you triggered, and refuses the whole request if it is not.
- Each alert handled in a batch gets its own audit entry with the batch identifier, the number of
  alerts in the request, the reason and whether the reviewer triggered the alert. Each request also
  adds one summary entry with its counts. These entries are in the operation log, and their details
  are included when the operation log is exported in an evidence package or an event report. The
  mark is kept in audit entries only; sign-off records, the alert list and compliance reports do
  not show it.
- The audit entry of a single alert review also records whether the reviewer triggered the alert.
  A single review still takes an optional reason, for your own alerts as well.
- While the request runs, the dialog cannot be closed and the browser asks before you leave the
  page. Leaving or reloading does not stop the server from finishing the request. Coming back to the
  same tab checks the batch against the server and sends nothing again. Alerts whose outcome is
  still unknown are shown as unconfirmed with "Check again". On a check, an alert still unreviewed
  less than 30 seconds after sending stays unconfirmed, because the server may still be working;
  after that it is shown as not reached and can be sent again. An alert that cannot be read stays
  unconfirmed. The dialog says the submission did not take effect only when the server answers that
  it rolled the request back.
- Batch review on the Alerts page uses the same confirmation and rules. It used to send up to 50
  alerts one at a time.
- The two dispositions are called "Benign" and "Needs escalation" wherever they appear, instead of
  "False Positive / Benign" and "Escalate".

#### Signing off several days of daily review at once

- The list of days awaiting sign-off has a checkbox on each row and a "Sign off selected" action.
  Up to 50 days can be selected at a time, and the page says to sign off the rest in another round.
- A day that still has unreviewed alerts can be selected to handle its alerts. When the selection
  includes such a day, the only action is "Handle alerts for these days", which opens the
  confirmation above for the alerts of all the selected days. After the result, "Sign off these N
  days" goes on to the sign-off confirmation with the selected days that no longer have unreviewed
  alerts; a day that still has some is left out, and the result says so. A day that has not ended,
  or is still within the grace period after it ended, cannot be selected.
- Before anything is sent, a confirmation lists each day with whether it is late and by how many
  days, and its counts of failed sign-ins, unreviewed alerts and high-risk operations, with a
  link to that day's detail. The days are fetched again when the confirmation opens, and a day that
  someone else signed off or that can no longer be signed is taken out with the reason. The counts
  are those of that moment; each sign-off records the counts recalculated when it is accepted. A
  count whose source data was already removed under a retention setting is marked as removed.
- When a late day is selected, one delay reason is required and is kept on every late day. Days
  signed on time do not keep it. A note is optional and is kept on every day.
- The days are sent one at a time, earliest first, each as a separate sign-off with the checks,
  record and audit entry a single day has. A day that is refused, or gets no answer, does not stop
  the others. The result lists each day as signed, refused with the reason, not sent, or
  unconfirmed when no answer came. A day someone else signed off shows who and when, and their
  record stays as it was. An unconfirmed day can be checked again: if your sign-off is on record
  it counts as signed.
- The audit entry of each sign-off in one round carries the same batch identifier.
- Reloading the tab while days are being sent shows the results so far and checks the actual
  state of each day; the days not yet sent stay unsent. Signing out clears what the tab kept about
  the round.

#### One delivery queue for every notification

- Command alerts, system events and system security alerts are all kept in the database, so their
  deliveries survive a restart, and are delivered by one background process. Command alerts and
  system events used to be held in memory: command alerts were dropped when that queue was full,
  and either kind was lost when its few retries within seconds failed or the service restarted.
- Each delivery is tried at most 48 times. The wait after a failure starts at 1 second and doubles
  up to 2 hours, so a delivery is abandoned about 70 hours after its first failure. This replaces
  the 72 hours after queuing that applied to system security alerts.
- Command alerts and system events read the channel's current settings each time they are sent,
  so a corrected address or a rotated token applies to the next attempt. Disabling or deleting a
  channel cancels its deliveries still waiting. System security alerts keep the settings the
  channel had when the alert was raised, as before, and are still delivered after the channel is
  disabled or deleted.
- When the notification of a command alert or system event cannot be written, the operation that
  raised it still completes, and an audit failure event is opened under the new mechanism
  "Notification enqueue". Content that keeps failing to be assigned to the channels is stopped and
  opens one under "Notification dispatch". A system security alert is still written in the same
  transaction as the change it reports.
- Audit failure notices are sent directly to the enabled channels when the database cannot take
  them, with up to three short retries. A notice sent this way is not kept and is lost if the
  service restarts meanwhile.
- The channel list shows each channel's delivery status, its last delivery, the time and reason of
  its last failure, and the deliveries abandoned in the last 7 days. These count only deliveries
  created since the channel's destination last changed. Each channel has a delivery log listing
  every delivery with its state, attempts, next attempt and reason. The detail of a system security
  alert shows the same reason for each destination, and whether the channel has since been
  disabled.
- When deliveries to a channel are abandoned, the system event "Notification delivery abandoned"
  goes to the other enabled channels, at most once per channel in 24 hours.
- Webhook and Slack Incoming Webhook channels still follow redirects, but at most 5 instead of 10.
  A redirect from https to http, or to an address that the channel's transport settings would not
  allow, counts as a failed attempt. Slack app channels do not follow redirects.
- Every webhook payload has a top-level `notification` object with `version`, `category`, `type`,
  `severity`, `occurred_at` and `sent_at` in UTC, `delivery_id` and `params`, and, when they apply,
  `actor`, `target`, `link` and `degraded`. In this object's `params`, whole numbers are JSON
  numbers and date lists are arrays; the top-level `params` keeps strings, and for command alerts
  this object's `params` is empty. The same delivery has the same `delivery_id` on every retry.
- The content of command alerts and system events, and their deliveries, are deleted 30 days after
  they were created, once every delivery has ended. The period is fixed. The deliveries of system
  security alerts are kept and removed with their alert records.

#### What a notification says

- Notifications name the people, assets and channels involved, alongside their identifiers.
  People are shown by their login account names. Names are looked up once, when the notification
  is assigned to the channels, and do not change afterwards.
- AI agent task reports name the agent, its owner and the assets involved. The probe breaker
  notice names the agent, its owner and its token, and says how many different assets it referred
  to and which one was last.
- System security alerts name their target where it is known: the channel, the account acted on,
  the owner of a token, and the asset of a host key, an unmanaged privileged account, a secret set
  by hand or a deleted recording.
- Connection request notices name the requester and the person who decided or revoked, and state
  the duration in hours and minutes: the requested one when a request is created, the approved one
  when it is approved. A request for several assets states how many, and approving part of a
  request, or rejecting or revoking one item, says which item.
- Every Slack message states its severity on the first line and ends with the time the event
  happened, which Slack shows in the reader's time zone with UTC as the fallback text.
- A Slack message has one symbol, at the start of its first line: a red circle for high severity,
  an orange one for medium, a yellow one for low, and a bell for a test. System notices used to
  start with a warning sign at every severity.
- In the message text, values that used to appear as machine codes, such as access levels and
  lists of changed fields, are written as phrases in the channel's language.
- In the Slack text of a command alert, line breaks and control characters in the rule name, user
  name and asset name are removed, and an asterisk in a rule name is shown as a full-width
  asterisk, so a name cannot add lines to the message. Webhook payloads carry the original values.
- With `PUBLIC_BASE_URL` set, a notification links to the related page, such as the request in the
  approval center or the session detail. A link carries the page path and numeric identifiers
  only, and never anything that stands in for signing in. Slack messages ask Slack not to show
  link previews, but Slack decides whether it does.
- A test notification says it is a test.

#### Slack app channels

- A new channel type, Slack app, sends with a bot token to the channel you name. The token is kept
  encrypted like a webhook secret, is never returned, and cannot be cleared; the channel shows only
  whether one is set.
- Changing a Slack app channel's address needs the token entered again in the same save, so a
  token is only ever sent to the address it was saved with.
- The address stored by default is the Slack API base, `https://slack.com/api`. A Slack app
  channel is sent at most one channel message per second, and its direct messages at most 50 a
  minute.
- A test send to a Slack app channel reports the error code Slack returns, such as an invalid token
  or a bot that is not in the channel. For a webhook channel, the test send can send any of the
  three payload shapes.
- Rotating the token is described in
  [Rotating the Platform's Own Privileged Credentials][1270-rotation].

#### Direct messages to the people who need to act

- One Slack app channel at a time can have "Send review notifications to individuals" turned on.
  Its channel messages are sent as before, and these notifications are also sent as direct
  messages:
  - a new connection request, to the reviewers whose approval it needs, except the requester, the
    owner of an AI agent that made the request or will carry it out, and anyone who has already
    approved every item still pending within their review scope;
  - break-glass access and an overdue follow-up review, to the people who can complete the
    follow-up review;
  - an overdue daily review, to the people who can sign off and can open the sign-off page.
- Recipients come from the same checks that decide who may approve or sign off. A locked account
  still receives them; a disabled or deleted account does not.
- Before each attempt, retries included, the recipient is checked again. A direct message to
  someone who no longer needs to act, or may no longer act, is canceled; the channel message is not
  affected.
- The Slack account is found by the email address of the person's account in Custodexa. A person
  without an email address, with an address another account also uses, or with no matching active
  Slack account is listed in the delivery log with the reason, and the system event "Some direct
  messages were not delivered" goes to the enabled channels, at most once per channel in 24 hours.
  A Slack account that was found is remembered in memory for an hour, and one that was not found
  for 10 minutes; changing the channel's token or address clears that. Whoever holds the matching
  address in Slack gets the message, so check the email addresses on accounts before turning the
  setting on.
- The Slack app needs the permissions `users:read` and `users:read.email` in addition to
  `chat:write`. Test send has a "Send to me" choice that looks up your own account and sends you a
  direct message, to check the permissions and the email match.
- The setting can be turned on only when the host of the channel's address is `slack.com` or a
  host the deployment lists in the environment variable `NOTIFY_DM_EXTRA_HOSTS`. Recipients' email
  addresses are sent to that address to look the accounts up.
- Saving the channel with an address off that list, or with a type that cannot send to
  individuals, turns the setting off, and the channel change alert says so. Turning it off, this
  way or by hand, cancels the direct messages not yet sent.
- The delivery log shows direct messages with their recipient and can be filtered to channel
  messages or direct messages. The delivery status in the channel list counts channel messages
  only.

#### Deciding a request in the approval center

- Each pending request has Reject and Approve on its row. Either one opens a confirmation that
  lists the assets it covers with their accounts and durations, and confirming decides them as
  requested. Approving a request for one asset takes two clicks.
- Expanding a request shows its reason and its assets, read-only, with the same Reject and Approve
  below them. Shortening the time, limiting the accounts or deciding asset by asset is a mode you
  enter from a link in the expanded request or in the confirmation. Nothing is sent until you press
  Submit decisions, and cancelling or switching tabs before that discards the choices. The decisions
  then go out one asset at a time: one that fails does not undo the others, and each asset shows its
  result.
- Asset by asset, the choices are Approve and Reject. The screen no longer offers removing an asset
  from a request without telling the requester. The API still supports removing an item without a
  rejection notice.
- After a decision the list and the counts reload and a message says what happened: who can connect
  to which asset and for how long, how many approvals are still needed, or that the request was
  rejected. If the request changed before your decision arrived, the message says the decision did
  not take effect and whether the request is still pending.
- Where a request needs two or more approvals, Approve covers the assets still waiting for your
  vote. Reject covers every asset still pending, including those you voted to approve that are
  waiting for other reviewers, and the confirmation says so.
- When you decide several requests at once, the confirmation checks them again and skips the ones
  no longer pending. The result lists each request, and one the server did not accept shows "Not
  applied" with the reason.
- Revoking a time-limited connection from the approval center revokes the whole request, and the
  confirmation lists its assets.
- The pending table fits a 1024 pixel wide window without scrolling sideways.

#### Links that open the item after sign-in

- The approval center reads `tab` and `request` from its address. When the request is in that
  tab's list, the history tab included, the page scrolls to it and marks it, and a pending request
  opens expanded with Reject and Approve below its contents. When a pending request or a
  follow-up review is not in its list, the page says why that can happen and shows nothing about
  the request. An address with only `request` still opens the history tab.
- Opening one of the pages notifications link to while signed out, and signing in, returns you to
  that page: the approval center, the operation log, an AI agent task, the AI agent breaker page,
  the alerts page, a session's detail and the notification channels page. This holds after a
  password sign-in, a verification code, a required authenticator setup, a required password change,
  and after a single sign-on and the steps that follow it.
- The server decides where you land, with the same rule for password sign-in and single sign-on,
  and only the pages above can be a destination. If single sign-on fails or is refused, or you go
  back from it to the password form, signing in takes you to the dashboard.

### API

- `GET /api/v1/notification-channels/:id/deliveries` lists the deliveries of one channel, newest
  first, with `page` and `page_size` (default 20, at most 100). `state` takes one value or several
  separated by commas, and `audience` takes `channel` or `user`. The response carries
  `pending_counts` for the channel. A delivery has its state, attempts, times, reason and, for a
  direct message, the recipient's login account name and the Slack user it was matched to; it
  never has an address, a secret or the parameters. It needs the notification channel permission
  and can be called with an API token.
- Notification channels accept the type `slack_app`, its `target` (the Slack channel ID) and
  `direct_message_enabled`. Responses add `destination_changed_at`, `destination_version`,
  `direct_message_enabled` and `direct_message_url_allowed`, and the list adds `health`.
- `POST /api/v1/notification-channels/:id/test` takes an optional `shape` (`command_alert`,
  `system_security_alert` or `system_event`) or `"to_self": true`. When the receiver answers but
  the send fails, the response is 200 with `success` false and `platform_error`, or `reason_code`
  for a refused redirect. A connection that cannot be made still returns 502.
- New error codes: `VALIDATION_CHANNEL_TARGET`, `VALIDATION_CHANNEL_SECRET`,
  `VALIDATION_CHANNEL_SECRET_REQUIRED`, `VALIDATION_CHANNEL_TYPE_CHANGE_NEEDS_URL`,
  `VALIDATION_CHANNEL_URL_CHANGE_NEEDS_SECRET`, `VALIDATION_CHANNEL_DM_CONFLICT`,
  `VALIDATION_CHANNEL_DM_URL_NOT_ALLOWED`, `VALIDATION_CHANNEL_DM_TYPE_UNSUPPORTED`,
  `VALIDATION_DELIVERY_STATE` and `VALIDATION_DELIVERY_AUDIENCE`.
- The detail of a system security alert adds `reason_code`, `last_error`, `end_reason` and
  `channel_disabled` to each delivery. Error text in deliveries, channel health and alert details
  keeps only the HTTP status and the Slack error code.
- `POST /api/v1/auth/login` takes an optional `next` and returns the destination it decided in
  `redirect_next`. The `next` of `GET /api/v1/auth/oidc/:id/begin` follows the same rule, and a
  path the rule does not accept now falls back to `/`.
- `POST /api/v1/daily-reviews` takes an optional `batch_id`, a UUID kept in the audit entry of that
  sign-off. A value in any other format gets 400 `VALIDATION_BAD_REQUEST` and no sign-off is
  recorded.
- `POST /api/v1/command-alerts/batch-review` reviews up to 500 distinct alerts in one request. It
  takes `alert_ids`, `disposition`, a `note` that is required, a UUID `batch_id`, and
  `self_triggered_ack`, the number of distinct existing alerts in the request that the caller
  triggered, already reviewed ones included. It runs in one transaction with a 30 second limit and
  is not stopped when the client disconnects. Each item of the response is `reviewed`,
  `already_reviewed` with `reviewed_by_you` and `existing_disposition`, or `not_found`. More than
  500 distinct alert IDs are refused with 400 `VALIDATION_ALERT_BATCH_TOO_LARGE` and `limit`. When
  `self_triggered_ack` does not match, it is refused with 409 `CONFLICT_ALERT_BATCH_SELF_ACK` and
  the server's count in `self_triggered`. 500 `INTERNAL_ALERT_REVIEW` means nothing was applied; 500
  `INTERNAL_COMMAND_ALERT_QUERY` means the outcome is not known, so read the alerts back. It needs
  `alert:manage` and is not open to API tokens or AI agents.
- `POST /api/v1/command-alerts/:id/review` with a `batch_id` keeps its rules, including 403
  `RULE_ALERT_BATCH_SELF_TRIGGERED` for an alert the caller triggered; the message of that code now
  points to the batch endpoint. The audit entry of a single review carries `self_review`, left out
  when the alert's trigger cannot be read.
- `GET /api/v1/daily-reviews/days/:date` adds `reason_code`, `username`, `asset_name`,
  `target_kind`, `target_id` and `params` to each unreviewed alert, and
  `GET /api/v1/daily-reviews/pending` adds `unreviewed_alert_types` to each day.

### Fixes

- In the approval center, a reviewer who could not view an asset saw "Asset name unreadable" for
  the second and later assets of a pending request. Every asset now shows its name.
- In the history tab of the approval center, a reviewer who approved several assets of one request
  was counted once per asset in "Approved by N people". Each person now counts once.
- A system security alert whose type was not registered or whose detail could not be read was not
  delivered. It is now delivered with reduced content, and webhook payloads mark it with
  `notification.degraded` set to true.
- The operation log named the review action "Break-Glass Review", also for alert reviews. It is
  now "Review", for follow-up reviews of break-glass access as well.

The request and response details are in the [API reference][1270-api], the delivery rules in
[Deployment Topology Limits][1270-limits], and the upgrade steps in the [upgrade SOP][1270-sop].

[1270-api]: docs/API_SPEC.md
[1270-limits]: docs/ops/deployment-topology-limits.md#system-security-alerts-and-notification-channels
[1270-grace]: docs/ops/deployment-topology-limits.md#checkpoint-grace-and-transactions-that-write-audit-records
[1270-sop]: docs/ops/upgrade-sop.md#upgrading-to-1270
[1270-sop-1180]: docs/ops/upgrade-sop.md#upgrading-to-1180-the-permission-model-migration
[1270-rotation]: docs/ops/privileged-credential-rotation.md#3-notification-channel-secret-and-url

## 1.26.0 — read-only API tokens, and public key fingerprints for private keys (2026-11-19)

Schema change. Upgrading runs one migration. It adds two fields to the tables of API tokens,
rewrites no record and takes a moment. A 1.17.x to 1.25.x package deployment upgrades with
`custodexa.sh upgrade 1.26.0`. Coming from 1.24.x or earlier, the upgrade also runs the
migrations of the releases in between and, with the bundled database on 1.22.x or earlier,
converts it to PostgreSQL 18, so read "What you need to do" in each of those releases' notes
below before you start, and on 1.17.x also [Upgrading to 1.18.0][1180-sop] in the upgrade SOP.
Once the migration has run, `custodexa.sh rollback` does not switch back, and going back means
restoring the backup taken before the upgrade ([Upgrading to 1.26.0][1260-sop]). With the
bundled database coming from 1.22.x or earlier, `rollback` goes back on the PostgreSQL 16 data
folder the upgrade kept, as described under 1.23.0 below.

### What you need to do

- API tokens created before the upgrade keep working, and every role granted to them stays
  read and write. The token lists mark them "Created before upgrade". A token's permissions are
  set when it is created, so to replace one with a read-only token, create a new token and
  revoke the old one.
- A script that creates tokens with `role_ids` still grants every listed role as read and write.
  To choose per role, send `roles` instead, with the level inside each entry, as in
  `"roles": [{"role_id": 12, "level": "read"}]`. A `level` placed anywhere else in the request
  is ignored, so check `access` and `granted_roles[].level` in the response. A request that
  carries both `roles` and `role_ids` is refused with 400 `VALIDATION_BAD_PARAMS`.
- Do not start an earlier release on a database that 1.26.0 has migrated. An earlier release
  does not know the permissions of a token and treats every granted role as read and write.
  Restoring the upgrade backup does not have this problem: it holds no token created after the
  upgrade, and a restore by the management script ends every API token that existed before it.
- Some responses of the management API change. Check scripts of your own that call it:
  - Creating a user with a name that is taken returns 409 instead of 400. The code stays
    `CONFLICT_USERNAME_EXISTS`.
  - Creating a user with an email address that another account uses returns 409
    `CONFLICT_EMAIL`, as editing a user already did. It used to return 500.
  - Two requests that create the same user name, email address or custom role name at the same
    moment, or rename two custom roles to the same name, no longer end in a 500 for the one that
    loses. It gets 409 with `CONFLICT_USERNAME_EXISTS`, `CONFLICT_EMAIL` or
    `ROLE_DEFINITION_CONFLICT`.
  - Saving or deleting a custom role that someone else changed in the meantime returns 409
    `ROLE_DEFINITION_VERSION_CONFLICT`. `ROLE_DEFINITION_CONFLICT` now means only that the name
    is taken.
  - Deleting a shared credential that is still attached returns the same 409
    `RULE_CREDENTIAL_IN_USE`, now with the `error` field every other error carries. `code`,
    `assets` and the count of assets outside the caller's scope stay where they were.
  - `page_size` on the asset list and the user list has an upper limit of 1000. A larger whole
    number is lowered to 1000 and the response reports the value that was applied. A script that
    read everything in one large page has to read the following pages. A value that is not a
    whole number, is below 1, or is too long to be read as a number still falls back to the
    default of 20.
- A private key stored before the upgrade has no public key fingerprint, and connections that
  use it are unaffected. A key the platform generated for a bastion service account is the
  exception: it had a fingerprint before and keeps it. To record one, set the same private key
  again. Like any secret a person sets, this creates a new version of the secret and raises the
  "Custom secret used" system alert.

### New capabilities

#### Read-only and read-write API tokens

- When a token is created, each granted role is set to Read only or Read and write. The dialog
  starts every role at Read only and has a shortcut that sets all of them at once. The summary
  at the bottom of the dialog says what the token will be able to read and what it will be able
  to change.
- Reading counts every role of a token. On an endpoint that changes data, a token uses only
  its roles set to Read and write, and a token whose roles are all Read only is refused with
  403 `AUTH_API_TOKEN_READ_ONLY`. An endpoint that is not open to API tokens answers 403
  `AUTH_API_TOKEN_FORBIDDEN_ROUTE` to any token, as before. Both refusals are recorded in the
  operation log with the token's name and the reason.
- An endpoint counts as changing data when it changes anything the system keeps, whatever its
  HTTP method. Writing audit records and the last-used time of the token does not count, and a
  preview or trial calculation that is open to API tokens stores nothing and counts as reading.
- A token with both kinds of role is shown as "Partly read and write". Its Read and write roles
  have to hold every permission a write needs; otherwise the write is refused with the usual
  permission error. The response to a write is built from those roles only, and a read that
  follows can show more. For a tool that applies changes, set every role it needs to Read and
  write.
- The permissions of a token appear wherever the token does: the token lists, the panel shown
  once after creation, the API token tab of a user, the "via" line of an operation log record,
  the prompt shown before a role change that affects tokens, and the response of the
  self-check endpoint. They show what was chosen when the token was created and do not change
  when one of your roles is taken away later; `effective` on each granted role tells whether
  that role still counts.
- The "Privileged API token created" system alert is raised as before when the
  privileged role is set to Read only, and the alert states each role's setting.

#### Public key fingerprints of private keys

- The account rows of an asset and shared credentials report the public key fingerprint of
  their private key as `private_key_fingerprint`, in the SHA256 form that `ssh-keygen -lf`
  prints. The credential library shows it in full in the detail of a credential, with a copy
  button. The account list of an asset shows the last eight characters under the credential
  name, and the full value on hover.
- The fingerprint is computed from the public key the system saves when a private key is set
  or replaced. Saved private keys are not decrypted for it. The pages show "Not recorded" for
  a key without one.
- `private_key_fingerprint` is left out of a response when there is no public key to report or
  when the caller may not view the credential. Its absence does not mean there is no private
  key; `has_private_key` tells that.
- A shared credential reports the fingerprint of its current version. During a rotation, or
  after one that stopped partway, the account row of one asset can report a different
  fingerprint; the account row is the one that tells which key that asset uses.
- Only someone who may view a credential gets its fingerprint, in read responses and in the
  response of a write alike. A person who may change a credential without being allowed to view
  it gets no fingerprint back.
- A bastion service account whose RSA, ECDSA or Ed25519 private key is entered by hand after
  the upgrade has a fingerprint and a public key to export, as one with a generated key already
  had. When the account uses a shared
  credential, the fingerprint and the export are given only to someone who may view that
  credential.
- When an RSA, ECDSA or Ed25519 private key is set, the system works out the public key from
  the private key itself and refuses, as an invalid private key, a file whose recorded public
  key is a different one.
- A DSA private key is accepted and connects as before, and has no fingerprint.
- The label is "Public key fingerprint" everywhere, including on bastion service accounts.

#### Finding a role by name

- `GET /api/v1/role-definitions` takes `name` and returns the one role with exactly that name,
  after leading and trailing whitespace is removed as it is when a role is saved. The result
  can be a built-in role, which cannot be changed. A name that matches nothing returns an empty
  list. `name` sent empty or twice gets 400.

### Fixes

- The role editor tells two failures apart. When someone else changed the role while it was
  open, it shows the notice that offers to reload, as before. When the new name is taken, it
  marks the name field and says so; it used to show the reload notice for this as well, also
  when creating a new role.
- After choosing "Stay here" on that notice, the button that reloads the latest version stays
  on the page. It used to disappear, which left reloading the browser page as the only way on.
- Deleting a custom role that someone else changed in the meantime shows a dialog that says the
  role was not deleted, and reloads the list. It used to show nothing.
- Copying a custom role to a name that is taken marks the name field and keeps the dialog open.
  It used to show a message that faded while the dialog stayed as it was.
- In a "Privileged API token created" alert raised after the upgrade, a custom role whose name
  contains a comma is shown as one role. It used to be split into several.
- The detail of an operation log record shows the "Reason" line only when the record has a
  reason. For a record without one it used to show the request path there.
- The response to editing an asset account carries the time of that edit in `updated_at`. It
  used to carry the time of the previous change.
- In release mode, a database statement that fails is written to the application log without
  the values it carried. The log used to include them.

The request and response details are in the [API reference][1260-api], and the upgrade steps in
the [upgrade SOP][1260-sop].

[1260-api]: docs/API_SPEC.md
[1260-sop]: docs/ops/upgrade-sop.md#upgrading-to-1260

## 1.25.1 — external group mapping rules for declarative tools (2026-11-15)

No schema change. A 1.25.0 package deployment upgrades with `custodexa.sh upgrade 1.25.1` and
runs no migration. A 1.17.x to 1.24.x package deployment can upgrade straight to 1.25.1; that
upgrade runs the migrations of the releases in between, so read "What you need to do" in each of
those releases' notes below before you start.

### What you need to do

Both items concern scripts of your own that call the mapping rule API.

- The lookup parameters on the mapping rule lists now take effect: `match_value` and `role` on
  the role rule lists, `match_value` and `user_group_id` on the user group rule list. Earlier
  versions ignored them and returned every rule of the identity source. Check that a script
  sends each of them once and with a value.
- Where a script retries a mapping rule write on a 500, handle the two 409 codes described under
  Fixes: look up the existing rule on `MAPPING_RULE_EXISTS`, and send the request again later on
  `CONFLICT_LDAP_DIRECTORY_BUSY`.

### Fixes

- Creating a mapping rule whose external group value and target match another rule of the same
  identity source returns 409 `MAPPING_RULE_EXISTS`. So does changing a rule into the value and
  target of another rule of the same source. Both used to return 500. The permission and
  confirmation checks on the write come before this one, and saving a rule with its own current
  value and target succeeds as before. This applies to rules that map to a role and to rules
  that map to a user group. Values that differ only in case are different rules.
- On an LDAP directory source, a mapping rule write that arrives while the platform is saving
  that directory's settings, writing another of its mapping rules, or signing in one of its
  users returns 409 `CONFLICT_LDAP_DIRECTORY_BUSY`. It used to return 500.
- When one of these two requests is refused as a duplicate, the mapping rule page says that the
  source already has the same rule. It used to show an unrelated error about saving the
  directory settings.

### API

- One mapping rule can be read by its ID under its identity source:
  `GET /api/v1/identity-sources/:type/:sourceId/role-mappings/:ruleId` and
  `GET /api/v1/identity-sources/:type/:sourceId/user-group-mappings/:ruleId`. The response is
  the row the same caller sees in the list. Under an identity source that exists, a rule that
  does not exist, was deleted, or belongs to another identity source gets 404
  `MAPPING_RULE_NOT_FOUND`; an identity source that does not exist answers as it does on the
  lists. The permission is the one the lists require, and API tokens can call both.
- The lists of mapping rules take an exact lookup. `match_value` matches the stored external
  group value character for character, after leading and trailing whitespace is removed as it is
  when a rule is saved. `role` takes a role name on the role rule lists, and
  `user_group_id` a user group ID on the user group rule list. Several parameters narrow the
  result together, and a lookup that matches nothing returns an empty list. One of these
  parameters sent empty or twice, or a `user_group_id` that is not a positive integer, gets 400.
- The API reference now documents that changing a rule's external group value or target gives
  the rule a new ID, which the response carries.

The request and response details are in the [API reference][1251-api].

[1251-api]: docs/API_SPEC.md

## 1.25.0 — API for declarative tools, and API tokens attach stored credentials (2026-11-15)

Schema change. Upgrading runs one migration. It replaces the index that keeps user group names
unique with one that counts only groups that have not been deleted; no table or record is
changed. A 1.17.x to 1.24.x package deployment upgrades with `custodexa.sh upgrade 1.25.0`.
Coming from 1.23.x or earlier, the upgrade also runs the migrations of the releases in between
and, from 1.22.x or earlier with the bundled database, converts it to PostgreSQL 18, so read
"What you need to do" in each of those releases' notes below before you start. Coming from
1.23.x or 1.24.x, or with an external database, `custodexa.sh rollback` does not switch back
once the migration has run, and going back means restoring the backup taken before the upgrade
([Upgrading to 1.25.0][1250-sop]). With the bundled database coming from 1.22.x or earlier,
`rollback` goes back on the PostgreSQL 16 data folder the upgrade kept, as long as that folder is
still there, and what the new version wrote is not in it; the details are under 1.23.0 below.

### What you need to do

- API tokens can now attach credentials that are already stored in the platform, and tokens
  created on 1.24.0 gain this with the upgrade. It applies to a token whose granted roles allow
  attaching credentials, in the scope the account holds those roles. Such a token can attach a
  shared credential to an asset, and later connections and scheduled change-secret jobs sign
  in to the asset's address with that credential. Together with roles that manage assets and
  change-secret plans, the same token can set that address and create the schedule. Review
  which accounts hold tokens with these roles, and grant a token only the roles its tool needs.
- Every attachment made with a token raises a system security alert, medium by default, that
  goes to every enabled notification channel; an import that attaches stored credentials raises
  one alert for the whole import.
  Check that those channels reach the people who should see it, and raise the severity under
  System Alerts if your procedures call for it.
- `GET /api/v1/authorizations` applies 100 when `page_size` is above 100. It used to fall back
  to 20.
- `PUT /api/v1/assets/:id` checks the port and the account name when a request changes them. A
  new port has to be within 1 to 65535. When the protocol, the account name, or whether a
  password or key is stored changes, the account name may not be empty on a protocol that signs
  in by account name while a password or key is stored. A request that breaks one of these gets
  400 and the asset stays as it was; earlier versions saved the value. A value that is already
  stored is not checked when a request changes other fields.
- The user list always returns `page` and `page_size`, and the shared credential list returns
  them when the request asks for a page. Responses to creating, renaming and moving a node
  carry `path`, and responses to creating or updating a user group and replacing its members
  carry the member fields. A client that rejects unknown fields needs to accept these.
- Restoring a backup takes identifiers back to the time of the backup, so a resource created
  after a restore can receive an identifier that was in use before it. When a tool outside the
  platform keeps identifiers, such as the state of a declarative configuration tool, compare
  its records with the platform after a restore before applying anything
  ([Upgrading to 1.25.0][1250-sop]).

### New capabilities

#### Reading and finding one resource

- **Read by identifier.** `GET /asset-groups/:id`, `GET /user-groups/:id`,
  `GET /authorizations/:id` and `GET /assets/:id/accounts/:accountId` return one node, user
  group, authorization rule or asset account. Each follows the permissions and the visibility
  of the corresponding list, for sign-in sessions and for API tokens: a caller who may not use
  the list gets the same refusal, and a resource outside what the caller sees in the list
  answers 404 exactly as one that does not exist. The fields are those of the list entry,
  except that a node comes without the assets attached to it and without the fields that depend
  on the list's purpose parameter.
- **Find by exact name.** The asset, node, user group and shared credential lists accept
  `name`, and the user list accepts `username`. Only a resource whose name equals the value is
  returned, compared the way the platform decides that a name is already taken when the
  resource is created. The filter works inside what the caller can see and combines with the
  other filters. Node names are unique only under the same parent, so a node lookup can return
  several nodes.
- **Creating an asset as disabled.** `POST /assets` accepts `active`. With `false` the asset is
  disabled from the moment it exists, and the operation log record of the creation says so.
- **Reusing a user group name.** After a user group is deleted, a new group can take its name.
  The new group has its own identifier, and the authorization rules revoked with the old group
  stay revoked. The operation log keeps showing the deleted group under the name it had.

#### API tokens and stored credentials

- **Attaching a stored credential.** A request with a token can name a stored credential when
  it creates or imports assets and creates asset accounts, can attach a credential to an asset,
  and can change which credential an asset account uses. Whether it is allowed follows the
  permissions and node scope that the token's granted roles give its account, the same as for a
  sign-in session. The code `AUTH_API_TOKEN_CREDENTIAL_REFERENCE_FORBIDDEN` is gone.
- **The alert.** The new alert type "API token attached a stored credential" is in the Identity
  and privileges group. It names the account, the token, the credential and the asset. For an
  import it gives the number of assets that reference stored credentials and the number of
  credentials they involve. It carries no secret. From an import alert, a link opens the
  operation log on the records of that import.
- **Operation log.** Every record written by a request with a token now carries the source
  address and the request identifier of that request, so filtering the operation log by a
  request shows all of them.
- The endpoints are described in the [API reference][1250-api].

### Fixes

- Asset update: saving an asset while its default account was being changed through the asset
  account endpoints could put the account name and the "password set" marker shown on the asset
  back to their earlier values. The update now works from the asset as it is at the moment it
  is saved.
- Asset responses: after an update that removed an asset from all nodes, the response still
  listed the nodes it had before. The response now shows the state after the update.
- Asset detail: `credential_pending` was always `false` on `GET /assets/:id`. It now follows
  the same rule as the asset list.
- User group and node responses: the response to creating or updating a user group or
  replacing its members had empty member fields, and the response to creating, renaming or
  moving a node had no `path`. Both now match what a read returns right after.
- Asset accounts: creating an asset account with a stored credential that is already attached
  to the asset answered 500. It now answers 409 `CONFLICT_CREDENTIAL_BINDING`, the same as
  attaching through the credential, and writes nothing.
- Timestamps in write responses: a timestamp in the response to a create or update could carry
  more digits than the same field in a read right after. A field that appears in both now has
  the same text in both.

[1250-sop]: docs/ops/upgrade-sop.md#upgrading-to-1250
[1250-api]: docs/API_SPEC.md

## 1.24.0 — personal API tokens for the management API (2026-11-14)

Schema change. Upgrading runs one migration. It adds two tables, and two fields with an index to
the operation log. Nothing is backfilled and existing operation log records are not rewritten,
but building the index reads every one of them, so the step takes longer the more operation log
data the deployment holds; count it into the downtime window. A 1.17.x to 1.23.x package
deployment upgrades with `custodexa.sh upgrade 1.24.0`. Coming from 1.22.x or earlier, the
upgrade also runs the migrations of the releases in between and, with the bundled database,
converts it to PostgreSQL 18, so read "What you need to do" in each of those releases' notes
below before you start, and on 1.17.x also [Upgrading to 1.18.0][1180-sop] in the upgrade SOP.
Coming from 1.23.x, or with an external database, `custodexa.sh rollback` does not switch back
once the migration has run, and going back means restoring the backup taken before the upgrade
([Upgrading to 1.24.0][1240-sop]). With the bundled database coming from 1.22.x or earlier,
`rollback` goes back on the PostgreSQL 16 data folder the upgrade kept, as described under 1.23.0
below.

### What you need to do

- Everyone who holds a management role can create API tokens for their own account as soon as
  the upgrade finishes, and no setting turns this off. A management role is one that carries a
  management permission on assets, authorization rules, identity or settings; the built-in User,
  Auditor and Approver roles are not. An administrator sees each account's tokens on its API
  token tab under Users and can revoke them there.
- An API token is a long-lived credential. A request that carries one does not go through
  sign-in or multi-factor authentication, and a token can be created without an expiry. It is
  accepted only from the allowed source ranges of its account, and from any address when the
  account has none, so set those ranges on accounts whose tokens are used from fixed hosts.
- Resetting an account's password does not stop its API tokens, and neither does a lock after
  failed sign-ins, signing the account out, or disabling the person in an external directory.
  When you handle an account that may be compromised, or one whose owner has left, revoke its
  tokens or disable the account in Custodexa ([Personal API tokens and account
  actions][1240-acct]), and add that step to your incident and offboarding procedures.
- Calls made with an API token do not count as activity for the security policy "Inactive
  account auto-disable days". An account that is used only through its tokens counts as
  inactive, and once that policy disables it, its tokens are refused until it is enabled again.
  Mark such an account "Inactivity Exempt", or have its owner sign in within the period.
- Restoring a backup with the management script ends every API token created before the
  restore, and each owner creates new ones. A restore by hand does the same with one more
  statement at its stop point ([Restoring by hand][1240-br-hand]).
- Creating a token whose roles include Super administrator or System security administrator
  raises a system security alert, high by default, that goes to every enabled notification
  channel. Check that those channels reach the people who should see it.
- Grant a token only the roles its tool needs. Within the endpoints open to tokens, a token can
  do everything each granted role allows its account. With roles that manage accounts and role
  assignments it can create accounts and assign roles. With roles that manage assets it can
  change the address of an existing asset, and later connections and scheduled jobs reach the
  new address with the credentials stored for that asset. With roles that manage settings it can
  change, disable or delete notification channels and change the log forwarding destination,
  which is where alerts and forwarded logs go from then on. Address changes and channel changes
  raise system security alerts.
- Revoking a token stops further calls and leaves what it already changed in place: the
  accounts it created stay enabled, and the scheduled jobs it created keep running with the
  permissions of its account. After revoking a token you no longer trust, filter the operation
  log by that token and review what it changed.

### New capabilities

#### Personal API tokens

- **Creating a token.** The Profile page has a new API token section. You name the token, choose
  which of your own management roles it gets, and pick an expiry of 7, 30, 90 days, one year, a
  date of your own, or no expiry. The token is shown once, with a command that tests it, and the
  platform keeps only a hash of it. Tokens start with `cxp_`, so secret scanners can tell them
  from other credentials. Name, roles and expiry cannot be edited afterwards; create a new token
  and revoke the old one.
- **What a token can do.** A request with a token has the permissions that its granted roles
  give the account at that moment, in the scope the account holds them. When a granted role is
  taken from the account, the token loses it at once and gets it back when the role is assigned
  again. Roles the account receives later are not added to an existing token.
- **Which endpoints accept a token.** Tokens are accepted only on the endpoints opened to them
  one by one, which are those of management and settings, among them accounts and roles, user
  groups, assets and asset accounts, authorization rules, change-secret plans, security
  policies, notification channels, log forwarding and identity source mappings. On any other
  endpoint a valid token gets 403 `AUTH_API_TOKEN_FORBIDDEN_ROUTE`. That covers opening connections,
  reading recordings, keystroke records and clipboard content, unsealing and key operations,
  access requests and their approval, audit sign-off, the sign-in endpoints, agent tokens, the
  management of API tokens themselves, and every action that makes the platform connect out with
  a stored credential, such as a connection test or running a change-secret plan now. New
  endpoints are closed to tokens until they are opened one by one.
- **What a token cannot change on its own account.** With a token you cannot set the password,
  disable or reset multi-factor authentication, change the sign-in method, the allowed source
  ranges or the inactivity exemption, disable or delete the account, or change its roles,
  whether directly, through its user groups, or through the mappings and provider settings of an
  identity source the account is linked to. Such a request answers 403
  `AUTH_API_TOKEN_SELF_CHANGE_FORBIDDEN`. For the source ranges, the inactivity exemption, the
  account status and the role assignments, a request that leaves them as they are is not refused
  on this ground, so a tool can apply the same configuration again. The limits are on the
  account itself: a token whose roles allow it can still edit role definitions and system-wide
  security policies.
- **Stored credentials.** A request with a token cannot attach a credential already stored in
  the platform when it creates or imports assets and asset accounts; it sends the password or
  key in the request instead (403 `AUTH_API_TOKEN_CREDENTIAL_REFERENCE_FORBIDDEN` otherwise). To
  create, update or take over a change-secret plan, the token needs the permission to run it on
  the plan's targets.
- **Revoking.** You revoke your own tokens on the Profile page. Whoever can manage accounts
  revokes one token or all tokens of an account on its API token tab, with an optional reason
  the owner can read. For an account that holds the Super administrator or System security
  administrator role, only a super administrator can do that. A revoked token is refused from
  the next request and cannot be brought back.
- **Token states.** The list shows each token as active, expiring soon, expired, revoked, ended
  by a restore, or suspended. A token is suspended while its account is disabled or while the
  account holds none of its granted roles, and works again when that changes.
- **Before you change someone's roles.** The preview on the Roles and scope tab lists the API
  tokens of that account that will lose a role or become suspended.
- **Checking a token.** `GET /api/v1/api-tokens/verify` accepts only a token and returns its
  account, the roles it was granted, the ones in effect now and its expiry.
- **Operation log.** Every record written while a request with a token is handled names the
  token, in the operation log list and details and in the Audit Workbench, and the list can be
  filtered by token. The token's identifier and name are covered by the integrity check of the
  record. A scheduled job that a token created runs later under the account, and its records
  carry no token.
- The endpoints are described in the [API reference][1240-api].

### Fixes

- Operation log integrity: stopping the service, as `custodexa.sh backup`, `upgrade` and `stop`
  do, could write operation log records that were still waiting to be written without their
  integrity value, and the integrity check then reported those records as mismatched. The
  service now tries to write the waiting records before it gives up the key that signs them. A
  record it cannot write in time, or one that arrives later during the stop, can still be
  reported, and records an earlier version wrote this way are not repaired.
- Audit Workbench: opening an investigation of a user from a link showed the subject as a number
  until you picked the user again. It now shows the user name to viewers who can look up
  accounts.

[1240-sop]: docs/ops/upgrade-sop.md#upgrading-to-1240
[1240-acct]: docs/ops/deployment-topology-limits.md#personal-api-tokens-and-account-actions
[1240-br-hand]: docs/ops/backup-and-restore.md#restoring-by-hand
[1240-api]: docs/API_SPEC.md

## 1.23.0 — bundled database on PostgreSQL 18, and the deployment form set in `.env` (2026-11-09)

No schema change. On a package deployment with the bundled database, the upgrade converts the
database from PostgreSQL 16 to PostgreSQL 18 while the services are stopped, so the downtime
includes the conversion and the host needs more free space than for earlier upgrades. A 1.17.x
to 1.22.x package deployment upgrades with `custodexa.sh upgrade 1.23.0`. An older deployment is
refused with nothing changed; upgrade it to 1.17.0 or later first. Coming from 1.21.x or
earlier, the upgrade also runs the migrations of the releases in between, so read "What you need
to do" in each of those releases' notes below before you start, and on 1.17.x also [Upgrading to
1.18.0][1180-sop] in the upgrade SOP. With the bundled database, `custodexa.sh rollback` goes
back to the version you upgraded from on the PostgreSQL 16 data folder the upgrade kept, as long
as that folder is still there; what 1.23.0 wrote after it started is not in the database it goes
back to, and restoring the backup taken before the upgrade loses the same ([going back across a
database major version][1230-br-major]). With an external database, `rollback` goes back and
keeps the data when the database holds the same migrations as before the upgrade, as it does
coming from 1.22.x; otherwise it prints the `restore` command.

### What you need to do

- On a package deployment with the bundled database, plan the window for the conversion. The
  preview, shown before anything stops, gives the estimated time as a range of minutes and the
  space needed and available on each file system. With everything on one file system, the
  conversion needs about twice the size of the database plus 2 GiB on top of the backup and the
  new images ([Converting the bundled database to PostgreSQL 18][1230-pg18]).
- The upgrade refuses a bundled database that holds an extension other than `plpgsql`, a custom
  tablespace, or privileges granted to other database roles, before anything stops. Remove the
  setting it names ([When the database holds extra settings][1230-extra]), or move the
  deployment to an external database first ([Switching to an external database][1230-br-ext]).
- The old PostgreSQL 16 data folder stays in place after the conversion, and the final screen of
  the upgrade says where it is and how much space it takes. `rollback` needs it, and the script
  never removes it on its own. Once you no longer need to go back, remove it with `custodexa.sh
  db-upgrade --remove-old` or the new Database upgrade menu item; from then on only the backup
  taken before the upgrade returns you to the previous version.
- Package deployments: the upgrade rewrites `.env` once, and the preview lists the change before
  anything stops. `COMPOSE_FILE` and `COMPOSE_PROFILES` lines are removed, a deployment that ran
  with its own ingress gets `TLS_MODE=external`, and a block managed by the script is written at
  the end of the file. Other lines stay as they are, and the deployment keeps its form and its
  container names. Leave the managed block to the script; `rollback` puts it back to the layout
  of the version you return to.
- A deployment with an external database installed with 1.22 or earlier whose `EXTERNAL_DB_HOST`
  line in `.env` is empty: the upgrade stops before anything is stopped. Put the address of your
  database server in `EXTERNAL_DB_HOST` before you upgrade.
- Source deployments: the bundled database is PostgreSQL 18 with its data in `data/postgresql`,
  and `scripts/quickstart.sh` starts nothing while `data/postgres` still holds older data and
  the new folder is empty. Move the data once by hand ([Quickstart §8][1230-qs-pg18]). The two
  overlay compose files are gone; `scripts/quickstart.sh` translates a `COMPOSE_FILE` line that
  lists them and prints each change ([Quickstart §7][1230-qs-ext]). Start with `bash
  scripts/quickstart.sh --up` instead of a bare `docker compose up -d`.
- This release tightens several security checks. Read [Upgrading to 1.23.0][1230-sop] in the
  upgrade SOP before you upgrade and act on the items that apply to your deployment.
- Submitting a connection request needs a standing connect permission on every requested asset,
  for the requester and for the executor the request names. Grant that permission first to
  anyone who reached an asset only through requests.
- Some requests that used to be approved automatically now wait for manual review. Configure
  approver scopes for the assets whose policy segment approves requests automatically and for
  the assets agents connect to, assets in no node included, and check that enough approvers
  remain once the people tied to the request are excluded. A request nobody can decide expires
  after the pending timeout.
- Registering a new authenticator on an account that already uses MFA asks for the current
  verification code. A user who has lost the authenticator asks an administrator to disable MFA
  for the account and then registers again.
- A directory user whose sign-in name differs from the stored one only in English letter case
  now reaches the existing account. If one directory user exists as several accounts that differ
  only in letter case, merge them into one before the user signs in again ([Upgrading to
  1.23.0][1230-sop]).
- Offsite storage keys and agent command calls are checked more strictly.

### New capabilities

#### The bundled database on PostgreSQL 18

- The bundled database is PostgreSQL 18.6. The upgrade converts an older one at step 8, after
  the backup and before the new version is put in place. It loads a fresh export of the old
  database into a new one with the same encoding and collation and with data checksums on, and
  compares the two databases table by table before the new version starts.
- While the conversion runs, the screen shows the current stage, the time elapsed and the time
  estimated.
- When the conversion fails, the script starts the old version again, and the upgrade ends with
  the version unchanged and the old data untouched. The half-built database is kept as
  `postgresql.failed-convert-<time>` for diagnosis. Running the same upgrade again starts over
  from step 1, and after an interruption the next `upgrade` says how it continues.
- A `rollback` after the conversion keeps the PostgreSQL 18 folder under a new name, and its
  preview warns about the lost writes before you confirm.
- `restore` takes the database version from the backup. A 1.22.x backup restored on a 1.23.0
  host returns the deployment to 1.22.x on PostgreSQL 16, after the current data folders are set
  aside ([Restoring a backup made on another database major version][1230-br-restore]).
- With the bundled database, the main menu has a Database upgrade item, which runs the new
  `custodexa.sh db-upgrade`. It shows the database version and removes kept database folders
  after a confirmation.
- `status` shows the database version, where the data is, whether data checksums are on, and the
  kept database folders with their sizes.

#### The deployment form set in `.env`

- The package ships one compose file. A value in `EXTERNAL_DB_HOST` selects your own PostgreSQL
  server and an empty one the bundled database; `TLS_MODE=external` selects your own ingress,
  and `selfsigned` or `provided` the built-in TLS proxy.
- `install`, `upgrade`, `start`, `backup`, `restore` and `rollback` compare `.env` with the
  deployment before they stop anything, and refuse with exit code 3 and nothing changed when the
  two disagree: a bundled database with data while `.env` names an external server, an external
  database whose address was cleared, a switch between the built-in TLS proxy and your own
  ingress after installation, or an address that names a service of this stack or a loopback
  address, or carries a port or protocol. The screen says what is wrong and how to fix it.
- `status` shows the form the deployment runs in and warns about any line of `.env` that
  disagrees with it.
- `install` shows the form it derived and the `.env` lines that decided it, and at a terminal
  asks for confirmation before it writes anything.
- From the deployment folder, `docker compose ps` and `docker compose logs` without `-f` reach
  the same services as the script.
- Source deployments follow the same rules: the root `docker-compose.yml` is one file, and
  `scripts/quickstart.sh` derives the form from `.env`.

### Fixes

- On a Redis asset with a stored password, a CLI session failed to authenticate at the first
  line the user entered, because the client took that line as part of the password. The platform
  now ends the password the way that client reads it.

[1230-sop]: docs/ops/upgrade-sop.md#upgrading-to-1230
[1230-pg18]: docs/ops/upgrade-sop.md#converting-the-bundled-database-to-postgresql-18
[1230-extra]: docs/ops/upgrade-sop.md#when-the-database-holds-extra-settings
[1230-br-major]: docs/ops/backup-and-restore.md#going-back-across-a-database-major-version
[1230-br-restore]: docs/ops/backup-and-restore.md#restoring-a-backup-made-on-another-database-major-version
[1230-br-ext]: docs/ops/backup-and-restore.md#54-switching-to-an-external-database
[1230-qs-ext]: docs/QUICKSTART.md#7-the-database-on-a-separate-server-external-database
[1230-qs-pg18]: docs/QUICKSTART.md#8-moving-a-source-deployment-to-postgresql-18

## 1.22.0 — keystroke records, and command audit when the echo is cut off (2026-11-06)

Schema change. Upgrading runs one migration. It adds one table with its indexes, with no data
step and no change to existing tables. A 1.17.x to 1.21.x package deployment upgrades with
`custodexa.sh upgrade 1.22.0`. Coming from 1.20.x or earlier, the upgrade also runs the
migrations of the releases in between, so read "What you need to do" in each of those releases'
notes below before you start, and on 1.17.x also [Upgrading to 1.18.0][1180-sop] in the upgrade
SOP. Once its migration has run, `custodexa.sh rollback` does not switch back, and going back
means restoring the backup taken before the upgrade ([Upgrading to 1.22.0][1220-sop]). The
backup commands are unchanged.

### What you need to do

- Holders of the built-in Auditor role assigned system-wide can view keystroke records as soon
  as the upgrade finishes. To keep someone from viewing them, move that person before you upgrade
  to a custom role without the new permission `keystroke:view`. The permission takes effect only
  on system-wide assignments. It is not a protected permission: anyone who holds `role:assign`
  can build a custom role with it and assign that role, including to themselves, and the role
  changes and every view are written to the operation log.
- Keystroke recording cannot be turned off. It records input to sessions opened to assets: what
  people type in terminal sessions, including terminals that AI agents open, and key presses in
  RDP and VNC sessions. What people type into the platform's own pages, such as the management
  screens and the unseal page, is not recorded. A password a user types inside a session is
  stored as typed.
- Keystroke records are stored encrypted under `audit/keystrokes` in the data root and go into
  every backup, the one taken before an upgrade included. With `KEK_PROVIDER=env`, a backup
  together with its copy of `.env` is enough to read every keystroke record in it, and a backup
  file written by `custodexa.sh backup` holds both. Use `KEK_PROVIDER=ui`, where the master key
  is entered in the interface and never written to disk ([mode B][1220-kek-ui]), or
  [encrypt backups with a passphrase][1220-backup-enc], and limit who can read backup files.
- Records removed under the retention policy can still be read from backups taken before the
  removal. To read keystroke records after a restore, restore both the database and the
  encrypted files from the same backup and provide the master key that was in use when the
  backup was taken ([encryption keys and backups][1220-keys]).
- Mount the audit directory and the recordings directory on separate file systems, and set a
  quota on the recordings directory. When the disk that holds the audit directory is full,
  keystroke records stop being written and an alert is raised, and the connection continues. The
  backend creates `audit/keystrokes` itself, so the audit directory has to stay writable by the
  backend ([file permissions][1220-sop-perm]). With `recording_failclose_enabled` on, an
  unwritable keystroke directory stops new connections for everyone except super
  administrators, the same way a recording storage failure does.
- The new security policy key `retention_keystroke_days` ships at 0, which keeps records
  forever. Other valid values are 7 to 3650. Shortening it asks for confirmation and raises a
  system alert. From the next daily cleanup, records past the new period are deleted from live
  storage and cannot be recovered there; backups taken earlier still hold them.
- Scripts that read command audit degrade reasons: the new reason `echo_incomplete_at_close`
  marks a round whose echo was cut off when the connection ended. Its command text is empty.

### New capabilities

#### Keystroke records

- SSH, database CLI and Kubernetes exec terminal sessions, terminals that AI agents open, and RDP
  and VNC sessions each keep a keystroke record of the input the platform forwarded to the target
  host. While recording works, a command sent just before the connection drops is in the record
  even when command audit could not reconstruct it from the host's echo.
- Terminal input is stored byte for byte, control characters included. Graphical sessions store
  key presses and releases only. Credentials the platform fills in at sign-in are not in the
  record.
- Input that a command blocking rule stopped is recorded and marked Blocked, not sent. The
  Ctrl+C the platform then sends to clear the line on the host is marked as sent by the
  platform.
- Each record is encrypted before it reaches disk with its own key, which the platform's key
  management seals. Data key rotation re-seals these keys without rewriting the files. Reading a
  record checks it against the database and reports it as complete, still recording, ended
  abnormally, readable up to a point in time, possibly tampered with, or file missing, and the
  part that verifies stays readable. A record whose header does not match the database, or whose
  file path falls outside the keystroke directory, is refused as a whole.
- Input faster than the record can be written waits for the writer and is not dropped. When
  writing fails or stalls, the session continues, the record is marked failed with the cause,
  and the audit failure panel shows one Keystroke record event for it. Before issuing a
  connection, the platform checks that the keystroke directory is writable and raises Keystroke
  record pre-check when it is not.
- Keystroke records are kept apart from recordings and have their own retention period. They
  are removed only by the retention policy, and a removed record still shows when it was
  removed.

#### Viewing keystroke records

- Session Details has an Investigate: keystrokes button for holders of `keystroke:view`. Viewing
  asks for a reason of up to 1000 characters, then shows the input exactly as typed. Control
  characters appear as named marks with a switch to hexadecimal, and key events show the key
  name, its code and whether it was pressed or released.
- Every view, and every further page loaded, is written to the operation log with the viewer,
  the session, the asset and the reason before anything is shown. When that entry cannot be
  written, nothing is shown. With `alert_on_sensitive_reveal` on, each view raises a
  `sensitive_reveal` alert.
- A session without viewable content shows its state without asking for a reason: it started
  before keystroke recording, its type produces no record, recording failed to start, or the
  record was removed under the retention policy.
- In the web interface, keystroke content appears only on this viewer page, which writes nothing
  to browser storage. Leaving the page clears the content, and a refresh or a new tab asks for a
  reason again.

#### Roles and security policies

- The role editor has a new Keystroke investigation entry. Turning it on also adds
  `session:view`, which the button needs.
- Security Policies lists Keystroke record retention days with the other retention settings.

### Fixes

- When a connection ended after Enter was sent and before the echo of that line came back in
  full, command audit recorded the part of the echo that had arrived as a clean command, while
  the host may have run the whole line. Such a round is now a degraded entry
  `echo_incomplete_at_close` with no command text, and the usual degraded-audit alert fires. In
  database CLI sessions, a multi-line statement whose last line is cut off this way is not
  recorded as a command.
- Where the Investigation Workbench timeline and evidence packages show command completeness,
  it now also counts rounds that had input and no echo, and rounds cut off as above, so a
  window holding them is shown as incomplete.

### API

- `GET /api/v1/sessions/:id/keystrokes` returns the record's state, event count, size and times
  without decrypting. `POST /api/v1/sessions/:id/keystrokes/view` takes `reason` in the body,
  `from_event` and `limit` (at most 5000) and returns the events with an `integrity` value. Both
  require `keystroke:view` on a system-wide assignment, and a missing session returns 404
  `NOTFOUND_SESSION`.
- Viewing returns 400 `VALIDATION_KEYSTROKE_REASON_REQUIRED` or
  `VALIDATION_KEYSTROKE_REASON_TOO_LONG`, 404 `RESOURCE_KEYSTROKE_NOT_VIEWABLE`, 503
  `RULE_KEYSTROKE_VAULT_SEALED` while the platform key is sealed, 422
  `RULE_KEYSTROKE_RECORD_REJECTED` when the record does not match the database, and 500
  `INTERNAL_KEYSTROKE_VIEW` when the view cannot be logged.
- Issuing a connection can return 403 `RULE_KEYSTROKE_UNAVAILABLE`.
- Security policies add `retention_keystroke_days`. Command records add the `degrade_reason`
  value `echo_incomplete_at_close`, and command coverage counts it and `input_without_echo` in
  `incomplete` and `degraded_count`. `sensitive_reveal` alerts and operation log entries use the
  new source `keystroke_record`. The [API reference][1220-api] documents these changes.

[1220-sop]: docs/ops/upgrade-sop.md#upgrading-to-1220
[1220-sop-perm]: docs/ops/upgrade-sop.md#13-check-the-file-permissions-on-data_path
[1220-keys]: docs/ops/backup-and-restore.md#4-disaster-recovery-prerequisites-for-encryption-keys-read-before-deployment
[1220-kek-ui]: docs/ops/backup-and-restore.md#42-mode-b-kek_providerui-key-entered-in-the-interface-never-written-to-disk
[1220-backup-enc]: docs/ops/backup-and-restore.md#encrypting-the-backup-file-with-a-passphrase
[1220-api]: docs/API_SPEC.md

## 1.21.0 — bastion service accounts, host account inventory and database password rotation (2026-11-04)

Schema changes. Upgrading runs six migrations. They add three tables with their indexes, columns
on two existing tables and one index on an existing table, with no data step. Existing assets,
accounts and connections work as before, and existing credential change plans keep running with
one changed skip reason, described below. A 1.18.x, 1.19.x or 1.20.x package deployment upgrades
with `custodexa.sh upgrade 1.21.0`. A 1.17.x deployment can upgrade straight to 1.21.0; that
upgrade also runs the 1.18.0 migrations, so follow "What you need to do" in the 1.18.0 notes
below and [Upgrading to 1.18.0][1180-sop] in the upgrade SOP before you start. Once its
migrations have run, `custodexa.sh rollback` does not switch back, and going back means restoring
the backup taken before the upgrade ([Upgrading to 1.21.0][1210-sop]). Backups include the new data,
and the backup commands are unchanged.

### What you need to do

- To have the platform change Linux and Unix passwords through a bastion service account, create
  that account on each host and let it run `chpasswd` as root. Use `root` itself, a key-based
  account with a rule such as `cx-exec ALL=(root) NOPASSWD: /usr/sbin/chpasswd`, or a
  password-based account with the same rule without `NOPASSWD:`. This rule can change any
  password on the host, root's included, so granting it is equivalent to granting root. For a
  password-based account, sudo must check that account's own password
  ([setting up the host][1210-sop-exec]).
- For complete host account inventories with a service account other than `root`, also add the
  read-only rule `cx-exec ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d`,
  taking the path of `tar` from `command -v tar`; a password-based account uses the same rule
  without `NOPASSWD:`. Copy the arguments exactly: omitting them, using wildcards, adding
  `SETENV`, keeping `TAR_OPTIONS` or disabling `env_reset` makes the rule equivalent to root.
  Without this rule the inventory still completes and marks its results as possibly incomplete.
- Database passwords are changed only on database assets whose change channel you set. When
  such an asset's TLS mode is unset or `disable`, the old and new passwords may cross the
  network in clear text. Set the TLS mode to `require`, `verify-ca` or `verify-full` where the
  target allows it ([database password rotation][1210-pcr-db]). Do not register the platform's
  own database as such an asset: a change there does not update the settings the platform uses to
  reach it.
- Scripts that read skip reasons: database assets in existing plans now report
  `CHANGE_SECRET_CHANNEL_NOT_CONFIGURED` instead of `CHANGE_SECRET_PROTOCOL_UNSUPPORTED`.
- Tools that read the rotation evidence report's `records.csv` by column position: the file
  ends with a new Transport column.
- Scripts that assign roles: a request that would leave an account with only the Approver role
  is refused with 400 `VALIDATION_ROLE_SET_APPROVER_ONLY`. Assign the system-wide User role in
  the same request. A user group change that would leave members with only the Approver role is
  refused with 400 `VALIDATION_USER_GROUP_APPROVER_ONLY_MEMBERS`.
- Holders of the built-in Asset Administrator role can start host account inventories after the
  upgrade. Managing bastion service accounts needs a new permission that only super
  administrators hold; give it to others through a custom role.

### New capabilities

#### Bastion service accounts

- An SSH or RDP asset can have one bastion service account, set in a new section of Edit asset.
  On Linux and Unix hosts the platform signs in with it for test sign-in, password changes and
  inventories. People cannot connect to the host with it, and it does not appear in account
  lists, connection choices, authorization rules, access requests, or credential change plans
  and batches that target accounts.
- Its secret can be a key the platform generates, a shared credential from the credential
  library, or a password or private key entered directly. An existing account of the asset that
  is not its default account can also be converted in place. On Windows hosts the secret is a
  password. After generating a key, the dialog shows the public key to add to the account's
  `authorized_keys` on the host, and Get public key fetches it again later.
- Choosing a shared credential shows how many hosts would then use it as their bastion service
  account, and setting it requires confirming that number. A credential used this way cannot
  also be attached as a login account. In the credential library, attached assets show their
  purpose (Bastion service or User connections), and rotating such a credential states that the
  new password is sent to every one of those hosts.
- Setting, replacing and clearing the service account take effect at once, independent of the
  drawer's Save. Clearing the service account removes it from the platform; the account and its key on the host
  stay as they are.
- Test sign-in, for Linux and Unix hosts, signs in as the service account and runs the
  password-change program with no account in its input, so no password changes. It reports
  whether the sign-in works, how the account elevates, and for an account other than `root`
  whether it can read the sudo rules, with the next step when a check fails. The section keeps
  showing the last result until the service account or its secret changes.
- A host whose fingerprint does not match the record is refused before the service account's
  credentials are sent. Test sign-ins and inventories that use the service account share a rate
  limit, because repeated failures can trigger the host's account lockout.

#### Password changes through the service account

- On a Linux or Unix host with a bastion service account, credential change plans and batch
  changes of account passwords sign in as the service account and change the target account's
  password. The target account no longer needs its own sudo rule or a valid old password. Key
  rotation and whole-group changes of a shared credential work as before.
- When the service account cannot sign in, is not allowed to run the program, has no usable
  secret, or the target account does not exist, the record gives the reason and names the
  service account. The platform does not retry with the target account's old password.
- Plan execution records and batch results show "Changed via bastion service account", the
  service account's name and how it elevated.
- A shared password-based service account sends the same password to every host that uses it,
  at sign-in and again when it elevates. A compromised host can capture it at the next change
  and use it on the others. When one credential serves several hosts, use a key generated by
  the platform.

#### Host account inventory

- Host account inventory, in the menu of an SSH asset on Assets, reads the host's account and
  group lists and its sudo rules with fixed read-only commands. It lists each account with why it
  is privileged (uid 0, a privileged group, a sudo rule), whether it can sign in (judged by its
  login shell) and whether the asset already manages an account of that name. It adds no account
  to the platform. Linux and Unix hosts are supported.
- The inventory signs in as the bastion service account when the asset has one, and otherwise
  as the default account. When the service account exists but cannot be used, the inventory is
  refused and does not switch to another account. The default account does not elevate. When the
  sudo rules cannot be read, the run is shown as partly completed and the affected accounts are
  marked May be incomplete.
- Each run lists what it checked and the state of each check, and failed runs give the reason
  and the next step. Results of the previous run stay visible while a new run is in progress or
  after it fails.
- Manage opens Edit asset with a new account row filled in with the account name and the
  privileged mark, ready for its password or key. Ignore asks for a reason, and an ignored
  account returns to the list when a later inventory finds a new privilege reason for it or it
  disappears and comes back. Reopen returns it by hand.
- Host account inventory under Assets in the sidebar lists the privileged accounts that still
  need action across inventoried hosts.
- An inventory that finds privileged accounts that can sign in and are not managed raises one
  Unmanaged privileged account system security alert (high). Later inventories do not raise it
  again for accounts that stay in that state.
- Groups treated as privileged default to `root`, `sudo`, `wheel` and `admin` and are set in
  Security Policies under Host privileged groups (POSIX).
- Starting an inventory, ignoring and reopening need the new Host account inventory permission,
  which can be limited to nodes. Inventory results are visible to the people who can see the
  asset's details.

#### Database password rotation

- MySQL, PostgreSQL and SQL Server assets have a change channel under TLS mode in the advanced
  settings: Database account changes its own password. A change signs in with the account's
  current password, changes that account's own password and checks the new one on a second
  connection. When the target refuses the new password at sign-in, the first connection changes
  it back.
- Supported targets are MySQL 8.0.13 or later, PostgreSQL 10 or later and SQL Server logins that
  use SQL authentication. Other versions, MariaDB included, end with "target version not
  supported" before anything is sent. Read the channel's limits in the
  [operations guide][1210-pcr-db] before you set it, such as MySQL accounts with several source
  hosts.
- For PostgreSQL the change statement carries a SCRAM-SHA-256 verifier instead of the new
  password. The current password is still used to sign in.
- When the channel runs without TLS, the asset form shows a warning under the channel field
  with Go to TLS mode, and saving still works. The asset list shows the risk, the plan's asset
  picker marks such assets and counts them, and each record that signed in to the target in plan
  execution records, batch results and Rotation Evidence shows an Unencrypted connection tag.
  Transmission Security adds a Database rotation row that counts the assets on this channel and
  those without TLS.

### Approval Center and Approver-only accounts

- Auditors who hold the built-in Auditor role system-wide see Approval Center in the sidebar
  with History only, read-only.
- Assigning roles that would leave an account with only the Approver role, which cannot use
  assets or connect, is stopped with an explanation and Also add User and save. User group
  edits that would do this list the affected accounts. Accounts that reach this state another
  way, such as through an identity source mapping, are marked Approve only, no access in Users
  and on their user page, with Add User.

### Fixes

- When renewing the sign-in gets a 5xx, 408 or 429 response or no response, you stay signed in
  and see that the server could not renew the sign-in right now. Other 4xx responses still end
  the session.
- Waiting for another tab's sign-in renewal ends within 10 seconds, even if the system clock
  is set back.
- The frontend image's proxy waits at most 8 seconds for the sign-in renewal endpoint. Other
  `/api` paths keep their timeout.

### API

- Bastion service accounts: `GET`, `PUT` and `DELETE /api/v1/assets/:id/executor`,
  `GET /api/v1/assets/:id/executor/public-key`, and `POST` and
  `GET /api/v1/assets/:id/executor/login-check`, all requiring the new permission
  `asset:executor-manage`. Out-of-scope assets return the same 404 as a missing asset. `PUT`
  also requires the credential permission that matches the source.
- Host account inventory: `POST /api/v1/assets/:id/account-inventory/scans`,
  `POST /api/v1/assets/:id/account-inventory/findings/:findingId/ignore` and `.../reopen`
  require the new permission `account:discover`. `GET /api/v1/assets/:id/account-inventory`
  returns 404 `NOTFOUND_ASSET` for an asset whose details the caller cannot see, and
  `GET /api/v1/account-inventory/findings` lists only assets in the caller's asset list.
- Asset account list, connection, authorization and access request endpoints include login
  accounts only, and an account scope of `@ALL` covers login accounts only. Existing account and
  credential write endpoints return 409 `RULE_ACCOUNT_EXECUTOR_MANAGED` for a bastion service
  account, and attaching a credential for the other purpose returns 409
  `RULE_CREDENTIAL_PURPOSE_MISMATCH`. Credential list and detail responses add `purpose`.
- Assets accept `rotation_channel` `db_native` for mysql, postgres and mssql, and
  `transmission_risks` can include `db_rotation_unencrypted`. Plan execution records, batch
  details and rotation report records add `transport_risk`. Plan execution records and batch
  details add `execution_method` and the service account used. New reason codes include
  `CHANGE_SECRET_TARGET_VERSION_UNSUPPORTED` and five `CHANGE_SECRET_EXECUTOR_*` codes.
  `GET /api/v1/transmission-inventory` and its export add a `db_rotation` channel row.
- `/auth/me` adds `ui:approval-history` for those auditors. `GET /users` and `GET /users/:id`
  add `approver_only`. For scoped viewers, asset row actions add `discover_accounts`. The
  [API reference][1210-api] documents these changes.

[1210-sop]: docs/ops/upgrade-sop.md#upgrading-to-1210
[1210-sop-exec]: docs/ops/upgrade-sop.md#changing-linux-and-unix-account-passwords-through-the-bastion-service-account-new-in-this-release-the-parts-that-affect-upgrade-decisions
[1210-pcr-db]: docs/ops/privileged-credential-rotation.md#139-database-accounts-that-change-their-own-password
[1210-api]: docs/API_SPEC.md

## 1.20.0 — preview a role's screens, and move nodes by dragging (2026-11-01)

No schema change. A 1.18.x or 1.19.x package deployment upgrades with
`custodexa.sh upgrade 1.20.0` and runs no migration. A 1.17.x deployment can upgrade straight
to 1.20.0; that upgrade runs the 1.18.0 migrations, so follow "What you need to do" in the
1.18.0 notes below and [Upgrading to 1.18.0][1180-sop] in the upgrade SOP before you start.

### What you need to do

- Existing role assignments, their scopes and what each role can do stay the same after the
  upgrade.
- Scripts or integrations that call the seven routes listed under API must use a super
  administrator account. These calls already required one. On the four role definition write
  routes, people signed in with other accounts are now refused before the request body is read
  and receive 403 `AUTH_PERMISSION_DENIED`, also for a malformed body or an invalid ID, which
  used to return 400.
- Scripts that create or edit custom roles must leave out `session:terminate`. A request that
  includes it is refused with 400 `ROLE_PERMISSION_INVALID`.

### Permission changes

- Custom roles can no longer be given the right to terminate sessions. The role editor's
  Sessions entry offers Hidden and Available.
- When a custom role saved before this release holds that right, its editor shows a line
  saying the right is removed when the role is next saved, and copies of the role leave it
  out. Backups and restores accept such roles.
- On Sessions, Terminate appears only for super administrators. Monitor appears only for
  super administrators and auditors, the accounts that can open a monitoring session.

### New capabilities

#### Preview as this role

- A saved role's edit and view pages have Preview as this role. It shows the sidebar, entries
  and page actions of someone who holds only this role, assigned system-wide, without creating
  a test account or assignment. The preview starts on that person's dashboard and always uses
  the saved role: with unsaved changes, the button first offers Back to editing or Discard
  changes and preview.
- A banner at the top names the role, says changes are disabled and that the data shown is
  limited to what you can see yourself. Exit preview returns to the role's edit page.
  Refreshing the page or typing an address also ends the preview, and a new tab opens without
  it.
- Write actions the role would have are shown but disabled, with an explanation. Pages the role
  can only view are marked Read only and leave out add, edit and delete. Connecting, playing
  recordings, monitoring and sharing are disabled, and the asset list leaves out connect
  buttons because they depend on each person. Requests that change data are not sent, and
  pages load data with your own account.
- When the role can view assets and you cannot, Assets and the workspace say that you cannot
  see this data yourself. Preview range, above the node tree on Assets, limits the screen to
  some of the nodes you can see. It does not change the role.
- The Super Administrator role cannot be previewed, and the button explains why.

#### Moving nodes by dragging

- On Assets, a node in the node tree can be dragged onto another node to become its child.
  Nodes you can move with ⋯ → Move can be dragged; accounts that can only view assets cannot
  drag.
- While you drag, the target says whether the node can go there. It explains on the spot when
  the target is below the dragged node, is at the tenth level, is outside the nodes you can
  manage, is already the node's parent, or has loaded children that include a node with the
  same name. Collapsed nodes expand when you hold the pointer over them, the tree scrolls
  at its edges, and the top of the tree points to ⋯ → Move for moving a node to the top level.
- Dropping opens a confirmation next to the target with the current and new paths, the child
  nodes and asset count that move along, and how authorization coverage and management scope
  change. Some refusals come only after you confirm, such as a branch that would go past ten
  levels or a same-named node under a target whose children are not loaded yet. The
  confirmation then shows Not moved, the reason and what to do next.
- After a move, from dragging or from ⋯ → Move, the tree keeps the other expanded nodes, opens
  the path to the new place and highlights the node there. The selection follows only when the
  moved node is the selected node or contains it.

### Fixes

- A new installation no longer records a permission model upgrade warning stating that later
  backups cannot be restored. Deployments first installed with 1.18.0 to 1.19.x keep that
  record from installation; whether a backup can be restored is shown by the `authz.refs` line
  of its `snapshot.txt` and by the checks of `restore`.
- Operation log rows for compliance report, rotation report and evidence package export job
  requests record the status code that was returned, so refused requests no longer show 200.
  Existing log rows are not changed.
- When `.env` sets the same key on more than one line, the management script now ignores the
  values that later lines replace, as Docker Compose does. Such a value could make a backup
  fail with `manifest: tool.dump_image cannot be stored`.
- In the ⋯ → Move dialog, target nodes are listed in the same order as the node tree, and the
  confirm button is disabled while the current parent is selected.
- The built-in Super Administrator role's page shows its summary again instead of "The summary
  is temporarily unavailable", which it had shown since 1.19.0.

### Running from source

- `scripts/quickstart.sh` generates the Vault token that the development compose file requires.
  With `--up`, it creates the placeholder files for the development backend's single-file
  mounts before starting, and waits up to 30 minutes for the first start of the development
  stack, printing the elapsed time every minute.
- [QUICKSTART][1200-qs] has a macOS troubleshooting section for PostgreSQL reporting
  `wrong ownership` under Docker Desktop's gRPC FUSE file sharing. CONTRIBUTING starts from a
  missing `.env` and enables the development compose file before `quickstart.sh --up`.

### API

- New read-only endpoint `GET /api/v1/role-definitions/:id/preview-capabilities` requires
  `role:view` and rejects AI agent tokens. It returns the permissions a holder of only that
  role would get, in the same form as `permissions` in `/auth/me`, with the state of each page.
  Apart from the usual operation log entry, it writes nothing.
- `POST /api/v1/role-definitions`, `POST /api/v1/role-definitions/:id/copy`,
  `PUT /api/v1/role-definitions/:id`, `DELETE /api/v1/role-definitions/:id`,
  `DELETE /api/v1/assets/:id/host-key`, `POST /api/v1/assets/:id/host-key/adopt` and
  `POST /api/v1/audit-failures/permission-state/accept` are declared super administrator only
  in the route registry and checked there before the handler runs.
- A role definition's single read and its create, copy and edit responses add
  `retired_permissions`, always present and empty when the role holds no retired permission.
  `/auth/me` no longer lists `session:terminate` for custom roles and adds `ui:session-monitor`
  for super administrators and auditors.
- `PUT /api/v1/asset-groups/:id/move` with the current parent passes the usual authorization
  checks, then returns 200 without changing the node or writing a node move audit entry. The
  request itself is still in the operation log. The [API reference][1200-api] documents
  these changes.

[1200-qs]: docs/QUICKSTART.md
[1200-api]: docs/API_SPEC.md

## 1.19.0 — a permission overview for each user, and group setup from the mapping page (2026-10-26)

No schema change. A 1.18.x package deployment upgrades with `custodexa.sh upgrade 1.19.0` and
runs no migration. A 1.17.x deployment can upgrade straight to 1.19.0; that upgrade runs the
1.18.0 migrations, so follow "What you need to do" in the 1.18.0 notes below and
[Upgrading to 1.18.0][1180-sop] in the upgrade SOP before you start.

### What you need to do

- Take a new backup after the upgrade and check that its snapshot reports `authz.refs=ok` and
  `usable=true` before relying on it.
- If upgrading from 1.17.x or 1.18.0, review custom roles that cannot open Alerts or Access
  Reviews and add the audit read permission where needed.

### New capabilities

#### Permission overview

- The user detail page has a Permission overview tab, open to users with `user:manage`. It
  shows what the user can manage, decided by roles, next to where they can connect, decided by
  asset authorizations.
- What they can manage lists each role with its scope, the asset count of a node scope and the
  entries the role gives under Can manage, Partially manage, Can view and Can use. Why shows
  where each role comes from: Assigned by an administrator, a user group, noting when the
  user's membership comes from an external group mapping, or an external group mapping with
  its identity source and group. Assignments whose scope nodes have all been deleted appear
  under Not in effect.
- Super administrators, auditors, approvers, accounts without a role and AI agents each get a
  sentence that explains how their permissions are set.
- Where they can connect lists asset authorizations with their target, asset count, how they
  are granted, validity and level. Connection details are limited to your
  `authorization:manage` scope. For authorization records you cannot see, the tab shows
  permission levels and counts of assets within that scope. For users other than super
  administrators, connectable assets outside your scope appear only as a count; super
  administrators instead get a summary explaining their access to every host. Without
  `authorization:manage`, connection details and counts are not shown. An otherwise empty
  connection column explains that there are no asset authorizations within the scope you can
  see.
- Items whose hosts the user can also manage are marked, with a note that changing their
  addresses notifies the security team. Nodes the user can manage but has no asset
  authorization to connect to are listed separately.
- Check one asset, shown to users with `asset:view`, takes an asset from your asset list and
  answers whether the user can manage it, through which role and scope, and whether they can
  connect, through which authorization. For assets outside your `authorization:manage` scope
  it does not show whether they can connect.
- In a system alert's detail, self-authorization alerts and management grant alerts whose
  recipient is a user have a button that opens that user's Permission overview tab. Only users
  who can open Users see it.

#### Creating a group from the mapping page

- On External group mappings, users with `usergroup:manage`, `role:assign` and
  `identity_source:manage` can open Create a group with roles and scope from the Group → Role
  tab hint, or from the target menus when adding a role rule or user group rule. The external
  group and display name already entered in the dialog are carried over.
- The drawer has three steps: Group, Roles and management scope, and External group and
  confirmation. Started from the Group → Role tab, step 2 begins with Asset administrator
  selected, which you can clear.
- Create and save creates the user group, assigns its roles and scope, then adds the rule, each
  only after the one before it succeeds, with the same previews and confirmations as the User
  Groups and mapping pages. The rule itself carries no scope.
- The drawer distinguishes completed writes, rejected writes and unconfirmed results, and reads
  back unconfirmed results before deciding how to continue. A rejected group creation returns
  to step 1; other rejected writes stay in the results. Completed steps are kept, retries run
  only the unfinished steps, and nothing already written is undone. If a result remains
  uncertain, the drawer offers another check or directs you to User Groups.

#### Roles and management scope on groups, accounts and mappings

- The User Groups list has a Roles and management scope column, and a group's name opens its
  Roles and scope tab. Groups without roles have a Set roles link.
- On the Roles and scope tabs of groups and accounts, the role menu can be searched, splits
  built-in and custom roles, and tags roles whose node scope takes effect with Scope can be
  limited. The group tab shows each role's management scope without selecting it first and
  offers Set scope.
- The group and account role tabs explain management scope and link to Asset Authorization
  where permitted. Links from a group, a mapping's group summary or the completed group setup
  open batch authorization with that group preselected when eligible, with an explanation if
  it cannot be selected.
- In the Group → User group tab of External group mappings, the target column shows the
  management scope of roles whose node scope takes effect: system-wide, or node paths with the
  first three listed and the rest counted. Deleted nodes are marked without their names, and
  users who cannot assign roles see the number of nodes instead of paths.
- In the rule dialogs, the target group menu lists each group's roles and management scope and
  ends with Add a group in User Groups. After you choose a group, the dialog shows what people
  added by the rule get and how many asset authorizations the group has.
- The Group → Role tab explains in numbered steps how to give Asset administrator,
  Authorization administrator and custom roles through a user group, and the role menu in its
  rule dialog ends with the same pointer.

#### Security Policies

- Security Policies has keyboard-accessible section navigation that tracks scrolling and moves
  above the settings on narrow screens.

#### API

- New read-only endpoints `GET /api/v1/users/:id/permission-overview` and
  `GET /api/v1/users/:id/permission-overview/assets/:asset_id` require `user:manage` held
  system-wide and reject AI agent tokens. The [API reference][1190-api] documents their
  visibility rules and the role descriptor fields added in this release.

### Fixes

- The role menu on the Roles and scope tabs of groups and accounts opens in full instead of
  being cut off by the tab, so roles lower in an empty group's menu can be reached.
- On those tabs, the built-in User role held system-wide is no longer tagged as scopable and
  shows Not applicable as its management scope. Limit nodes anyway sits under More and explains
  first that the scope will not take effect.
- Keyboard focus follows step changes in group setup and moves into the node selector when it
  opens.
- Role summaries now show Alerts and Access reviews as viewable when access comes through Audit
  logs, and the role editor identifies that source. It also explains where Log forwarding,
  Schedule preview and Instance guard appear. Schedule preview, formerly Schedules, offers
  Hidden and Available.
- Step numbers now use plain numbering instead of circles on the Features and navigation in
  this release card, on the page titled The system has not started and the Unseal the System page, and
  in Batch Authorize, Bulk add assets and Key Management.

[1190-api]: docs/API_SPEC.md

## 1.18.1 — scoped responses, clearer audit records and fixes after 1.18.0 (2026-10-26)

No schema change. A 1.18.0 package deployment upgrades with `custodexa.sh upgrade 1.18.1` and
runs no migration. A 1.14.x to 1.17.x deployment can upgrade straight to 1.18.1; that upgrade
runs the 1.18.0 migrations, so follow "What you need to do" in the 1.18.0 notes below and
[Upgrading to 1.18.0][1180-sop] in the upgrade SOP before you start.

### What you need to do

- Take a new backup after the upgrade and check that its snapshot reports `authz.refs=ok` and
  `usable=true` before relying on it. Deleted accounts with node-scoped role assignments no
  longer make the permission check fail. If other permission checks fail, correct what they
  report and back up again. Backups taken before the upgrade keep the result recorded when they
  were taken, and `restore` goes by that record ([details][1181-br-backups]).
- Review custom roles that cannot open Alerts or Access Reviews and add the audit read
  permission where needed.

### Security

- Shared credential rotation responses list only hosts within your credential viewing scope and
  show the remaining hosts as a count.
- Account creation, editing, binding and rebinding responses, credential-change batch targets
  and records, and plan responses hide the names and IDs of credentials outside that scope.
  Plan responses also show hosts outside that scope only as a count. Pending credential-change
  candidates hide references to plans you cannot view.
- Users with full credential visibility keep the credential details in these responses.
- Credential detail requests are refused when the viewer's scope cannot be determined.
- On the plans page, plans you can view have no editing controls when their targets extend
  beyond your credential viewing scope. You can run them if you have the required rotation
  permissions; an administrator with the viewing and management permissions for those targets
  edits them.

### Fixes

- Operation log rows written when an administrator assigns, removes or rescopes a role show who
  did it, the source address, method and path. Rows from the same request share a request ID,
  and the log list can show all rows of one request. Role assignment rows say which role went
  to whom, from where and over which nodes, with names instead of IDs.
- The operation log list marks self-authorization and management grants with a label.
- The system alert detail for a management grant names the recipient, the roles added and the
  node scope. The dashboard and the alerts page show system alert types by name.
- Role assignment preview, asset import preview and identity provider discovery are recorded as
  reads.
- The role list and role editor show an entry as partially managed when a role holds some, but
  not all, of its management permissions.
- The approver scope page and the minimum approvals setting no longer say that administrators
  can always approve. A request that no approver scope covers waits until it expires.
- A custom role can be deleted once only deleted accounts hold it.
- Users who manage approver scopes on some nodes can delete the approver scopes on those nodes.
- Selecting alerts or access reviews in the role editor includes the audit read permission they
  need, and the editor points out missing dependencies.
- The policy groups page opens read only for auditors and allows changes for users with policy
  group management permission. The rotation evidence page opens for users who only manage its
  schedules and shows just the schedules.
- For users with node-scoped administration, the workspace sidebar leaves out assets visible
  only through their management scope.
- The Assets page and the workspace explain when your role lacks asset viewing permission, and
  the dashboard hides the related asset and workspace cards. Labels for users without
  system-wide access read correctly for every such user.
- The credential detail panel scrolls as a whole, so the bound asset list no longer overlaps
  the note below it.
- Front-end build dependencies are updated to their fixed releases.

[1181-br-backups]: docs/ops/backup-and-restore.md#38-backups-taken-by-the-management-script-package-deployments

## 1.18.0 — roles built from permissions, and administration limited to nodes (2026-10-25)

Schema changes. Upgrading runs eighteen migrations. They build the new permission model, record
the host identity of credential-change work, give every credential a managing owner and add
system security alerts. Every existing role assignment stays as it is. A 1.14.x, 1.15.x, 1.16.x
or 1.17.x package deployment upgrades with `custodexa.sh upgrade 1.18.0`; from a release before
1.17.0 the upgrade also runs the 1.17.0 migration. Once 1.18.0 has started, `custodexa.sh
rollback` does not switch back and prints how to restore the backup the upgrade took. Read
[Upgrading to 1.18.0: the permission model migration][1180-sop] in the upgrade SOP first.

### What you need to do

#### Before the upgrade

- Rehearse: restore the pre-upgrade backup into an isolated environment, never onto production,
  start 1.18.0 and keep the log lines starting `[AuthzModelMigration] report=` and
  `credential_ownership_migration_report`. After the production upgrade, account for each
  difference from the rehearsal by what changed since the backup, and keep both with the record.
- Run the query under "Check before you start" in the credential ownership part of the
  [1.18.0 upgrade section][1180-sop] against the production database. It has to return 0.
- If 1.18.0 stops at start-up with an error that names a role, correct that role as the role
  checks in the same section describe, or restore the backup. An existing role named
  `identity_admin` or `security_admin` also stops it.
- Stop every old instance that uses the same database, the standby and instances on other hosts
  included, until step 5 of [2.3 Stopping the service][1180-sop-stop] reads 0 connections. Let
  credential-change work in the middle of a step finish first.
- With OIDC or LDAP group mappings, rehearse sign-in and token renewal with an account that gets
  grants from a mapping, and check that it keeps them. Such sign-ins, older ones included, now last
  at most the Group mapping revalidation limit, 12 hours by default; set another value on the
  Security Policies page before you reopen access ([details][1180-topo-external]).
- If operation logs, command streams, alert records or recordings are kept for 1 to 6 days, make
  room for at least 7 days of them, and change configuration scripts so that none sets 1 to 6.
- Tell your users about the host key change under "Host keys" below, and route the
  `host_key_mismatch` alert to the people who handle it ([what to do][1180-topo-hostkey]).
- Check integrations that branch on denial codes or on `required_permission`
  ([Change in the codes that external API callers see][1180-sop-codes]).

#### After the upgrade

- If the closing screen shows a Permissions warning, or the backend log a line starting
  `[AuthzModelMigration] WARN`, resolve what the migration report names. Then take a backup and
  check that its `snapshot.txt` says `usable=true` before you rely on it.
- Correct the retention pairs named by start-up log lines starting `[SecurityPolicy]`; until then
  any save that touches retention is refused.
- If the `[ScopedTemplateSeed]` lines report a conflict, rename the custom role that uses
  `asset_admin` or `authz_admin` and restart ([Two new built-in roles][1180-sop-roles]).
- On the Secret Rotation page, check each plan's initiator and the result of its first run after
  the upgrade. A plan whose initiator could not be found, and plans in `skipped_plan_ids`, stay
  paused until someone with the needed permissions uses Reauthorize ([2.5b][1180-sop-plans]).
- Take over change-secret work left from before the upgrade as [2.5b][1180-sop-plans] describes,
  after checking that its address and account are the ones the secret was sent to. Retry a
  candidate once on the candidate list, then confirm its host identity. For a rotation member that
  had sent its secret, confirm the host identity on the credential's rotation; the first
  confirmation records the target. Other rotation members only need Retry there. A candidate
  nobody retries is marked abandoned 24 hours after it was created. Do not clear a candidate: it
  can hold the only copy of a secret already in effect on the host.
- Assign the new roles yourself if you want to split administration, on an account's Roles and
  scope tab or through a user group. Nobody holds the four new templates after the upgrade.
- Before you delegate nodes, reassign the shared credentials those administrators should manage
  from Global to a node in the Credential library, and have someone not limited to nodes review
  each dedicated credential the ownership report counts as `dedicated_not_single_binding`.
- Keep at least one notification channel enabled and make sure someone reads system security
  alerts, including those about protected accounts. Channels now live on Notification Channels
  under System Settings: update runbooks and bookmarks, and send a test from there. Webhook
  receivers accept `system_security_alert` and drop repeats with the same `delivery_id`. A channel
  you disable or delete may still receive the notice of that change and notifications queued
  before it.
- When a permission state failure event opens, investigate it on the Failure Events tab of
  Operation Logs; if the state is intended, a super administrator accepts it with a reason. This
  does not repair a checkpoint, so check Integrity Verification separately
  ([details][1180-topo-host]).

#### When you restore a backup or go back to an earlier release

- Use `restore` ([Restoring with `restore`][1180-br-restore]). With a backup of 1.18.0 or later
  it ends every earlier sign-in, agent token and approved temporary access: issue agent tokens and
  have temporary access requested again. A restore by hand ends none of them, so complete step 5a
  of [Restoring by hand][1180-br-hand] before any application service starts.
- Complete the [post-restore verification checklist][1180-br-check]: revoke again what was revoked
  or changed after the backup was taken, and confirm that no "Seal after restore" alert is open.
- If a new backup has `usable=false`, correct each cause on the `unusable` line of its
  `snapshot.txt` ([3.8][1180-br-backups]) and take a new one.
- The pre-upgrade backup is the only way back to an earlier release. Run the `restore` command
  that `rollback` prints; it also replaces `JWT_SECRET` and revokes refresh tokens, agent tokens
  and temporary access. By hand, do both with the statements in
  [Revoking long-lived sign-ins][1180-pcr-revoke]. Then check that a token issued before the
  restore is refused and a new sign-in works.

#### If you integrate with the API or automate administration

- Treat HTTP 403 with `AUTH_PERMISSION_DENIED` as a missing permission, and handle the answers
  under "Requests that answer differently". A 404 can be a scope denial, recorded as `denied`.
- When a write answers 500 because its audit record or alert could not be written, nothing was
  applied; retry once the cause is fixed. This covers identity source settings, asset address and
  transport changes, temporary access revocation, recording deletion, notification channels and
  the security settings that raise an alert. Recording deletion can also answer 500 after the
  recording was removed from the database, when only the file could not be removed. A retry then
  answers 404 `NOTFOUND_SESSION_RECORDING`; only then remove the file by hand.
- Give custom roles and service accounts the permission each operation needs, as listed under
  "Permission checks", and review who holds `authorization:manage` and `credential:bind`, since
  both allow more than before.
- Run automation that grants or revokes protected roles as a super administrator, and keep one
  available for the protected-account operations listed below.
- Hand over to another qualified operator any flow in which an administrator authorizes
  themselves, a group they belong to or an agent they own, or decides their own agent's request.
- Map an external group to a custom role, Asset administrator or Authorization administrator
  through a user group, and send no scope or node fields to mappings. Send node limits only in
  `role_nodes` and handle its three new codes. Clients that read `scope_summary` handle `nodes`
  entries.
- In audit and SIEM rules, link an audit record to its alert by `correlation_id` where both carry
  one. One revocation of temporary access can write up to three records with the same action and
  no shared `correlation_id`, so do not count those records as revocations.
- Roles now apply on the next request, without a new sign-in.
- Playback and download clients get a new recording ticket after a refused one, monitoring and
  share clients handle an HTTP error before the WebSocket upgrade, checkpoint verifiers and import
  tools read `cp-agg-v4` and `perm`, and backup parsers accept the `authz.*` lines.
- Custom terminal, file transfer and connection test clients show a warning when an answer
  carries `RULE_SSH_HOST_KEY_CHANGED` or `host_key_mismatch`, also when authentication then fails.
  A working connection no longer means that the host key matched the record.
- Keep the initiators of long-running change-secret plans active.
- Before deleting a node used as the scope of a role assignment, change that assignment. Until
  then the delete answers 409 `RULE_NODE_SCOPE_REFERENCED`, also for a super administrator.

#### If your custom roles limit permissions to nodes

- Give asset creation and credential creation on the same nodes: an asset with an inline password
  or private key needs credential creation on every submitted node.
- Roles with `changesecret:manage` for the whole system and `account:rotate` on some nodes see only
  the accounts within the `account:rotate` scope on the Secret Rotation pages.
- Clients used by administrators limited to nodes send `ownership` when they create or convert a
  shared credential, and get an impact confirmation before changing or rotating a shared
  credential used outside their scope.

### New capabilities

#### Roles and permissions

- Super administrators create, copy, edit and delete custom roles on the Roles page, through
  `/api/v1/role-definitions` with `expected_version`. Built-in roles cannot be changed, and an
  assigned role cannot be deleted. An edit that would give an agent holding the role a permission
  agents may not hold answers 403.
- Four new locked templates: Identity administrator (accounts and sign-in) and System security
  administrator (security settings, alerts, notification channels) for the whole system, and the
  two for nodes below.
- User groups hold roles for their members: `GET` and `PUT /api/v1/user-groups/:id/role-bindings`.
- Before you save a role change, the page shows its effect through
  `POST /api/v1/role-assignment-previews`. `GET /api/v1/users/:id` adds `account_ops`, which
  classifies the operations on that account by the protected-account rules.
- `GET` and `PATCH /api/v1/auth/me` add `permissions` and `scope_summary`, for display only. Keys
  starting with `ui:` cannot be assigned.
- Each management page opens for the permission it needs; `GET /api/v1/roles` keeps the old list.

#### Administration limited to nodes

A role assigned for some nodes applies to those nodes and the nodes below them. Each permission is
checked against the nodes of the assignment it comes from.
[Limiting a role to nodes][1180-topo-limit] and the sections after it describe what such a holder
can do and what the product only records.

##### Assigning a role for some nodes

- `PUT /api/v1/users/:id/roles` and `PUT /api/v1/user-groups/:id/role-bindings` take an optional
  `role_nodes` object from role to node IDs. A role left out keeps its scope, a newly added one is
  system-wide, and `null` makes it system-wide. `GET /api/v1/users/:id/role-bindings` is new.
- Three new 400 codes, with nothing written: `VALIDATION_ROLE_NOT_NODE_SCOPABLE` when the role
  holds a permission that applies only system-wide, as the super administrator, auditor, Identity
  administrator and System security administrator do; `VALIDATION_ROLE_BINDING_NODES_EMPTY` for an
  empty list (send `null` for system-wide); `VALIDATION_ROLE_BINDING_NODES_INVALID` for a node
  that does not exist or was deleted. Other assignment entry points answer scope or node fields
  with 400 `VALIDATION_ROLE_BINDING_SCOPE_UNSUPPORTED`. Agents cannot be assigned roles for nodes.
- A node-limited assignment never widens to the whole system. The built-in User and Approver
  roles take effect only system-wide: limited to nodes, they are saved but grant nothing, and the
  response lists them under `node_range_no_effect`.
- Narrowing a role's nodes revokes the refresh tokens of users who lose coverage. A role that an
  external mapping also grants stays, system-wide, when its direct assignment is removed.

##### Choosing nodes on the assignment page

- On the Roles and scope tab of a user or user group, each role can be set to Whole system or
  Specific nodes, child nodes included. The tab estimates the assets in the asset list's
  management scope that the selection gives, which is not the number every operation can act on.
  `GET /api/v1/role-assignment-options` supplies the nodes and the roles that can be limited, to
  holders of the role assignment permission for the whole system.

##### Asset administrator and Authorization administrator templates, and the scope summary in the page header

- Asset administrator manages assets, nodes, the credential library with its credential changes,
  and credential change plans. Authorization administrator manages authorization rules, approver
  scopes and per-asset connection policy; the system-wide default policy stays with the System
  security administrator. Both are designed to be assigned for some nodes, and neither grants
  connections ([Roles and what each one manages][1180-topo-roles]).
- `scope_summary` gives `binding_scope` `global` when a system-wide assignment gives the
  permission, and otherwise `nodes` with `nodes: [{id, path}]`.
- For holders limited to nodes, the Assets, Credential library and Asset Authorization pages show
  "You can manage:" with the node paths in the page header.

##### What an administrator limited to nodes works with

- Nodes inside the scope can be created, edited and moved, but not one's own scope root or at the
  root level (403). Targets outside the scope answer 404, like missing ones.
- A managed asset lists only its nodes within the scope, and an update's `node_ids` replaces only
  those. An asset left in no node answers 400 `RULE_ASSET_NODE_REQUIRED`; deleting or disabling
  one that also belongs to nodes outside the scope answers 409 `RULE_ASSET_HAS_OUT_OF_SCOPE_NODES`.
  Managing an asset does not allow connecting to it.
- Connection policy, authorization rules and asset or node approver scopes are managed for the
  assets and nodes within the scope.
- A shared credential is managed by those whose credential permissions cover its owning node.
  Changing or rotating the secret of one that assets outside the scope also use takes an impact
  confirmation (`POST /api/v1/credentials/:id/impact-confirmations`); without it the request
  answers 409 `RULE_CREDENTIAL_IMPACT_CONFIRMATION_REQUIRED` ([what it stops][1180-topo-creds]).
- Secret Rotation pages show, and bulk import accepts, only accounts and nodes in the scope. A batch
  naming an unavailable target is refused whole with 404 `NOTFOUND_BATCH_ITEMS_UNAVAILABLE`, and an
  import whose data changed before the write answers 409 `CONFLICT_ASSET_IMPORT_STATE_CHANGED`.

#### Assets and credentials

- Every shared credential has a managing owner, Global or a node, set with `ownership`. Reassign
  one with `PUT /api/v1/credentials/:id` or several with `POST /api/v1/credentials/ownership`.
- Assets can be moved, tagged and deleted in batches with `POST /api/v1/assets/batch/move`,
  `/batch/tags` and `/batch/delete`, all or nothing. The backend sets no limit on the number of
  assets; the bundled proxy limits the body to 1 MiB by default and answers 413 above it. A batch
  runs in one transaction, so split very large ones ([details][1180-topo-assets]).
- Asset Authorization has a Connection policy tab (`GET /api/v1/assets/access-policy-overrides`).

#### Other additions

- System security alerts cover high-risk changes to settings, permissions, credentials, host keys
  and notification channels. They cannot be disabled or deleted. Each is queued for every enabled
  channel and retried for up to 72 hours, so a receiver can get it more than once; a channel whose
  settings cannot be read is recorded as not delivered.
- New checkpoints (`cp-agg-v4`) also sign roles, assignments and external mappings, and
  unrecorded or unverifiable permission state changes raise an alert.
- Dashboard cards load one by one, and every user sees a card about this release.

### What changes for deployers

#### Permission checks

- Capability denials answer 403 with a body of exactly `error` and `code`
  (`AUTH_PERMISSION_DENIED`). No longer sent: `AUTH_ROLE_REQUIRED`,
  `AUTH_TAG_LIST_PRIVILEGED_ONLY`, `AUTH_TAG_GOVERNANCE_ADMIN_ONLY`,
  `AUTH_SESSION_TERMINATE_ADMIN_ONLY`, `AUTH_MONITOR_ROLE_REQUIRED` and `AUTH_APPROVER_REQUIRED`.
  Rule denials keep their codes.
- Operations that now need a permission of their own, refused whole when any is missing (each
  field is listed in [docs/API_SPEC.md][1180-api]):

  | Operation | Needs |
  | --- | --- |
  | Creating or importing an asset with a non-empty `access_policy` | `asset:create` and `access_policy:manage` |
  | Updating an asset's `access_policy`, also with `null` or an unchanged value | `access_policy:manage`, plus `asset:update` when other fields are sent; `null` keeps the policy |
  | Login password or private key in the asset and account forms | `credential:create` when created, `credential:set-secret` when replaced, even with `credential:manage` |
  | Account name, SFTP and other inline credential fields | The matching `credential:create`, `credential:update` or `credential:set-secret`, or `credential:manage` for the whole system |
  | Credential columns in the account list | `credential:view`, or `credential:manage` for the whole system |
  | Attaching an existing shared credential (`credential_id`) | `credential:bind` |
  | Reading credentials, and creating, editing, changing the secret of, rotating, converting, detaching, deleting or attaching one | `credential:view` to read, and for each action the credential permission named after it |
  | Retrying or abandoning a rotation | `credential:rotate` |
  | Kubernetes file upload and download | A connection authorization for the asset and account, in place of `asset:update` |
  | Deleting a recording | `recording:delete` |

- After request-shape validation, credential updates, deletion, scope conversion and secret
  replacement check the action permission before looking up the credential. Batch creation checks
  the permissions required by its mode before resolving targets or checking for a name conflict.
  Missing those permissions returns 403 `AUTH_PERMISSION_DENIED`, including for a missing
  credential, a conflicting name or invalid targets. Permissions that depend on the batch targets
  are checked after the targets are resolved.

#### Requests that answer differently

| Request | Before | Now |
| --- | --- | --- |
| `PUT /api/v1/authorizations/:id/accounts` from a holder of `authorization:manage` who is not a super administrator | 403 | Allowed within the caller's scope: narrowing for anyone, widening for the creator of the rule |
| Creating an applicant approver scope whose approvers include an applicant | Allowed | 400 `RULE_APPROVER_SCOPE_SUBJECT_OVERLAP` |
| Transferring an agent's owner when the new owner would grant themselves access or holds a valid approval for it | Allowed | 409 `RULE_AGENT_OWNER_TRANSFER_SELF_GRANT` |
| Approver scope list and create responses for a caller who is not a super administrator | Full model | IDs and display names, with no email address, roles or asset address |

#### Protected roles, accounts and self-approval

- The super administrator, the System security administrator and custom roles that contain any of
  nine high-risk permissions, listed in [docs/API_SPEC.md][1180-api], are protected. Only a super
  administrator grants or revokes them, by any route including user groups and external mappings;
  anyone else gets 403 `AUTH_PROTECTED_ROLE_ASSIGNMENT`.
- Only a super administrator sets a super administrator's password, disables their multi-factor
  authentication, binds an external identity to them or changes their roles, and only a super
  administrator enables, disables or deletes an account holding the super administrator or System
  security administrator role. An account administrator can still unbind a super administrator's
  external identity while another way to sign in remains. When someone who is not a super
  administrator sets a System security administrator's password, disables their multi-factor
  authentication, or binds or unbinds their external identity, the change goes through and raises
  an alert.
- Someone who is not a super administrator cannot authorize themselves, a group they belong to or
  an agent they own: 403 `RULE_AUTHORIZATION_SELF_SUBJECT`.
- Holders of `authorization:manage` can revoke temporary access when every asset the revocation
  changes is within their scope.
- Applicant approver scopes need `approverscope:manage_applicant`, which the first start of 1.18.0
  gives once to every custom role holding `approverscope:manage`; if that fails, the start stops.
- An owner deciding a request of their own agent counts as deciding their own request.

#### External identity sources

- External groups map straight only to the super administrator, auditor, user, approver, Identity
  administrator and System security administrator roles. Another existing role answers 400
  `MAPPING_ROLE_NOT_DIRECT_MAPPABLE`, and a value other than `null` in `nodes`, `node_ids`,
  `scope`, `scope_kind` or `scope_nodes` answers 400 `MAPPING_SCOPE_FIELD_REJECTED`.
- When a sign-in cannot read the account's groups, it keeps that channel's mapped grants if
  `mapping_revalidation_hours` is 0 or the last reading is within it, and withdraws them
  otherwise. An overage marker, or no groups claim name set while enabled rules remain, counts as
  unreadable; with a claim name set, a token carrying neither that claim nor an overage marker
  counts as no groups and withdraws them at once. With a limit above 0 and later sign-ins through
  the same source, mapped grants stay usable for at most about the limit plus one session length
  after the last reading. To take access away sooner, disable the account in Custodexa
  ([details][1180-topo-external]).

#### Audit records

- Asset updates record every changeable field, secrets masked. Address changes, weaker transport
  checks, identity source changes and notification channel changes raise an alert in the same
  transaction. Node moves and asset placement record `topology_coverage`.
- Shortening retention, turning off fail-closed recording, loosening a connection policy,
  lengthening `mapping_revalidation_hours`, redirecting syslog, confirming or turning off offsite
  storage, changing the key layout, and using or detaching a custom secret also raise a system
  security alert.

#### Credential changes

- Change-secret plans, batches, rotations and retries record who started them and check that
  person's current permissions for each target at every run. When the permission is gone or the
  data was restored in between, the next check stops the work and keeps its candidate secret.
  After a permission loss, a change already confirmed as sent may still be verified by logging in
  to the unchanged target with the candidate secret, within its 24 hours and while the host
  identity matches; the secret is not changed again.
- At a restart, rotation members that were Changing become `changed_unverified`, secrets kept.
- Work that has sent a secret is tied to the host identity of its first connection. Adopting or
  resetting the host key, or a different transport, stops it. Work stopped by a host key change,
  and candidates and sent rotation members from before the upgrade, continue only after a host
  identity confirmation: retry with `confirm_host_identity`, plus `accept_different_key` when the
  key differs. Confirming does not extend the 24 hours from the candidate's creation or the
  rotation's start.

#### Host keys

- An interactive SSH connection (terminal, file transfer or connection test) to a host whose key
  does not match the record now continues to authentication and shows a warning. Credential
  changes and agent-channel terminals still refuse and send no credentials.
- Host key records follow the host and port, so an asset created again at the same address keeps
  the recorded key. After a host is reinstalled, a super administrator adopts a fingerprint that
  connections have seen (`POST /api/v1/assets/:id/host-key/adopt`) or resets the record.

#### Retention, recordings and backups

- Data retention takes 0 or 7 to 3650 days. At each start, stored values of 1 to 6 are raised to 7
  and recorded as `retention_floor_raised`.
- Deleting a recording writes its audit record and a `recording_deleted` alert before the file is
  removed. A recording ticket stops working when its holder loses access to recordings.
- A backup with broken permission references or no eligible local super administrator is marked
  `usable=false`. After a restore the service seals a covering checkpoint before it opens; when it
  cannot, it opens with the "Seal after restore" alert.

### Fixes

- An edited change-secret plan whose target is a shared credential keeps that target when saved.
- User pickers load up to 10,000 users, in pages of 200.
- `rollback` with an external database picks the right client and uses the database's TLS settings.
- Dashboard cards that fail to load show an error instead of 0, and the asset count matches the
  asset list.
- Approval lists and counts leave out the user's own requests, those of agents they own and items
  they already decided.

[1180-sop]: docs/ops/upgrade-sop.md#upgrading-to-1180-the-permission-model-migration
[1180-sop-roles]: docs/ops/upgrade-sop.md#two-new-built-in-roles-asset-administrator-and-authorization-administrator
[1180-sop-codes]: docs/ops/upgrade-sop.md#change-in-the-codes-that-external-api-callers-see
[1180-sop-stop]: docs/ops/upgrade-sop.md#23-stopping-the-service
[1180-sop-plans]: docs/ops/upgrade-sop.md#25b-scheduled-credential-change-plans-after-the-upgrade
[1180-br-restore]: docs/ops/backup-and-restore.md#restoring-with-restore
[1180-br-hand]: docs/ops/backup-and-restore.md#restoring-by-hand
[1180-br-check]: docs/ops/backup-and-restore.md#6-post-restore-verification-checklist
[1180-br-backups]: docs/ops/backup-and-restore.md#38-backups-taken-by-the-management-script-package-deployments
[1180-pcr-revoke]: docs/ops/privileged-credential-rotation.md#revoking-long-lived-sign-ins-going-back-to-an-older-version
[1180-topo-host]: docs/ops/deployment-topology-limits.md#what-the-products-roles-do-not-reach-the-host
[1180-topo-roles]: docs/ops/deployment-topology-limits.md#roles-and-what-each-one-manages
[1180-topo-limit]: docs/ops/deployment-topology-limits.md#limiting-a-role-to-nodes
[1180-topo-assets]: docs/ops/deployment-topology-limits.md#managing-assets-within-a-limited-scope-what-it-does-not-grant-and-what-the-product-only-records
[1180-topo-creds]: docs/ops/deployment-topology-limits.md#shared-credentials-within-a-limited-scope-what-the-impact-confirmation-stops-and-what-it-does-not
[1180-topo-external]: docs/ops/deployment-topology-limits.md#roles-granted-from-an-external-identity-source-when-a-change-there-takes-effect
[1180-topo-hostkey]: docs/ops/deployment-topology-limits.md#when-an-ssh-host-key-does-not-match-the-record
[1180-api]: docs/API_SPEC.md

## 1.17.9 — workspace maintenance fixes (2026-10-15)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.9`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### Fixes

- Code quality and accessibility fixes in the workspace. The sidebar resize handle now uses
  the ARIA slider role with its current width in pixels, and the hidden file input for
  container uploads has an accessible label. The example path in the container download dialog
  changed to `/var/log/app.log`. Nothing else changes in what you see or do.

## 1.17.8 — a clearer workspace asset list and a steady remote desktop view (2026-10-15)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.8`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### What's new

- The workspace asset list groups assets in a collapsible tree that follows the asset groups,
  and each group shows how many assets it holds. The first visit expands the top level, and
  the browser remembers what you expand or collapse after that.
- Each row starts with a small protocol icon in place of the uppercase protocol tag, so names
  get more room. Hovering the icon shows the protocol, and hovering the name shows the full
  name and the host address. For MySQL, PostgreSQL and SQL Server assets the query console
  button appears only when the row is hovered, focused or selected.
- Long names are shortened so that their ends stay visible. A name with a domain keeps the host
  name in full when it fits and shortens the domain; when the host name itself is too long, the
  domain is dropped and the host name is shortened in the middle. Other names keep their
  beginning and end and shorten the middle.
- The sidebar can be dragged between 200 and 480 px wide (280 px by default), and the browser
  remembers the width.
- Search also matches the host address and the group path, and groups with matches expand.
- A refresh button next to the search box reloads the list. Open connection tabs stay
  connected.
- Long tab titles are shortened with the full title on hover, and the last tabs are no longer
  covered by the tab bar tools.

### Fixes

- A remote desktop no longer keeps shrinking and growing while the mouse rests near its right
  or bottom edge. This happened in browsers whose scrollbars take up space, such as on Windows.
  The remote desktop area no longer shows scrollbars, its right and bottom edges are no longer
  cut off, and resizing the pane no longer sends a Shift key press to the remote host.
- Connection views keep a 6 px margin on all sides of the workspace content area.
- The workspace loads every page of your assets instead of stopping at the first 100, and
  shows a notice if it reaches its load limit. Disabled assets are still not listed.
- Assets you can only view are labeled "View only". Clicking one explains that you cannot
  connect, where it used to fail at connection time.
- Assets that ask for a reason can be opened from the workspace. Clicking one starts the
  connection and asks for the reason first. They used to be locked there.
- Clicking an asset that needs an approved request, or whose request is under review, explains
  why. For one that needs a request, a button opens the Assets page in a new tab with the
  request form for that asset. These clicks used to do nothing.
- The database query console toolbar wraps onto a second line in a narrow pane.

## 1.17.7 — correcting a shared credential's registered password (2026-10-14)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.7`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### What's new

- A shared credential whose password or private key was registered wrong can now be corrected
  in place. The credential details in the Credential library and the shared account rows in the
  asset edit drawer have a "Correct password" action ("Correct private key" for key
  credentials). It stores the value you enter as the credential's new version and every asset
  that uses the credential switches to it. The platform does not sign in to the hosts or change
  anything on them. The dialog lists the assets the change applies to, and for a password it asks
  for the value twice. The action is unavailable while the credential is being rotated.
  "Rotate" still sets a new generated password on the hosts.

### Fixes

- In the asset edit drawer, saving the form after replacing the default account's credential
  in the accounts table no longer fails with an error about the account name.

## 1.17.6 — old images removed after an upgrade (2026-10-14)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.6`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### What changes for deployers

- After a successful upgrade, the management script removes the backend and frontend images
  of older versions and keeps those of the new version and the previous one, so `rollback`
  still has what it needs. Upstream images, images used by a container and images that also
  carry a tag of another repository stay. When images are removed, the final screen gives
  their number and, when the script can measure it, the space freed. An image that cannot be
  removed is listed with the `docker rmi` command to run by hand, and the upgrade still counts
  as succeeded. The upgrade to 1.17.6 already runs this cleanup, including on images left
  behind by earlier upgrades.
- `upgrade --keep-images` skips the cleanup. The installed script that starts the upgrade reads
  the option, so it works from 1.17.6 on. The 1.17.5 script and earlier ones reject it as an
  unknown option, which means the upgrade to 1.17.6 always runs the cleanup.
- To restore a backup of a version whose images were removed, the script has to obtain those
  images again. Plan for registry access, or for that version's offline image bundle, given with
  `--images` or placed under its standard name in the deployment folder. The Docker data folder
  also needs room for them. "Backup and Restore", section 5 lists every source.
- The system requirements now give a minimum of 40 GB free disk, of which about 10 GB is the
  Docker data folder. Recordings and backups come on top of that.

## 1.17.5 — maintenance fixes (2026-10-14)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.5`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### Fixes

- Code quality fixes in the sign-in test wait of the "Before you connect" panel, the
  Microsoft Entra ID issuer helper and daily review record matching. Behavior does not change.

## 1.17.4 — identity source setup checks, readable recordings and private key checks (2026-10-13)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.4`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### New capabilities

- The add and edit pages of an OIDC source start with a Provider choice: Microsoft Entra ID,
  Google or Other OIDC. It shows where to find each value at that provider, with the full
  steps folded below. Choosing Google on a new source fills in the issuer
  `https://accounts.google.com`. On an existing source the choice is detected from the issuer.
  The choice itself is not saved; it controls the guide and the provider-specific parts of
  the form.
- The edit page of an OIDC source shows the system verdict, shared across organizations or
  dedicated to this organization, with the reason. The "Always treat as shared across
  organizations" switch appears only where it has an effect: on sources the deployment
  declares dedicated, and on sources where it is on. Turning it off returns the source to the
  verdict the system would otherwise make.
- The "Before you connect" panel on identity source pages answers whether the source is set up
  correctly:
  - "Run discovery again" updates the discovery light with the result and its time. It also
    checks that the issuer the provider declares matches the one entered, and that the
    signing algorithms its discovery document declares include one this system accepts. A
    failed check lists possible causes.
  - The sign-in test is a link to copy and open in a private window or another browser. The
    link is built from the public base URL. When that URL is not set or the source is
    disabled, the panel gives the reason instead of a link. The sign-in page marks the sign-in
    option the link names, and a browser that is already signed in stays on the sign-in page
    with an explanation.
  - For OIDC sources, a new block shows the last sign-in attempt through the source in the
    past 30 days: the result, time, username, the reason in plain words and what to do next.
    An error reported by the provider is shown as the provider's own text.
  - The credential light is now called Client secret. After a sign-in it shows whether the
    token exchange with the provider succeeded.
  - The group data light shows when the groups were observed. It says so separately when no
    groups claim is set, when the last sign-in did not return complete group data, and when
    the account that signed in does not use group mapping.
  - The mapping rules light is not shown as passed when there are no rules or all of them are
    disabled.
  - For LDAP directories, the connection and group attribute lights show the result of "Test
    connection" on the page, with its time.
  - The panel has a Refresh button and reloads when its window regains focus. After a sign-in
    test it waits up to about 15 seconds for the new attempt to appear.

### What changes for deployers

- A private key that cannot be parsed is refused when it is entered on an asset, an asset
  account or a shared credential, with 400 `VALIDATION_CREDENTIAL_PRIVATE_KEY_INVALID`. This
  includes keys protected by a passphrase, which are not supported; remove the passphrase
  before entering the key.
- The upgrade leaves private keys already stored unchanged. A stored key that cannot be parsed
  is reported when it is used to connect.
- `status` shows "source not recorded" as the backup source when the state file, as written by
  releases before 1.17.4, cannot tell whether the latest backup was taken by an upgrade.
- API changes:
  - `GET /api/v1/sessions/:id` adds `recording_state` (`available`, `missing` or `unreadable`)
    for a session with a recording, and `recording_source` (`local` or `offsite`) when the
    recording is available. The check does not retrieve the offsite copy. When the state
    cannot be determined, both fields are left out. Session lists do not include them.
  - When no offsite copy is available, recording metadata, stream and download requests answer
    404 `NOTFOUND_RECORDING_FILE` when the recording file does not exist and 500
    `INTERNAL_RECORDING_FILE_UNREADABLE` when it exists but cannot be read. The answer is a JSON error body; the download no longer answers
    with a redirect or a plain-text 403.
  - Evidence package manifests add `skipped_recordings` when sessions are among the exported
    data types: one entry per recording within the export's recording limit that was skipped
    because it was missing or could not be opened, with `session_id` and `reason` (`missing` or
    `unreadable`). The list is empty when nothing was skipped.
  - `VALIDATION_CREDENTIAL_PRIVATE_KEY_INVALID` answers carry `"field": "private_key"` at the
    top level.
  - Terminal connections and file management report `RULE_SSH_PRIVATE_KEY_INVALID` when the
    account's private key cannot be parsed; file management answers it with 400.
  - `GET /api/v1/oidc-providers/:id/status` adds `last_attempt`, `last_success`,
    `discovery_checked_at`, `last_login_groups_at`, `groups_unknown_at`,
    `group_attr_configured`, `source_updated_at`, `login_test_url` and `login_test_state`.
    `GET /api/v1/ldap-directory/status` adds the same fields, with `last_attempt`,
    `last_success` and `discovery_checked_at` always null.
  - `POST /api/v1/oidc-providers/discovery-preview` adds `issuer_matches`,
    `id_token_signing_alg_values_supported` and `signing_alg_compatible`.
  - `GET /api/v1/oidc-providers` adds `redirect_uri` and `redirect_uri_state` at the top
    level.
  - `GET /api/v1/auth/methods` adds `ldap`, listing enabled directories by `id` only.
  - The OIDC callback can redirect with `sso_error` set to `oidc_code_exchange_failed`.
  - `PUT /api/v1/oidc-providers/:id` with `force_shared: false` clears the setting on a
    provider where it was `true`. For a shared provider where it was never `true`, `false` is
    still refused with 400 `VALIDATION_OIDC_SHARED_WIDEN`.

### Fixes

- An OIDC source the system treats as shared across organizations, such as a Microsoft Entra
  ID issuer with a tenant ID, can be created and edited with the "Always treat as shared
  across organizations" switch left off.
- When the token exchange with the provider fails, the sign-in page says that sign-in could
  not be completed and that a wrong or expired client secret is the usual cause.
- Choosing Google no longer adds the `groups` scope when a groups claim is filled in. The page
  says that Google ID tokens carry no groups claim.
- When a recording file is missing or cannot be read, the session detail page says so in the
  recording status, disables the download button with the reason, and replaces the player with
  an explanation and a next step. When playback fails partway, the players for text and
  graphical sessions show the reason in words, and so does a failed download.
- Evidence package export skips recordings that are missing or cannot be opened, and lists
  each skipped recording with its reason in the manifest.
- Terminal connections and file management report a private key that cannot be parsed as a
  private key problem, not as an unreachable host or a failed file action. In the new asset
  dialog the error appears under the SSH private key field, with a separate hint when a public
  key was pasted.
- With `--backup-ref`, item 2 of the upgrade preview says that your own backup is used and the
  script makes none, whether the database is bundled or external. The downtime estimate
  leaves out backup time, and the space check counts only the new images.
- `status` shows a backup taken by an upgrade as "automatic, before the upgrade".
- `--passphrase-file` with a subcommand other than `backup` or `restore` says that the option
  is only for backup and restore.
- The language section of `custodexa.sh --help` shows `--lang` under sudo as well, for example
  `sudo ./custodexa.sh --lang en` from the install directory.
- Confirm buttons for destructive actions are red, with white text that keeps at least 4.5:1
  contrast.
- Message boxes, drawers, notifications and dialogs use the same typeface as the rest of the
  interface.
- When a session ends on an http address, the sign-in page says that if this happens about
  every 15 minutes, the way of connecting may keep the browser from saving the sign-in, and
  asks the user to tell the system administrator.

## 1.17.3 — evidence package export from the Operation Logs page (2026-10-13)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.3`. From 1.17.0 or later no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### Fixes

- Exporting an evidence package from the Operation Logs page now submits it for packaging in
  the background. The confirmation links to Downloads, where the package can be downloaded
  once it is ready. Before this release the export button on that page failed.

## 1.17.2 — reasons for high-risk operations and sign-in after account deletion (2026-10-12)

No schema change. A 1.14.x, 1.15.x, 1.16.x or 1.17.x package deployment upgrades with
`custodexa.sh upgrade 1.17.2`. From 1.17.0 or 1.17.1 no migration runs; from an earlier
release the upgrade also runs the 1.17.0 migration.

### What changes for deployers

- The daily high-risk operation count in daily review can be lower, because the criteria
  leave out routine system entries: retention purges, role and user group mappings
  recalculated when someone signs in through OIDC or LDAP without any role being added or
  removed, and the second record that some operations write next to their request record.
  These records stay in the Operation Logs.
- Counts stored in earlier sign-offs keep their values, and sign-off records are not changed.
  When a day signed before the upgrade is compared with the current counts, the comparison
  says that high-risk operations were counted under different criteria and does not mark the
  difference.
- `daily_reviews.csv` in evidence packages and compliance reports adds a `high_risk_criteria`
  column at the end, giving the criteria behind `high_risk_ops`: 1 for days signed before
  this release, 2 for the rest. Existing columns keep their positions.
- To keep a person from signing in through OIDC, disable the account. A deleted account is
  created again at the person's next sign-in when the provider creates accounts
  automatically.
- API additions:
  - Event items in `GET /api/v1/daily-reviews/days/:date` and rows in `GET /api/v1/audit-logs`
    and `GET /api/v1/audit-logs/:id` add `reason_code` and `reason_params` when the server can
    classify the record.
  - The daily review `counts` object adds `high_risk_criteria`.
  - The OIDC callback can redirect with `sso_error` set to `oidc_account_removed` or
    `oidc_user_inactive`.
- The web UI entry page is served with `Cache-Control: no-cache`, so browsers load the new
  web UI after an upgrade without a forced reload.

### Fixes

- The daily review drawer and the Operation Logs detail show a reason for each record, such
  as what a retention purge cleared or the number of inactive days that led to an account
  being disabled. Some of these records used to show an empty operation cell.
- Alert lines on the dashboard and in the drawer show the alert type for alerts that are not
  tied to a rule, instead of an internal code.
- A person whose OIDC account was deleted can sign in again. The new account keeps the
  username and gets its roles from the group mappings. When the provider admits only linked
  identities, the sign-in page says the account was deleted and asks the person to contact an
  administrator, who can create the account and link the identity again. Accounts deleted
  before this release recover the same way at the next sign-in, with no database changes.
- A disabled account signing in through OIDC is told that the account is disabled, and the
  denial is recorded in the audit log.
- The confirmation dialogs for deleting a user and disabling MFA describe the result for the
  account type, including that deleting an account unlinks its external identities.
- The audit record of a user deletion includes the deleted account's username.
- Deleting an OIDC provider no longer counts identities linked to deleted accounts, and the
  identity count in the provider list leaves them out too.
- The group mapping section on the OIDC and LDAP detail pages shows the group setting, the
  number of mapping rules and a link to the External group mappings page, where the rules are
  edited.
- Scripts, stylesheets and images are served with the same security headers as the pages.

## 1.17.1 — daily review badge polling cleanup (2026-10-11)

No schema change. No migration runs. A 1.14.x, 1.15.x, 1.16.x or 1.17.0 package deployment
upgrades with `custodexa.sh upgrade 1.17.1`.

### Fixes

- The sidebar badge that counts days awaiting daily review sign-off marks its background
  refresh calls as fire-and-forget. Behavior is unchanged: a failed refresh keeps the last count
  and retries on the next poll.

## 1.17.0 — daily review sign-off by completed day (2026-10-11)

Schema changes. Upgrading runs the `20261012_daily_review_signoff` migration. It adds columns to
the daily review records and fills them in for existing sign-offs, creates a change history for
the daily review settings, and rebuilds from the audit log the periods in which daily review was
enabled. A 1.14.x, 1.15.x or 1.16.x package deployment upgrades with
`custodexa.sh upgrade 1.17.0`. Once 1.17.0 has started, `custodexa.sh rollback` does not switch
back and prints how to restore the backup the upgrade took.

### New capabilities

- Daily review sign-off moves to the Daily Review tab of the Operation Logs page. The tab shows
  the sign-off rate and the on-time, late and unsigned days for the last 30 days, the last 90
  days or a custom range, then the days awaiting sign-off from the earliest, then the sign-off
  records from the newest, which can be limited to late ones.
- A sign-off covers one completed day in the business time zone, from 00:00 to the next 00:00.
  The current day cannot be signed. A day can be signed from 30 minutes after it ends, so that
  records written around midnight are in place first.
- Signing happens in a drawer that lists the day's unreviewed alerts and the earliest 20 login
  failures and high-risk operations, with a link to the Operation Logs filtered to that day. A
  day cannot be signed while any of its alerts is unreviewed. The alerts can be reviewed in the
  drawer, one at a time or several together.
- Missed days can be signed later, with no time limit. The record keeps the reviewed day and the
  time of signing apart, and the server sets the time of signing. A sign-off at or after the
  on-time deadline, the end of the day after the reviewed day, is recorded as late with the
  number of days and requires a delay reason. Notes and delay reasons take up to 500 characters.
- The security policy `daily_review_timezone` (Daily review business time zone), below the daily
  review switch on the security policy page, sets where days begin and end, the on-time deadline
  and the time of the overdue reminder. A change takes effect from the next date. The page asks
  for confirmation first and then shows the date the new time zone starts. Existing sign-offs
  keep the time zone they were signed in. The backend carries its own time zone data, so any IANA
  time zone can be set on images without one.
- The overdue reminder goes out once a day after 09:00 in the business time zone while any day is
  past its on-time deadline; a restart can send it a second time that day. It gives the number of
  unsigned days, lists the earliest 31 of them and stops once all are signed.
- The dashboard card shows yesterday's counts and the unsigned days, or the signer and the 30-day
  sign-off rate once all days are signed. Its buttons and dates open the day's drawer on the
  Daily Review tab, and signing no longer happens on the card. For users who can sign, the
  Operation Logs item in the sidebar and the Daily Review tab show the number of days awaiting
  sign-off, in red once one is overdue.
- The Operation Logs page accepts `?date=` to open a day's drawer and `?start_time=` and
  `?end_time=` to fill in the time filter.
- Evidence packages contain `daily_reviews.csv`, with one row for every day in the time window
  on which daily review was enabled, including unsigned days and days not yet due. It is
  included whatever the data type filter or pivot. Counts from sources already purged under the
  retention settings are left empty instead of 0. The manifest describes the file in a
  `daily_reviews` section, and the file holds at most 3660 rows.
- PCI DSS 10.4.1 on the Compliance map is judged on actual sign-offs over the 30 days ending
  yesterday. It is compliant when no required day is unsigned and deviating otherwise, with the
  number of unsigned days, the earliest one and a link to sign it. Late sign-offs are counted and
  shown without changing the result. Before daily review has been on for 7 days, or when the
  sign-off records cannot be read, the result is Not enough data, a new result counted
  separately in the summary.
- The compliance report for PCI DSS adds a daily review sign-off section to the PDF, with the
  required, signed, late and unsigned days of the same 30 days and a day-by-day extract. The
  report now includes signer names, delay reasons and notes.

### What changes for deployers

- The migration keeps the reviewed day and the counts of existing sign-offs. It records them as
  cut in the time zone detected on the server during the upgrade, marked as inferred, and as
  covering the day only up to the moment of signing.
- Where the audit log cannot prove whether daily review was enabled, because the records were
  purged under the retention settings, two records do not connect, or the rebuilt history
  disagrees with the current setting, the migration presumes it was enabled, starting no earlier
  than the date the database was installed. These days are marked as presumed. With daily review
  enabled, many days may therefore be awaiting sign-off right after the upgrade, most of them past
  their deadline. Days with an existing sign-off stay in range.
- On upgrade or first start, `daily_review_timezone` is set to the server's time zone: `TZ` when
  it names a loadable zone, then the zone `/etc/localtime` points to, otherwise UTC. A container
  started without `TZ` usually gets UTC. Check the value after upgrading, as the daily review
  section of `docs/ops/upgrade-sop.md` describes.
- The `daily_review_overdue` notification keeps `date`, now the earliest unsigned day, and adds
  `pending_dates` (a JSON array of up to 31 dates, earliest first), `pending_count`,
  `overdue_count`, `earliest_pending_date` and `timezone`. An unsigned yesterday alone no longer
  sends it.
- `POST /api/v1/security-policies/apply-preview` and
  `POST /api/v1/security-policies/compliance/preview` are recorded in the audit log as `read`
  instead of `create`.
- For security policy, syslog settings and audit export, the daily high-risk operation count
  now includes only create, update and delete actions, plus `GET /api/v1/audit-export`. Reading
  those settings, previews and syslog connection tests are no longer counted. Counts already
  stored in earlier sign-offs are not recalculated.
- New endpoints, all readable with `audit:view`: `GET /api/v1/daily-reviews/pending`,
  `GET /api/v1/daily-reviews/pending/count`, `GET /api/v1/daily-reviews/days/:date` and
  `GET /api/v1/daily-reviews/stats`.
- The requests below change. Update API clients that use them:

  | Request | Change |
  | --- | --- |
  | `GET /api/v1/daily-reviews/status` | Returns `enabled`, `timezone_state`, `yesterday`, `pending_count`, `overdue_count`, `earliest_pending_date`, `pending_dates` and `stats_30d` instead of `signed`, `snapshot` and `review` |
  | `POST /api/v1/daily-reviews` | Requires `review_date` (`YYYY-MM-DD`) and takes `delay_reason` next to `note`. New 400 errors: `VALIDATION_DAILY_REVIEW_DATE_INVALID`, `VALIDATION_DAILY_REVIEW_TEXT_TOO_LONG`, `VALIDATION_DAILY_REVIEW_DELAY_REASON_REQUIRED`, `RULE_DAILY_REVIEW_DAY_NOT_ENDED`, `RULE_DAILY_REVIEW_DAY_SETTLING`, `RULE_DAILY_REVIEW_DAY_OUT_OF_SCOPE` and `RULE_DAILY_REVIEW_ALERTS_PENDING`. The 409 `CONFLICT_DAILY_REVIEW_SIGNED` params are `date`, `signer`, `signed_at` and `timezone` instead of `time` and `signer` |
  | `GET /api/v1/daily-reviews` | Each record adds `signed_at`, `timezone`, `timezone_inferred`, `window_start`, `window_end`, `due_at`, `late`, `late_days`, `delay_reason`, `coverage`, `source_status` and `enabled_basis`. `late_only=true` lists late sign-offs only |
  | `GET /api/v1/audit-logs` | Accepts `end_before`, an exclusive end time |
  | `GET /api/v1/compliance/snapshot` | `result` can be `insufficient_data`, each summary adds `insufficient_data`, and the PCI DSS 10.4.1 verdict carries a `signoff` object |
  | `POST /api/v1/security-policies/apply-preview` | Adds `notes`, listing deviations that applying settings cannot resolve |

- `GET /api/v1/daily-reviews/days/:date` refuses a date later than tomorrow with 400
  `RULE_DAILY_REVIEW_DAY_NOT_ENDED`.
- The compliance report ZIP for PCI DSS contains `daily_reviews.csv` after `clauses.csv`, with
  the same columns as in the evidence package, and `manifest.json` gives its row count in
  `counts.daily_reviews`.

### Fixes

- The overdue reminder leads to the Daily Review tab, where past days can be signed. It used to
  point to the dashboard, which could sign only the current day.
- Changing `?tab=` in the address while on the Operation Logs page switches the tab.

## 1.16.1 — HTTPS-only downloads in the integration tests (2026-10-10)

No schema change. No migration runs. A 1.14.x, 1.15.x or 1.16.0 package deployment upgrades
with `custodexa.sh upgrade 1.16.1`.

### Fixes

- The integration tests that download earlier releases accept HTTPS only, also after a
  redirect. Only the test scripts in the source tree change; deployments run the same code as
  1.16.0.

## 1.16.0 — portable backups, restore and going back after an upgrade (2026-10-07)

No schema change. No migration runs. A 1.14.x or 1.15.x package deployment upgrades with
`custodexa.sh upgrade 1.16.0`.

### New capabilities

- `custodexa.sh backup`, also in the menu as Back up to a single file, writes one backup file
  that can be copied to another host: `backups/custodexa-backup-<version>-<time>.tar`, with a
  `.sha256` checksum file next to it. It holds the database, the audit files, `.env`, the TLS
  certificate folder when the deployment has one, and the custom proxy template that
  `TLS_NGINX_TEMPLATE` names. The backend, guacd and frontend pause while the data is copied.
  `status` shows the latest backup.
- The recordings go into the backup file when chosen at the prompt or with `--with-recordings`.
- A backup file can be encrypted with a passphrase of 12 to 256 characters, chosen at the prompt
  or read from `--passphrase-file <file>`. The encrypted file ends in `.tar.enc` and opens with
  OpenSSL 1.1.1 or later and tar. Without the passphrase it cannot be restored.
- Deployments with an external database are backed up the same way. The release carries
  PostgreSQL 16, 17 and 18 clients and uses the one that matches the server's major version.
  The database CA file goes into the backup and a client private key does not, so keep that key
  with the deployment's other secrets.
- `custodexa.sh restore <backup file>`, also in the menu, restores a backup file whose data
  belongs to 1.16.0 or later. On an installed host it first takes a safety backup of the current
  data and keeps the replaced data folders under `*.before-restore-<time>` names. The deployment
  then runs the backup's version.
- To restore onto a host not yet installed, place a release package of the backup's version or
  later with `get-custodexa.sh` and run `restore` with the script it placed. It installs the
  backup's version and restores into it, and asks for this host's data path, TLS name and
  address, and public URL.
- A restore finishes once the master key the backend unsealed with matches the one recorded in
  the backup. With `KEK_PROVIDER=env` this happens at startup. With `ui` or `kms` the command
  ends with exit code 4 after the import; unseal on the unseal page, then run
  `restore --resume` to finish.
- A restore that fails or is interrupted stops where it is and undoes nothing.
  `restore --resume` carries on, `restore --revert` goes back with the safety backup on an
  installed host, and `restore --abandon` returns a new host to not installed.
- Deployments with an external database restore with the same command, on the same host or
  another one. The restore uses the database server and database named in the backup, which has
  to run PostgreSQL 16, 17 or 18, at the backup server's major version or later. It empties that
  database and imports the backup in one transaction, so a failed import leaves the database as
  it was. When the backup's connection used a client certificate, give the certificate and its
  private key with `--db-client-cert` and `--db-client-key`. When the server lacks roles that the
  backup grants privileges to, create them first, or skip only those grants at the prompt or
  with `--accept-grant-loss`. On a new host whose database already holds data, the restore
  exports it first and `restore --revert` puts that export back. When the database was empty,
  `restore --abandon` leaves the imported data in it.
- Backups that are not a single backup file, and backup files whose data belongs to a version
  before 1.16.0, are restored by hand with section 5 of `docs/ops/backup-and-restore.md`.
- `custodexa.sh rollback` returns to the version before the last upgrade when the new version
  has not changed the database. It switches the version back and keeps the data, `.env` and the
  certificates. When the database has changed, it does not switch the version and prints how
  to restore the backup that upgrade took. `rollback --resume` finishes an interrupted rollback
  and `rollback --revert` returns to the upgraded version. It goes back one version, to 1.16.0 or
  later.
- When an upgrade fails after its backup, `upgrade` runs again once a `restore` has finished,
  and `status` shows that the restore dealt with the failure.

### Upgrading

- The backup an upgrade takes before switching versions is a single backup file like the one
  `backup` writes. It always holds the recordings and is not encrypted.
- With an external database, that backup now covers the database, made with the release's
  PostgreSQL client. The upgrade obtains the client images and checks the database before
  anything stops. An upgrade run with `--backup-ref` skips both and records your own backup.
- To go back from 1.16.0 to 1.15.x, restore the backup the upgrade took by hand, as section 5.1
  of `docs/ops/backup-and-restore.md` describes.

### What changes for deployers

- The requests below get a different answer. Update API clients that branch on these status or
  error codes:

  | Request | Before | Now |
  | --- | --- | --- |
  | `POST /api/v1/seal/authorize` on a system that is already unsealed | Credentials checked: 200 with a grant, or 401 `SEAL_AUTHORIZE_REJECTED` | 409 `SEAL_ALREADY_UNSEALED` |
  | `POST /api/v1/seal/unseal` on a system that is already unsealed, following the two-step flow | 409 `SEAL_ALREADY_UNSEALED` | 401 `SEAL_GRANT_REQUIRED` |
  | `POST /api/v1/auth/login` with a username that contains a NUL character | 500 `INTERNAL_LOGIN` | 401 `AUTH_INVALID_CREDENTIALS` |

- `GET /api/v1/seal/status` includes `kek_id` once the system is unsealed: the identifier of
  the master key in use, the same value as `kek_id` in `GET /api/v1/keys`. It holds no key
  material.
- The stock nginx configurations leave the nginx version out of response headers and error
  pages. A custom template named by `TLS_NGINX_TEMPLATE` replaces the stock one, so add
  `server_tokens off;` to it for the same result.

### Fixes

- The takeover confirmation on the guard page, the first unseal that initializes the keys, and
  the first installation in delegated key mode refuse the credentials of a locked administrator
  account, with the same answer as a wrong password.
- A sign-in whose username contains a control character or is not valid UTF-8 is refused before
  the account lookup, with the same answer as an unknown account, and is recorded in the audit
  log.

## 1.15.2 — consistent not-found answers, clipboard policy notices and bounded remote desktop setup (2026-10-05)

No schema change. No migration runs. A 1.14.x or 1.15.x package deployment upgrades with
`custodexa.sh upgrade 1.15.2`.

### What changes for deployers

- The denials listed below now get the same answer as a request for a resource that does not
  exist. Update API clients that branch on these status or error codes:

  | Request | Before | Now |
  | --- | --- | --- |
  | `POST /api/v1/connect-tokens` without connect permission on the asset | 403 `AUTH_ASSET_CONNECT_DENIED` | 404 `NOTFOUND_ASSET` |
  | `POST /api/v1/transmission-consents` without connect permission on the asset | 403 `AUTH_ASSET_CONNECT_DENIED` | 404 `NOTFOUND_ASSET` |
  | `GET /api/v1/ssh/sessions/:id/stats` by someone other than the session owner, an administrator or an auditor | 403 `AUTH_SESSION_STATS_DENIED` | 404 `NOTFOUND_SESSION` |
  | `POST` or `DELETE /api/v1/sessions/:id/share` by someone other than the session owner | 403 `AUTH_SESSION_SHARE_OWNER_ONLY` | 404 `NOTFOUND_SESSION` |
  | `GET /api/v1/access-requests/:id/reports` without read access | 403 `AUTH_AGENT_FORBIDDEN_ROUTE` | 404 `NOTFOUND_ACCESS_REQUEST` |
  | `POST /api/v1/access-requests` with `executor_user_id` identifying an account that does not exist, is disabled or is not an agent | 400 `VALIDATION_EXECUTOR_NOT_AGENT` | 404 `NOTFOUND_ACCESS_REQUEST` |
  | `POST /api/v1/access-requests` with `executor_user_id` set to 0 | 400 `VALIDATION_EXECUTOR_NOT_AGENT` | 400 `VALIDATION_BAD_PARAMS` |

- `POST /api/v1/access-requests` checks that both the requester and the selected executor can
  view every requested asset before it checks accounts and policy. When either cannot, the
  answer is 404 `NOTFOUND_ACCESS_REQUEST`.
- The backend container in the stock Compose files adds the `KILL` capability, so it can end
  database command line programs that run as a separate user. `custodexa.sh upgrade` applies
  it. Deployments that run the Compose files directly need to recreate the backend container,
  because a restart keeps the old capabilities. Custom deployments need to add `KILL` to the
  backend service.
- A remote desktop connection now has 30 seconds to finish its setup with the remote
  desktop gateway. A connection that takes longer fails with the usual connection error
  instead of waiting forever. Remote desktop connection tests keep their configured time
  limit for the whole test.

### Fixes

- Connected RDP and VNC sessions check the transfer policy every 30 seconds and when the
  window regains focus, at most once every five seconds. When a successful check finds a
  clipboard policy that differs from the one read before connecting, the toolbar shows a
  notice that can be dismissed and says to reconnect to apply it. Policy caching and browser
  scheduling can delay the notice. The clipboard buttons, including after opening file upload,
  keep the state they had when the session started.
- The upload button turns off when a successful policy check reports that uploads are
  blocked. If uploads were blocked before connecting, a later policy that allows them applies
  after reconnecting.
- SSH, database command line and database query console sessions record the transfer policy
  that applied when they started. The record states that clipboard use in these sessions is
  not controlled by the server.
- Closing the browser tab of a database command line session, or ending the session as an
  administrator, now ends the command line program and closes the session right away. Before,
  the program kept running, the session stayed active and ending it as an administrator did
  not return.
- Cancelling a remote desktop connection or connection test stops it and releases its
  resources right away.

## 1.15.1 — bounded audit capture and OIDC denial records (2026-10-01)

No schema change. No migration runs. A 1.14.x or 1.15.0 package deployment upgrades with
`custodexa.sh upgrade 1.15.1`.

### Fixes

- Audit records store a truncation marker for request bodies over 64 KiB. The complete body
  still reaches the endpoint, subject to its own size limits.
- When an OIDC callback reports an error for a valid sign-in flow, the audit log records a
  denied sign-in with the provider error code, if the code is in the accepted format.
- Kubernetes file uploads and downloads report that the asset has no usable account
  credentials when none are available.
- Release download URLs must start with HTTPS. Downloads through curl also refuse redirects
  to HTTP; the package download script's wget fallback checks only the first request.

## 1.15.0 — bulk asset import and service start and stop (2026-10-01)

No schema change. No migration runs. A 1.14.x package deployment upgrades with
`custodexa.sh upgrade 1.15.0`.

### New capabilities

- Administrators can add many assets at once from Bulk add on the Assets page, either by
  entering rows in an online table or by uploading a CSV file made from the downloadable
  template. The check reports problems by row and field, and the import creates the whole
  batch only if every row still passes when it is saved.
- Each row takes the number of a shared credential from the credential library. Left blank,
  the asset is created without a login credential, appears as Credential needed in the asset
  list, and cannot be connected to until a credential is assigned under Edit → Accounts.
  Import files do not accept passwords or private keys.
- The credential library shows each credential's number, and search matches it.
- `custodexa.sh start` and `custodexa.sh stop`, also in the menu, start or stop the whole
  deployment. `stop` asks for confirmation and waits until pending audit records are written;
  `start` waits for the backend to become ready.

### What changes for deployers

- `POST /api/v1/assets` without any credential source creates an asset without a login
  credential when its other required fields are valid. Asset list responses include
  `credential_pending`, and administrators and auditors can filter on it.
- `POST /api/v1/assets/import/preview` and `POST /api/v1/assets/import` are added and require
  the asset creation permission.

### Fixes

- Asset creation audit records identify the user who created the asset, including assets
  created by a bulk import.
- Creating an asset under an unknown node returns not found. A Kubernetes asset without a
  namespace, or a login credential that needs a user name and has none, returns a field error.
- Backup, database and image bundle sizes are shown in KB, MB or GB.

## 1.14.3 — complete structure change counts before upgrading (2026-10-01)

No schema change. No migration runs. A 1.14.x package deployment upgrades with
`custodexa.sh upgrade 1.14.3`.

### Fixes

- The release `MANIFEST.json` lists every database migration in the order it runs. The
  upgrade query and the upgrade preview count the structure changes a deployment still needs
  from that list, so the count now covers every change the target version applies.
- The web console uses axios 1.20.0.

## 1.14.1 — edit group notes in the rule dialog (2026-10-01)

No schema change. No migration runs. A 1.14.0 package deployment upgrades with
`custodexa.sh upgrade 1.14.1`.

### Fixes

- On the External group mappings page, the add and edit rule dialog now lets you change the
  note of an existing external group. A changed note is saved with the rule and appears on
  both tabs. If the rule is saved but the note is not, the page says so.
- The identity source settings page now labels its mapping section External group mappings.

## 1.14.0 — external group mappings and a clearer deployment path (2026-10-01)

Schema changes. Upgrading runs the `20260930_identity_group_mappings` migration. Existing
user group members remain as manual members. Existing mapped roles are attributed to every
enabled rule for the same identity source and role, regardless of observed group
membership. Old role mappings with no eligible rule are removed and audited. The migration
does not sign users out.

The first upgrade from a 1.13.x package runs the installed 1.13.x `custodexa.sh`, which does
not accept `--images-from`; that upgrade uses automatic image sourcing.

### New capabilities

- The renamed External group mappings page has Group → Role and Group → User group tabs for
  LDAP and OIDC. A shared optional note appears above each copyable group identifier.
- External groups can add users to Custodexa user groups. Each successful sign-in through
  that source with known group data synchronizes mapped memberships and keeps manual members.
- Mapping to a user group that is used for asset access, approval, or request scope shows
  its current use counts and requires explicit confirmation before saving.
- `custodexa.sh install` and upgrades with a target version or package offer
  `--images-from auto|source`. The `source` option checks the packaged source and builds
  Custodexa images locally; other required images are retrieved separately.
- On Linux, run
  `curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash`.
  For a new deployment, the script downloads the latest package, checks its checksum,
  unpacks it, and hands control to `custodexa.sh`. If the target directory contains an
  installed deployment, it hands control to that deployment's script.
- Downloads, verification, image retrieval, and builds show what is running before each
  long step and report the result when it finishes.

### What changes for deployers

- Disabling or deleting a group mapping rule, or disabling its identity source, immediately
  withdraws the roles and user group memberships that no longer have any other support.
- Use the release package's `custodexa.sh` for production installation and upgrades.
  `scripts/quickstart.sh` serves development and macOS or Windows evaluation.
- For an older git clone deployment, `custodexa.sh` stops before changing deployment files
  or services and shows manual migration guidance.

### Fixes

- The menu's upgrade to the latest version checks the release once and no longer prints the
  command-line instructions meant for a query run.

## 1.13.3 — closed terminal windows leave the active session list (2026-09-30)

No schema change. No migration runs. A 1.13.x package deployment upgrades with
`custodexa.sh upgrade 1.13.3`.

### Fixes

- Text terminals, including the database command lines, and the browser query console now ping
  their WebSocket connections every 30 seconds and close a connection that receives nothing for 90
  seconds. A window closed or a network dropped without the browser telling the server used to leave
  the session under active sessions until the idle limit, 60 minutes by default. Graphical sessions
  already worked this way.

### Management script

- `install`, `upgrade` and `load` show a warning, record the result in the log and continue when a
  publisher signature or build provenance cannot be verified or does not match. A checksum or digest
  mismatch in a downloaded or loaded file still stops the run and asks for a fresh copy.

## 1.13.2 — clearer ways out of an interrupted upgrade in the management script (2026-09-30)

No schema change. No migration runs. A 1.13.x package deployment upgrades with
`custodexa.sh upgrade 1.13.2`.

### Fixes

- During an upgrade with your own backup, leaving the backup choice, the snapshot name, its start
  time or the restore location empty, or ending the input, now prints the refusal together with the
  commands that start the old version again and check its status. Before, the script ended without
  a message and left the services stopped.
- The recovery commands after a stop now include the command that checks the status.
- Commands the script prints for you to run next, such as `custodexa.sh status`, carry `--lang`
  only when you gave `--lang` yourself, with the same value. The main menu passes on only a language
  you gave.

### Documentation

- The Traditional Chinese and Japanese READMEs describe the same set of translated documents as the
  English one.

## 1.13.1 — the product version in the web UI, language choice in the management script, and corrected operations documents (2026-09-29)

No schema change. No migration runs. A 1.13.0 package deployment upgrades with
`custodexa.sh upgrade`.

### What changes for deployers

- The bottom of the sidebar shows the product version, for example `Custodexa 1.13.1`, to everyone
  who is signed in; with the sidebar collapsed it shows the number alone. The `user` object in the
  login response and the responses of `GET` and `PATCH /api/v1/auth/me` have a new
  `product_version` field with the same value that `/health` reports. A build without an injected
  version reports `dev`, and the sidebar then shows no version line.
- The `custodexa.sh` main menu has a line under the status that shows how to switch to the other two
  languages with `--lang`. Every help screen ends with a Language section that lists
  `--lang zh-TW`, `--lang ja` and `--lang en`, and the way to keep the system language under
  `sudo`. The README and the quickstart explain the same.

### Documentation

- Standby takeover: audit fallback files recovered from a failed host are kept for investigation;
  the product does not import their rows into the database. Audit rows still queued in memory when
  a host fails abruptly may reach neither the database nor a fallback file.
- Privileged credential rotation: changing `JWT_SECRET` ends active protocol connections at the
  restart and invalidates existing access tokens, while refresh tokens stored in the database keep
  browser sign-ins going, so it does not sign everyone out.
- Deployment topology limits: disabling or deleting an account at an external identity source stops
  its next sign-in there; browser sessions already open in Custodexa continue until they expire or
  the account is disabled in Custodexa.
- README: command logs cover the text protocols, while RDP and VNC sessions are recorded as video.
  Offsite storage, single sign-on and an external key service need outbound connections. The
  feature overview lists the 1.13.0 additions.

## 1.13.0 — an install package with a menu-driven management script, compliance reports, batch review, push levels per channel, and past sign-offs from the dashboard (2026-09-29)

### New capabilities

#### Past daily sign-offs from the dashboard

- The title of the Daily Security Review card, and a link on the card before and after sign-off,
  open the Daily Review tab of Operation Logs, which lists every past sign-off.
- The sign button and the confirmation after signing name the date of the review, as in "Sign the
  review for 2026-09-28".

#### Push levels per notification channel

- Each notification channel has a new setting, Alerts to push: All alerts, Medium and high, or High
  only, shown in a new Push column. Each change is audited with its old and new value.
- Test sends, system events such as request approvals, and alerts whose severity cannot be
  determined still reach every enabled channel. Alerts about a failed credential rotation are high,
  so every setting pushes them.
- An alert a channel skips still appears on the Alerts page and is still forwarded to syslog.

#### Compliance reports

- Generate report on the Compliance map page is open to administrators and auditors. A report covers
  one active policy group as it stands when the report is generated, in Traditional Chinese, English
  or Japanese, and stays in Downloads for a chosen 1 to 3650 days, 90 by default.
- Reports appear under Recent output on that page and on the Reports tab of Downloads, where every
  account with audit view permission can download them.
- The download is a ZIP of `report.pdf`, `clauses.csv` with one row per clause and setting, and a
  manifest of their SHA-256 values, signed with the evidence package key that
  `GET /api/v1/audit-export/public-key` returns. The PDF opens with the policy group, when the data
  was taken, a scope statement and the summary counts, then the deviations and every clause.

#### Reviewing several items at once

- Alert Records on the Alerts page, and the Pending and Post-review tabs of the Approval Center,
  have checkboxes and a batch bar. Up to 50 selected items take one decision and one reason and
  are sent one at a time, each checked and audited as a single decision, with the batch ID in its
  audit record. A batch can partly complete: the result lists every item as succeeded, rejected,
  not sent or unconfirmed, and after a reload the page asks the server for the state of
  unconfirmed items.
- On the Alerts page a batch takes unreviewed alerts and a reason of up to 500 characters. An alert
  triggered by the reviewer's own session is reviewed on its own, and an alert that already has a
  review result when its turn comes keeps that result. The audit record of every alert review,
  single or batch, now shows the reason.
- In the Approval Center a batch approval grants each request as requested, after a confirmation
  that lists every asset, account and duration. A request with any asset outside the approver's
  scope does not take effect. A batch rejection takes one reason, which each requester sees.
- On the Post-review tab a batch confirms emergency connections as justified. A violation is
  recorded one connection at a time.

### Prebuilt images

- Each release tag builds the backend and frontend images for `linux/amd64` and `linux/arm64` and
  publishes them as `ghcr.io/custodexa/backend` and `ghcr.io/custodexa/frontend`, mirrored with the
  same digests to Docker Hub under `docker.io/custodexa/`.
- A release `X.Y.Z` is tagged `X.Y.Z`, and also `X.Y` while it is the highest release of that minor
  line. On GitHub Container Registry the highest release is also tagged `latest`; Docker Hub has no
  `latest` tag. A published `X.Y.Z` is never replaced.
- The release workflow signs each image and attaches build provenance and an SPDX SBOM. "Prebuilt
  images" in the README has the commands to check them.
- Each image carries the license files under `/usr/share/doc/custodexa/` and the label
  `org.opencontainers.image.licenses=AGPL-3.0-only`, the license the README now states.
- The compose files in the repository still build the backend and frontend from the source tree.
- The guacd service runs the official `guacamole/guacd:1.6.0` image, pinned by digest; earlier
  releases built guacd from it with no layers added. Hosts pull it from Docker Hub, an offline host
  needs it delivered with the other images, and a rollback to 1.12.x uses the earlier
  `custodexa/guacd:latest`, which stays on the host.

### Release package and management script

- Each release page offers an install package with `SHA256SUMS`, its signature and an image bundle
  per architecture for hosts without registry access. The Quickstart and README now start with it.
  The management script in the package runs on Linux, x86_64 or aarch64.
- Run on a terminal without a command, `custodexa.sh` shows a menu: install or load an offline image
  bundle, and once installed, show status, upgrade or back up. Each entry is also a command with
  flags for automation, listed by `custodexa.sh --help`.
- `install` checks the host, creates `.env` with generated secrets, obtains the images and starts
  the services. It takes each image from the host, an offline bundle, GitHub Container Registry or
  Docker Hub, checked against the digest in the release manifest, and builds the backend and
  frontend from the source in the package when none of these has them.
- `upgrade` waits for the audit queue to empty, stops the services, takes a stopped backup or
  records one you take while they are stopped, switches to the new release and checks the version,
  the running images, record counts and key fingerprints. A failed step stops the run and shows
  what to do. Going back after the switch means restoring that backup, as §5.1 of
  `docs/ops/backup-and-restore.md` describes.
- A 1.12.4 deployment running from a `git clone` with no changed or untracked files converts to the
  package layout with one `upgrade` by the 1.13.0 script, leaving the data folder, `.env` and `tls/`
  in place, as "Upgrading with the management script" in `docs/ops/upgrade-sop.md` describes.

### What changes for deployers

- One migration runs. It adds the push level to notification channels and sets existing channels to
  All alerts, so they push what they pushed before. §2.5 of `docs/ops/upgrade-sop.md` lists it.
- `POST /api/v1/compliance/report-jobs` is new, and the notification channel, alert and access
  request endpoints take new fields. `docs/API_SPEC.md` lists them with their error codes.
- `POST /api/v1/command-alerts/:id/review` refuses a reason longer than 500 characters, the limit
  the review dialog already has.
- Export artifacts now live in `${DATA_PATH}/exports`, which the backup commands leave out (§2 of
  `docs/ops/backup-and-restore.md`). In a manual upgrade, copy them out of the old backend container
  first (§2.5 of `docs/ops/upgrade-sop.md`); a conversion by `custodexa.sh` does it itself.

### Fixes

- Export artifacts were kept inside the backend container, so recreating it, as every upgrade does,
  lost the evidence packages and reports already generated. They are now kept on the host.
- A group mapping, alert rule or notification channel created disabled was saved enabled, and the
  mapping still granted its role. Batch rotations and Secret Rotation plans created with Include
  symbols or Exclude ambiguous characters cleared still applied them. Each is now saved as set.
- Downloading an export whose file is gone, with no offsite copy, answered a plain 404. It now
  answers 410, as for any other export that cannot be downloaded.
- A retention setting at 0, which keeps records forever, was explained on the Compliance map page
  as turning the setting off. The reason now says that no retention limit is set.
- Once signed, the Daily Security Review card showed live counts. It now shows the counts recorded
  at sign-off, as that day's entry in past sign-offs does, and a dash for a count it did not record.
- Rotation evidence reports in Traditional Chinese and Japanese lost a character at many automatic
  line breaks, and so did Chinese text such as an asset name in an English report. Every character
  now appears, and punctuation no longer starts a line.
- In rotation evidence reports, a section heading or table that no longer fit on a landscape page
  continued on a portrait page. It now continues in landscape.

## 1.12.4 — interrupted session renewals, agent creation from user management, and one rule for menus and direct links (2026-09-28)

No schema change. No migration runs.

### What changes for deployers

- The `user` object in the login response and the response of `GET /api/v1/auth/me` have two new
  boolean fields. `owns_agents` is true when the account owns at least one agent that has not been
  deleted. `can_self_create_agent` is true when the policy setting `agent_self_create_enabled` is
  on. The server does not use either field to allow or refuse a request; the web UI reads them to
  decide whether My agents is in the sidebar and whether `/my-agents` opens.
- Each sidebar item and its address follow the same rule: when an item is not in someone's sidebar,
  opening its address takes them to the dashboard. My connections and My requests stay in the
  sidebar only for accounts with neither the `admin` nor the `auditor` role, and an account with
  either role that opens `/my-connections` or `/my-requests` directly now lands on the dashboard.
- My agents is in the sidebar for anyone who owns at least one agent, whatever their roles, and for
  everyone who signs in while `agent_self_create_enabled` is on. An administrator or auditor who
  owns an agent now sees it. Someone who owns no agent does not see it while the setting is off, as
  it is at the factory, and `/my-agents` takes them to the dashboard.
- When someone is given an agent, loses their last one, or the setting changes, My agents appears
  or disappears for them after they reload the page.
- `POST /api/v1/users` no longer requires `email` when `kind` is `agent`. An agent created without
  an email, or with an empty one, is stored with none, and several such agents can exist side by
  side. An email that is given is still checked for format. Human accounts, including requests that
  leave out `kind`, still need a valid email.

### Fixes

- Reloading, leaving or closing a tab while it renews the session, or a renewal that takes longer
  than 10 seconds, no longer signs every tab out. The browser now finishes the renewal after the
  page is gone and keeps the renewed sign-in; in Firefox this needs version 133 or later. A tab
  reloaded during a renewal waits up to 10 seconds before it restores the session.
- While the UI is in use, a session renewal that gets no response, such as on a network failure or
  a time-out, shows a network error and keeps the session. A renewal answered with an error status,
  including a 502, 503 or 504 from the proxy, still ends the session and returns to the sign-in
  page.
- Creating an agent from Users (New User, principal type AI agent) failed with "Invalid request
  parameters" whatever was entered. It now creates the agent.
- After an agent is created there, the dialog stays open with the agent's name, its owner and the
  next step. Issue key now opens the agent's keys, and Issue later closes the dialog.
- In Users, editing an agent that has no email no longer asks for one.
- My agents no longer shares its sidebar icon with My requests.

## 1.12.3 — recordings on Linux hosts, key sign-in for the SSH connection test, and plain alert titles (2026-09-24)

No schema change. No migration runs.

### What changes for deployers

- On a Linux host, RDP and VNC recordings are written and played back only when
  `${DATA_PATH}/recordings` is owned by `1000:0` with mode `2770`. guacd writes the recordings as
  uid 1000, and the backend reads, renames and expires them through group 0.
  `bash scripts/quickstart.sh --up` now sets this before it starts the stack and prints the result
  on a `recordings directory` line. For a deployment by hand, the command is under "Start the
  services" in `docs/QUICKSTART.md`; run it before the first `docker compose up -d`. The command
  runs in the `alpine/openssl:3.5.4` image, which an offline host, or one using the external
  ingress overlay, has to have available.
- A Linux host deployed with 1.12.2 or earlier usually still has the recordings directory as Docker
  created it, `root:root 0755`. Run the command from §1.3 of `docs/ops/upgrade-sop.md` once. It
  takes effect on the running stack with no restart and no unseal, before or after the upgrade. The
  note on these hosts in §2.0 covers setting it through `quickstart.sh --up` instead, which
  recreates the containers whose images changed and, with `KEK_PROVIDER=ui`, needs an unseal.
- On a Linux host the quick start now has you run the script with sudo
  (`sudo bash scripts/quickstart.sh --up`). `.env` then belongs to root, so later `docker compose`
  commands run with sudo as well.
- Step 4 of the restore procedure in `docs/ops/backup-and-restore.md` (§5) extracts the data as
  root and then runs the same command on the recordings directory.
- With this ownership, a host account with uid 1000 can read RDP and VNC recordings without going
  through the product; keep that uid for the people who administer the system. §3.6 of
  `docs/ops/backup-and-restore.md` suggests keeping `DATA_PATH` itself owned by root with mode
  `0750` or stricter.
- `POST /api/v1/assets/:id/test-connection` has a new result code,
  `RULE_ASSET_TEST_PRIVATE_KEY_INVALID` (`error_code` `private_key_invalid`), for an SSH account
  whose private key cannot be parsed, such as a key protected by a passphrase. It is returned even
  when the account also holds a password, and the test then opens no connection.
  `RULE_ASSET_TEST_NO_ACCOUNT` is returned for an asset with no account, or an account that holds
  neither a private key nor a password.

- Slack notifications for alerts that do not come from a rule (a command that could not be
  reconstructed, an account connecting from a new source address, a view of sensitive original
  text) now carry a plain-language title and say where to look, instead of an internal code and
  an empty command block. Webhook and syslog fields are unchanged; a Slack filter keyed on those
  codes needs to move to the webhook or syslog output.

### Fixes

- The SSH connection test signs in the way a connection does, with the account's private key first
  and its password second in one handshake.
- The README opens with the quick start, and the link row at the top points to it. It names the
  three `.env` settings that need values of your own, `JWT_SECRET`, `DB_PASSWORD` and
  `ADMIN_INITIAL_PASSWORD`, and where the master key comes from in each key mode.
- `docs/QUICKSTART.md` has a new section, "Switching to your own domain or certificate": the `.env`
  values to change, how to replace the certificate in self-signed and provided mode, the commands
  that apply the change, and how to check which certificate is served.
- `bash scripts/quickstart.sh --up` can run again on a deployment that is up. Ports held by this
  deployment's own proxy (or, with the external ingress overlay, its frontend) no longer count as in
  use. A port held by another program or by another project's container still stops the script,
  and the message now names that container.

## 1.12.2 — self-built images come only from the source tree (2026-09-24)

No schema change. No migration runs.

### What changes for deployers

- In `docker-compose.yml`, the three images this product builds (`custodexa/backend`,
  `custodexa/frontend`, `custodexa/guacd`) now carry `pull_policy: never`. By default Compose does
  not look for them in a registry, and `docker compose pull` skips them. A pull forced on the
  command line (`docker compose pull --policy always`, `up -d --pull always`) still makes Compose
  try to fetch them, so do not use such flags for these images. `docker compose up -d` starts the
  image of that name already on the host and builds it from the source tree only when it is missing. When
  upgrading, run the build step of the upgrade procedure before `up -d`; without it, `up -d` keeps
  using the old image already on the host.
- The `docker compose pull` step of the upgrade procedure now updates only the upstream images:
  `postgres`, `alpine/openssl`, and `nginx`.

### Fixes

- The upgrade procedure no longer says the product's images can be obtained from a registry. They
  come from a build of the source tree or from delivered image files.

## 1.12.1 — setting up Microsoft Entra ID as a sign-in source (2026-09-24)

No schema change. No migration runs.

### What changes for deployers

- An OIDC source whose issuer is on `login.microsoftonline.com` is treated as Microsoft Entra ID,
  and the settings page no longer selects or requires the `groups` scope for it. Saving such a
  source with a groups claim name and without that scope needs no risk confirmation, and its status
  panel no longer warns that the scope is missing.
- Entra rejects a sign-in that requests the `groups` scope. If an Entra source has `groups` selected
  under Advanced, clear it; the settings page now shows a warning beside the scope list while it is
  selected. Entra puts groups into the ID token through the groups claim in its Token configuration.

### Fixes

- On an Entra source, the settings page says where in Entra each value comes from: the issuer, the
  client ID, the client secret, the tenant ID admission rule, the groups claim name, the group
  values in group mapping, and the redirect URI and groups claim items under Before you connect.
  Menu and field names follow Microsoft's own wording in each language.
- On an Entra source, entering a groups claim name leaves the scopes as they are, and the hint that
  most providers need the `groups` scope is not shown.
- On an Entra source, the Require verified email and Email domain admission rules say that they
  cannot pass, because Entra ID tokens do not carry `email_verified`.
- The groups claim name field no longer shows `groups` as placeholder text, which looked like a
  value already filled in. The hint below the field says what to enter.
- Before you connect no longer asks for a post-logout redirect URI to be registered, since the
  system does not use one. The quick start states that signing out ends the sign-in to this system
  only.
- The group mapping section describes both sides of mapping: a matched group grants its role at the
  user's next sign-in, and that role is revoked at the next sign-in after the user leaves the group
  or the rule is disabled or deleted. Roles an administrator assigned by hand are not affected.
- The scope hint lists `groups` among the scopes that can be added.

## 1.12.0 — tool call arguments kept as evidence (2026-09-23)

### New capabilities

#### The ledger keeps what an automated operator sent

- Each row of the tool call ledger now keeps the arguments of the call: the command
  of `run_command`, the statement of `query`, the keys of `send_keys`, the report of `close_task`,
  and the identifiers and reasons the tools take. Refused and blocked calls keep theirs too, and the
  ledger shows a refused command under its row.
- Credential fields such as passwords and tokens are dropped before anything is stored. A session
  handle is replaced by a fingerprint that cannot be reversed and is the same on every row for that
  handle. A span that matches an output rule for sensitive data, such as a card number or a private
  key header, is replaced by a marker and counted in the row's masked spans.
- Where a call had such a span, its arguments are also stored encrypted under the deployment's data
  keys, without the credential fields and with the handle fingerprint.
  `GET /api/v1/agent-tool-calls/:id/arguments` returns them to a holder of `audit:view` who gives a
  reason of up to 1000 bytes. The audit row for the read, with the ledger row, the session, the task
  and the reason, is written before anything is decrypted, and a read whose audit row cannot be
  written is refused. Automated credentials cannot call it, and a row with no encrypted arguments
  answers with the same 404 as a row that does not exist.
- The ledger on the task page and on the session page offers "Reveal original" on a row with masked
  spans and asks for the reason first. Rows written before this release say that their arguments were
  not retained.
- The integrity code of a new ledger row covers the fact that its arguments were retained. An
  evidence package that includes operation logs carries the ledger as `agent_tool_calls.json`, with
  the arguments as the ledger shows them and without the encrypted copy.

#### Blocked commands in the recording and on the session page

- When a blocking rule stops a command in an automated operator's SSH session, the recording carries
  the blocked command on a line after the block marker, with sensitive spans masked by the output
  rules.
- The command tab of the session detail lists blocked commands alongside the commands that ran, in time
  order, marked as not sent to the target and linked to that point in the recording. Command records
  hold only the commands that were sent; a blocked command is kept as its alert, and for an automated
  operator also as its ledger row.
- `GET /api/v1/command-alerts` takes `kind`, `session_id` and `blocked` as filters, and the alert page
  filters by source type.

#### An alert when sensitive content is opened

- A new security policy key, `alert_on_sensitive_reveal`, sits with the automated operator settings
  on the access control page and is off by default. With it on, every delivery of the original
  arguments of a tool call or of the content of a clipboard record raises an alert of kind
  `sensitive_reveal` at medium severity.
- The alert names who opened which record, in which session and task, and the reason given, and
  carries none of the content.
- The clipboard content endpoint accepts an optional `reason`, which goes into the audit row and into
  the alert.

### What changes for deployers

- **Two migrations run.** `20260924_agent_tool_call_args_retained` adds two columns to the tool call
  ledger. It backfills nothing and signs no existing row again, so its duration does not depend on how
  much data the deployment holds. `20260924_sensitive_reveal_alert` adds `sensitive_reveal` to the
  alert kinds. Under PostgreSQL's usual behavior, adding the constraint back checks the rows
  already in the alert table, so it may take longer as that table grows, and it rewrites nothing.
- **The stdio adapter is installed on its own.** `custodexa-mcp` is published at
  `github.com/custodexa/custodexa-mcp`. Install it on the agent's machine with
  `go install github.com/custodexa/custodexa-mcp@latest`, or take a release binary and check it
  against the `checksums.txt` of that release. The backend image no longer contains
  `/usr/local/bin/custodexa-mcp`, so a host that started the adapter from the image needs to point at
  the installed binary instead. The adapter reads `CUSTODEXA_MCP_URL` and `CUSTODEXA_AGENT_TOKEN` from its own
  environment, and `.env.example` no longer lists them. The README and the quick start describe connecting
  an agent directly over streamable HTTP and through the adapter.
- **Traditional Chinese text from the backend follows Taiwan usage.** Log lines, error messages,
  metric help text and Traditional Chinese notifications change wording: `監聽端口` is now `監聽連接埠`,
  and `審計佇列排空逾時` is now `稽核佇列排空逾時`. Machine codes and metric names do not change. A log
  search or a filter that matches the Chinese wording needs the new terms.

### Fixes

#### Automated operators and rules

- A connection grant issued to an automated operator carries the operator's current credential
  generation, which redemption compares with the live value. An operator whose generation has moved
  on, after a role change or after being disabled and enabled again, can open sessions with the grants
  it is issued after that change.
- When one command matches several blocking rules, the block is attributed to the rule with the
  lowest id, so a command names the same rule every time, whatever order the rules are stored in. Rules that only alert
  each record their own alert, in id order.
- The `check_request` tool description names `rejected`, `cancelled` and `expired` as the statuses to
  stop waiting on, and points the operator to `closed_at`: withdrawing items leaves a request
  `approved`, and a task closed by withdrawal, expiry or `close_task` carries a close time.

#### The interface

- The session list shows the operator and the person the work was done for in full, wrapping long
  names. The protocol column names the kind of session with the protocol code under it, and the task
  cell carries how many tool calls were made and how many were blocked.
- Authorization withdrawn during a session reads "Authorization revoked, connection ended" on the
  session list, the session detail and the task page.
- The breaker page shows when the pending suspension began, names each event's protocol in words,
  and marks in amber only the events of the trip that is still pending.
- The key drawer, the itemized review and the My agents page show the owner, the key counts and the
  requested scope in the primary text color.
- Several Traditional Chinese terms on screen follow Taiwan usage, such as 金鑰 and 時窗, and the
  Japanese screens use one rendering per term, such as ポリシー and 委任.

#### Documentation

- The operations documents give the installed seed set as 16 rules and the checkpoint payload as
  version 3.
- The deployment and upgrade SOP lists the twenty-eight incremental migrations since the baseline,
  each with its log line and what it does.
- The SOP describes what the factory lateral movement rule matches. It reads the whole command line
  without shell parsing, so a blocked name in an argument position also trips it (`man ssh`,
  `which nc`, `ls /usr/bin/ssh`), while `~/.ssh`, `sshd` and `ssh-keygen` do not.
- Screen and menu names in the documents follow the interface.

## 1.11.1 — names, layout and reach on the agent channel screens (2026-09-23)

One data migration runs on upgrade, `20260923_agent_lateral_rule_pattern`, and there is no schema
change with it.

### Fixes

#### Reads and contracts

- The factory lateral movement rule for automated operators matches only at a command position, so
  reading a path such as `~/.ssh` is no longer attributed to it. On an installed site the migration
  brings that rule to the current pattern, and a rule whose pattern an administrator has changed is
  left as it stands.
- An owner can list the automated operators in their name while self-service creation stays off.
  `GET /api/v1/my/agents` answers an active owner whatever `agent_self_create_enabled` says, and
  reports that setting in its response so the screen knows whether to offer a creation entry. Only
  the matching `POST` follows the setting.
- Where the channel's read endpoints returned a number for a person, they now also project an
  account name: the owner of an automated operator, the person a session was worked for, whoever
  issued a key, whoever decided each item of a request, and each approver. The names are read-only
  projections of the account as it stands, and the name is left out when the account is gone.
- A ledger row names the asset and the account the call ran against.
- An approved item keeps the account scope as it was requested, beside the scope that was approved,
  so a narrowing is visible afterwards. Items approved before this release report no requested
  scope.
- A breaker event names the asset it refers to, and an asset that has since been removed is still
  named and marked as removed.

#### The interface

- The task page reads as one page: the header carries the task's purpose and its closed time, the
  four sections carry a one-line explanation instead of a number, the summary lines up as one label
  column with the requester and the open and close times, an automatically approved item says so
  instead of showing no decider, each connection names its asset and how it ended, a tool call
  summary shows how many calls were allowed and refused, and the report section states the 24 hour
  revision window.
- The tool call ledger on the task page and on the session page is one table, with the time, the
  action in plain words, the target host and account, the decision, how many spans were masked and
  how long the call took; a refused call shows its reason under the row.
- The approved scope section sets what was requested beside what was approved, marks each narrowed
  item, and says so where the requested scope was not kept and the comparison is therefore partial.
- The task list carries the task's purpose, and searches automated operators and owners by account
  name rather than by number.
- Connection detail sits inside the main layout, so the sidebar, the breadcrumb and the language
  switch stay in reach when it is opened from a list.
- The sidebar carries a direct entry to the automated operators, which reaches an operator's keys
  without a detour through user management.
- Text fields show a visible focus ring, a row that expands is a button and announces its state,
  and pagination controls and switches carry names for assistive technology.
- The brand blue splits into a text shade and a fill shade, so blue text on dark surfaces and white
  text on a solid button both meet AA; placeholders and disabled controls are readable at the same
  bar.
- Labels that were cut short fit in Traditional Chinese, English and Japanese.
- A key's one-time text stays on screen until it is dismissed, and revoking another key of the same
  operator leaves it in place. The key drawer states the counts as figures, and key state reads the
  same wherever it appears.
- In an itemised review, decisions stay where they were put while the list refreshes, the count of
  decided items follows them, and a submission that met a conflicting change can be sent again
  after the page reloads.
- An itemised review opens one item at a time and moves on to the next undecided one, so the
  controls and the submit row stay in view on a request that carries many items.
- Times on these screens carry their `UTC±H` offset.

## 1.11.0 — a governed channel for automated operators (2026-09-22)

Eleven migrations run on upgrade. They create six tables (`access_request_items`, `agent_tokens`,
`agent_tool_calls`, `agent_task_reports`, `agent_probe_events`, `agent_visibility_exposures`) and add
columns to `users`, `sessions`, `access_requests`, `access_request_approvals`, `alert_rules` and
`audit_checkpoints`. Existing access requests are backfilled: each gains one item that mirrors it,
and the approvals already recorded against it are linked to that item.

### Added

#### Automated operators are their own kind of account

- An account is now either a person or an automated operator, and every automated operator has a
  person as its owner. An automated operator has no password and cannot log in through the local,
  LDAP or OIDC paths, cannot register a second factor, cannot hold the administrator, auditor or
  approver role, and cannot be named as an approver.
- Automated operators authenticate with long-lived bearer tokens, issued, listed and revoked under
  `/api/v1/users/:id/agent-tokens`. The token text starts with `cxa_`, appears once in the creation
  response and is stored only as a hash. An expiry is required, and one automated operator may hold
  several tokens.
- Revoking a token, suspending a token, suspending the automated operator, or the owner becoming
  inactive each terminate the sessions that token has open, and each is recorded as its own audit
  event. An invalid, revoked or suspended token is reported to the caller with one common code.
- Automated credentials reach only the endpoints the channel needs: reading assets and asset
  accounts, raising, querying and withdrawing their own requests, listing their own sessions,
  submitting task reports, and the MCP endpoint. The one-time connection token endpoints and the
  three WebSocket endpoints refuse them, so a session opens only through the MCP service.

#### One request, several assets, and a task that the approval describes

- An access request may now carry several items. Each item is one asset with an account scope and a
  time window, and an approver approves, narrows, removes or rejects each item on its own. Existing
  single-asset request and response shapes are preserved.
- A person raising a request may name an automated operator as its executor. Items executed by an
  automated operator must name the accounts they cover, and every such item exists even on assets
  that people may reach without a request, where it is approved automatically. Every session an
  automated operator opens therefore belongs to a task.
- A request now has a close time, set when the executor closes the task or when every item has
  expired or been withdrawn. Closing terminates the task's remaining sessions and starts the window
  in which its report may be revised.
- Automated operators are held to `agent_request_rate_per_hour` (30 at the factory) and
  `agent_request_pending_max` (5), and requests past either limit are refused.
- Withdrawing a request or an item blocks new connections at once and terminates the automated
  operator's sessions under it.

#### A second evidence chain for tool calls

- Every tool call writes a row to `agent_tool_calls` holding the authorisation decision, the refusal
  code where there was one, a digest and an excerpt of what was returned, how many spans were masked
  and how long it took.
- The ledger is stamped row by row and is now the second data source of the audit checkpoint chain.
  The signature payload moves to its third version and covers the ledger's identifier range, row
  count and aggregate hash. Checkpoints sealed earlier verify under the version that sealed them.
- Task reports are kept as versions and never overwritten. A revision may be submitted only by the
  principal that filed the original and only within 24 hours of the task's close time, and each
  version notifies the owner. Whether a report is missing is judged from the close time.

#### The probe breaker and disclosure records

- References to asset identifiers that an automated operator was never shown are counted. Three of
  them inside 300 seconds trips the breaker, which is `agent_probe_trip_count` and
  `agent_probe_window_seconds` on the policy page. A trip suspends that token, ends its sessions,
  notifies the owner, and marks the account so that no new token is issued until it is cleared.
- Identifiers actually disclosed are recorded in `agent_visibility_exposures`: those returned to an
  automated operator on a filtered list page, and those approved for a task executor. The records
  are kept after access is removed.
- Breaker events are readable from `GET /api/v1/users/:id/agent-breaker/events` by administrators,
  auditors and the owner, and cleared with a stated reason through the matching `release` endpoint,
  after which a new token is issued. `GET /api/v1/agent-tool-calls` serves the ledger.

#### Alert rules read the output side, and can name a kind of subject

- An alert rule now has a matching direction, input or output. The twelve rules that shipped before
  are input rules and match exactly as they did. An output rule may only raise an alert; saving one
  with a blocking action is refused.
- Two output rules ship: card numbers of 13 to 19 digits that pass the Luhn check, and private key
  headers. The scan continues across output frames, so a number split between two is still found.
- The alert record holds the rule, the session, how many times it matched and where, and not the
  text that matched. Detection reads the decoded text stream and is heuristic, so a hit is reported
  as output that may contain sensitive data.
- A rule also names the kind of subject it applies to: everyone, people, or automated operators. Two
  blocking rules for automated operators ship, covering lateral movement and reads of sensitive
  paths. The installed seed set now has 16 rules.

#### The MCP service

- `POST /api/v1/mcp` serves a streamable HTTP MCP endpoint inside the backend process, authenticated
  by an agent token as a bearer. A separate `custodexa-mcp` binary offers the stdio transport and
  calls that same endpoint.
- Version 1 fixes ten tools: `list_assets`, `request_access`, `check_request`, `open_session`,
  `run_command`, `send_keys`, `query`, `read_screen`, `close_session` and `close_task`. They cover
  SSH, Kubernetes exec and the database query console.
- `run_command` reports one of six outcomes and marks output that arrived late from an earlier
  command; `needs_input` means the session waits for input until `send_keys` resets it. An optional
  idempotency key, repeated on the same session within 60 seconds, returns the previous result.
- Text returned to the automated operator passes the output rules and is masked, and the number of
  masked spans is recorded on the ledger row. The recording and the command records keep the
  original text.
- The backend takes a new dependency, `github.com/modelcontextprotocol/go-sdk` (Apache-2.0).

#### Owners can create their own automated operators

- Two policy settings on the access control page decide this: `agent_self_create_enabled`, off at
  the factory, and `agent_self_create_max_per_owner`, 3 at the factory and settable from 1 to 100.
- With the setting on, `POST /api/v1/my/agents` lets an active person create an automated operator,
  and the owner is taken from the authenticated identity whatever the request body says.
  `GET /api/v1/my/agents` returns that person's own automated operators with the count and limit.
- This path relaxes none of the restrictions that apply when an administrator creates one, and its
  audit row carries the purpose the creator stated.

#### Screens for administration and audit

- User management labels automated operators, and one side drawer handles a token's issuing, its
  one-time plaintext, revocation, suspension and breaker state.
- The session list and session detail name the actor, the person the work was done for, the task,
  the owner as it stood at execution time, and authorisation withdrawn mid-session.
- A task view keyed on the request gathers that task's approved scope, its sessions, its tool call
  ledger and its reports on one page, with the latest report open and the earlier ones expandable.
  The ledger also appears in the session detail.
- The breaker release screen is reached from the alert page, and a my-agents page lets an owner
  issue and revoke keys for the automated operators they own.
- All of the above ships in Traditional Chinese, English and Japanese.

### Fixes

- Releasing a breaker on an automated operator that has no pending event answers with
  `CONFLICT_AGENT_BREAKER_NOT_PENDING` rather than a code borrowed from access requests.
- `check_request` reports `approvals_required` from the items' policy snapshots, so an
  automatically approved task reports 0, the same value the task detail shows.
- Filtering the alert list by user or by asset returned an error since the list started carrying
  the connection's source address. Both filters work again.
- The account scope written on an approved request now takes effect when a one-time connection token
  is redeemed, on the human path as well as the automated one. Before, a separate grant covering all
  accounts could widen it. Where several valid approvals cover one asset, the most recently approved
  one decides rather than their union.
- The command completeness statement in an evidence package is now based on the degraded records: a
  window holding a session with input but no reconstructed command is not presented as complete.
- The integrity registry that reconciles state tables now covers three projections instead of one:
  role assignments as before, the kind and owner of each account, and the state of each agent token.
  Each projection is reported and raises its own event, the verification page and the verification
  endpoint list all three, and a reconciliation runs before a token is issued without blocking it.

### Build

- The OpenTelemetry Go modules move to 1.45.0, which closes the published advisory about
  exporter configuration being written to the info log. They are pulled in by the Google Cloud
  Storage client used for off-site evidence copies.

### Upgrade notes

- Disclosure records begin at this upgrade. An identifier disclosed before it, and not listed or
  approved again since, is classified as never shown when a later reference to it is refused.
- The two new rows on the verification page read as not covered until the first checkpoint holding
  their snapshots is sealed.
- Changes to output rules take effect for new sessions; a session already running keeps the rule set
  it started with. Both automated operator rules are inserted without disturbing an existing rule of
  the same name, so an administrator's edits are preserved.
- To put the MCP service into use: create an automated operator with an active owner, issue a named
  token with an expiry as that owner or as an administrator, keep the one-time plaintext in the
  operator's secret store, and pass it to `custodexa-mcp` as `CUSTODEXA_AGENT_TOKEN` with the HTTPS
  endpoint as `CUSTODEXA_MCP_URL`. Session cookies and the tokens people log in with do not
  authenticate that endpoint.

## 1.10.2 — Enter as LF, and a safety net for command audit (2026-09-20)

No schema change. No migration runs.

### Fixes

- The SSH command parser treats a line feed as Enter, the same as a carriage return. Clients
  that end a command with `\n`, as many programmatic clients do, now have each command
  recorded; before, such a connection ran and was recorded on video but had no command
  entries.
- When a connection received typed input but no command could be reconstructed by the time
  it ended, one degraded entry `input_without_command` is written for that connection and the
  usual degraded-audit alert fires. The entry states that command audit did not work for the
  connection and points to the recording; it makes no claim about the cause.
- A password rotation plan created with `enabled: false` is now stored as disabled. It used
  to be stored as enabled and entered the schedule.

### Build

- The frontend image is built on `node:26.8.2-alpine`, replacing the Node.js 20 line, which
  reached end of life in April 2026. The test runner moves to Vitest 5. Two development
  dependencies move to releases that close published advisories: js-yaml 4.3.2 and
  `@vitest/mocker` 5.0.0. Neither Node.js stage is part of the production image, which still
  serves the built files from nginx.

## 1.10.1 — keyboard access on clickable cards and lists (2026-09-14)

No schema change. No migration runs.

### Fixes

- Cards, tree nodes, tab context-menu items and policy group actions that respond to a mouse
  click now respond to Enter and Space as well, and are reachable with Tab.
- The developer smoke tools under `backend/scripts` send an access token only over `https`
  or `wss`, or to a loopback address; any other plain-text destination is refused before the
  token leaves the machine. These tools are not part of the shipped image.

## 1.10.0 — two more key custodians, and delegated settings in the interface (2026-09-14)

### New capabilities

#### Vault Transit as a key custodian

- Delegated key mode (`KEK_PROVIDER=kms`) now takes `KEK_KMS_PROVIDER=vault` alongside `aws`, and
  addresses a Transit key by its name. The key that protects the data keys stays at the custodian:
  data keys are wrapped and unwrapped there, and stored data and asset passwords are not sent.
- Vault authenticates with an AppRole role identifier and role secret, or with a token given
  directly, and renews that token while the system is unsealed.
- Google Cloud KMS is the third custodian: `KEK_KMS_PROVIDER=gcp` addresses a CryptoKey by its
  full resource name, authenticates with a service account key supplied at the unseal page, and
  takes part in the key reference format, the wrapping format, the rewrap path and the wizard on
  the same footing as AWS KMS and Vault Transit.
- The version of the key is rotated at the custodian by whoever administers it. Moving this
  deployment to a different key, or between local and delegated custody, goes through the rekey
  wizard, which now offers the delegated custodians as targets.

#### The delegated topology is set in the interface

- The custodian, its address, the Transit key name, the AppRole role identifier and the service
  region live in the database and are set in two places: the key management page, and the delegated
  branch of the rekey wizard. Which key is in use is still read from the reference each key row
  already carries.
- Those settings are written only through an authenticated endpoint. Each change goes to the audit
  log with the values before and after and the administrator who made it, and raises a security
  alert on the notification channels already configured.
- The unseal page shows the topology read-only as it loads, so the person unsealing compares the
  custodian, the address, the role identifier and the key against the deployment record before
  entering anything.

#### The custodian's credentials are supplied at unseal

- Each custodian's secret is entered on the unseal page every time the system is unsealed, held for
  that unseal generation, and erased when the system is sealed: the AWS access key id and secret
  access key, the contents of the Google service account key file, or the Vault role secret or
  token. They go into no deployment file and onto no disk.
- The unseal page asks for a local administrator's username and password before it shows any secret
  field, in every mode. While the system is sealed that step checks the username and password; the
  one-time code belongs to the stage that exists after unseal, so this step is not two-factor. Its
  own per-source backoff, cooldown and allowed source ranges apply to it, an account that is already
  locked is refused here too, and every attempt leaves a line in the backend log.
- Once the administrator is authenticated, a failure at the credential step is reported as one of
  three distinguishable causes: the custodian could not be reached, the credentials were refused, or
  the key does not belong to this deployment.
- A new installation can start straight into delegated mode, in four steps: verify the
  administrator the deployment seeded, set the custodian, supply the credentials, create the first
  keys. The backend creates those keys, wraps them with the external key and stores them before it
  begins serving.

#### Sealing a running deployment

- An administrator seals a running system from the seal control. Sealing turns away new uses of the
  key material, lets the work already holding it finish, and clears the cache.
- Each mode comes back its own way: `ui` takes the key material typed in again, `env` reads it from
  the deployment environment, and the delegated modes take the custodian's credentials on the unseal
  page.

#### How long a data key stays in memory

- A new security policy, **data key retention in memory** (`dek_cache_ttl_seconds`, on the key
  management policy page), decides how long an unwrapped data key is kept. Empty, which is the
  factory value in every mode, keeps it until the system is sealed or restarted. `0` keeps none and
  fetches the key from the custodian for each use. A number of seconds gives the key a fixed
  lifetime from the moment it was unwrapped, and repeated use within it does not extend it.
- `0` and a number of seconds both put the custodian on the everyday path, so measure that round
  trip in your own environment before choosing a number. The audit stamping key and the signing
  services' private keys stay outside this setting. A seal clears the cache at once whatever the
  setting says.

#### Limits on the backend container and process

- The backend container drops every Linux capability and adds back four: `SETUID`, `SETGID` and
  `CHOWN` for the database CLI subprocesses, and `IPC_LOCK` for memory locking. It runs with
  `no-new-privileges`, with core dumps disabled, and with the locked-memory limit lifted.
- Before it reads any configuration, the backend process makes itself non-dumpable, sets its core
  limit to zero, and locks its resident and future pages so they are not swapped out. A setting that
  cannot be applied stops startup and is named in the log.
- An account password unwrapped for a connection is carried as writable bytes and cleared where it
  was last needed. SSH password authentication hands the password to the handshake and clears it
  once the handshake is done.

### What changes for deployers

- **One migration runs**, `20260913_kek_topology`, which creates a single-row table for the
  delegated topology. It creates that table and touches nothing else, so how long it takes does not
  depend on how much data the deployment holds.
- **Delegated key deployments now stop at the unseal page after a restart or a seal.** An `aws` or
  `vault` deployment comes up sealed and waits for an administrator to sign in on the unseal page,
  check the topology and supply the credentials again. Count a person into every host reboot,
  container recreation, maintenance window and restore. `ui` and `env` deployments start as they did
  before, though a `ui` unseal now begins with the administrator sign-in described above.
- **`.env` keeps two delegated keys**, `KEK_PROVIDER` and `KEK_KMS_PROVIDER`. `KEK_KMS_REGION`,
  `KEK_KMS_KEY_ID`, `KEK_VAULT_ADDR`, `KEK_VAULT_ROLE_ID` and `KEK_VAULT_SECRET_ID` no longer take
  effect. Leave them in place through the upgrade: the first startup reads the non-secret ones into
  the database once, and the startup log then lists the keys that no longer take effect, by name and
  without their values. `KEK_VAULT_SECRET_ID` is neither read nor stored; the role secret is
  supplied on the unseal page.
- **A new security policy key**, `dek_cache_ttl_seconds`, arrives empty, which is how the system
  behaved before.
- **Orchestration of your own supplies the backend container settings itself**: drop all
  capabilities and add `SETUID`, `SETGID`, `CHOWN` and `IPC_LOCK`, set `no-new-privileges`, set the
  core limit to zero and the locked-memory limit to unlimited. The compose files that ship with the
  release already carry them.
- The upgrade procedure for this release is in the deployment and upgrade SOP, §2.0 for what to
  prepare and §2.5 for the first start.

### Fixes

- A change to an address setting is now recorded with the address in it. The audit field mask reads
  the endpoint along with the field name, so `url` is recorded where it is a destination an auditor
  follows, on the directory service settings and on the delegated topology, and stays masked
  elsewhere.

## 1.9.2 — clearer verdicts in the setting drawer (2026-09-10)

No schema change. No migration runs.

### Fixes

- Each policy group's line in a setting's drawer now opens with a result tag and the group name
  in bold on their own line, with the clause number at the right; the requirement and the current
  value are set in bold and in the result's colour, so an auditor sees which group passes and
  which does not without reading the sentence.

## 1.9.1 — code quality follow-up (2026-09-10)

No schema change. No migration runs.

### Fixes

- Tightens the code introduced in 1.9.0 without changing behaviour: shared query fragments in the
  policy group repository and the policy group routes are named once; the schedule shape parser
  is split into smaller steps and its patterns are written as raw strings; the clause-number key
  mapping uses a pattern that cannot backtrack and reads optional fields with optional chaining.
- Makes the frequency picker's five field labels announce their controls to assistive
  technology, and marks the policy group strip as a live output region.

## 1.9.0 — policy groups and the compliance map (2026-09-10)

### Policy groups are data, not code

- Two built-in groups ship with the product and are written into the database when the backend
  starts: PCI DSS 4.0.1, and the information system standard and security control baseline that
  applies to electronic payment institutions. Each carries its clauses and the requirements those
  clauses place on individual security settings.
- An organization adds groups of its own for its internal rules, and can rename, enable, disable
  and delete them and edit the clauses inside them; that text is stored and shown in the language
  it was written in, labelled with that language and never machine translated. Several groups can
  be in effect at once, a setting can belong to none of them, and two groups can ask different
  things of the same setting.
- A clause is either a requirement on settings or a statement the organization attests to itself.
  A requirement names an exact value: at least or at most for numbers, and the value itself for
  switches and choices, with no notion of one option outranking another.
- A requirement can also state that the clause covers a setting without naming a value. That
  setting then shows its current value for an auditor to read.
- Every clause takes a note in the organization's own words. Clauses that carry a reference value
  rather than a fixed one are confirmed by an administrator, with their name, the date and one
  sentence. A version that no longer contains a clause keeps the notes and confirmations hanging on
  it and marks that clause as removed.
- Built-in clauses cannot be edited or deleted, only annotated and confirmed, and an upgrade leaves
  each group's enabled state as the organization set it.

### One compliance answer, shown in three places

- One build takes the groups in effect and the current settings, and produces for every pairing of
  setting and group one of five results: meets the requirement, deviates from it, awaiting the
  organization's confirmation, awaiting an auditor's reading, or not covered by that group. Only the
  first two count towards the compliant and deviating figures. Each result carries its reason, and
  the build carries the time the settings were read.
- The deviation counts on the settings pages, the summary and clause results on the compliance map,
  and the apply preview all read that one build, and a test pins the three to the same set of
  deviating settings.

### The security policy pages, slimmed down

- Each setting shows a label, its control, its unit and one info button. Clause numbers,
  recommended values, non-compliance text and the meaning of a zero value now live in that
  setting's drawer.
- The drawer reads in order: one plain sentence saying what the value decides, one sentence per
  group in effect giving its requirement and the result, who last changed the value and when with
  a link to the record, when a change takes effect, and a longer explanation folded away.
- Each section of a page shows how many of its settings deviate, and a deviating setting carries an
  amber dot with text beside it rather than colour alone. The count opens the compliance map. While
  a value is edited and not yet saved, the count follows the draft and is labelled as one.
- The header of each page lists the groups in effect and offers to apply their values, either for
  one group or for all of them at once.
- Applying shows a preview first, listing only the settings that will change, each with its current
  value, its new value and the group the value comes from. A value already stricter than every
  requirement is left as it is, and a setting whose groups ask for opposite values is described in
  plain words and left for the administrator to decide.

### The compliance map

- A read-only page under the audit group, open to administrators and auditors, with no way to write
  anything from it; one click switches between groups.
- The summary gives six figures in two rows, one row counting clauses and one counting settings, so
  the two units are never added together. A line below them counts the settings outside this
  group's scope.
- A clause expands into its settings: current value, requirement, result, and who last changed the
  value and when, with a link to that record. One filter shows only the deviating clauses, and a
  search finds a setting by its displayed name or by its machine key.
- An auditor reaches a setting's change history in three steps: find the setting, expand its
  clause, follow the record link. The record page opens filtered to that setting.

### Policy group management

- A page under system settings, for administrators, and the only place any policy group is written.
- Adding a requirement starts from the setting: choosing one brings its type, its comparison
  directions, its unit and its legal range into the form, and the form shows the current value
  along with the result the requirement will produce once saved.
- Clauses awaiting the organization's confirmation are confirmed here. Every write on this page
  goes to the operation log with the group, the clause and the values before and after.

### Schedules in words rather than in a schedule string

- Schedules are set with a frequency picker offering daily, weekly, monthly, quarterly, yearly and
  custom, which opens the fields each frequency needs and lists the next three run times as they are
  chosen. Those times come from the service that will run the schedule.
- Credential change plans and rotation evidence report schedules use it. Their list columns read as
  words with the next run time beside them, and the schedule string itself now lives in the custom
  field.
- An existing schedule is read back into whichever frequency it matches, and is kept as it is when
  it matches none of them.

### Upgrading

- **Upgrade note**: the security policy list endpoint no longer returns `pci_value`,
  `epayment_value`, `compliant`, `epayment_compliant` and `strictest_value` on each policy item, nor
  `deviation_count` and `epayment_deviation_count` alongside them. Each item now carries its result
  against every group in effect, and the response names those groups.
- Adds one incremental migration that runs when the backend starts. It creates four tables and one
  index and touches nothing that already exists, so its duration is independent of how much data
  you hold. The built-in groups' content is written by the startup seed, not by the migration.
- Back up before you upgrade. That backup is a complete logical backup and so contains the four new
  tables; section 4.1 of `docs/ops/upgrade-sop.md` covers the way back and what to export first if
  you have built groups of your own.
- Writes to policy groups, reads of the compliance map and schedule previews each record under
  their own audit resource, so they can be searched apart from changes to security policy values.

### Fixes

- Reads the numeric source identifier inside a role-mapping channel value at the integer width of
  the platform the backend was built for. A value that does not fit is rejected as malformed on every
  build, and the parser is covered by tests for round trips, malformed values and the upper bound.

## 1.8.0 — directory groups decide roles (2026-09-09)

### Roles that come from an external group

- Maps a group in your directory or identity provider onto a role in this system. Each rule belongs
  to one source, names the group value and the target role, and can be paused without being deleted.
- Recomputes those roles at every sign-in, from the group information that sign-in carried. An
  account added to a mapped group holds the role from its next sign-in, and an account taken out of
  the group loses it the same way.
- Leaves the roles an administrator assigned alone; mapping only adds. An administrator can also pin
  a role a group granted, after which it no longer follows the group.
- Advances the account's credential generation and ends its other open sessions when a sign-in takes
  a role away. A sign-in that only adds roles leaves open sessions as they are.
- Applies to accounts that sign in through an external source. An account that also has a local
  password keeps only the roles an administrator gave it.

### Sign-ins that carry no group data

- Keeps the roles already granted, and records a recognizable event, when a source is set up to read
  groups but this sign-in could not read them.
- Treats an account the source reports with no groups as a member of none, and withdraws its mapped
  roles.
- Records a skip event on every sign-in through a source that has enabled rules but has not been
  told where to read groups from.
- Asks the administrator to confirm a rule that targets the administrator role, or one on a source
  with no group attribute set yet. The confirmation is recorded with the rule.
- Picks up a right withdrawn at the source at the earlier of two moments: the person's next sign-in,
  or the end of their current web session under the "Web session max hours" policy.

### One page for identity sources

- Merges the identity provider and directory pages into one Identity Sources entry, with the mapping
  rules of each source as a section of its detail page. The two former addresses still resolve.
- Shows each source's address, whether it is enabled, how many rules it has, and when someone last
  signed in through it. The rule section filters by target role.
- Refuses to delete a source that still has mapping rules, and says to remove the rules first.
- States on screen that a mapping takes effect at the person's next sign-in. The user list shows
  whether a role came from an administrator or from a group, and when that account last signed in.
- Keeps the group values observed at each account's last sign-in through an external source,
  presented as reported by that source, for answering "I am in the group but did not get the role".

### Provider settings that explain themselves

- Sets which claim the username, email, and display name are read from, each one blank meaning the
  default already in use. Changing them does not re-identify existing accounts.
- Sets the group claim by name, blank meaning this provider does not let groups decide roles.
- Previews an issuer's discovery document before anything is saved, listing its endpoints and the
  claims it advertises, so key names can be confirmed against the provider.
- Shows the callback address to register at the provider, computed from the deployment's public base
  URL, and says when that base URL has not been set.
- Reports a provider's state on one panel from facts the system has already observed, without dialing
  out when the page loads; re-running discovery and testing the connection are separate actions. The
  directory connection test now also reports whether the group attribute has a value on the sampled
  entries, without returning the values themselves.

### Upgrading

- Adds one incremental migration that runs when the backend starts; it only adds structure, and
  every new setting means "not configured, behavior unchanged" while it is empty, so a deployment
  that configures no source behaves exactly as it did before. Section 2 of
  `docs/ops/upgrade-sop.md` walks through the upgrade steps.
- Back up before you upgrade, and export your mapping rules before any rollback.
- Set the group attribute name on the directory, or the group claim on the provider, before you
  create the first rule. Then add the rules and use the source's status panel and connection test to
  confirm the groups are being read.

## 1.7.1 — the standby takes over from a page (2026-09-08)

### The pages you see before the service is up

- The unseal page is now two columns: the left column holds what you need to know (seal state, the
  warning that a lost master key cannot be recovered, and any condition that applies right now), the
  right column holds the one thing to do, as numbered steps. Conditions such as a cooldown or a
  failed previous unseal appear in a fixed place and no longer push the form down the page.
- The text on these pages is written for someone handling an outage: one sentence per element, the
  action first, and reference material (key formats, generator commands) folded away until opened.
  Nothing an operator needs to decide is removed.

### Taking over on the standby without editing files

- When a second application instance starts against a database whose single-instance lock is held,
  it no longer exits. It stays up in a halted state, serves the guard page, and retries the lock
  every 15 seconds. Nothing is migrated or written while halted.
- The guard page shows who holds the lock, when that session started, and the acknowledgement code.
  To take over, an administrator confirms on the page that the other host is down, retypes the code,
  and signs in with their credentials. The code is checked against the lock holder at the moment of
  submission, so a code copied from an earlier holder is refused with the current one. Repeated wrong
  credentials are throttled.
- After a successful acknowledgement the same process continues its startup; no restart is needed.
  The audit event records the administrator's account. If the lock is released while the page is
  open, the instance starts on its own and the page says so.
- The in-app banner shown while the lock is still held elsewhere is now one line with the time and
  who acknowledged, with the details behind a control. Starting with `INSTANCE_GUARD_ACK` in the
  environment still works and is recorded as before.

### Upgrading

No schema change. The standby procedure in `docs/ops/standby-takeover.md` now describes the page;
the environment-variable path remains for scripted takeovers.

## 1.7.0 — role assignments join the checkpoint chain (2026-09-07)

### Who holds which role is now part of the evidence

- Every audit checkpoint now carries a signed snapshot of the role assignments in force at the
  moment it was sealed. A checkpoint signed by the system attests not only to the operation log
  but also to who was an administrator or an auditor at that time.
- The checkpoint verification page gains a "role assignments" line. It states whether the current
  assignments match what the signed record and the audited changes since then add up to, and when
  they do not, it names the accounts and roles that differ and links to the failure event.
- Every change to a role assignment, whether made by an administrator, at sign-up, or on a first
  single sign-on login, leaves an audit record in the same transaction as the change itself.

### Escalation shows up at the first sign-in

- When an account signs in as an administrator or an auditor, the system compares the live role
  assignments with the signed record before issuing the session. A difference that no audit
  record explains opens a failure event on the spot and, where failure alerting is enabled, sends
  the alert through the configured channel. Sign-in itself is not blocked, so an incorrect alarm
  never locks an administrator out.
- The same comparison runs at every seal and at every verification, so a change made outside the
  application is reported within one checkpoint interval even if nobody signs in.

### Verification tools

- The offline verifier accepts both the previous and the new checkpoint payload versions, so a
  chain that spans this upgrade verifies end to end with the public key alone.

### Upgrading

This release changes the database schema. One migration adds the snapshot columns to the checkpoint
table when the backend starts; existing checkpoints are untouched and keep verifying. Role
assignments are covered from the first checkpoint sealed after the upgrade; the verification page
names the checkpoint the comparison currently starts from. Back up before you upgrade; section 2 of `docs/ops/upgrade-sop.md`
walks through the steps.

## 1.6.0 — a credential library for login secrets (2026-09-07)

### Every login secret in one place

- A new Credentials page lists every login secret the system holds. A credential is either
  dedicated, so it comes and goes with the account on one asset, or shared, so it is named once
  and attached to as many assets as use it. Filter by scope, secret type, protocol, rotation state
  or account name; search by name, account name or asset.
- Each credential keeps its secret as versions, and every asset attached to it shows the version
  it is on. Selecting a credential shows the assets attached to it, which are on the current
  version, and which are marked privileged.
- Create a shared credential, attach it to an asset, detach it, rename it, record the secret a host
  already has, or convert a credential between dedicated and shared, all from the same page. The
  page says at each action whether the host itself is touched.

### Adding and editing an asset

- The asset form offers two ways to log in: a credential dedicated to this asset, or one of the
  shared credentials already in the library. The list shows only credentials that fit the asset's
  protocol and says how many hosts a shared one already covers.
- Editing an asset opens a drawer beside the list with its accounts inline, each showing the
  credential it uses and the version in place.

### Changing a shared secret on every host that uses it

- Start the change and the hosts are worked through in the background, one at a time. Each host
  moves to the new secret once a sign-in with it has succeeded, so hosts already verified use the
  new secret while the rest keep working on the one they had; any host can be retried on its own
  from the page.
- The other mode gives every host its own new password and ends the sharing, moving each host onto
  a credential of its own as it verifies. One host can also be taken out of a shared secret on its
  own, with a random or a chosen new password, verified by signing in before the switch.

### Batch rotation, reports and audit

- The batch rotation mode that gives a whole batch one password now names the resulting shared
  credential, so the hosts that succeed can be changed as a group from the library afterwards.
- The rotation evidence report takes its shared marking from the credential itself and states, for
  each account, the credential it signs in with and the version that host has in place.
- Audit records gain a credential category, so everything done to a credential is queryable as one
  kind of event.

### Upgrading

This release changes the database schema. Two migrations run when the backend starts and move
existing login secrets into the credential library, and a one-time conversion after the KEK is
unsealed merges accounts that already shared one secret into a shared credential. Back up before
you upgrade and keep your current images; section 2 of `docs/ops/upgrade-sop.md` walks through the
steps and the two log lines that confirm the conversion is complete. Creating an account by copying
another asset's credentials is replaced by attaching a shared credential.

## 1.5.0 — batch password rotation by account name, and a standby application host (2026-09-06)

**This release changes the database schema.** The migration
`20260905_account_batch_rotation` runs when the backend starts. It adds one table for
batch rotations and a batch reference to the rotation record and candidate tables. Nothing
is rewritten, so the first start after the upgrade takes about as long as usual, and the
rotation records you already have stay marked as coming from a plan.

**Back up before you upgrade and keep your current images.** Section 2 of
`docs/ops/upgrade-sop.md` lists what to record before stopping the old version and what
to check afterwards. To go back, restore that backup with the previous images. That does
not undo a batch you ran after the upgrade: the hosts keep the passwords it set, and the
record of which of them share one is gone. Export the batch list before rolling back.

### Rotate one account name across many hosts

- A new page under Assets lists every asset that has an account with the name you pick,
  grouped by rotation state. Tick the ones you want, or a whole group at once, and start
  the rotation from there. Each host is rotated and recorded on its own, so one that fails
  or cannot be verified does not hold up the rest.
- Two password modes. By default every host gets its own random password. You can instead
  give the whole batch one shared password, in which case the hosts that succeed end up in
  a single credential group and the rotation evidence report marks that credential as
  shared. The dialog states this before the batch starts.
- The rotation evidence report now shows which records came from a batch and which from a
  scheduled plan.
- A batch rotates a host the same way a scheduled plan does, verification included, on
  Linux and on Windows local accounts. Plans you already have are untouched.

### A standby application host

- A new compose overlay, `docker-compose.external-database.yml`, runs the stack against a
  PostgreSQL server you operate elsewhere. With the database off the application host, a
  second prepared host pointed at the same database can take over while the first one is
  down.
- `docs/ops/standby-takeover.md`, in English, Traditional Chinese and Japanese, covers what
  the standby needs in advance and how the takeover runs, including the way the
  single-instance guard behaves while the old host still holds its lock. It also states the
  boundary: an unplanned takeover leaves behind the recordings on the failed host's disk
  and the audit rows that had fallen back to files there.
- The quick start script leaves `DB_PASSWORD` alone when an external database is
  configured, and stops with a message when the value is missing instead of generating one.

### The audit queue is drained at shutdown

- Audit rows still waiting in the in-memory queue when the service is asked to stop are
  now written out before it exits. If the database does not answer within the shutdown
  budget, the rows go to the audit fallback file where that is enabled and are counted as
  lost where it is not, the number not confirmed written is logged, and the process exits
  with a non-zero code.
- Keep the container stop grace period at ten seconds or more, since the drain runs inside
  it. `docs/ops/upgrade-sop.md` gives the shutdown budget and the two log lines to look for
  when stopping the backend.

### The graphical protocol daemon runs with fewer privileges

- The guacd container now drops every Linux capability, refuses privilege escalation, and
  runs on a read-only root filesystem, with two writable areas in memory that RDP drive
  redirection and the RDP library need. The compose file sets this, so it applies to any
  image you put in that slot.
- The backend waits for guacd to pass its health check before starting, so the first
  graphical connection after a cold start no longer races the daemon coming up.
- `docker/guacd/Dockerfile` and `docs/ops/deployment-topology-limits.md` state the three
  things an image in that slot has to provide, so you can build or choose your own.

### Fixes

- Reloading the browser on the Assets page no longer returns the web server's own 403
  page. That address collided with a directory in the built frontend; it now falls through
  to the application like every other page.

## 1.4.1 — the approvals card follows approval rights (2026-09-04)

No schema change. No migration runs.

- The pending-approvals card on the dashboard and the badge in the sidebar now follow the
  same rule the server applies to the approval endpoints: holding the approver role, or
  belonging to an approver group. An account with neither no longer sees the card, so a
  count it could never read no longer appears as a zero.
- Members of an approver group who do not hold the approver role see the card and its
  count, matching what the approvals page already let them do.
- Gaining or losing approval rights takes effect on the page that is open: the card
  appears or disappears with it, and the sidebar stops asking for a count once the rights
  are gone.

## 1.4.0 — https out of the box (2026-09-04)

No schema change. No migration runs.

**The published ports change.** The stack now serves https on 443 and redirects plain
http on 80 to it, where it previously served http on 80 only. A host already running
something on 443 takes a different pair through `TLS_HTTPS_PORT` and `TLS_HTTP_PORT` in
`.env`, and the address then carries that port. If you started a reverse proxy container
of your own alongside a previous version, stop it before upgrading so it does not hold
the ports the built-in one now publishes.

### The production stack terminates TLS itself

- `docker compose up -d` brings up a reverse proxy in front of the frontend: 443 inside
  the network with TLS 1.2 and above, HSTS, WebSocket forwarding for terminal and
  graphical sessions, and a redirect from http. The proxy is a service like any other, so
  `ps`, `up -d`, `down` and the upgrade procedure all cover it.
- The host name comes from `TLS_DOMAIN` in `.env` and is substituted into the proxy
  configuration at startup, so the configuration file itself needs no editing. Point
  `PUBLIC_BASE_URL` at the same host over https.
- `bash scripts/quickstart.sh` fills in the host name, the addresses of the machine and
  the https base URL when they are missing, and prints the address to open along with the
  link to download the certificate authority. With `--up` it also names whatever already
  holds the http or https port, before it starts anything.
- The built-in proxy is trusted for source addresses out of the box: quickstart sets
  `TRUSTED_PROXIES` to the Docker subnet the stack runs on, so the audit log and the
  sign-in rate limit see the address of the client rather than the address of the proxy.

### Certificates: generated for you, or your own

- `TLS_MODE=selfsigned`, the default, generates a local certificate authority and a
  server certificate on the first start and keeps them in `tls/`. The certificate covers
  the host name in `TLS_DOMAIN` plus any addresses listed in `TLS_IP_SAN`. The proxy
  publishes the CA certificate at `/custodexa-ca.crt`: install it on the machines that
  connect, through group policy, MDM or by hand, and browsers show the site as trusted.
  The CA private key stays on the host and never enters the proxy container.
- `TLS_MODE=provided` takes `tls/fullchain.pem` and `tls/privkey.pem` from your own CA. A
  missing file stops the start with a message naming it, and the rest of the system is
  untouched.
- Certificates already in `tls/` are kept as they are on every later start. Replacing them
  means deleting the files and starting again.
- Need settings the shipped proxy configuration does not cover? Copy
  `docker/reverse-proxy/nginx-tls.conf.template`, edit the copy, and point
  `TLS_NGINX_TEMPLATE` at it.

### Deployments with their own ingress

- Already running a load balancer or reverse proxy in front? Start with
  `docker compose -f docker-compose.yml -f docker-compose.external-ingress.yml up -d` and
  the built-in proxy stays out of the way while the frontend publishes plain http on 80
  for your ingress. Setting `COMPOSE_FILE` in `.env` makes that the default for every
  later command. The contract for such an ingress is unchanged and is written out in
  `docs/QUICKSTART.md`.
- Two settings belong to that ingress: forward the Host header with the port people
  connect to, which is what lets the backend recognise a same-origin request, and set
  `TRUSTED_PROXIES` to the ingress address so requests are attributed to the client.

### Documentation in three languages

- The README, the quickstart, the security policy, the contribution guide, the settings
  reference and the four operations procedures now read in English at the top level, with
  Traditional Chinese under `docs/zh-TW/` and Japanese under `docs/ja/`. Each file links
  to its counterparts, and `docs/README.md` indexes all three.

## 1.3.1 — spreadsheet-safe CSV files in audit exports (2026-09-04)

No schema change. No migration runs.

### Event reports and evidence bundles

- Every CSV file inside an event report or an evidence bundle now applies the same
  formula-escaping rule as the query console export and the rotation evidence report.
  A text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a
  leading apostrophe, so a spreadsheet shows it as text instead of running it as a
  formula. Plain numbers, including negative ones, are written as they are.
- The manifest of each package records that this rule was applied, and the export
  dialog says so before you download. For the exact original text of a command, use
  the record reference in the file to look the record up in the system.

## 1.3.0 — password rotation for Windows local accounts (2026-09-03)

**This release changes the database schema.** The migration
`20260904_windows_local_account_rotation` runs when the backend starts and adds six
columns to the assets table. Existing rows are not touched.

**Back up before you upgrade and keep your current images.** Section 2 of
`docs/ops/upgrade-sop.md` lists what to record before stopping the old version and
what to check afterwards. To go back, restore that backup with the previous images.
Rotation channel settings made after the upgrade, including uploaded CA
certificates, are not in it, so note them down first.

**Nothing changes until you set it up.** SSH assets keep rotating as before. RDP
assets start rotating once an administrator gives them a rotation channel.

### Windows hosts join password rotation

- Rotation plans now cover Windows local accounts. Pick the Windows assets in a plan
  and the product rotates each account over the channel set on the asset, on the same
  schedule and with the same records as your Linux hosts.
- Two ways to reach a Windows host. WinRM, for hosts that already have remote
  management on. SSH to PowerShell, for hosts that run OpenSSH Server. Both use one
  script, so the outcome looks the same whichever you choose.
- WinRM traffic is always NTLM with message level encryption, over http and https
  alike. Https adds server certificate verification with your choice of trust: the
  operating system store, a CA certificate uploaded on the asset, or none for lab
  hosts.
- Each account rotates itself. It logs in with its own credentials, sets the new
  password, then confirms on the host that the new password works before the product
  commits it. If that confirmation fails, the script restores the old password on the
  spot, so the host is never left with a password nobody knows.
- Passwords travel on standard input only. They never appear on a command line, in
  the script text, in logs, or in records.
- Execution records show which channel was used and, when something goes wrong, a
  reason you can act on in all three languages.

### Setting it up

- Asset form: RDP assets get a rotation channel section with the WinRM transport,
  port and certificate options, or the SSH port for PowerShell. SSH assets get a
  switch that marks the host as Windows OpenSSH.
- Plan form: the asset list shows each asset's channel, so you can see at a glance
  which hosts a plan will reach.
- Transmission inventory: assets rotating over WinRM appear as their own row, and the
  asset risk badge shows when a channel runs over http or skips certificate
  verification.

### Target host requirements

- Enable the WinRM service and listener, set `LocalAccountTokenFilterPolicy` to 1,
  leave `AllowUnencrypted` at false and Basic authentication off, and provide a server
  certificate for https. For the SSH channel install OpenSSH Server; cmd or PowerShell
  as the default shell both work. Account names follow the Windows rules for local
  accounts, so a name with spaces, non-ASCII characters or `@` rotates like any other.
  The full checklist is in `docs/ops/upgrade-sop.md`.

### Login credentials stay out of browser storage

- The credential a browser uses to call the API now lives only in the memory of the
  open page. Closing the tab discards it, and nothing is left behind on disk.
- Reloading a page or opening a new tab restores the session from the session cookie,
  so the page you were on is the page you come back to.
- Logging out in one tab logs out every tab of that browser.
- Watching a live session and joining a shared session now open the same way a
  terminal does: the page asks for a single-use ticket first, so no login credential
  ever appears in a WebSocket address.
- One thing to check before you upgrade: if your deployment is reached over plain
  http, turn off the "mark the session cookie as Secure" policy on the security
  policy page. On an existing deployment the environment variable no longer changes
  it, because that value only seeds the policy on the very first start. A browser
  will not keep that cookie over http, and without it a reload sends the user back to
  the login page. The login page explains this when it happens, and
  `docs/ops/deployment-topology-limits.md` covers the two ways to resolve it.

### Dependencies

- New backend dependencies: `github.com/masterzen/winrm` for WS-Management messages
  and `github.com/bodgit/ntlmssp` for NTLM.

## 1.2.5 — evidence that credentials are being rotated (2026-09-03)

**This release changes the database schema.** One migration,
`20260903_rotation_evidence_report`, runs when the backend starts. It adds columns to
three existing tables and creates one table. Existing rows are not rewritten, so the
first start after the upgrade takes about as long as usual.

**The backend image is about 21 MB larger.** Reports are rendered as PDF with a font
that covers Traditional Chinese and Japanese, and that font is compiled into the
backend binary. Allow for it when you pull images.

**Back up before you upgrade, and keep the images you are running now.** What to
record before you stop the old version, and what to check afterwards, is section 2 of
`docs/ops/upgrade-sop.md`. Going back means restoring the pre-upgrade backup with the
previous images. Report schedules and policy values set after the upgrade are not in
that backup, so write them down before going back.

**Nothing changes until you set it up.** The new policy value ships as zero, which
means off; plans carry no override; with no schedule defined, no report is produced.

### Rotation evidence

- A rotation evidence page lists every asset account the system holds, with the
  maximum credential age that applies to it, where that number comes from, when it was
  last rotated successfully, how many days are left, and a status. Administrators and
  auditors reach it from the audit group in the sidebar.
- Each account carries one status: unverified candidate, no policy set, no rotation
  record, overdue, due within thirty days, or compliant. An account the system holds no
  successful rotation for is reported under its own count rather than as overdue.
- Two compliance rates sit side by side. One leaves accounts without a record out of
  the calculation; the other counts them as not compliant. Each carries the sentence
  that defines it, and when there is nothing to divide by, the page says the rate does
  not apply instead of showing zero percent.
- The population is the asset accounts registered in the system. The product reads its
  own records rather than scanning target hosts, and every output states that.
- A report covers the whole system, one asset node together with everything below it,
  or the accounts one rotation plan reaches.
- A report is delivered as a package: a PDF to read, two CSV files to work with, a manifest
  listing every file with its checksum, and a signature over the manifest. The manifest
  is written last, so a package without one is incomplete and is not evidence. CSV files
  open in a spreadsheet with the right encoding, and cells a spreadsheet would run as a
  formula are rewritten.
- Reports are written in Traditional Chinese, English, or Japanese. Dates carry their
  time zone offset in every language.

### Scheduling and delivery

- Administrators can define report schedules, each with its own timetable, scope,
  retention period, and language. Consecutive reports from one schedule cover
  consecutive periods that meet end to end, across restarts and missed runs alike. A
  schedule can also produce a report immediately, which counts as that period arriving
  early.
- Any account holding audit view permission can produce a report on demand for a period
  it chooses.
- The downloads page now has two tabs. My exports holds the evidence packages the
  account requested itself and behaves as before. Rotation reports lists report
  packages and is shared: any account with audit view permission can list and download
  them, because a report carries no recordings, no clipboard text and no credential
  material, and because a scheduled report has no requester to bind to. Evidence
  packages stay bound to the account that asked for them, and every download is audited
  with the file checksum.
- Report packages are written to the same directory as evidence packages and are kept
  for the retention period their schedule sets, which can be much longer than the 24
  hours an evidence package lives. That directory is still not a backup target: a
  report restates facts held in the database, and producing one again after a restore
  gives a fresh package with its own generation time and signature. Size the disk for
  the reports you schedule.
- The export directory sits inside the backend container and starts empty every time
  the container is rebuilt. Mount it as a volume, or turn on offsite storage, to hold
  report packages for the whole retention period their schedule sets.

### Credential policy

- A security policy sets the maximum age for asset account credentials, in days. It
  ships as zero, which means off, and it feeds the rotation evidence report. Platform
  user passwords keep their own separate settings. The PCI DSS figure is shown on the
  policy page as a reference value, because requirement 8.6.3 asks each organization to
  set this frequency from its own targeted risk analysis instead of naming a number.
- A rotation plan can override that figure for the accounts it covers. Where several
  plans cover one account, the report takes the strictest and names all of them.

### Shared credentials

- Creating an asset account by copying another marks both as sharing one credential,
  and the report shows the mark. A successful rotation clears it for that account, and
  once a single account is left holding the mark, it clears there too. The mark states
  what the system observed: a credential edited by hand keeps whatever mark it had, and
  accounts copied before this release carry none.

## 1.2.0 — a query console for database assets, and a sign-in notice (2026-09-02)

**This release changes the database schema.** Two migrations run when the backend
starts. `20260826_db_query_console` adds columns to three existing tables for the
query console; it does not rewrite existing rows. `20260903_security_policies_value_text`
widens the column that stores policy values so a sign-in notice fits. The first start
after the upgrade takes about as long as usual.

**Back up before you upgrade, and keep the images you are running now.** What to
record before you stop the old version, and what to check afterwards, is section 2
of `docs/ops/upgrade-sop.md`. Going back means restoring the pre-upgrade backup
with the previous images: neither migration has a production rollback path. A
sign-in notice written after the upgrade is not in that backup, so copy the text
from the security policy page before going back.

### Query console

- Database assets on MySQL, PostgreSQL, and SQL Server open in a query console, a
  workspace tab beside the terminal. The backend connects with its own database
  driver using the credentials it holds for the asset; no client program runs, and
  the browser never receives the credentials.
- Every statement is written to the audit trail before it executes. Each entry
  records the target database, the outcome (completed, error, blocked, cancelled,
  timed out, partial, or unknown effect), row counts, and the transaction state
  afterwards. If the audit entry cannot be written, the statement does not run.
  Command blocking and alert rules apply to console statements the same way they
  apply to terminal sessions.
- Console sessions are transcribed and play back in the session viewer. The
  transcript carries statements and result summaries, not result rows. Error
  messages returned by the database are kept as received and may contain data
  fragments.
- An asset can carry a list of allowed databases. The object tree then shows only
  those, and a statement aimed elsewhere is refused and recorded. Changing the
  list takes effect on the next statement.
- Result sets export as CSV when the file download policy allows it. The backend
  streams the file, records every export with its size and checksum, and rewrites
  cell values that a spreadsheet would run as formulas.
- The command audit page filters by outcome, target database, and error code.
  Session detail lists the facts recorded for each statement.
- A user can hold up to four console sessions at once, and a deployment up to
  sixty-four. Capacity notes are in `docs/ops/deployment-topology-limits.md`.

### Sign-in notice

- Administrators can set a title and a text under security policies. The sign-in
  page shows them above the credential form, as plain text, on every step of
  signing in. Leave the text empty and nothing is shown. Anyone who reaches the
  sign-in page can read the notice, so keep internal details out of it. Changes
  are audited with the full text before and after.

### Interface

- The message shown when the site is opened over plain HTTP is now two short lines.
- The sign-in page scrolls when its content is taller than the window, so small
  screens reach the form.

## 1.1.2 — a cleaner look across the interface (2026-09-02)

No schema change. No migration runs.

### Interface

- Icons across the sidebar, the dashboard, and the workspace toolbar were
  redrawn from a single open-source icon set. Entries that used to share an
  icon now each carry their own, so pages are easier to tell apart at a glance.

## 1.1.1 — the upload worker starts when off-site storage is first configured (2026-09-01)

No schema change. No migration runs.

### Off-site storage

- On a deployment that started without off-site storage configured, saving the
  configuration for the first time now starts the upload worker immediately.
  Before this fix the worker only started with the backend, so recordings queued
  after the first save waited until the next restart. Confirming a storage
  switch starts it the same way.
- One follow-up is recorded: upload queue metrics registered at startup appear
  after the next restart when the worker was started this way. Queue state on
  the settings page is not affected.

### Copy

- Traditional Chinese wording pass across the interface.

## 1.1.0 — off-site evidence storage (2026-09-01)

**This release changes the database schema.** One migration runs when the backend
starts: `20260825_evidence_offsite`. It creates two tables that track off-site
storage and adds tracking columns to sessions and export jobs. It does not rewrite
existing rows, so the first start after the upgrade takes about as long as usual.

**Back up before you upgrade, and keep the images you are running now.** What to
record before you stop the old version, and what to check afterwards, is section 2
of `docs/ops/upgrade-sop.md`. Going back needs both the pre-upgrade backup and the
previous images: the migration's `Down` removes the tracking tables and has no
production entry point, so restoring the backup is the only supported way back.

**A deployment that does not configure off-site storage behaves as before.** The
feature stays off until a storage target is saved.

### Off-site evidence storage

- After a session ends, its recording uploads to object storage you configure:
  an S3-compatible service (AWS S3, MinIO, and others) or Google Cloud Storage
  through its native API. Evidence packages upload the same way once packing
  finishes. Uploads retry with backoff, and failures are visible on the settings
  page with a per-item retry.
- Retrieval verifies before it serves. When the local copy is gone, playback and
  downloads fetch the object, check its SHA-256 against the value recorded at
  upload time, and refuse to serve content that does not match. Browsers never
  receive storage URLs; the backend streams everything.
- Configuration lives in the admin UI under system settings. Credentials are
  envelope-encrypted with the platform key hierarchy and are write-only: once
  saved they do not appear in any response, log, or audit entry. A connection
  test runs against the values in the form before saving.
- Changing the storage target is a confirmed switch. The previous configuration
  is kept as a retired generation, objects uploaded under it stay readable
  through their original provider and credentials, and credentials of a retired
  generation can be revoked individually.
- Environment variables can seed the initial configuration on the first start of
  a new deployment. After that, management is in the UI.
- Immutability, versioning, and expiry of remote objects belong to the bucket
  settings of the deployment. The product never deletes remote objects; when the
  recording retention policy expires a recording, it clears the local copy and
  the database tracking only. Recommended bucket settings for both providers are
  in `docs/ops/backup-and-restore.md`.
- A local cache setting can clear local copies early once uploaded; playback then
  streams from object storage. Uploads, retention expiry, integrity mismatches,
  and configuration changes all write audit entries, and queue state is exposed
  as metrics.

## 1.0.7 — how the frontend image installs its dependencies (2026-08-27)

No schema change. No migration runs. A running deployment behaves the same as 1.0.6.

### Building from source

- Both Node stages of the frontend image install with `npm ci --ignore-scripts`. The
  install follows the committed lock file exactly, and package install scripts do not
  run during the build. Building from a tree whose lock file and `package.json`
  disagree now stops with an error instead of resolving new versions on its own.

## 1.0.6 — first sign-in password change for accounts an admin creates (2026-08-26)

No schema change. No migration runs.

### Accounts an admin creates

- An account created through user administration now asks for a new password at
  first sign-in. The person signing in with the initial password sets their own
  password and goes straight to the system. This applies to every account an admin
  creates.
- Accounts created before this version are unchanged.

## 1.0.5 — source address forensics, encrypted clipboard auditing, and a check for a second instance (2026-08-26)

**This release changes the database schema.** Two migrations run when the backend
starts: `20260824_audit_export_jobs` and `20260826_source_ip_forensics`. The second
one also backfills a per-account baseline of the source addresses already seen, so
on a long audit history the first start takes longer than usual.

**Back up before you upgrade, and keep the images you are running now.** What to
record before you stop the old version, and what to check afterwards, is section 2
of `docs/ops/upgrade-sop.md`. Going back needs both the pre-upgrade backup and the
previous images: the source address migration has a `Down` that destroys data and
no production entry point, so restoring the backup is the only supported way back.

**If you put the new version's source tree in a different directory, set
`DATA_PATH` to an absolute path**, or point it back at the original data directory,
before starting it. A relative `DATA_PATH` resolves against the directory the
compose file sits in, so a new tree beside the old one gets an empty data
directory. The backend starts on it without complaint, builds a fresh database, and
the first five checks in section 2.7 still pass. In the log, an existing deployment
should never print `執行 migration: 20260816_schema_baseline` followed by `baseline
schema 已建立`. Stop it before anyone signs in. Section 2.5 of the upgrade SOP has
two queries that settle it without reading the log.

### Source address forensics

- The auditor workbench has a third pivot: source address. Picking an address shows
  what that address did across all six event sources, with every row naming both
  the account and the asset.
- Events and session spans under the person and asset pivots carry the source
  address. Where there is none the row says so and gives the reason: the event had
  no client (`system`), the address could not be resolved (`unresolvable`), or the
  record's session is gone (`session_missing`). An address is never inferred.
- The filter row takes an exact source address, and the reserved value `unknown`
  selects the rows that have none.
- Addresses on the person and asset pivots link into the address pivot, carrying
  the current time window and category selection. Alert rows carry the source
  address of their session and link into the address pivot for the day the alert
  fired. An address is not a link to itself, and an unknown source is not a link.
- Command, alert and clipboard rows have no address of their own; theirs comes from
  the session they belong to: the address that session was opened from, not a
  per-request sample. The workbench labels which rows carry their own address and
  which inherit it from a session.

### Allowed source networks, per account

Decide how a source address is determined before turning this on. Without
`TRUSTED_PROXIES` set, only the socket peer is trusted and forwarding headers are
ignored. Behind a reverse proxy, a load balancer or a CDN, that means every
request looks like it came from the proxy, so a list of user networks locks everyone out
and a list holding the proxy address admits everyone behind it. The same address is
the one the workbench records and the one the new address alert watches.

- An account can carry a list of allowed source networks. An empty list means no
  restriction. IPv4 and IPv6 CIDR are both accepted, a bare address counts as `/32`
  or `/128`, and a list holds up to 32 entries.
- The list is enforced when a browser signs in, when MFA is completed or enrolled,
  when a forced password change completes, on the OIDC token exchange, when a
  session is refreshed, when a connection ticket is issued, and again when that
  ticket is redeemed: for the text terminal and for the graphical protocols.
  Tickets carry no address: each point reads the current source and the current
  list.
- The list also covers an account setting up, enabling or disabling its own second
  factor, and changing its own password. Three administrator actions on another
  account, resetting its password, unlocking it and clearing its enrolled second
  factor, are judged against the administrator's own list rather than the target
  account's.
- A refusal answers with a machine-readable code and nothing more. The address that
  was refused and the rule it failed go to the audit log.
- A session refresh refused this way does not consume the credential.
- Tightening a list does not cut anyone off at once. An access token already issued
  stays usable for the rest of its lifetime, at most 15 minutes, and a protocol
  session already open runs to its own end. The next refresh is refused and the
  next connection is blocked. Tell the people affected before tightening; without
  warning the symptom reads as a fault.
- If a stored list cannot be read or parsed, the request is refused rather than
  treated as an empty list, and the failure is raised on the audit failure panel.
- The user list carries a tag per account saying whether it is restricted or holds
  a list equivalent to no restriction. The user form validates entries as they are
  typed, and says when a list is equivalent to no restriction (`0.0.0.0/0`, `::/0`)
  while still storing it. When the list about to be saved does not contain the
  address the administrator is working from, the form says so before saving, and
  still lets it be saved.
  Another administrator can put the list back from the user form. When there is no
  other administrator, `docs/QUICKSTART.md` has the offline database step.
- An OIDC token exchange refused by this policy records the refusal only; no
  successful sign-in is written alongside it.

### New source address alerts

- The first connection an account opens from an address it has not been seen at
  before raises one alert, delivered through the existing alert channels. The same
  account and address does not raise it again.
- The baseline is built during the upgrade from existing session history and
  successful sign-in records, so addresses already in use do not fire on the first
  start.
- Signing in from a new address, as opposed to opening a connection, records the
  address and an audit entry, without an alert.

### Running a second instance

Custodexa runs as a single instance. The backend now checks that for itself.

- A second instance started against the same database does not come up. It stops
  before any migration runs. The log names the host and process holding the lock,
  prints a confirmation code, and gives two commands for getting out of it.
- To start it anyway, set `INSTANCE_GUARD_ACK` to that confirmation code. A code
  belongs to one holder, so a code left over in the environment from last time does
  nothing. Starting this way writes an audit event, raises a metric, and puts a
  banner in the interface that nobody can dismiss.
- The banner is up whenever this instance is not alone: it was started with
  `INSTANCE_GUARD_ACK`, it lost the lock while running, or it holds the lock and
  sees other instances of this version or later on the same database. A metric
  counts how many it sees. Nothing is refused in any of these states, and the
  banner comes down once the instance is alone again.
- An instance that loses the lock while running keeps serving and keeps trying to
  take it back, and says so in a log line and an audit event. It does not fence
  anything off.
- `GET /api/v1/seal/status` carries an `instance_guard` field for the banner, and
  `GET /api/v1/instance-guard` returns the detail for administrators. Four
  `custodexa_instance_guard_*` metrics were added. `/health` is unchanged.
- **What this does and does not do:** it makes a second instance impossible to
  start without someone noticing, and it leaves audit evidence when someone starts
  one anyway. It does not prevent a second instance from running, and it does not
  protect against the data problems two instances cause; whoever confirms the start
  carries those. The check only works when both instances are this version or later.
  On the first upgrade the old instance holds no lock, so the new one taking it
  does not mean the old one has stopped. Check that yourself.

### Clipboard content and evidence packages

- Clipboard content is stored envelope-encrypted, under the same scheme as stored
  credentials. The list view returns the facts about each entry rather than its
  content; opening one entry decrypts it and writes its own audit record. If that
  record cannot be written, the content is not delivered.
- On a graphical session that does not allow sending, returning focus to the window
  no longer pushes the local clipboard to the remote, and no clipboard event is
  written for it.
- Session detail has a clipboard card, and a clipboard event in the workbench
  timeline leads to it with the recording positioned at the same moment.
- Evidence bundles now carry clipboard content, and the manifest lists it. Event
  reports are unchanged.
- Bundle export runs in the background: it is requested, then packaged, and the
  artifact is kept for 24 hours. Only the account that requested a bundle can
  download it; another account holding the same permission gets a 403. Requests,
  packaging and downloads are all audited, and finished job records are cleared
  after 30 days. Event reports are still produced synchronously. The existing
  synchronous export endpoint now refuses a bundle request outright instead of
  producing one, so a caller that used it for bundles has to move to the job
  endpoint, and the kind of package wanted is named by a new `pack` parameter.
- Packaged bundles are written to a directory inside the backend container,
  `/var/lib/custodexa/exports` unless `EXPORT_ARTIFACT_PATH` names another one. It
  is not bind-mounted, so it does not outlive the container, and it holds decrypted
  clipboard text and recording bytes. It is deliberately not a backup target;
  `docs/ops/backup-and-restore.md` says why it should not be copied elsewhere.
- A downloads page under Audit lists the bundles an account has requested and the
  state each one is in.
- The workbench layout was reworked: the event table is the main pane with a single
  scrollbar and a filter row that stays put, the session overview groups by asset
  with a per-session layer underneath it, and the category panel folded into the
  filter row. The retention coverage notices that used to sit as a standing banner
  now hang off the category chips, with the wording unchanged, and the page's
  explanatory text moved behind a question mark button. Export is now two buttons,
  one for the event report and one for the evidence bundle, instead of one, and the
  time scale no longer stays put while the list scrolls.
- Outside the workbench, the sidebar's collapse button moved from the bottom of the
  sidebar into the header row beside the product name, where a long menu can no
  longer push it below the fold. It is in that position on every page.

### Database

- `20260824_audit_export_jobs` creates the `audit_export_jobs` table and three
  indexes, one of them a partial unique index that keeps the same filter from being
  queued twice by one requester while it is pending or running.
- `20260826_source_ip_forensics` adds `users.allowed_cidrs`, creates the
  `user_source_ips` baseline table, adds indexes on `sessions (client_ip,
  start_time)` and on `user_source_ips (client_ip, last_seen_at)`, widens the
  `command_alerts.kind` check constraint to accept `new_source_ip`, and backfills
  `user_source_ips` from session history and successful sign-in records.
- Converting existing clipboard rows to encrypted storage is not part of either
  migration: it needs the key encryption key, so it runs after unsealing. On a
  deployment that unseals through the UI it therefore happens at unseal, not at
  startup. The conversion rewrites every row and drops the plaintext column in one
  transaction; if a row fails, nothing is dropped and it is retried on the next
  start. A database created fresh by this release is already in the final shape.
- `docs/DB_SCHEMA.md` describes all of the above.

### Documentation

- `docs/ops/upgrade-sop.md`: going back needs the backup *and* the previous images,
  so those images are tagged before the new build takes over `latest`; the row
  counts to write down before backing up; the absolute-`DATA_PATH` warning; and a
  new section on confirming, after the upgrade, that you are looking at your own
  data.
- `docs/ops/backup-and-restore.md`: a deployment that unseals through the UI
  returns to sealed when the backup finishes, and the audit queue metric does not
  exist while sealed. The key inventory is four fingerprints, not three. The
  directory that holds packaged bundles is named there as a temporary location that
  is not a backup target, and as one that holds decrypted content.
- `docs/ops/deployment-topology-limits.md`: what the backend does when it finds a
  second instance, what it asks you to confirm, and what that confirmation does
  not buy you. It also covers how a source address is determined behind a proxy,
  which ways in an allowed-network list closes, and what to do before tightening
  one.
- `docs/QUICKSTART.md`: the offline database procedure for an administrator locked
  out by an allowed-network list, including the fact that those statements are not
  audited by the product. The offline SQL now states outright that `$1` and `$2` are
  placeholders to substitute by hand; `psql` will not do it for you.
- `docs/API_SPEC.md` covers the new endpoints, parameters and response fields.
- Where the operations documentation described behavior the system does not have,
  it was corrected; the entries above are the ones that change what an operator
  does.

## 1.0.4 — comment and documentation edits (2026-08-24)

No functional changes. Behavior, API surface, configuration keys and database
schema are identical to 1.0.3, and no migration runs on startup. Upgrading is a
rebuild and nothing else.

### Documentation

- Source comments across the backend and frontend were edited for readability.
  Where a comment explained a trade-off, the explanation stayed and only the
  shorthand around it changed.
- `CONTRIBUTING.md` folds the note on where behavior is authoritatively
  described into the existing checklist: `openspec/specs/` governs, and a
  comment that disagrees with a spec is the comment that is wrong.
- The column notes in `docs/DB_SCHEMA.md` now read on their own: each one
  carries its reasoning in the note itself rather than pointing at a section
  number.

## 1.0.3 — the session cookie's Secure attribute becomes a policy (2026-08-22)

Whether the session refresh cookie carries the `Secure` attribute is now a setting
on the Security Policies page, and it ships turned on. Saving it takes effect on
the next sign-in; no restart.

**If you serve Custodexa over plain HTTP**, turn this policy off. Leaving it on
means the browser will not keep the cookie, so everyone is sent back to the sign-in
page about every 15 minutes. The system will not change the setting for you: the
sign-in page tells the user what is happening, and the Security Policies page
tells an administrator how to handle it.

`AUTH_REFRESH_COOKIE_SECURE` now only seeds the policy the first time the backend
starts, the same way the `LDAP_*` variables work. Editing it afterwards does
nothing; change the policy instead.

### Changed

- The `Secure` attribute follows the `refresh_cookie_secure` policy. On a first
  start the seed value comes from `AUTH_REFRESH_COOKIE_SECURE` if set, otherwise
  from the scheme of `PUBLIC_BASE_URL`, otherwise it is on. Every fallback path,
  including an unreachable policy store, resolves to on.
- Sorting in audit log queries builds the ORDER BY clause out of column names
  taken from a fixed list rather than out of the request.
- Local user lookup parses uid and gid with an explicit bit size, so a value too
  large to represent is rejected at the parse step.

### Notes

- On `http://localhost`, Chromium and Firefox still accept a cookie marked
  `Secure`; the WebKit build behind Safari does not. Local development in Safari
  needs the policy off.

## 1.0.2 — session cookie and audit query hardening (2026-08-22)

Browsers now hold the session refresh credential in an httpOnly cookie rather than
in local storage. Sessions do not carry across the upgrade: everyone signs in once
after you deploy this.

If you serve Custodexa over HTTPS, set `PUBLIC_BASE_URL` to the public https
address, or set `AUTH_REFRESH_COOKIE_SECURE=true` when TLS terminates further out
and that variable cannot carry the public address. The startup log states which
value is in effect and where it came from.

### Security

- The session refresh credential is issued as an httpOnly, `SameSite=Strict`
  cookie scoped to `/api/v1/auth/`. It no longer appears in response bodies and
  the browser no longer stores it; the frontend clears any value left over from
  an earlier version at startup. Access tokens continue to travel in the
  `Authorization` header and are not read from cookies.
- Audit log queries check the `sort_by` and `sort_order` parameters against a
  fixed column list before building the query.
- Integer parsing in configuration, pagination cursors and local user lookup
  rejects out-of-range input at the parse step rather than after conversion.
- A malformed `SEAL_UNSEAL_COOLDOWN_THRESHOLD` refuses startup instead of falling
  back to the default.

### Changed

- The version reported by `/health` is injected at build time from the `VERSION`
  file, which a test keeps in step with this changelog.

### Documentation

- The environment template is written in English, with Traditional Chinese and
  Japanese reference translations under `docs/`. The template remains the one file
  you copy to `.env`.
- QUICKSTART covers the refresh cookie's `Secure` derivation alongside the TLS
  reverse-proxy walkthrough.

## 1.0.1 — dependency security updates (2026-08-21)

No product code changes. Rebuild your images to pick these up.

### Security

- Frontend dependencies updated to resolve all open advisories: lodash and
  lodash-es 4.18.1, axios 1.18.0, flatted 3.4.4, minimatch 3.1.5, ajv 6.15.0,
  nanoid, postcss, form-data, js-yaml, and the Vite toolchain (Vite 8,
  plugin-vue 6). `npm audit` and GitHub dependency alerts are clean after
  this release.
- Backend: `github.com/Azure/go-ntlmssp` updated to v0.1.1.
- Verified against the full backend and frontend test suites and the
  production image build.

### Documentation

- QUICKSTART now walks through a minimal TLS reverse-proxy setup step by step
  (nginx container, certificate mounts, WebSocket upgrade verification).
- Public-facing prose reworked to read naturally; commands, procedures, and
  capability claims unchanged.

## 1.0.0 — initial public release (2026-08-21)

First public release under AGPL-3.0.

### What's in 1.0.0

- Browser-based access to SSH (native web terminal), RDP / VNC, database web CLIs
  (MySQL / PostgreSQL / Redis / SQL Server), and Kubernetes exec, plus SFTP file
  management, all funneled through one gateway with one-time connect tokens:
  the frontend never touches plaintext credentials.
- Full-session recording with variable-speed playback; command-level audit via an
  in-house terminal screen parser that reconstructs commands accurately inside
  full-screen programs (vim, top, pagers); clipboard and file-transfer auditing;
  no recording quotas, and recordings are never dropped to save space.
- Tamper-evident audit chain: row-level HMAC seals plus Ed25519-signed checkpoints
  anchored off-host via syslog; offline-verifiable evidence bundle export; an
  auditor workbench; alert rules with real-time command blocking and
  webhook / Slack delivery.
- Access governance: three-tier access policies, approval flows, break-glass
  emergency access (ships disabled), user groups, asset-tree authorization,
  periodic access reviews, and daily sign-off.
- Identity: local accounts, LDAP / AD directory login, OIDC SSO (multiple
  providers side by side), and TOTP MFA; envelope encryption for stored secrets
  with pluggable KEK providers (env / in-memory UI unseal / cloud KMS);
  in-memory unseal is the default mode.
- Credential rotation for the SSH domain (account-level passwords and SSH keys);
  session watermarking, live read-only monitoring, and session sharing.
- Full UI internationalization: Traditional Chinese, English, Japanese.
- docker compose deployment with a quickstart script, hardened fail-close startup
  checks, Prometheus metrics, RFC 5424 syslog forwarding, retention policies with
  audited deletion, and four operations runbooks.

### Known limitations at release

- Single-instance deployment only.
- Text-based command audit has principled limits; session recording replay is the
  source of truth (see "Design boundaries" in the README).
