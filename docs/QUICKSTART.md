# Quickstart Guide

**English** | [繁體中文](zh-TW/QUICKSTART.md) | [日本語](ja/QUICKSTART.md) | [More languages →](README.md)

> Related documents: the API reference is [API_SPEC.md](API_SPEC.md), the database reference is [DB_SCHEMA.md](DB_SCHEMA.md), the project overview is [README.md](../README.md) (Traditional Chinese in [zh-TW/README.md](zh-TW/README.md)), and contribution and development workflow is [CONTRIBUTING.md](../CONTRIBUTING.md).

## Prerequisites

Installing the platform on CentOS 7 is not supported. The management script requires Bash 4.4 or later. Check the version with `bash --version`. The platform can still manage hosts running CentOS 7.

- Docker 20.10+
- Docker Compose 2.0+
- Git (only for running from source)
- Disk: at least 40 GB free, of which about 10 GB is the Docker data folder (the images of the current and the previous version, plus room for an upgrade). Recordings and backups are counted on top of that; see [Capacity and storage planning](#6-capacity-and-storage-planning) for the growth estimate. Upgrading to 1.23.0 also converts the bundled database and needs extra free space of about twice the size of the database, plus 2 GiB ([Upgrade SOP](ops/upgrade-sop.md#converting-the-bundled-database-to-postgresql-18)).

Verify the installation:
```bash
docker --version
docker compose version
```

The release package is the supported Linux installation, backup and upgrade path. The source-tree commands below are for developers and macOS or Windows evaluation; they do not manage or upgrade a package deployment.

There are two ways to deploy, and both run the same services:

- **The release package** (the main path for Linux servers): a download from the release page,
  verified before it is unpacked, installed and then operated by its management script
  `custodexa.sh`. See [Install from the release package](#install-from-the-release-package).
- **From source**: `git clone`, then `scripts/quickstart.sh` or `docker compose` directly. Use
  it to evaluate on macOS or Windows (WSL), and to work on the code. See
  [Source-tree startup](#source-tree-startup-for-development-and-evaluation).

## Install from the release package

The management script runs on Linux only (x86_64 or aarch64), and a host runs one deployment.
Run it as root (`sudo`) or as an account in the `docker` group that can write the deployment
folder.

From 1.14.0, the release includes a fixed-name download guide. On a Linux host, run:

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash
```

It downloads the latest package and `SHA256SUMS`, checks the package SHA-256 before unpacking to
`/opt/custodexa`, then opens the `custodexa.sh` menu. To use another deployment folder, add `--dir`:

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash -s -- --dir /srv/custodexa
```

Without `--version` the guide installs the latest release. To install a specific release, add
`--version <version>` after `--`.

To inspect the guide first, download and run the same file:

```bash
curl -fsSLO https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh
sudo bash get-custodexa.sh
```

In a Bash or Zsh terminal, `set -o pipefail` makes the pipeline return a nonzero status when
the initial script download fails. If you use the two-line form, run the second line only after
the download succeeds. Setting `CX_GET_RELEASE_BASE` to another release endpoint makes the guide
trust that endpoint for both the package and `SHA256SUMS`; their matching hash alone does not
verify the publisher. Use an endpoint you trust.

On a host without an interactive terminal, pass a command such as `install --yes` after `--`.
For an existing deployment, the guide does not overwrite files; it hands control to that
deployment's `custodexa.sh`. It checks SHA-256 only. Package signature verification remains a
manual step below; the management script handles image signatures.

### 1. Download

Each release page lists these files:

| File | What it is |
|---|---|
| `custodexa-<version>.tar.gz` | The install package: the management script, the compose files and the source of that release |
| `get-custodexa.sh` | Fixed-name download guide, available from 1.14.0 |
| `SHA256SUMS` | Checksums of every file in this list |
| `SHA256SUMS.sigstore.json` | The signature of `SHA256SUMS`, made by this repository's release workflow |
| `MANIFEST.json` | The release manifest: the image digests the package installs (the same file is inside the package) |
| `custodexa-images-<version>-amd64.tar`, `custodexa-images-<version>-arm64.tar` | All images of the release for one architecture, for hosts without registry access |

Download the package, `SHA256SUMS` and `SHA256SUMS.sigstore.json` into one folder. The image
bundles are only needed offline (see [Hosts without registry access](#hosts-without-registry-access)).
In the commands below, the first line reads the latest version from the release's
`MANIFEST.json`; to use another release, set it yourself instead, for example `VERSION=X.Y.Z`. Run the later steps in the same
shell so that `VERSION` stays set:

```bash
VERSION=$(curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/MANIFEST.json | sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p')
base=https://github.com/custodexa/custodexa/releases/download/v${VERSION}
curl -fsSL -O "$base/custodexa-${VERSION}.tar.gz" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
```

### 2. Verify before unpacking

The script checks everything it obtains later, but it cannot vouch for itself: a package that was
tampered with brings a script that was tampered with. Check the package before you unpack it:

```bash
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
```

The first command must print `OK` for every file you downloaded. If a checksum differs, the file
may be incomplete or damaged; download it again before unpacking. If the second command cannot
run or the signature does not match, this package's publisher is unverified. This is a manual
check before unpacking. `install` does not read its result or check the package signature; it
checks image digests separately and verifies image signatures and provenance when possible.
You can run the second command on another computer with `cosign` and the same two files, after setting `VERSION` there to the same value.

### 3. Unpack and install

```bash
sudo tar -xzf "custodexa-${VERSION}.tar.gz" -C /opt
sudo /opt/custodexa/custodexa.sh install
```

You can also run `sudo /opt/custodexa/custodexa.sh` without a command and work from its menu.
Screens are in English when `sudo` resets the system language; add `--lang zh-TW` (Traditional
Chinese) or `--lang ja` (Japanese) to any of these commands, the menu included.

The package unpacks to one folder, `custodexa/`, which becomes the deployment folder. Its path
may contain letters, digits and `. _ / -` only. `install` goes through seven steps, each on its
own line:

1. **Check this host**: Linux, Docker and Compose reachable, a supported architecture,
   `openssl`, no existing deployment, the HTTPS and HTTP ports free, enough disk space, and a
   writable deployment folder. A failed check names the cause, and nothing has been written yet.
2. **Create `.env`** from the template in the package: the sign-in signing key, the database
   password and the initial admin password are generated (and the encryption key when
   `KEK_PROVIDER=env`); values already set are never changed.
   `.env` is readable by its owner only.
3. **Get the program images**, trying in order this host, an offline bundle, GitHub Container
   Registry, Docker Hub, and building from source. Release images must match the digest in the release manifest; a locally built
   image is tied to the checked package source and its recorded image ID. When `cosign` and `gh` are installed and the signing services can be
   reached, the publisher signature and the build provenance of the project's own images are
   verified as well. When either check is unavailable or mismatches, the script shows a warning,
   records the result, prints verification commands with full digests, and continues.
4. **Prepare the recordings folder** (owner `1000`, group `0`, mode `2770`).
5. **Start the services**, then confirm that each running container runs the image checked in step 3.
6. **Wait until the backend reports ready** with this release's version, for up to 180 seconds.
   If it does not, the services stay up and the script prints the command that shows the backend log.
7. **Record the deployment** and print the address, the `admin` account, the initial password and
   what to do first in the browser for the master key mode in `.env`.

A generated initial password is shown on the screen once, at the end of the run that generated it, and is
not written to the log (if that run stopped early, the next run's closing block points to `.env` instead).
It stays in `.env` as `ADMIN_INITIAL_PASSWORD`; the first sign-in requires a new password, after which delete that
line. First use in the browser is described in
[First use: from sign-in to the first connection](#first-use-from-sign-in-to-the-first-connection).

If a step fails, the run stops and keeps what was done. Running `install` again starts from step 1
and leaves in place what is already there: values in `.env`, images already obtained, services
already running.

Choose `--images-from source` on `install` to check the packaged source checksum and build backend and frontend locally instead. This is slower; upstream images, base images and build dependencies still have to be obtained, so it is not a fully offline installation. The default `auto` follows the order above. The menu asks the same question; Enter selects `auto`. `--images-from source` cannot be combined with `--images <bundle>`.

### Hosts without registry access

Download the image bundle for the host's architecture as well (`uname -m`: `x86_64` is `amd64`,
`aarch64` is `arm64`), keep it next to `SHA256SUMS`, and after unpacking the package load it
before installing:

```bash
sudo /opt/custodexa/custodexa.sh load /path/to/custodexa-images-${VERSION}-amd64.tar
sudo /opt/custodexa/custodexa.sh install
```

`load` checks the bundle against `SHA256SUMS` and the release manifest before loading it, and
compares every loaded image with the manifest afterwards. It starts nothing. Without network access
the publisher signature cannot be verified; `install` shows the warning described in step 3 and continues.

### Check the deployment

```bash
sudo /opt/custodexa/custodexa.sh status
```

`status` shows the version, the services, whether the system is still sealed, where the images came
from and which checks they passed, the latest backup, the last upgrade, disk usage and reminders. It
changes nothing. Its exit code is `0` when all is well, `4` when any line is a warning (for
monitoring), and `5` when the state file of the deployment is damaged, in which case it names the
line and the previous copy. A new deployment has no backup on record yet, which is a warning, so
`status` returns `4` until the first backup is recorded. `custodexa.sh --help` lists every command.

To stop or start the whole deployment, run `sudo /opt/custodexa/custodexa.sh stop` or `start`.
`stop` asks for confirmation (pass `--yes` in automation), waits until audit records are written,
then stops every service; open user sessions are disconnected. `start` brings every service up and
waits up to 180 seconds for the backend. A sealed system still needs unsealing after `start`.

The deployment folder layout and what the script supports are in
[Deployment Topology Limits](ops/deployment-topology-limits.md#package-deployments-and-the-management-script).

## Upgrade a package deployment

Run `sudo /opt/custodexa/custodexa.sh upgrade` to check for a newer version without changing the deployment. The read-only query does not accept `--images-from`. To upgrade, select a target in the menu or run `sudo /opt/custodexa/custodexa.sh upgrade <version>`; a downloaded package path is also accepted. With an installed 1.14.0 or later script, the menu offers `auto` or `source` for the target, and a command can use `--images-from source` to build the new package's backend and frontend locally. An offline image bundle may be loaded first or passed with `--images <bundle>` when using `auto`.

On the first upgrade from a 1.13.x package deployment to 1.14.0, the installed 1.13.x script starts the upgrade and does not accept `--images-from`; its menu has no image-source choice. Run without that flag and the 1.14.0 target uses `auto`. Source building can be selected for later upgrades after 1.14.0 is installed. The upgrade previews the downtime, stops the application services, and takes a pre-upgrade backup, which also covers an external database. There is no automatic rollback. To go back, run `rollback`: when the new version has not changed the database, it returns to the previous version and keeps the data; when it has, it changes nothing and prints the `restore` command or manual procedure for the pre-upgrade backup. Follow [Upgrade SOP](ops/upgrade-sop.md#upgrading-with-the-management-script) and [Backup and Restore](ops/backup-and-restore.md#51-going-back-to-the-previous-version-after-an-upgrade-by-the-management-script) before starting. An older git clone deployment is refused; use the [manual migration planning section](ops/upgrade-sop.md#manual-migration-of-an-older-source-deployment).

## Source-tree startup for development and evaluation

These steps run the source tree for local evaluation or development. The default
`docker-compose.yml` starts the regular application stack (nginx serves the compiled frontend,
the backend is a slim binary, and there are no test targets). Developers can take one extra step: uncomment
`COMPOSE_FILE=docker-compose.dev.yml` in `.env`, and every later `docker compose` command
targets the development stack (Vite HMR for the frontend, Air hot reload for the backend, plus
test targets for each protocol) without `-f`.

**Which form you deploy is decided by two lines in `.env`.** One `docker-compose.yml` serves every
form of the production stack: `EXTERNAL_DB_HOST` empty means the bundled database and a value
means your own database server (section 7), and `TLS_MODE` picks the certificate source
(`selfsigned`, `provided`) or hands HTTPS to your own ingress (`external`, see "Leaving it to your
own ingress"). `bash scripts/quickstart.sh` reads the two lines, works out which parts of the stack
that means, and records the result in a managed block at the end of `.env`; start the stack with
`bash scripts/quickstart.sh --up` rather than a bare `docker compose up -d`. The development stack
is not one of these forms: it always uses the database and entry point in
`docker-compose.dev.yml`, and the script refuses to run it with `EXTERNAL_DB_HOST` filled in or
`TLS_MODE=external` instead of ignoring them.

### 1. Get the source

```bash
git clone https://github.com/custodexa/custodexa.git
cd custodexa
```

### 2. Set environment variables (required)

> **Fast path**: `bash scripts/quickstart.sh` does this whole section for you. It checks for
> `.env` (creating it from the template when absent) and generates the missing secrets with a
> CSPRNG; values you already filled in are never touched, so re-running is safe. Add `--up` to
> start the stack as well: it reports progress by stage, waits for the backend to become
> healthy, and prints the address to open along with the admin sign-in details.
> On a Linux host, run it with sudo (`sudo bash scripts/quickstart.sh --up`); `.env` then
> belongs to root, so later `docker compose` commands also run with sudo.
> On Windows, run it inside WSL.
> To understand what each value means, or to set them by hand, read on.

Copy the template first, then edit it for your environment.

```bash
cp .env.example .env
# Every fresh (empty database) deployment: set ADMIN_INITIAL_PASSWORD (the initial admin password; there is no published default)
# Production: change JWT_SECRET (release refuses to start while it is unchanged) and DB_PASSWORD, and set DB_SSLMODE / LDAP / DATA_PATH as needed
#   (ENCRYPTION_KEY is only for KEK_PROVIDER=env; the shipped default is ui, meaning the key never lands on disk -- see the KEK section of the template)
# Development: uncomment COMPOSE_FILE=docker-compose.dev.yml, and set KEK_PROVIDER=env with
#   an ENCRYPTION_KEY -- hot reload restarts the process on every rebuild, and ui asks you to unseal each time
#   (the dev stack also needs VAULT_DEV_ROOT_TOKEN_ID, the test Vault's initialization token: quickstart.sh fills it in;
#   if you prepare .env by hand, set it to any throwaway test value)
```

> **Initial administrator password (`ADMIN_INITIAL_PASSWORD`)**: there is no factory default.
> Every fresh (empty database) deployment has to set an acceptable value of its own: at least
> 12 characters, no leading or trailing whitespace, and not the placeholder string copied from
> the template. Anything else and the service refuses to start and says why in the log.
> Generate one with `openssl rand -base64 24` (drop the trailing newline).
> The value is used once: the first sign-in forces a password change, after which you should
> remove it from `.env` or rotate it. An existing (non-empty) database does not need this value.

> **Off-site evidence storage (`OFFSITE_*`) is first-run setup only**: these keys are written to
> the database **at the first startup**, and from then on the administration page
> (System Settings → Offsite storage) manages them; editing `.env` has no further effect
> (the `LDAP_*` keys for directory integration work the same way). Automated deployment loses
> nothing: fill in `.env` and the first startup applies it.
> Left empty (the default) the feature stays off and system behavior is unchanged.

`.env.example` is the **only environment template** (both the dev and prod compose files consume
it through `env_file`). Its completeness against what the backend consumes is guarded by
`backend/config/env_drift_test.go`: it scans the variables the code actually consumes and compares
them with this template plus the topology variables compose supplies, and drift fails the test.
Topology and mode constants (`DB_HOST=postgres`, `GUACD_HOST=guacd`, `GIN_MODE` and so on) come
from the compose files and are not in the template.

> **Note**: `env_file` does not strip an inline `#` comment from an empty value (the line
> `KEY=  # note` yields the literal value `# note`), and most knobs in the template default to
> empty. So every explanation in `.env` (and in the template) sits on its own line and no value
> line carries a trailing comment; otherwise the value picks up the comment and the service
> fails to start.

**Where data lives (`DATA_PATH`)**: the main application data (audit logs, recordings, database)
sits under a single root folder chosen by `DATA_PATH`, which defaults to `./data` inside the
project (easy to inspect during development). Production deployments can point it at a dedicated
folder or disk:

```bash
# Production: put the data on a dedicated path
DATA_PATH=/opt/custodexa/data
```

> **Persistence and reset**: data lands in the `${DATA_PATH}` directory as a bind mount, and
> `docker compose down -v` does **not** clear it (`-v` only removes named volumes). To reset the
> data completely, stop the services and delete the contents of the directory `DATA_PATH` points
> at (`./data` by default, or your own path; `DATA_PATH` from `.env` is not carried into a manual
> shell command): `rm -rf ./data/*`. `./data/` is listed in `.gitignore` and will not slip into
> version control.

### 3. Start the services

Before the first start, prepare the recordings directory (`bash scripts/quickstart.sh --up`
does this for you). guacd writes RDP and VNC recordings as uid 1000, and the backend reads,
renames and expires them through group 0, so the directory is owned by `1000:0` with mode
`2770`; the setgid bit (the leading 2) keeps new files in group 0. Without this step a Linux
host records SSH sessions but not RDP or VNC. The command runs as root inside a throwaway
container, so it needs no sudo from a member of the docker group; it is safe to repeat and
takes effect on a running stack without a restart. With a custom `DATA_PATH`, put that path in
place of `$PWD/data`.

```bash
docker run --rm --network none -v "$PWD/data/recordings:/r" --entrypoint /bin/sh alpine/openssl:3.5.4 -c \
  'chown 1000:0 /r && chmod 2770 /r && find /r -mindepth 1 -maxdepth 1 -type f -group 1000 -exec chgrp 0 {} +'
```

```bash
# In the background (with no existing images it builds first -- building the production images is step one of deployment)
bash scripts/quickstart.sh --up

# In the foreground (logs on screen): the first command prepares .env and its managed block without starting anything
bash scripts/quickstart.sh
docker compose up
```

The first startup builds the images and downloads dependencies, which takes about 5-10 minutes.

### 4. Verify the services

**Check container status**:
```bash
docker compose ps
# Production (default): backend, frontend, postgres, guacd, tls-proxy
#   (tls-init exits once the certificates are ready, so ps does not list it; ps -a shows it as exited(0), which is normal)
# Development (COMPOSE_FILE enabled) also brings up test targets:
#   ssh-test, ssh-multi-test, mssql-test, mysql-test, rdp-test, vnc-test, k3s-test
#   (plus ldap-test / dex / localstack for the LDAP, OIDC and S3 features)
```

**Entry points (they differ between the two stacks)**:

| | Production (default) | Development |
|---|---|---|
| Frontend | https://localhost (TLS proxy; http://localhost returns a 301 to it) | http://localhost:3000 (Vite dev server) |
| Backend | No published port (the proxy and nginx forward `/api`) | http://localhost:8080 |

The production stack publishes only the two ports of the TLS proxy, `443` (https) and `80`
(http, redirect only), so the address people type carries no port number. A host that already
runs something on those ports needs a different pair -- set `TLS_HTTPS_PORT=8443` and
`TLS_HTTP_PORT=8088` in `.env` -- and the address then carries the port, as in
`https://localhost:8443`. Everything below uses the default ports.
The certificate comes from a local CA the product generates itself by default
(`TLS_MODE=selfsigned`), so browsers show a warning until you distribute the CA to the machines
that connect; bringing your own certificate and distributing the CA are covered in
"Transport encryption for external traffic (TLS)".

**Test the backend API**:
```bash
# Production: the backend publishes no port, and /health is not on the nginx proxy path, so go through the container
docker compose exec backend wget -qO- http://localhost:8080/health
# Development: connect directly
curl http://localhost:8080/health
# {"status":"ok","service":"custodexa-backend"}
```

**Seal state (the shipped default is `KEK_PROVIDER=ui`)**: after a fresh installation starts, the
system is **sealed and awaiting initialization**. `/health` answers normally but the business
endpoints are not open yet, and the first visit to the frontend lands on the initialization
unseal page. To query the state:

```bash
curl -k https://localhost/api/v1/seal/status
```

- Initial account: `admin`; the initial password is the `ADMIN_INITIAL_PASSWORD` you set in `.env`

> **The first sign-in requires a password change**: after the initial admin signs in, the system
> sends them to a forced password change page. Set a new password (following the policy shown on
> screen: length, letters plus digits, no reuse of the last few) and you go straight into the
> system, with no second sign-in. Once changed, `ADMIN_INITIAL_PASSWORD` is retired; remove it
> from `.env` or rotate it.

Creating your first asset and starting your first connection are covered in "First use" below.
The settings production deployments must get right are collected in "Production deployment
notes"; external TLS, time synchronization, the limits of audit integrity and log retention --
the deployer's responsibilities and the behavior that goes with them -- are in "Deployer
responsibilities and behavioral limits in production". Offline recovery for a lost admin
password, a startup blocked by the weak-credential scan, or an administrator locked out by
source restrictions is in "Troubleshooting".

### 5. Read the logs

```bash
# All services
docker compose logs -f

# One service
docker compose logs -f backend
docker compose logs -f frontend
```

## First use: from sign-in to the first connection

The following applies to both stacks. The development stack has built-in test targets you can
connect to (see "Testing the connection features"); on production, use the hosts you actually
want to manage.

### 1. Initialization unseal, sign-in and password change

Open `https://localhost/` (`http://localhost:3000` on the development stack).

**With the shipped default (`KEK_PROVIDER=ui`) the first stop is the initialization unseal
page**: the master key is generated **locally in your browser and lives only in the server's
memory**, and the page asks you to confirm you have stored it safely (every later process
restart stops at the sealed state and needs that key to unseal). Authorize the initialization
with `admin` and `ADMIN_INITIAL_PASSWORD`.
(The env and kms modes have no such step and go straight to the sign-in page.)

Then sign in: account `admin`, password the `ADMIN_INITIAL_PASSWORD` from `.env`. The first
sign-in goes to the forced password change page; set a new password and you land on the
dashboard.

### 2. Create your first asset

Assets → New Asset. The fields:

| Field | Meaning |
|---|---|
| Name, Protocol, Host, Port | Required. Host takes an IP or a host name (a containerized deployment reaching a service on the Docker host can use `host.docker.internal`) |
| Username, Password, SSH Private Key | The credentials used to connect; they may be left empty when saving. On an actual connection the **private key wins over the password**; an asset with neither can be saved, but starting a connection fails ("the asset has no usable credentials") |
| Attach to Nodes | Where the asset sits in the asset tree; several may be picked (one asset can hang under several nodes). Left empty it is listed under "Ungrouped" |
| Connection Policy | Per-asset connection control. It defaults to following the global setting and shows the current global value; change it only when this asset needs to be looser or tighter |
| Description | Optional, to help identify the asset in the list |

The "Status" column in the asset list carries reachability probe information (an asset that has
not been probed yet shows "-"). For an SSH asset the probe logs in the same way a real connection
does, private key first and then password. If the private key cannot be parsed (a wrong format or
a passphrase-protected key), the probe reports that the private key is the problem.

For many assets, use **Bulk add** to enter several in **Enter online** or choose **Upload CSV**; the page provides **Download CSV template** and **Field reference**.
For the login credential, enter its ID from the credential library; only shared credentials are accepted. Leave it blank to create the asset first, marked **Credential needed**, then set one under **Edit → Accounts**.
The CSV file must not contain password or private key columns. Select **Check** first; the whole batch is created only when every row passes.

### 3. Start a connection

Find the asset in the list and click **Connect** on its row, which opens a workspace tab. The
remote host's prompt appearing in the web terminal means you are connected. Run a couple of
commands (`whoami`, `ls`); typing `exit` or closing the tab ends the session.

### 4. Look back at the audit trail

Once the session ends, Sessions shows the historical session, and opening its detail gives you
the **recording playback** (with a scrubber and speed control) along with the **command log**
for that session. To search commands across sessions, use the Command Audit page.
This "every operation leaves a trail" chain is the core of the product, and a first deployment
should walk through it once to confirm that recordings play back.

### 5. Connect your first agent host

Skip this step if you are not bringing in an AI agent. What an agent may do, and what it
leaves behind, is set out in [AI agent access](../README.md#ai-agent-access) in the README.

**Create the agent and its token.** As an administrator, open Identity & Access → AI agent
subjects → New User, set Principal type to AI agent and pick its owner, an active human
account. On the agent's row, Keys → Issue key creates the token, which the interface calls a key,
and asks for a name and an expiry. Copy the token before you close the panel: it is not
shown again. The owner can issue tokens from My agents as well. Through the API, the same
two steps are `POST /api/v1/users` with `"kind":"agent"` and an `owner_user_id`, then `POST /api/v1/users/:id/agent-tokens`.

**Point the host at Custodexa.** A host that supports streamable HTTP connects directly.
Configuration keys differ between hosts; one example:

```json
{
  "mcpServers": {
    "custodexa": {
      "type": "http",
      "url": "https://<your-custodexa>/api/v1/mcp",
      "headers": { "Authorization": "Bearer cxa_..." }
    }
  }
}
```

A host limited to stdio launches the adapter instead. Install it with
`go install github.com/custodexa/custodexa-mcp@latest`, then give the host its absolute path
and pass the endpoint and token through the environment:

```json
{
  "mcpServers": {
    "custodexa": {
      "command": "/absolute/path/to/custodexa-mcp",
      "env": {
        "CUSTODEXA_MCP_URL": "https://<your-custodexa>/api/v1/mcp",
        "CUSTODEXA_AGENT_TOKEN": "cxa_..."
      }
    }
  }
}
```

Examples for specific hosts are in the
[custodexa-mcp README](https://github.com/custodexa/custodexa-mcp#readme).

## Source-tree configuration notes for development and evaluation

The regular application stack is the default compose file (see the startup steps above); this section adds
the settings release mode requires and the deployment verification that goes with it.
What the production stack does: no published DB or guacd ports, `restart: always`, a compiled
binary for the backend (no source mount, `GIN_MODE=release`), and only the TLS proxy's `443`
(https) and `80` (http redirect) exposed.

### 1. Settings release mode requires in `.env`

Release mode is **fail-close** on these values: it refuses to start rather than warning.

| Variable | Requirement |
|---|---|
| `JWT_SECRET` | Must be changed from the shipped default (PCI 2.2.2) |
| `ENCRYPTION_KEY` | Only for `KEK_PROVIDER=env`; under the shipped default `ui` (where the key never lands on disk) it must stay commented out, and a value there is a contradictory configuration that refuses startup |
| `DB_PASSWORD` | Required -- the prod compose file supplies no default |
| `ADMIN_INITIAL_PASSWORD` | Required for a fresh empty database (>=12 bytes, not the placeholder, no leading or trailing whitespace or newline); an existing database does not need it |
| `CORS_ALLOWED_ORIGINS` | Required for a cross-origin deployment; while unset, only same-origin is allowed |
| `DATA_PATH` | Best pointed at a dedicated folder or disk (`./data` by default) |
| `TLS_DOMAIN` | The external host name, written into the certificate; empty is the same as `localhost` |
| `PUBLIC_BASE_URL` | The external https address (the OIDC `redirect_uri` is built from it), on the same domain as `TLS_DOMAIN` |

### 2. Start

```bash
# Prepare the recordings directory first (the command is under "3. Start the services" above).
# With no existing images, up builds the production images first (building is step one of deployment).
bash scripts/quickstart.sh --up
```

> The production and development images have separate names (`custodexa/*:latest` and
> `custodexa/*:dev`), so one machine can hold both and building either never overwrites the other.

### 3. Deployment verification (run this on every production deployment)

```bash
# (1) All services up and postgres healthy
docker compose ps

# (2) Backend health check -- the backend publishes no port and /health is not on the nginx proxy path, so go through the container
docker compose exec backend wget -qO- http://localhost:8080/health

# (3) The frontend is reachable and http redirects to https (add -k to curl for a self-signed certificate)
curl -skI https://localhost/
curl -sI http://localhost/ | head -1     # 301

# (4) The sign-in chain works (account admin, password the ADMIN_INITIAL_PASSWORD from .env)
curl -sk -X POST https://localhost/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<ADMIN_INITIAL_PASSWORD>"}'

# (5) No fatal in the startup log (release fail-close messages all show up here)
docker compose logs backend | tail -30
```

> Verifying the production stack from a development machine means adding an explicit
> `-f docker-compose.yml` to every command above (which overrides `COMPOSE_FILE` from `.env`).
> The production stack's own parts come from the managed block at the end of `.env`, which
> `scripts/quickstart.sh` writes; a bare `docker compose up -d` in a folder where the script has
> never run starts no database and no proxy.

Under the shipped `ui` mode, (4) is stopped by the seal gate **until the initialization unseal is
done**; complete the initialization in the browser first (see "First use"), or check the state
with `curl -k https://localhost/api/v1/seal/status`.

On a **fresh deployment**, (4) returns
`{"change_token": "...", "password_change_required": true, "policy_hint": {...}}` rather than a
normal token; that is the forced password change on first sign-in (PCI 8.3.5), and receiving it
means the authentication chain is working. A real session is issued after the change.

If any step fails, start with the log from (5): a release refusing to start always says which
variable is at fault and why.

> **External connections are TLS by default**: the production stack ships a reverse proxy,
> `443` serves https and `80` always redirects to it. The certificate is signed by the product
> itself (a local CA) by default; distribute the CA to the machines that connect and browsers
> show the site as trusted. Deployments with an institutional certificate or their own ingress
> take one of two other paths, all three of which are in "Transport encryption for external
> traffic (TLS)" below.

### 4. OIDC / SSO deployment notes

The provider's own settings (issuer, client_id, secret, admission rules) are stored in the
database from the administration pages; the deployment layer decides only the three environment
variables below, plus one **operational prerequisite you have to settle before enabling SSO**.

| Variable | Meaning |
|---|---|
| `PUBLIC_BASE_URL` | The external base address, used to build the `redirect_uri` handed to the IdP (`${PUBLIC_BASE_URL}/api/v1/auth/oidc/callback`) and the callback return address. **It is not derived from the request Host**: derivation is bound to be wrong behind several layers of reverse proxy, and the value goes into the `redirect_uri`, so getting it wrong sends users to the wrong host. While it is unset, an enabled provider is marked "incompletely configured" and hidden from the sign-in page (fail-close). It must be https in production. |
| `OIDC_DEDICATED_ISSUERS` | A declaration of dedicated issuers (comma-separated). The system treats an unknown issuer as a **shared identity domain** fail-close and requires its admission rules to include an organizational condition (a tenant identifier or a hosted domain); but Okta, self-hosted IdPs and the like **do not issue** such a claim, and without this declaration their automatic provisioning cannot be configured. The declaration means "this issuer serves only our organization", a judgment only the deployer can make, which is why it sits at the deployment layer rather than in an administration API (an admin account must not be able to loosen a security rule for itself). The built-in shared list (Google, Microsoft multi-tenant endpoints and so on) takes precedence and cannot be overruled here. **A change takes effect only after every replica has been restarted** (the declaration is loaded at startup; restarting one replica leaves the replicas disagreeing, and the provider detail page in the administration UI shows the decision source of **this** replica). |
| `OIDC_ALLOWED_INTERNAL_HOSTS` | Internal host names allowed for outbound requests (comma-separated). Outbound requests to an IdP refuse by default to resolve to loopback, link-local (including cloud metadata addresses) or private ranges, so an **internal IdP has to be listed here explicitly**; there is no boolean switch that turns the address check off. Outside release mode, host names listed here are also allowed over http (for the dev IdP target). An internal IdP with a self-signed certificate needs its CA added to the container's trust store; the system offers **no switch to skip TLS verification**. |

**At least one local admin account has to remain** (confirm this before enabling SSO):

- The system maintains the invariant that the number of local admins never falls from one or more
  to zero: turning the last local admin into external-login-only, disabling it, removing its admin
  role or deleting it are all rejected.
- The reason is not just "you cannot get in when the IdP is down": **unsealing
  (`KEK_PROVIDER=ui`) and initial-administrator verification only accept local credentials**,
  because that path runs while the system is not fully started and cannot possibly go through an
  external IdP. Externalizing every admin means nobody can unseal once the system is sealed.
- That local admin should have a strong password and MFA, and serve as the break-glass account.

**Deactivation at the IdP does not terminate protocol connections already in progress**:

- When a user is deactivated or deleted at the IdP, this system **is not** told in real time
  (OIDC has no reverse notification unless back-channel logout is wired up, which this version
  does not implement). An established SSH, RDP or VNC connection no longer uses the credentials,
  so it **stays alive**, governed by the idle timeout (`SSH_IDLE_TIMEOUT_MINUTES`) and the maximum
  session lifetime; an access token already issued also lives until it expires (a fixed 15
  minutes). What deactivation at the IdP actually does is reject the next sign-in.
- Signing out ends the sign-in to this system only. The browser is not redirected to the IdP's
  sign-out, so the session at the IdP stays signed in.

**Known limits of a multi-replica deployment** (single-instance deployments are unaffected):

- From this version on, a second application instance started against the same database is
  **stopped by a guard that asks for confirmation**. The guard is aimed at unknowing coexistence,
  not coexistence itself: a confirmed run leaves audit evidence, and its data consequences are
  the confirmer's to carry (see [Deployment topology limits](ops/deployment-topology-limits.md)).
- Authorization for a recording playback token is **per-process**: only the backend replica that
  issued a token can redeem or revoke it. Across replicas, if a request to disable an account or
  a provider lands on a different replica, the tokens already issued on the issuing replica live
  until their TTL expires; the residual window is **120 seconds or less and read-only** (it can
  fetch already recorded content, not open a new connection). This limit belongs to the gaps that
  precede multi-replica deployment (see
  [Deployment topology limits](ops/deployment-topology-limits.md)) and has to be closed together
  with a cross-replica notification mechanism before going HA.
- **Anyone who needs an immediate cutoff has to act in this system's administration pages**:
  disable the user account (which advances that user's credential generation) or disable the whole
  provider (which advances the provider generation). Either revokes refresh tokens, rejects access
  tokens already issued, terminates protocol connections in that scope and drops session
  monitoring and sharing subscriptions.
- **The upload worker for off-site evidence storage has no cross-replica mutual exclusion**:
  across replicas the same recording or evidence bundle is picked up more than once and
  **re-uploaded under the same key**. The content is identical, the overwrite is harmless and the
  accounting comes out the same, so this is not a correctness problem; the cost is wasted bandwidth
  and a racing re-upload. It does not happen on a single instance.
- **Rotating or deleting a provider secret follows the same full invalidation flow as disabling
  it**; `auth_epoch` only ever increases, so "disable and re-enable shortly after" does not revive
  credentials already in an attacker's hands. The side effect is that every user of that provider
  is forced to sign in again, which is a deliberate trade-off (the reason to rotate is usually that
  the old secret may have leaked).

**Why trusted proxy settings matter**: the SSO callback and exchange endpoints are public and
carry per-IP rate limiting. While `TRUSTED_PROXIES` is unset, the rate-limit key is always the
socket peer IP and forwarding headers are ignored (with no agreed chain of trusted proxies the
headers can be forged at will, and losing some availability beats offering a defense that can be
walked around). Behind a reverse proxy, set `TRUSTED_PROXIES` correctly or every request looks
like it comes from the proxy's single IP.

### 5. LDAP directory settings

The LDAP directory settings (address, bind credentials, search parameters, attribute mapping) are
stored in the database from the administration pages, maintained under
Identity & Access → Identity sources; **the database is the single source of truth**, and the nine
`LDAP_*` keys in `.env` are only a **seed source for the first startup**.

| Situation | Behavior |
|---|---|
| `.env` has `LDAP_ENABLED=true` at the first startup | After unsealing, the env values are written to the database once, and the database governs from then on |
| Not enabled at the first startup (the template default is `LDAP_ENABLED=false`) | Nothing is seeded and the table stays empty; create the settings in the administration UI |
| `LDAP_*` in `.env` is edited after seeding | **No effect** -- change settings in the UI |
| The settings are deleted in the UI and the service restarts | They are not re-seeded from env (the system records an "evaluation complete" marker and does not re-run because a row disappeared) |

Outbound restrictions: a connection to the directory always refuses to resolve to loopback,
link-local (including cloud metadata addresses), the unspecified address or multicast;
**private ranges are allowed by default** (a directory service normally lives on the internal
network, the opposite of the public-IdP assumption behind OIDC).
For the special case of connecting over a loopback address, list exact `host:port` entries in
`LDAP_ALLOWED_LOOPBACK_ENDPOINTS`; wildcards are not supported, and there is no switch to turn the
check off.

**`.env` is never written back**: nothing changed in the administration pages after seeding is
reflected in `.env`, because the product does not modify files the deployer manages. So the
`LDAP_*` values in `.env` are only a snapshot of the first startup and are not a reference for the
current settings; open the administration page to see those.

### 6. Capacity and storage planning

Capacity planning turns on **recording storage growth**; the backend process itself is not the
resource that saturates first (see the end of this section).
The numbers below are reference observations from a development environment, not commitments, and
they predict nothing about your hardware; what transfers across environments is the **conversion
method**.

#### Recording storage growth rate (text and graphical differ by about two orders of magnitude and must not be averaged)

| Protocol | Observed | Kind |
|---|---|---|
| Text terminal SSH (`.cast`) | About 30 B/s idle, roughly 105 KB per session-hour; a full-load multiplier of about 1.32x | Text |
| Graphical RDP / VNC (`.guac`) | From about 10.4 MB per session-hour for a static desktop | Graphical |

> Both are **idle lower bounds** (measured on a terminal with no input and a static desktop with
> no screen change). Real work -- scrolling output, dragging windows, switching screens -- runs
> several times to an order of magnitude higher. A lower bound only establishes "you need at least
> this much" and must not be used as a planning figure.

**The conversion method (the part that transfers across hardware)**

- **Text**: recording disk usage is roughly terminal output bytes x 1.32 (the JSON framing and
  timestamp overhead of asciicast); substitute the terminal output per person per day from your
  own environment.
- **Graphical**: start from 10.4 MB per session-hour and multiply up by how heavy the real work is.
  Disk demand is roughly concurrent graphical sessions x average session length x growth rate x
  retention days, plus headroom.
- The retention window is managed on the security policy page (see "Deployer responsibilities and
  behavioral limits in production → Log and recording retention" below), and disk demand is roughly
  daily growth x retention days.

#### Concurrency capacity

**Custodexa sets no cap on concurrent sessions and never refuses a connection because of the
session count.** The resources that saturate first, in the order you should check them:

1. **The guacd container (graphical protocols)**: every RDP/VNC session maps to one guacd
   connection, which carries both the CPU and the memory, and it is the real ceiling in graphical
   scenarios. Load-test it separately against your own share of graphical sessions.
2. **Write bandwidth and capacity of the recording disk**: estimate from the graphical growth rate
   above x concurrent graphical sessions.
3. **The database connection pool limit.**
4. **Limits on the target hosts themselves**: sshd's `MaxSessions` and `MaxStartups`, for example,
   which have nothing to do with this system but will stop you first.

The backend Go process is not the bottleneck: about +16 goroutines per session, and a memory
increment below the noise floor of the measurement (an upper bound of about 148 KB per session),
so 1 GB of available memory is worth several thousand text sessions.
**Text session capacity is limited almost entirely by disk, and graphical session capacity is
decided by guacd.**

#### Storage monitoring

- Recording usage is visible in the product (the "Recording Storage Used" card on the dashboard,
  for anyone with audit view permission); collectors can read
  `custodexa_recording_storage_bytes` (on `/metrics`, refreshed every 30 seconds, so the value
  lags by at most one refresh period). How to reach `/metrics`, which a default deployment does not
  expose outside, is in [Collecting the operational metrics](ops/deployment-topology-limits.md#collecting-the-operational-metrics-metrics).
- **The system sets no storage cap**: the availability of an audit system should not be held
  hostage by storage volume, and "keep connecting but stop recording" would produce unrecorded
  privileged sessions, neither of which is acceptable. Total disk capacity and the risk of running
  out are therefore carried by your infrastructure monitoring; set a growth-rate or capacity
  threshold alert on `custodexa_recording_storage_bytes`.
- To reduce usage, use the **retention window** (System Settings → Security Policies) and delete
  expired recordings by age.

### 7. The database on a separate server (external database)

By default the stack brings its own postgres, on the same host as the application. To run
PostgreSQL elsewhere (a database server the institution already operates, a managed service, or a
second machine of your own), fill in `EXTERNAL_DB_HOST`: the bundled postgres stays out of the
stack and the backend connects to that server:

```bash
# .env: uncomment EXTERNAL_DB_HOST in the "Deployments with their own database" section and fill it in
#   EXTERNAL_DB_HOST=db.example.internal
#   EXTERNAL_DB_PORT=5432          (its own line; only needed for a port other than 5432)
# DB_NAME / DB_USER / DB_PASSWORD / DB_SSLMODE now describe that server (use require or verify-full across a network)
bash scripts/quickstart.sh --up
docker compose ps        # backend, frontend, guacd, tls-proxy; no postgres
```

Fill `DB_PASSWORD` in by hand before running `scripts/quickstart.sh`: with `EXTERNAL_DB_HOST` set,
the script never generates it and stops when it is missing. The database and the account must exist on that server
before the first start; the backend creates the schema. `EXTERNAL_DB_HOST` takes a host name or an
IP address only (no scheme, port, account or blanks), and not a name that points back at this host
or at a service of this stack; the script refuses such a value, says why, and changes nothing.
It combines with `TLS_MODE=external`.

Two cases the script stops on instead of guessing:

- **The bundled database already holds data and you fill in `EXTERNAL_DB_HOST`.** Filling it in
  does not move the data; the stack would start against a database that has none of it. The script
  prints the data folder it found and points to
  [Switching to an external database](ops/backup-and-restore.md#54-switching-to-an-external-database),
  which moves the data first.
- **The deployment last started with an external database and you empty `EXTERNAL_DB_HOST`.** The
  script would start a bundled database with no data in it, so it refuses. Put the original value
  back, or follow the rollback steps of the same section to return to the bundled database on
  purpose.

**A `.env` from 1.22 or earlier** may carry a `COMPOSE_FILE` line that lists the
external database overlay file, the external ingress overlay file, or both; those two files are no
longer shipped. The next time the script runs it translates the line: it removes that
`COMPOSE_FILE` line, sets `TLS_MODE=external` when the ingress file was listed, writes the managed
block, and prints each change. Nothing else in `.env` is touched, and a second run changes
nothing.

What this shape buys is a replaceable application host: a second host prepared from the same
files and pointed at the same database takes over when the first one is down. That procedure,
what the standby host needs in advance, what a takeover does not preserve, and what changes for
backups in this shape are in [Application Host Standby Takeover](ops/standby-takeover.md).

### 8. Moving a source deployment to PostgreSQL 18

From 1.23.0 the bundled database of the source tree is PostgreSQL 18 and keeps its data in `${DATA_PATH:-./data}/postgresql`. Earlier trees ran PostgreSQL 16 in `${DATA_PATH:-./data}/postgres`. The new image cannot open the old folder, so `scripts/quickstart.sh` stops before it starts anything when `postgres` holds data and `postgresql` is empty. It does not convert the data; this section is the manual procedure its message points to. It applies to the production form (`docker-compose.yml`) with the bundled database. The development stack starts on a new database instead (see [CONTRIBUTING](../CONTRIBUTING.md)), and a deployment installed from the release package is converted by `upgrade` ([Upgrade SOP](ops/upgrade-sop.md#converting-the-bundled-database-to-postgresql-18)).

The idea: a temporary PostgreSQL 16 container opens the old folder just long enough to export it, the new database is created empty, and the export is loaded into it. The old folder is not deleted, and nothing in it is rewritten except what any PostgreSQL 16 start touches. Before you start, take a backup you can restore ([Backup and Restore §3](ops/backup-and-restore.md#3-backup-procedure)), choose a time when nobody is connected, and make sure the disk has free space of about twice the size of the database, plus 2 GiB. The commands read `.env` the way [Backup and Restore §2.3](ops/backup-and-restore.md#23-how-the-shell-commands-in-this-document-obtain-deployment-variables-read-before-you-start) explains: literally, and failing when a value is missing.

**1. Stop the stack and read the settings.** Work in the source tree. The services must be stopped before the old folder is opened again.

```bash
docker compose --profile bundled-db down
ENV_FILE="${ENV_FILE:-./.env}"
env_get() { sed -n "s/^[[:space:]]*$1=//p" "$ENV_FILE" | tail -n 1; }
DATA_PATH="${DATA_PATH:-$(env_get DATA_PATH)}"
DB_USER="${DB_USER:-$(env_get DB_USER)}"
DB_NAME="${DB_NAME:-$(env_get DB_NAME)}"
DATA_PATH="$(cd "${DATA_PATH:?DATA_PATH is empty in .env}" && pwd)"
printf 'DATA_PATH=%s\nDB_USER=%s\nDB_NAME=%s\n' "$DATA_PATH" "${DB_USER:?}" "${DB_NAME:?}"   # check these three lines by eye
ls "${DATA_PATH}/postgres/PG_VERSION" && cat "${DATA_PATH}/postgres/PG_VERSION"          # the old folder holds PostgreSQL 16
```

**2. Open the old folder with a temporary PostgreSQL 16 and write down what it holds.** Use the image the earlier release ran, `postgres:16.15-alpine3.24` for 1.22.x.

```bash
docker run -d --name custodexa-pg16-export -v "${DATA_PATH}/postgres:/var/lib/postgresql/data" postgres:16.15-alpine3.24
for i in $(seq 1 60); do docker exec custodexa-pg16-export pg_isready -U "${DB_USER}" && break; sleep 2; done
q16() { docker exec -i custodexa-pg16-export psql -U "${DB_USER}" -d "${DB_NAME}" -Atq -c "$1"; }
ENC_Q="select pg_encoding_to_char(encoding) || ' ' || datcollate || ' ' || datctype from pg_database where datname = current_database()"
COUNT_Q="select table_name || ' ' || (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by 1"
MIG_Q="select * from schema_migrations order by 1"
SEQ_Q="select sequencename || ' ' || coalesce(last_value::text, '') from pg_sequences order by 1"
q16 "${ENC_Q}" | tee "${DATA_PATH}/pg16-encoding.txt"          # for example: UTF8 en_US.utf8 en_US.utf8
q16 "${COUNT_Q}" >"${DATA_PATH}/pg16-counts.txt"
q16 "${MIG_Q}" >"${DATA_PATH}/pg16-migrations.txt"
q16 "${SEQ_Q}" >"${DATA_PATH}/pg16-sequences.txt"
```

**3. Export, then stop the temporary container.** The export holds the whole database in plain form: keep it on this host and delete it in step 6.

```bash
( umask 077; docker exec custodexa-pg16-export pg_dump -U "${DB_USER}" -Fc "${DB_NAME}" >"${DATA_PATH}/pg16-export.dump" ) && echo exported
ls -l "${DATA_PATH}/pg16-export.dump"
docker stop custodexa-pg16-export && docker rm custodexa-pg16-export
```

**4. Create the new database and check its settings.** The new compose file creates an empty PostgreSQL 18 database in `postgresql/18/docker`, with the user, database name and password from `.env`.

```bash
docker compose --profile bundled-db up -d postgres
for i in $(seq 1 60); do docker compose exec -T postgres pg_isready -U "${DB_USER}" && break; sleep 2; done
dq() { docker compose exec -T postgres psql -U "${DB_USER}" -d "${DB_NAME}" -Atq -c "$1"; }
dq "${ENC_Q}" | diff "${DATA_PATH}/pg16-encoding.txt" - && echo "encoding and collation equal"   # must print this line
dq "show data_checksums"                                                                       # must print on
```

If the encoding line differs, do not go on: stop with `docker compose --profile bundled-db down`, delete the folder `${DATA_PATH}/postgresql` (this procedure created it), and ask for help before you try again. The shipped images of both versions use the same defaults, so a difference means the old database was created with other settings, and this section does not cover that case.

**5. Load the export and compare.** The load is one transaction that stops at the first error, so a failure leaves the new database empty. To try again after a failure, run `docker compose --profile bundled-db down`, delete `${DATA_PATH}/postgresql`, and start from step 4.

```bash
docker compose exec -T postgres pg_restore -U "${DB_USER}" -d "${DB_NAME}" --single-transaction --exit-on-error <"${DATA_PATH}/pg16-export.dump" && echo loaded
dq "${COUNT_Q}" | diff "${DATA_PATH}/pg16-counts.txt" - && echo "row counts equal"
dq "${MIG_Q}" | diff "${DATA_PATH}/pg16-migrations.txt" - && echo "migrations equal"
dq "${SEQ_Q}" | diff "${DATA_PATH}/pg16-sequences.txt" - && echo "sequences equal"
docker compose exec -T postgres vacuumdb -U "${DB_USER}" --all --analyze-in-stages
```

Do not go on unless every comparison printed its "equal" line.

**6. Remove the temporary files and start the stack.** Delete the export and the notes, stop the lone database, and start everything with the script. The script sees the new folder holding data, starts the stack and tells you the old folder is still there.

```bash
rm -f "${DATA_PATH}/pg16-export.dump" "${DATA_PATH}/pg16-encoding.txt" "${DATA_PATH}/pg16-counts.txt" "${DATA_PATH}/pg16-migrations.txt" "${DATA_PATH}/pg16-sequences.txt"
docker compose --profile bundled-db down
bash scripts/quickstart.sh --up
```

Then follow [4. Verify the services](#4-verify-the-services) and sign in to check your data. Keep `${DATA_PATH}/postgres` until you are sure. It is your way back: stopping the stack and starting the earlier tree again uses it, but what was written after the move is not in it. Delete it by hand once you no longer need that way back.

## Source-tree operator responsibilities and behavioral limits

Before serving external traffic, the items below are **the deployer's responsibility**. The
product deliberately does not do them for you and does not pretend it does. Two behavioral notes
are collected here as well; go through the whole section before going live.

### Transport encryption for external traffic (TLS)

External connections to the production stack terminate TLS at the built-in reverse proxy: `443`
serves https, `80` always returns a 301 to it, and neither the frontend nor the backend
publishes a host port. The proxy provides TLS 1.2+, HSTS and **WebSocket upgrade forwarding
(wss)**, and its configuration file needs no editing -- the domain comes from `TLS_DOMAIN` in
`.env` and is substituted into the configuration at startup. `bash scripts/quickstart.sh` also
fills in `TRUSTED_PROXIES` with the Docker subnet this stack runs on, which is what lets the
backend read the client address the proxy forwards instead of attributing every request to the
proxy itself.

Where the certificate comes from is decided by `TLS_MODE` in `.env`, whose two values match the
first two subsections below: `selfsigned` (the default, a local CA the product signs itself) and
`provided` (your own certificate). Deployments that already have an ingress of their own take a
third path and switch the built-in proxy off with `TLS_MODE=external`.

Whichever path you take, two things hold. The external edge has to provide TLS 1.2+, an
HTTP-to-HTTPS redirect, HSTS and WebSocket upgrade forwarding; and if the hop from the edge to
this host crosses an untrusted segment, that hop has to be encrypted too (re-encrypt).
The application itself is TLS-ready: the frontend switches `ws` and `wss` with the page protocol
and the access token travels in the Authorization header. The one thing to line up is
`PUBLIC_BASE_URL` (see "The Secure flag on the session refresh cookie").

**The Secure flag on the session refresh cookie**: the web session refresh credential is issued as
an `HttpOnly` cookie (`custodexa_refresh`), and its `Secure` flag is decided by the security
policy **"Keep sign-in only on https connections"** (System Settings → Security Policies → Sessions
and Accounts). Change the value on that page and save, and the next cookie issued uses the new
value; no restart needed.

At the first startup, the initial value of this policy comes from `.env`:

| Setting at the first startup | Seeded value |
|---|---|
| `AUTH_REFRESH_COOKIE_SECURE=true` or `false` | Used as given (highest precedence) |
| Unset, `PUBLIC_BASE_URL` is `https://…` | On |
| Unset, `PUBLIC_BASE_URL` is `http://…` | Off |
| Unset, `PUBLIC_BASE_URL` also empty | On (factory default) |

These two environment variables act only while the policy has no value. Once it has one (seeded at
the first startup, or saved by someone on the security policy page), editing `.env` has no effect
at all; go back to that page to adjust it.

**An HTTPS deployment should set `PUBLIC_BASE_URL` to the https address** (even without OIDC).
When TLS terminates further out and `PUBLIC_BASE_URL` cannot reflect the external address, seed
with `AUTH_REFRESH_COOKIE_SECURE=true`.

**A deployment served over plain HTTP** should set `AUTH_REFRESH_COOKIE_SECURE` to `false` before
the first startup, or turn the policy off on the security policy page afterwards. With the policy
on, the system still works; the cost is that browsers do not keep the cookie, so everyone signs in
again about every 15 minutes (the lifetime of the access token). Users see this: the sign-in page
tells the user that sign-in state is not kept over this http connection, and an
administrator signing in over the same http address sees a matching notice at the top of the
security policy page with two ways to resolve it. **The system never changes this setting on its
own.**

Local development on `http://localhost` is unaffected: Chromium 145 and Firefox 146 both accept a
Secure cookie from that address in our testing; WebKit in the Safari family drops it, so turn the
policy off when developing with Safari.

The startup log always prints the value in effect and where it came from (the security policy page,
env seeding, or the factory default). **Take a look at it after going live**:

```bash
docker compose logs backend | grep "refresh cookie"
```

When the value is off, the log points out that the refresh credential will travel over plain HTTP
-- and if this site does in fact serve https, that setting wants tightening, so go to the security
policy page and turn it on.

#### The default: a local CA the product signs itself (`TLS_MODE=selfsigned`)

You get https in one command without an institutional PKI. At the first startup the system
generates a local CA and a server certificate in `tls/` (825 days for the certificate, 10 years
for the CA) and reuses them on every later start. The connection is encrypted end to end, and the
chain of trust is established by you distributing the CA to the machines that connect.

1. Set the external host name and base address in `.env` (`bash scripts/quickstart.sh` fills these
   in from the machine's host name and addresses):

   ```bash
   TLS_DOMAIN=jumper.example.internal
   # Fill in when connecting by IP has to work too, comma-separated; leave empty if not
   TLS_IP_SAN=10.0.0.5
   PUBLIC_BASE_URL=https://jumper.example.internal
   ```

2. `bash scripts/quickstart.sh --up`. The certificates are generated on the first start.

3. Download the CA certificate and distribute it to the machines that will connect:

   ```bash
   curl -sk https://jumper.example.internal/custodexa-ca.crt -o custodexa-ca.crt
   ```

   In a Windows domain, distribute it through group policy (Computer Configuration → Windows
   Settings → Security Settings → Public Key Policies → Trusted Root Certification Authorities);
   on macOS and mobile devices use an MDM configuration profile; on a standalone machine, import
   it into the system's trusted root store by hand. Once distributed, browsers show the connection
   as trusted. The CA certificate is public data; the CA private key stays on the host under
   `tls/ca-private/` and never enters the proxy container.

4. To move to another host name, or to a certificate from an institutional or public CA, later:
   follow "Switching to your own domain or certificate" below.

Until the CA is distributed, browsers show a certificate warning and an external identity provider
used for OIDC refuses the callback -- a self-signed leaf certificate at that point suits testing
only.

#### Internal domains and an institutional CA

`TLS_DOMAIN` is just this system's external host name. Being resolvable by internal DNS or a hosts
file on the client is enough; it does not have to be a publicly registered domain (something like
`jumper.bnc.prod` is fine), and `PUBLIC_BASE_URL` is the https address of that same host name.

When the organization has its own CA, generate the private key and a certificate signing request
locally (the SAN has to include that host name) and submit it for signing:

```bash
openssl req -newkey rsa:2048 -nodes -keyout tls/privkey.pem \
  -out custodexa.csr -subj "/CN=jumper.bnc.prod" \
  -addext "subjectAltName=DNS:jumper.bnc.prod"
```

Once it comes back, concatenate the server certificate and the intermediates in order into
`tls/fullchain.pem` (leaf first), keep the private key at `tls/privkey.pem`, set `TLS_MODE` to
`provided` and restart. Clients have to trust that CA, which is usually handled by AD group policy
or MDM. If the identity provider used for SSO is also internal, served over https and signed by the
same CA, add the CA certificate to the backend container's trust store (see the
`OIDC_ALLOWED_INTERNAL_HOSTS` part of "OIDC / SSO deployment notes").

#### Bring your own certificate (`TLS_MODE=provided`)

When you already have a certificate from a public or institutional CA:

1. Put the certificate chain and the private key at `tls/fullchain.pem` and `tls/privkey.pem`.
2. Set `TLS_MODE=provided`, `TLS_DOMAIN` (matching the host name on the certificate) and
   `PUBLIC_BASE_URL=https://<host name>` in `.env`.
3. `bash scripts/quickstart.sh --up`.

With any file missing, the start stops at the certificate preparation step and names the missing
one; the proxy does not come up with half a configuration:

```bash
docker compose logs tls-init
```

#### Switching to your own domain or certificate

`bash scripts/quickstart.sh` fills in `TLS_DOMAIN`, `TLS_IP_SAN` and `PUBLIC_BASE_URL` from this
machine's host name and addresses, and the first start signs a certificate for them in `tls/`. To
serve the system under a host name of your own afterwards:

1. Edit `.env`. `TLS_DOMAIN` goes into the certificate and becomes the proxy's `server_name` at
   startup, so the proxy configuration needs no editing. `PUBLIC_BASE_URL` takes the same host
   name, because the OIDC redirect_uri is built from it; with SSO configured, register the new
   redirect_uri at the identity provider too (see "OIDC / SSO deployment notes"). Update or
   empty `TLS_IP_SAN` if people will not connect by those addresses.

   ```bash
   TLS_DOMAIN=bastion.example.com
   PUBLIC_BASE_URL=https://bastion.example.com
   ```

2. Replace the certificate. A certificate already in `tls/` is reused as it is, so changing
   `TLS_DOMAIN` alone leaves the old one in service.
   - Staying on `TLS_MODE=selfsigned`: delete `tls/fullchain.pem` and `tls/privkey.pem`, and the
     next start signs a new certificate for the new name. Keep `tls/ca-public/` and
     `tls/ca-private/`: the new certificate comes from the same CA, so machines that already
     trust it need nothing new.
   - Your own certificate: set `TLS_MODE=provided` and overwrite `tls/fullchain.pem` (leaf
     certificate first, then the intermediates) and `tls/privkey.pem` with yours. The host name on
     the certificate has to match `TLS_DOMAIN`.

3. Apply the change:

   ```bash
   bash scripts/quickstart.sh --up                            # applies the .env change
   docker compose up -d --force-recreate tls-init tls-proxy   # re-runs the certificate step, restarts the proxy on the new files
   ```

   Use the second command again whenever you later renew only the certificate files. The proxy
   mounts the two files one by one, and a running container keeps the file it started with once
   that file is replaced by a new one (`mv`, or an editor that writes a new file); nginx also reads
   the certificate only when it starts. The first command also recreates the backend, which reads
   the whole of `.env`: under the default key mode it comes back sealed and waits for the master
   key on the unseal page, as after any restart.

4. Check which certificate is being served (put the `TLS_HTTPS_PORT` value in place of `443` if
   you changed it):

   ```bash
   docker compose logs tls-init
   openssl s_client -connect bastion.example.com:443 -servername bastion.example.com </dev/null 2>/dev/null \
     | openssl x509 -noout -text | grep -E 'Subject:|Issuer:|Not After|DNS:|IP Address:'
   ```

   The `tls-init` log shows only its latest run, the one from the second command: in self-signed
   mode it normally reports that the certificate already in `tls/` is reused (the new one was
   signed by the first command), and in provided mode that the files are in place. Go by the
   `openssl` output: `Subject:` and the `DNS:` line should carry the new host name, and in
   self-signed mode `Issuer:` is `Custodexa Internal CA`. `curl -vI https://bastion.example.com`
   prints the same certificate details during the handshake (add
   `--cacert tls/ca-public/custodexa-ca.crt` in self-signed mode).

#### Leaving it to your own ingress (`TLS_MODE=external`)

When a cloud load balancer or an existing nginx or Traefik ingress already sits in front, set
`TLS_MODE=external` to switch the built-in proxy off and let the frontend publish an HTTP port for
your ingress to reach:

```bash
# .env
#   TLS_MODE=external
#   HTTP_PORT=80              (optional; the port the frontend publishes, 80 by default)
bash scripts/quickstart.sh --up
```

The everyday `docker compose ps` and `down` in this folder then cover the same services, because
`docker compose` reads the managed block that `quickstart.sh` wrote. In this form the script's
closing screen gives `http://localhost:<HTTP_PORT>/` as the address to open on this host. The
frontend publishes `80` (changeable through `HTTP_PORT` in `.env`), external
TLS is carried by your ingress under the contract listed at the start of this section, and
`PUBLIC_BASE_URL` takes the https address your users actually see.

Two settings belong to your ingress rather than to this stack. **Forward the Host header with the
port people actually connect to** -- add the port whenever it is not `443`: the backend compares
`Origin` against `Host` to recognise a same-origin request, so a `Host` that has lost the port
makes an authenticated request look cross-origin and it is answered with a 403 and an empty body
(sign-in and unseal are where this shows up first). In nginx that is `proxy_set_header Host
$http_host;` over HTTP/1.1, and a value assembled from `$host` and the public port when the
listener speaks HTTP/2, which has no Host header at all. **Set `TRUSTED_PROXIES` in `.env` to your
ingress address or its subnet** as well; it decides which address every request is attributed to,
and therefore what the audit log records and what the sign-in rate limit counts against.

#### Customizing the reverse proxy configuration

The bundled template covers ordinary needs. To change it, copy the file, point at the copy, and
leave the original alone:

```bash
cp docker/reverse-proxy/nginx-tls.conf.template tls/custodexa.conf.template
# .env
TLS_NGINX_TEMPLATE=./tls/custodexa.conf.template
```

What that file has to change: `server_name` (filled from `TLS_DOMAIN` by default), the certificate
paths, extra headers (the HSTS `max-age` and `includeSubDomains` / `preload` according to your
domain strategy), and the upstream (the service name `frontend:80` on the same docker network).
Apply the change with `docker compose up -d tls-proxy`.

#### The variant with nginx installed on the host

To skip the proxy container and use the nginx already on the host: set `TLS_MODE=external`
so the frontend publishes an HTTP port (binding it to loopback is a good idea: `HTTP_PORT` cannot
choose the interface, so change the `ports` line of the `frontend-published` service in
`docker-compose.yml` to `127.0.0.1:8088:80`), reuse the same template for the configuration, point the
upstream at `127.0.0.1:8088`, and replace `server_name` and the certificate paths with yours.
nginx below 1.25.1 does not support the `http2 on;` directive; write it as `listen 443 ssl http2;`
instead. Any other reverse proxy (Caddy, Traefik, a cloud load balancer) works as long as it meets
the contract at the start of this section, and `docker/reverse-proxy/Caddyfile.example` is the
equivalent Caddy version.

#### Verifying that TLS works

```bash
docker compose ps -a                               # tls-proxy is Up (tls-init is exited(0))
curl -sI http://localhost/ | head -1          # 301, redirecting to https
curl -skI https://localhost/ | head -1        # 200
curl --cacert tls/ca-public/custodexa-ca.crt -sI https://<TLS_DOMAIN>/ | head -1   # self-signed mode: 200
```

Then sign in and open an SSH connection: the Network tab of the browser's DevTools should show a
`wss://` stream. A terminal that will not open while the page itself is fine usually means the
WebSocket upgrade forwarding is not in effect.

### Time synchronization (PCI 10.6)

Container clocks inherit the host's, and the product ships no NTP client. A production host has to
have time synchronization enabled (chrony, systemd-timesyncd, or the cloud platform's default NTP),
with the time source in UTC and pointed at a time server the industry accepts (10.6.2); access
control and auditing for changes to the host's system time belong to the OS layer (10.6.3).
Whether audit log timestamps can be compared depends entirely on the host clock being right.

### The limits of audit integrity (PCI 10.3.4)

A per-row HMAC on audit_logs, an Ed25519 signature over the export manifest, and real-time
off-site forwarding to syslog together form a compensating control that can detect "an existing row
was modified" and "a row was tampered with after the baseline time and its HMAC cleared" (the first
startup records the baseline for the control, after which every path that **enters storage** is
stamped through `BeforeCreate`, and an empty HMAC after the baseline is judged non-compliant;
events lost to file degradation or a full queue never enter storage and are never stamped, hence
"paths that enter storage" rather than "write paths"). "A whole row deleted along with its HMAC"
is **detected by the checkpoint chain** (interval aggregation, chaining and an Ed25519 signature,
with a legitimate purge distinguished from theft by a signed tombstone), and the limits of what it
proves, R0-R6, are on the verification page and in the checkpoint chain specification.
The integrity stamping key is a versioned key the system generates (KEK-wrapped in storage since
v1); it is not derived from `JWT_SECRET` and needs no environment variable at all.

### The login notice

The sign-in page can show an access statement before the user types a username and password
(System Settings → Security Policies → Login Notice).
**It ships empty, and an empty one is not shown** -- the wording of such a statement is the
deployer's legal business, and the product presumes no content.
When delivering a new installation, set it according to
[Deployment and Upgrade SOP §1.7](ops/upgrade-sop.md), which spells out how to do it and what
happens if you do not.

### Log and recording retention

The retention period in days is managed on the security policy page, where `0 = keep forever`.
`RECORDING_RETENTION_DAYS` seeds it only at the **first startup** (while the policy table has no
such row); editing env and restarting afterwards has no effect, and the policy page governs.
Expiry deletion is a hard delete at 02:00 daily and cannot be undone, and the UI asks for
confirmation before a retention period is shortened.
A single run deletes at most 100,000 rows per table by default; a high-volume deployment can raise
`RETENTION_MAX_PER_RUN` so that daily expiry does not fall behind.

## Common commands

### Restart a service
```bash
docker compose restart backend
```

### Rebuild (after changing a Dockerfile or dependencies)
```bash
docker compose up --build
```

### Stop the services
```bash
# Stop the services (application data stays in ${DATA_PATH:-./data})
docker compose down

# Stop and remove named volumes (go_modules / k3s and so on)
# Note: audit / recordings / postgres are bind mounts, unaffected by -v, and stay in ${DATA_PATH:-./data}
docker compose down -v

# Erase the application data completely (audit / recordings / database): stop, then delete the contents of DATA_PATH by hand
# ./data by default; with a custom DATA_PATH, delete that path instead (the value in .env is not carried into this manual command)
docker compose down && rm -rf ./data/*
```

## Development workflow

> This section and the test sections below need the **development stack** (`.env` with
> `COMPOSE_FILE=docker-compose.dev.yml` enabled): hot reload, the direct 8080/3000 ports and the
> test targets are all development-stack features.

### Backend development
1. Change the code under `backend/`
2. Air recompiles automatically (hot reload)
3. Check the logs to confirm the change took effect

### Frontend development
1. Change the code under `frontend/`
2. Vite reloads automatically (HMR)
3. The browser updates itself

### Database administration
```bash
# Connect to PostgreSQL
docker compose exec postgres psql -U postgres -d custodexa

# Common SQL commands
\dt          # List all tables
\d users     # Show the structure of the users table
SELECT * FROM users;
\q           # Quit
```

## Troubleshooting

### A port is already in use
```bash
lsof -i :443   # production https (TLS proxy)
lsof -i :80    # production http redirect
lsof -i :3000  # development frontend
lsof -i :8080  # development backend
# Stop the process holding it, or set TLS_HTTPS_PORT and TLS_HTTP_PORT in .env to a free pair
# (8443 and 8088 are the usual choice); `bash scripts/quickstart.sh --up` names the program in
# the way before it starts anything
```

### A container will not start
```bash
# Read the error
docker compose logs backend

# Rebuild
docker compose up --build
```

### Lost admin password, a startup blocked by the weak-credential scan, or an administrator locked out by source restrictions (offline reset)

All three take the same offline reset path, because they share one thing: the person can no longer
get into the system and can only work from the database.

- **The only admin has not signed in yet and the initial password is lost** (no way in).
- **The startup is blocked by the weak-credential scan**: at release startup the system scans every
  account holding the admin role, and if any of them still uses a publicly known weak credential
  (`admin123`, for example), the service **refuses to start** and asks for a reset first.
- **An administrator locked themselves out of the allowed source ranges**: once an account has
  allowed source ranges set (`users.allowed_cidrs`), signing in, renewing and starting connections
  from an address outside the list are all blocked. **Do not take this path while another
  administrator exists** -- have them change the list back in the UI, since that path leaves a
  field-level audit difference. Use the offline clearing below only when the system has no other
  administrator.

For the lost password and the weak-credential scan, what has to change is the password. The way to
do it is a direct database connection that updates the password hash, `must_change_password=true`
and a row in `password_histories` **in a single transaction** (all three together, so no
inconsistent state is left behind).
Example (PostgreSQL, where `$1` is the new bcrypt hash and `$2` is the admin user id).
**`$1` and `$2` are placeholders -- pasting this straight into `psql` returns
`ERROR: there is no parameter $1`, so substitute the real values by hand first**:

```sql
BEGIN;
UPDATE users SET password = $1, must_change_password = true, password_changed_at = now() WHERE id = $2;
INSERT INTO password_histories (user_id, password_hash, created_at) VALUES ($2, $1, now());
COMMIT;
```

The bcrypt hash has to be produced with an **external tool**, for example:

```bash
htpasswd -bnBC 10 "" 'your-new-password' | tr -d ':\n'
```

Or a bcrypt library in any language (use cost 10, matching the product default).

**The production image contains no tool for generating a hash and no Go toolchain**, so generate it
on your own machine and paste it into the SQL.
(`backend/scripts/generate_hash.go` carries `//go:build ignore`, is compiled into no binary, and
can only be run with `go run` on a development machine that has Go.)

**In the third case (locked out by source restrictions) leave the password alone**: there is nothing
wrong with the password, and replacing it only puts you through a forced change, with no need to
write `password_histories` either. All you have to do is clear that account's allowed source ranges
to an empty string -- an empty string means no source restriction. Example (PostgreSQL):

```sql
-- Confirm which row to clear first (an empty allowed_cidrs means no source restriction)
SELECT id, username, allowed_cidrs FROM users WHERE username = 'admin';
-- Clear the allowed source ranges for that account ($1 is the id found above)
UPDATE users SET allowed_cidrs = '' WHERE id = $1;
```

No restart is needed afterwards: signing in, renewing and starting connections read this column
fresh every time, so the next sign-in is no longer subject to the source restriction.
Set the list back to the range you want in the UI immediately after signing in -- leaving it
cleared means this account can get in from anywhere.

The product offers **no** online recovery API (anyone with database write access can already reset
this, and there is no reason to open a remote privilege surface for it).

The offline reset in all three cases **is not audited by the product**: the path goes around the
application, and `audit_logs` gets no row for it. The change is on the deployer's own change
management to record (who connected to the database, when, and why). What the product can show
afterwards is the sign-in audit row from the recovery (including the source address) and the
field-level difference from setting the list again in the UI.

### Wipe and start over
```bash
docker compose down -v
rm -rf ./data/*          # down -v does not clear bind-mounted data, so delete it by hand (./data by default; with a custom DATA_PATH, that path)
docker image prune -a
docker compose up --build
```

### macOS: the frontend does not update after a change (HMR did not fire)
fsnotify on a macOS Docker volume is unreliable, and Vite may not notice the file change.
Do not use `docker compose restart frontend` (it hits a bind-mount race and crashes with ENOENT).
Use this instead:
```bash
docker compose up -d --force-recreate frontend
```


### macOS: postgres refuses to start with `wrong ownership` (Docker Desktop file sharing)
Symptom: the postgres log shows `data directory ... has wrong ownership`, and this data directory has never started successfully. The database folder is a bind mount (`${DATA_PATH:-./data}/postgresql` from 1.23.0, `postgres` before). On macOS this has been seen to depend on the Docker Desktop file sharing implementation.

1. Open the Docker Desktop settings (the Docker menu, then Settings), General tab, and set "Choose file sharing implementation for your containers" to VirtioFS. Apply the change and restart Docker Desktop.
2. Clear the half-initialized data folder only when both of these hold: this data folder has never started successfully, and it holds no data you need. If you are not sure where the folder came from or what is in it, do not clear it; back it up or ask for help first.
3. If both conditions hold, first confirm the actual path: it is the `postgresql` folder (`postgres` before 1.23.0) under the `DATA_PATH` set in `.env` (`./data/postgresql` when `DATA_PATH` is not set). Then remove that folder and start again with `bash scripts/quickstart.sh --up`.

On the development stack, the first start can also fail with `outside of rootfs` while Docker sets up a single-file mount. Run `docker compose up -d` again; `scripts/quickstart.sh --up` creates those mount points beforehand.

### A backend change seems to have no effect (Air hot reload is running the old binary)
A half-finished state in the middle of editing several files makes the Air build fail while the old
binary keeps running. After the edits:
```bash
docker compose restart backend
# Confirm the running binary contains the new symbol
docker compose exec -T backend sh -c "strings /app/tmp/main | grep <new function name>"
```

## Testing the connection features

> The flow is the same as "First use" above; the test targets in this section exist only on the
> **development stack** (on production, point at your own target hosts).

### SSH connection test

1. Sign in (account admin; the first time with ADMIN_INITIAL_PASSWORD from .env, changing the password, and with the new one after that)
2. Go to Assets and create an SSH asset with New Asset (the fields are explained under "First use")
3. Click Connect on that row in the asset list
4. The workspace opens a web terminal, and the remote host's prompt means success
5. Run some commands: `ls`, `pwd`, `whoami`

**Test container details**:
- Host: ssh-test
- Port: 2222
- Account: testuser / testpass123

### RDP connection test

1. Sign in (account admin; the first time with ADMIN_INITIAL_PASSWORD from .env, changing the password, and with the new one after that)
2. Go to Assets
3. Create an RDP asset
4. Click the Connect button
5. You should see an Xfce desktop

**Test container details**:
- Host: rdp-test
- Port: 3389
- Account: testuser / testpass123

### SSO (OIDC) sign-in test -- the dex target (development stack only)

The development stack ships dex (a lightweight CNCF OIDC provider) as an IdP target, configured in
`docker/dex/config.yaml`.

**Target details**:
- issuer: `http://dex.localhost:5556/dex` (**the same string inside the backend container and in the
  browser**, as explained below)
- client_id / client_secret: `custodexa-dev` / `custodexa-dev-secret`
- redirect URI: `http://localhost:3000/api/v1/auth/oidc/callback`
- Test accounts: `oidcuser@dex.localhost` / `oidcpass123` (an ordinary user);
  `conflict@dex.localhost` / `conflictpass123` (whose `preferred_username` is deliberately `admin`,
  to test rejection on a name conflict)

**Setup steps**:
1. Set `PUBLIC_BASE_URL=http://localhost:3000` and
   `OIDC_ALLOWED_INTERNAL_HOSTS=dex.localhost` in `.env` (outside release mode, host names listed
   there are also allowed over http), and add `http://dex.localhost:5556/dex` to
   `OIDC_DEDICATED_ISSUERS` if you need to (otherwise it counts as a shared identity domain and its
   admission rules have to carry an organizational condition). Then run
   `docker compose up -d --force-recreate backend`.
2. Sign in as admin and create the provider on the Identity sources page (issuer,
   client_id and secret as above).
3. Sign out, and the sign-in page should show an SSO button for that provider.

**Verify discovery (do this before configuring the provider; it saves a lot of misdiagnosis)**:
```bash
# Inside the backend container (the path go-oidc actually takes) -- the issuer in the response has to match the configured value character for character
docker compose exec backend wget -qO- http://dex.localhost:5556/dex/.well-known/openid-configuration
# From the browser's side (the host)
curl -s http://dex.localhost:5556/dex/.well-known/openid-configuration
```

> **Why the host name has to be `dex.localhost`**: go-oidc compares the issuer in the discovery
> response as a **complete string**, so the backend (resolving inside the container) and the
> browser (resolving on the host) have to use the same string. An IP literal will not do: inside
> the backend container `127.0.0.1` points at the backend itself, and `extra_hosts` can only change
> host name resolution, not the loopback meaning of an IP literal.
> `dex.localhost` is reachable from both: a compose network alias makes DNS inside the containers
> resolve it to the dex container, and the browser resolves it to loopback per RFC 6761 and reaches
> the same dex through the `127.0.0.1:5556` port mapping.
> Changing the alias, the port or the issuer in `docker/dex/config.yaml` means changing all three.

> dex exists only in `docker-compose.dev.yml` and is not part of the production stack; its port is
> bound to `127.0.0.1` and not exposed to the LAN.

## Testing recording and playback

### SSH recording playback

1. Open an SSH connection and run some commands
2. Disconnect
3. Go to the session history list under Sessions
4. Click that session to see its detail
5. You should see the asciinema player, which replays the terminal work

### RDP recording playback

1. Open an RDP connection and work on the desktop
2. Disconnect
3. Go to the session history list under Sessions
4. Click that session to see its detail
5. You should see the Guacamole player, which replays the graphical work

## Operating procedures

This document covers **getting the system running**. The procedures real operation needs are in
`docs/ops/`:

| Document | When you need it |
|---|---|
| [Backup and restore](ops/backup-and-restore.md) | Set up backups as soon as the deployment is done; **read the custody prerequisites for the KEK material before deploying**, since in some modes losing the material makes the data permanently unreadable |
| [Deployment and upgrade SOP](ops/upgrade-sop.md) | Before every version upgrade. **This version provides no migration rollback**, so the only way back from a failed upgrade is restoring a backup, which means deciding the backup point first |
| [Deployment topology limits](ops/deployment-topology-limits.md) | While planning the architecture. 1.0 is a single-instance deployment; multiple replicas and rolling updates are not supported |
| [Platform privileged credential rotation](ops/privileged-credential-rotation.md) | For scheduled rotation, or when staff change. Covers the LDAP bind, notification channel secrets, the KEK and DEK, and the env-side key |

## Next steps

- Read [README.md](../README.md) (English) or [zh-TW/README.md](zh-TW/README.md) (Traditional Chinese) for the project architecture and the documentation map
- The development workflow (OpenSpec, commit conventions, verification practice) is in [CONTRIBUTING.md](../CONTRIBUTING.md)
- Architectural invariants and testing discipline are in [dev/conventions.md](dev/conventions.md) and [dev/testing.md](dev/testing.md)

## API documentation

The single source of truth for the API is [API_SPEC.md](API_SPEC.md); this project keeps no second
API artifact generated from comments.

Its **endpoint index** is generated by a test from the routes actually registered, and `TestAPIIndex`
guards equality in both directions: a route missing from the index and a phantom entry in it both
turn the test red. Regenerate it after touching the routes (on the **development stack**; with
`COMPOSE_FILE=docker-compose.dev.yml` enabled in `.env` no `-f` is needed):

```bash
docker compose run --rm --no-deps -v ./docs:/app/cmd/server/testdata/docs-rw backend \
  go test ./cmd/server -run '^TestAPIIndex$' -update
```

The container that runs the tests normally mounts `docs/` read-only (a guard must not be able to
alter what it verifies), which is why regeneration takes the one-off container above with a
writable mount added. The prose sections outside the index are still maintained by hand.

The routes themselves have a golden baseline as well (`cmd/server/testdata/route-golden`). A
deliberate route change means regenerating it too, and **its diff has to be reviewed line by line in
the commit**:

```bash
docker compose exec backend go test ./cmd/server -run '^TestRoutesMatchGolden$' -update
```
