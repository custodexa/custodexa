<div align="center">
  <img src="docs/assets/brand/logo.png" alt="Custodexa — Guard Access. Preserve Evidence." width="440">
</div>

<p align="center"><b>English</b> | <a href="docs/zh-TW/README.md">繁體中文</a> | <a href="docs/ja/README.md">日本語</a> | <a href="docs/README.md">More languages →</a></p>
<p align="center"><a href="#quick-start">Quick Start</a> · <a href="https://custodexa.org/en/">Website</a> · <a href="https://custodexa.org/en/docs/quickstart/">Documentation</a></p>
<p align="center">
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=alert_status" alt="Quality Gate"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=security_rating" alt="Security Rating"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=sqale_rating" alt="Maintainability Rating"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=reliability_rating" alt="Reliability Rating"></a>
  <a href="https://github.com/custodexa/custodexa/releases"><img src="https://img.shields.io/github/v/release/custodexa/custodexa" alt="Latest release"></a>
  <a href="https://github.com/custodexa/custodexa/commits"><img src="https://img.shields.io/github/last-commit/custodexa/custodexa" alt="Last commit"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue" alt="License: AGPL-3.0-only"></a>
</p>

**Who connected to what, and what they did. The recording decides.**

An open-source privileged access gateway. The browser is the entrance, target hosts
install nothing, and every connection passes policy before it opens. Sessions produce
recordings; text terminals also produce command or statement records. Evidence bundles
carry a signature an auditor can verify offline.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <img alt="Architecture: operators connect from a browser through the Custodexa gateway (auth gate, policy engine, protocol proxy, audit, evidence export) to SSH, RDP/VNC, database, and Kubernetes targets with zero agents installed; session recording covers every protocol, command and statement logs cover text terminals, and an Ed25519 checkpoint chain protects audit intervals." src="docs/assets/architecture-light.svg" width="920">
  </picture>
</p>

## Quick Start

For a supported Linux server, the release package and `custodexa.sh` are the installation, backup and upgrade path. `scripts/quickstart.sh` is for development and macOS or Windows evaluation.

Installing the platform on CentOS 7 is not supported. The management script requires Bash 4.4 or later. Check the version with `bash --version`. The platform can still manage hosts running CentOS 7.

Disk: at least 40 GB free, of which about 10 GB is the Docker data folder. Recordings and backups are counted on top of that; the growth estimate is in [Capacity and storage planning](docs/QUICKSTART.md#6-capacity-and-storage-planning). Upgrading to 1.23.0 needs extra free space for the database conversion: about twice the size of the database, plus 2 GiB ([details](docs/ops/upgrade-sop.md#converting-the-bundled-database-to-postgresql-18)).

From 1.14.0, the release download guide fetches the latest package and `SHA256SUMS`, checks the package SHA-256, unpacks it to `/opt/custodexa`, and opens the management menu:

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash
```

To use another deployment folder, add `--dir`:

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash -s -- --dir /srv/custodexa
```

Without `--version` the guide installs the latest release. To install a specific release, add `--version <version>` after `--`.

To inspect the guide first, run `curl -fsSLO https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh` and then `sudo bash get-custodexa.sh`. An existing deployment is handed to its own `custodexa.sh` without overwriting it. The guide checks SHA-256 only; package signature verification is the manual procedure below, and `custodexa.sh` handles image signatures.

In Bash or Zsh, `set -o pipefail` makes a failed guide download give the whole pipeline a nonzero status. In the download-then-run form, run the second command only after the download succeeds. `CX_GET_RELEASE_BASE` can point to another release endpoint; doing so trusts that source for both the package and `SHA256SUMS`. A matching hash alone does not verify the publisher.

For manual package signature verification, download `custodexa-<version>.tar.gz`,
`SHA256SUMS` and `SHA256SUMS.sigstore.json` into one folder, verify them, then unpack and
install. The first line reads the latest version from the release's `MANIFEST.json`; to use
another release, set it yourself instead, for example `VERSION=X.Y.Z`:

```bash
VERSION=$(curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/MANIFEST.json | sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p')
base=https://github.com/custodexa/custodexa/releases/download/v${VERSION}
curl -fsSL -O "$base/custodexa-${VERSION}.tar.gz" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
sudo tar -xzf "custodexa-${VERSION}.tar.gz" -C /opt
sudo /opt/custodexa/custodexa.sh install
```

`install` checks the host before writing anything, creates `.env` with generated secrets,
obtains release images and checks their manifest digests (or checks packaged source before a local build), starts the
stack, waits for the backend to report ready, and finishes with the URL and admin login info.
Values you have already set are never touched. `custodexa.sh status` shows how the deployment is
doing without changing anything. Offline hosts, the checks in each step, and the folder layout are
covered in [Install from the release package](docs/QUICKSTART.md#install-from-the-release-package).

Other commands: `backup` writes a single backup file, optionally encrypted and with the recordings; `restore <backup file>` restores one; `rollback` returns to the version before the last upgrade; `start` and `stop` start or stop the whole deployment. See [Backups taken by the management script](docs/ops/backup-and-restore.md#38-backups-taken-by-the-management-script-package-deployments).

The script's screens follow the system language, and `sudo` often resets it, so they come up in
English. For Traditional Chinese or Japanese, add `--lang zh-TW` or `--lang ja` to any
`custodexa.sh` command, or run `sudo /opt/custodexa/custodexa.sh --lang zh-TW` for the menu.

`install --images-from source` builds the package's backend and frontend locally after checking the packaged source checksum. It is slower; upstream images, base images and build dependencies still have to be obtained, so this is not a fully offline option. The default `auto` tries this host, an offline bundle, GHCR, Docker Hub, then local build. Use an architecture-matched image bundle and `custodexa.sh load` for a host without registry access.

For an installed package, run `sudo /opt/custodexa/custodexa.sh upgrade` to check for a newer version without changing the deployment. Run `sudo /opt/custodexa/custodexa.sh upgrade <version>` to upgrade, or choose Upgrade in the menu. The script previews the downtime, stops services and takes a backup, which also covers an external database. After a successful upgrade it removes the backend and frontend images of older versions and keeps those of the new version and the previous one; add `--keep-images` (from 1.17.6 on) to skip this cleanup. Restoring a backup of a version whose images were removed needs those images again, from the registry or from that version's offline image bundle. The upgrade does not roll back automatically. To go back, run `sudo /opt/custodexa/custodexa.sh rollback`: when the new version has not changed the database, it returns to the previous version and keeps the data; when it has, it changes nothing and prints the `restore` command or manual procedure for the backup that upgrade took. See the [Upgrade SOP](docs/ops/upgrade-sop.md#upgrading-with-the-management-script) and [Backup and Restore §5.1](docs/ops/backup-and-restore.md#51-going-back-to-the-previous-version-after-an-upgrade-by-the-management-script). An older git clone deployment is refused by `custodexa.sh`; plan its move using the [manual migration section](docs/ops/upgrade-sop.md#manual-migration-of-an-older-source-deployment).

For the first upgrade from a 1.13.x package deployment to 1.14.0, the installed 1.13.x script does not accept `--images-from`; run without that flag and the target uses `auto`. After 1.14.0 is installed, later upgrades can select source building.

To evaluate on macOS or Windows, or to work on the code, run from source instead:

```bash
git clone https://github.com/custodexa/custodexa.git
cd custodexa
bash scripts/quickstart.sh --up
```

The script checks `.env` (creating it from the template on first run), generates any
missing secrets with a CSPRNG, starts the stack, waits for the backend to become
healthy, and finishes with the URL and admin login info. Values you have already set
are never touched.

By default the platform's own master key never touches disk. Your first visit opens
the **master-key initialization page**; the key is generated locally in your browser.
Save it — every restart stays sealed until it is entered again. Unattended deployments
can switch to the `env` or KMS key mode in `.env`. Prefer doing it by hand? Copy
`.env.example` to `.env`, follow its inline notes, then start with `bash scripts/quickstart.sh --up`.
On a Linux host, prepare the recordings directory before that first start, as described in
[Start the services](docs/QUICKSTART.md#3-start-the-services).
On Windows, run the script inside WSL.

The stack serves https on port 443, with 80 redirecting to it, so the address carries no
port number; a host already running something there takes a different pair through
`TLS_HTTPS_PORT` and `TLS_HTTP_PORT` in `.env`. Out of the box it uses
a certificate it generated itself, so the address the script prints opens with a browser
warning until you install the accompanying certificate authority: download it from
`/custodexa-ca.crt` and hand it to the machines that connect. Leaving TLS to a load
balancer you already run is covered in [docs/QUICKSTART.md](docs/QUICKSTART.md): set `TLS_MODE=external`
in `.env`. Likewise, PostgreSQL on a server of your own takes one line, `EXTERNAL_DB_HOST`; the script
derives the rest, and the same guide has the details.

To serve it under your own host name, put that name in `.env`; the proxy configuration picks it up
at startup. The certificate from the first start stays in `tls/` until you remove or replace it;
[Switching to your own domain or certificate](docs/QUICKSTART.md#switching-to-your-own-domain-or-certificate)
covers that and how to apply the change.

```bash
TLS_DOMAIN=bastion.example.com
PUBLIC_BASE_URL=https://bastion.example.com
# Only with your own tls/fullchain.pem and tls/privkey.pem:
TLS_MODE=provided
```

Log in as `admin` with the initial password: the one the install printed, or the one you set in
`.env`. The first login walks you through a
mandatory password change, after which you can start adding assets and opening
connections.

There are no factory-default passwords or keys. `JWT_SECRET`, `DB_PASSWORD` and
`ADMIN_INITIAL_PASSWORD` in `.env` must hold values of your own (both scripts generate any that are
missing), and the master key comes from the initialization page by default, or from
`ENCRYPTION_KEY` or a KMS in the other key modes. This is deliberate: a bastion host should never
go live with default credentials.
Full configuration options, development mode, and troubleshooting are covered in
[docs/QUICKSTART.md](docs/QUICKSTART.md).

**Want to hack on it?** Uncomment `COMPOSE_FILE=docker-compose.dev.yml` in `.env` to
switch to the development stack (hot reload for both frontend and backend, plus test
target machines to connect to). The development stack has its own database and entry point, so the
script refuses it together with `EXTERNAL_DB_HOST` or `TLS_MODE=external`. Start with
[CONTRIBUTING.md](CONTRIBUTING.md).

## Why Custodexa

Any team managing a fleet of servers and databases eventually runs into the same
problems:

- **No answers after an incident.** Who connected to which machine, when, and what
  did they do? All you have is shell history and guesswork.
- **Credentials everywhere.** Root passwords and database credentials get passed
  around in note apps and chat windows; one departure forces a company-wide rotation.
- **Auditors want evidence.** "We have controls" doesn't pass an audit. You need
  complete operation logs and session recordings you can actually produce.

## One connection, five gates

Every session takes the same path, and the evidence is made along the way.

| | What it does |
|---|---|
| **01 Authentication gate** | Local accounts, LDAP and Active Directory, OIDC single sign-on, MFA by TOTP, and a break-glass path for the day the directory is down. |
| **02 Policy engine** | Each asset is set to direct connection, reason required, or approval required. An approval and the time-limited authorization it grants land together, so "why was this person allowed in" always has an answer. Role-based access control goes down to which account on which machine a person may use. |
| **03 Protocol proxy** | SSH, RDP, VNC, MySQL, PostgreSQL, SQL Server, Redis and Kubernetes exec, each a browser tab away. Credentials terminate here and never reach the browser, with one-time connect tokens and host key verification. Dangerous commands and database statements can alert or be stopped where they stand, and clipboard and file transfer content is captured. |
| **04 Credential rotation** | Scheduled password changes for Linux and Windows local accounts, verified on the target and rolled back there on failure. The rotation evidence report says, per account, how long it has gone without a change. |
| **05 Recording and audit** | Full-session recording with replay (seek, speed control) for every protocol, a command and statement trail that handles full-screen programs like vim correctly, webhook alerts, a checkpoint chain that notarizes intervals, and evidence bundles carrying a manifest and a signature, with offsite copies to object storage. |

Batch review handles alerts, access requests, and emergency connection reviews with a result for each item.
The dashboard links to past daily security sign-offs in Operation Logs.
Each notification channel can push all alerts, medium and high alerts, or high alerts only; all alerts is the default.
The Compliance map generates signed reports available in Downloads for the selected retention period.

**Truly open source, single edition.** No enterprise tier and no paywalled features.
What you see is all there is, under AGPL-3.0-only.

**Simple to deploy.** One docker compose command and https served out of the box.
The backend needs network access to target hosts and to any configured external identity
provider, key custodian, notification channel, or offsite storage.

## How this compares

Approaches, not brands. Each column describes a common shape and your environment may
differ. The reading criteria and the verification date for every cell are on the
[comparison page](https://custodexa.org/en/docs/compare/).

| | SSH jump host | VPN | Open source bastion | Commercial PAM | Custodexa |
|---|---|---|---|---|---|
| **Access boundary** | Usually the whole login host | Usually a whole network segment | Mostly per single target | Mostly per target or account | Per asset: direct, reason required, or approval required |
| **Approval before connecting** | Usually none | Authorized once, when the tunnel is built | Mostly none per connection | Mostly a request and approval flow | Approval and time-limited authorization land together |
| **Database statement auditing** | Mostly out of reach | No parsing above the network layer | Mostly some protocols | Depends on the edition | Recorded before execution, dangerous ones blocked live |
| **Evidence packaging** | Assembled from logs by hand | Connection logs by hand | Mostly record and recording export | Mostly reports and exports | One ZIP with a manifest and a signature, verifiable offline |
| **Credential rotation** | Mostly by hand | Mostly a directory service | Mostly by hand | Mostly scheduled rotation | Scheduled for Linux and Windows, with a rotation report |
| **License** | Follows the operating system components | Open source and commercial both exist | Mostly open source | Commercial subscription or perpetual | AGPL-3.0-only, source you can review yourself |

## Screenshots

| | |
|---|---|
| ![Dashboard](screenshots/dashboard-overview.png) | ![Web terminal in the workspace](screenshots/workspace-terminal.png) |
| ![Session replay with command log](screenshots/session-playback.png) | ![Command audit](screenshots/command-audit.png) |

Top-left to bottom-right: dashboard overview, workspace web terminal (with user
watermark), session replay with per-session command log, cross-session command audit.

## Architecture

**Backend** Go · Gin · GORM · PostgreSQL 18　**Frontend** Vue 3 · Element Plus · Vite
**Text terminals** xterm.js + native backend proxying　**Graphical protocols**
Apache Guacamole (guacd; RDP/VNC only)

Two decisions that shape the whole system:

- **All protocol handshakes happen in the backend**; the browser is just a display and a
  keyboard. This is what makes "the frontend never sees plaintext credentials" true.
  See `backend/internal/proxy/`.
- **SSH, database CLIs, and Kubernetes exec share a single text-terminal pipeline**:
  recording, command audit, blocking, and live monitoring are implemented once and apply
  uniformly to the six text protocols (SSH, MySQL, PostgreSQL, SQL Server, Redis, Kubernetes
  exec). RDP and VNC sessions go through guacd and are recorded.

## AI agent access

The Custodexa backend serves the MCP server itself, at `POST /api/v1/mcp` over streamable
HTTP, so there is no separate server to deploy.

A host that supports streamable HTTP connects to `https://<your-custodexa>/api/v1/mcp`
directly and sends an agent token as `Authorization: Bearer`. A host that can only launch
local servers over stdio runs the [`custodexa-mcp`](https://github.com/custodexa/custodexa-mcp)
adapter instead, which forwards every call to that same endpoint and decides nothing on
its own. Install it with `go install github.com/custodexa/custodexa-mcp@latest`, or take
a binary from its [releases](https://github.com/custodexa/custodexa-mcp/releases).

What the agent channel allows:

- **Self-service agent creation is off by default.** An administrator creates agents
  and names a human owner for each one. Once the security policy allows self-service
  creation, any active human user can create agents of their own.
- **Every agent token has an expiry.** Its plaintext is shown once, when it is issued.
- **An agent can connect only to assets it has requested through `request_access` and
  been approved for.** An asset set to "Approval Required" holds the request for a human
  approver. Assets set to "No Request Needed" or "Reason Required" approve it on submission,
  and "No Request Needed" is the shipped default.
- **Every tool call is recorded.** The tool-call ledger keeps the arguments and the
  decision, refusals included. A call that cannot be tied to the agent's own task or
  session is refused and recorded in the HTTP request audit.
- **What the agent receives is masked, and the recording keeps the original screen.**
  Masking replaces only what an enabled output rule matches; the shipped rules cover card
  numbers and private key headers.

The ten tools and how they behave are described in the MCP section of
[docs/API_SPEC.md](docs/API_SPEC.md). Token rotation, incident handling and the approval
settings for agents are in
[docs/ops/deployment-topology-limits.md](docs/ops/deployment-topology-limits.md).

## Prebuilt images

From 1.13.0, each release tag builds the backend and frontend images in CI and publishes
them for `linux/amd64` and `linux/arm64`:

| Registry | Images |
|---|---|
| GitHub Container Registry (primary) | `ghcr.io/custodexa/backend`, `ghcr.io/custodexa/frontend` |
| Docker Hub (mirror, same digests) | `docker.io/custodexa/backend`, `docker.io/custodexa/frontend` |

Tags follow the release version:

- A release `vX.Y.Z` is tagged `X.Y.Z`. It also takes `X.Y` when it is the highest release
  in that minor line, and on GitHub Container Registry it takes `latest` when it is the
  highest release overall.
- Docker Hub carries `X.Y.Z` and `X.Y` only. It never carries a `latest` tag.
- A pre-release is published on GitHub Container Registry under its full version only,
  and is not mirrored to Docker Hub.
- A published `X.Y.Z` is never overwritten; a fix ships as a new patch release.

Each image is signed by this repository's release workflow and carries a build
provenance attestation and an SPDX SBOM attestation. To check them, set `VERSION` to the
version you pulled, for example `VERSION=X.Y.Z`:

```bash
cosign verify ghcr.io/custodexa/backend:${VERSION} \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
gh attestation verify oci://ghcr.io/custodexa/backend:${VERSION} --repo custodexa/custodexa
gh attestation verify oci://ghcr.io/custodexa/backend:${VERSION} --repo custodexa/custodexa \
  --predicate-type https://spdx.dev/Document/v2.3
```

The first command checks the signature, the second the build provenance, and the third
the SBOM, which lists the packages in the image and their versions. The same commands
work for `frontend`, and for the Docker Hub copies under `docker.io/custodexa/`.

Each image contains this project's `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES.md` and
`licenses/` under `/usr/share/doc/custodexa/`, and is labeled
`org.opencontainers.image.licenses=AGPL-3.0-only`. No guacd image is published: the
compose files use the official `guacamole/guacd:1.6.0` image, pinned by digest.

In the default `auto` mode, the install package checks release images against the manifest
digests and builds its own images from checked package source only when other sources fail.
With `--images-from source`, it builds its own images directly; upstream images are still
obtained separately. After start, it checks every running container against its recorded image ID. Running
from source works as before. The repository's compose files do not reference the published
images: `scripts/quickstart.sh` builds `custodexa/backend:latest` and `custodexa/frontend:latest`
from the source tree and never pulls them (`pull_policy: never`).

## Documentation

The quick start, the operations guides, and the security and contributing notes are
available in English, Traditional Chinese, and Japanese; the API and database references
are kept in one language. The index of all documents is [docs/README.md](docs/README.md).

| What you want to do | Read this |
|------|------|
| Deploy and operate | [docs/QUICKSTART.md](docs/QUICKSTART.md) (setup, configuration, troubleshooting); [docs/ops/](docs/ops/) (backup & restore, upgrades, deployment topology, platform credential rotation, standby takeover) |
| Contribute | [CONTRIBUTING.md](CONTRIBUTING.md) (DCO, workflow); [docs/dev/](docs/dev/) (architecture and testing discipline); [openspec/specs/](openspec/specs/) (behavioral specs, the source of truth for details) |
| Look up the API or schema | [docs/API_SPEC.md](docs/API_SPEC.md), [docs/DB_SCHEMA.md](docs/DB_SCHEMA.md) |
| Report a security issue | [SECURITY.md](SECURITY.md) (private reporting channel and handling policy) |

## Design boundaries

Worth knowing before you deploy:

- **It governs the connections that pass through it.** Traffic that connects directly to
  a target host is outside its view. Use your network layer (firewalls / security
  groups) to close off direct access and make the bastion the only entrance.
- **Text-based command audit has inherent limits** (edge behaviors of some full-screen
  programs, input without echo). When in doubt, the **session recording replay** is the
  source of truth: it captures the actual screen, with no reconstruction or inference.
- **A failed audit write never kills your connection**, but the UI clearly signals the
  degraded state instead of pretending everything is fine.

## Related Projects

- [Apache Guacamole](https://guacamole.apache.org/) - clientless remote desktop gateway

## License

This project is released under the **GNU Affero General Public License, version 3
only (AGPL-3.0-only)**; see [LICENSE](LICENSE) for the full text.

The network clause of the AGPL (Section 13) requires that if you modify this software
and offer it as a network service, you must also offer the complete corresponding source
of your modified version to the users of that service.

**Single edition, no tiers.** There is no enterprise version, no paid feature unlocks,
and no separately licensed modules. Contributions are
accepted under the DCO rather than a CLA (see [CONTRIBUTING.md](CONTRIBUTING.md));
the project does not ask for, and does not hold, the right to re-license external
contributions under a closed-source license.

### Third-Party Components

The distribution also contains 297 third-party components, each retaining its original
license; see [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) for the inventory,
[NOTICE](NOTICE) for Apache License 2.0 attribution notices, and [`licenses/`](licenses/)
for copies of the license texts.

Container images are based on Alpine Linux and contain GPL/LGPL components running as
separate processes. The version table and how to obtain their corresponding source are in Section 3 of
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md); open a repository issue if a
source cannot be reached.
