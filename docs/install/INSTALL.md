# Installing ILIOS

This guide installs the ILIOS management server and the agents. It is written
from the files in `deploy/`, `packaging/`, `scripts/` and the binaries' own
`--help`. Each method is marked with its verification state as reported in
[../status/devops.md](../status/devops.md) and
[../VERIFIED_FEATURES.md](../VERIFIED_FEATURES.md):

| Method | Server | Agent | State |
|---|---|---|---|
| Docker Compose (`deploy/docker`) | yes | no (agents are always native) | verified with `deploy/docker/smoke-test.sh` (image builds, db and server healthy, setup status, UI, CA fingerprint); first-admin setup and agent enrollment against the container not exercised; the Ollama overlay is *built, not verified* |
| Linux release tarball + `install-*.sh` | yes | yes | verified (WSL2 Ubuntu, systemd) |
| Debian/Ubuntu `.deb` | yes | yes | verified (WSL2 Ubuntu) |
| RHEL-family `.rpm` | yes | yes | verified in an AlmaLinux 9 container **without systemd** (install, files, `config check`); unit start not exercised for RPMs |
| Windows release zip + `install-*.ps1` | yes | yes | run once on Windows 10 (2026-12-19); uninstall scripts not run |
| Windows MSI | yes | yes | verified without a window on Windows Server 2025 in CI (install, refused update, update, uninstall); a first installation through the wizard's pages not verified; unsigned |
| Manual (binary + config by hand) | yes | yes | the server and agent binaries themselves were run on both OSes; Windows service registration is not verified |

ILIOS needs no cloud service, no external account and no internet access at
run time. Nothing is sent to the developers.

Contents:

1. [Requirements](#1-requirements)
2. [Release artefacts](#2-release-artefacts)
3. [Database](#3-database)
4. [Server: Docker Compose](#4-server-docker-compose)
5. [Server: native Linux](#5-server-native-linux)
6. [Server: native Windows](#6-server-native-windows)
7. [First start and first-run setup](#7-first-start-and-first-run-setup)
8. [Agents: Linux](#8-agents-linux)
9. [Agents: Windows](#9-agents-windows)
10. [Server configuration reference (`server.toml`)](#10-server-configuration-reference-servertoml)
11. [Agent configuration reference (`agent.toml`)](#11-agent-configuration-reference-agenttoml)
12. [Network ports and firewalls](#12-network-ports-and-firewalls)
13. [Checking the installation](#13-checking-the-installation)

Related: [UPGRADE.md](UPGRADE.md), [UNINSTALL.md](UNINSTALL.md),
[BACKUP_RESTORE.md](BACKUP_RESTORE.md), [../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md),
[../security/SECURITY.md](../security/SECURITY.md) (hardening checklist).

---

## 1. Requirements

**Server**

* Windows (x86_64) or Linux (x86_64; the release scripts also accept
  `aarch64`). Linux release binaries need glibc 2.34 or newer.
* PostgreSQL 14 or newer with the `pgcrypto` extension available (the first
  migration runs `CREATE EXTENSION IF NOT EXISTS pgcrypto`). The development
  and Compose setups use PostgreSQL 18.
* Two TCP ports reachable: HTTPS (REST API + web UI, default 8443) for
  browsers and API clients, gRPC (default 8444) for agents.
* The server needs no internet access. Outbound connections happen only to
  services an administrator configures (LLM providers, notification channels).

**Agents**

* Windows 10/Server or a systemd-based Linux distribution, x86_64.
  The agent runs natively; Docker is never needed on a monitored host.
* Outbound TCP from the agent to the server's gRPC port.
* Full coverage needs root (Linux) / LocalSystem (Windows) for the privileged
  collector helper. Unprivileged runs work but report degraded or unavailable
  capabilities honestly (see `ilios-agent modules`).

## 2. Release artefacts

Built by `scripts/build/build-release.sh` (Linux) and
`scripts/build/build-release.ps1` (Windows); see
[../development/DEVELOPMENT.md](../development/DEVELOPMENT.md).

Linux, `ilios-<version>-linux-x86_64.tar.gz`:

```
bin/ilios-server  bin/ilios-agent
web/                                    built UI
config/server.example.toml  config/agent.toml.example
systemd/ilios-server.service  ilios-agent.service  ilios-agent-helper.service
install/install-server.sh  install-agent.sh  uninstall-server.sh  uninstall-agent.sh
ops/backup.sh  restore.sh  upgrade-server.sh  publish-agent-update.sh
LICENSE  THIRD-PARTY-NOTICES.md  THIRD-PARTY-LICENSES.txt  SHA256SUMS
```

Windows, `ilios-<version>-windows-x86_64.zip`:

```
ilios-server.exe  ilios-agent.exe
web\
config\server.example.toml  config\agent.toml.example
install\install-server.ps1  install-agent.ps1  uninstall-server.ps1  uninstall-agent.ps1
ops\IliosOps.psm1  backup.ps1  restore.ps1  upgrade-server.ps1  publish-agent-update.ps1
LICENSE  THIRD-PARTY-NOTICES.md  THIRD-PARTY-LICENSES.txt  SHA256SUMS
```

Packages: `ilios-server_<v>-1_amd64.deb`, `ilios-agent_<v>-1_amd64.deb`
(`packaging/deb/build-deb.sh`), `ilios-server-<v>-1.x86_64.rpm`,
`ilios-agent-<v>-1.x86_64.rpm` (`packaging/rpm/build-rpm.sh`),
`ilios-server-<v>-x64.msi`, `ilios-agent-<v>-x64.msi`
(`packaging/windows/build-msi.ps1`). The packages and MSIs are not signed.
Every artefact ships `LICENSE`, `THIRD-PARTY-NOTICES.md` (component, version,
licence) and `THIRD-PARTY-LICENSES.txt` (verbatim third-party licence texts,
generated at release time; in the MSIs the names carry the package name, in the
`.deb`/`.rpm` under `/usr/share/doc/<package>/`, the RPM's `LICENSE` under
`/usr/share/licenses/<package>/`); see
[../legal/LICENSE_REVIEW.md](../legal/LICENSE_REVIEW.md).
The Windows executables carry a version resource (file description, product
name, copyright; no icon).

Check the archive before use:

```sh
sha256sum -c ilios-<version>-linux-x86_64.tar.gz.sha256
tar xzf ilios-<version>-linux-x86_64.tar.gz && cd ilios-<version>-linux-x86_64 && sha256sum -c SHA256SUMS
```

```powershell
(Get-FileHash .\ilios-<version>-windows-x86_64.zip -Algorithm SHA256).Hash.ToLower()
Get-Content .\ilios-<version>-windows-x86_64.zip.sha256
```

## 3. Database

The server needs one PostgreSQL database and a role that owns it. Tables are
created by the server itself: embedded migrations run on every start
(`ilios-server migrate` applies them and exits). The server refuses to start
until `[database] url` points at a reachable database.

**Linux, local PostgreSQL, automatic** (installed with the `.deb`/`.rpm` as
`/usr/sbin/ilios-server-setup-db`; `install-server.sh --create-local-db` does
the same):

```sh
sudo ilios-server-setup-db [--db-name ilios] [--db-user ilios] [--port 5432]
```

It creates (or re-passwords) the role with a random 48-hex-character
password, creates the database owned by that role (an existing database is
reused if that role owns it) and writes the URL into `/etc/ilios/server.toml`
(0640 `root:ilios`).

**Manually** (any OS, `psql` as a superuser):

```sql
CREATE ROLE ilios WITH LOGIN PASSWORD 'choose-a-long-random-password';
CREATE DATABASE ilios OWNER ilios ENCODING 'UTF8' TEMPLATE template0;
```

Then set `[database] url = "postgres://ilios:<password>@<host>:5432/ilios"`
(or the environment variable `ILIOS_DATABASE__URL`). Use URL-safe characters
in the password, or percent-encode them.

On Windows, PostgreSQL is not installed by any ILIOS script; install it
separately (or use a PostgreSQL server on another host) and create the role
and database as above.

## 4. Server: Docker Compose

Files: `deploy/docker/docker-compose.yml`, `deploy/docker/.env.example`,
`deploy/docker/Dockerfile`, optional `deploy/docker/docker-compose.ollama.yml`.
Verification: the smoke test below passed in the DEVOPS run (2026-12-17); first-admin setup and agent enrollment were verified on the native paths, not against the container.

What the Compose file runs:

* `db`: `postgres:18-alpine`, SCRAM authentication, volume `db-data`, on an
  internal network only (not published).
* `server`: image built from this checkout (`ilios-server:local`, or
  `ILIOS_IMAGE`), non-root (uid 10001), read-only root filesystem, all
  capabilities dropped, `no-new-privileges`, volume `server-data` mounted at
  `/var/lib/ilios` (master key, CA, update key, plugins). The image contains
  no config file; it is configured with `ILIOS_<SECTION>__<KEY>` variables.
  Ports 8443 (HTTPS) and 8444 (agent gRPC) are published.

Steps (from `deploy/docker/`):

```sh
cp .env.example .env
chmod 600 .env
# edit .env: POSTGRES_PASSWORD (required, URL-safe, e.g. `openssl rand -hex 24`),
#            ILIOS_HOSTNAMES, ILIOS_PUBLIC_GRPC_URL
docker compose up -d --build
docker compose ps                      # wait for "healthy"
docker compose logs server | grep -i "agent CA"
```

```powershell
Copy-Item .env.example .env
# PowerShell password: -join ((1..24) | % { '{0:x2}' -f (Get-Random -Max 256) })
docker compose up -d --build
docker compose ps
docker compose logs server | Select-String "agent CA"
```

`.env` keys: `POSTGRES_PASSWORD` (required), `ILIOS_HOSTNAMES`
(comma-separated names/IPs for the server certificate; default `localhost`),
`ILIOS_PUBLIC_GRPC_URL` (URL embedded in enrollment bundles; must use a name
from `ILIOS_HOSTNAMES` and the published gRPC port), `ILIOS_HTTPS_PORT`
(8443), `ILIOS_GRPC_PORT` (8444), optional `ILIOS_IMAGE`, `ILIOS_LOG_LEVEL`.

To run a published image instead of building one, set
`ILIOS_IMAGE=ghcr.io/maciejbielecki/ilios-server:<version>` in `.env` and use
`docker compose pull` and `docker compose up -d --no-build`. Releases push it
only when the repository variable `PUBLISH_IMAGE` is `true` (not done so far);
there is no `latest` tag. Without it, every release has the same image as
`ilios-server-image-<version>.tar.gz`: `docker load --input <file>`, then
`ILIOS_IMAGE=ilios-server:<version>`.

`deploy/docker/smoke-test.sh [--https-port 11443] [--grpc-port 11444] [--keep]`
builds and starts a throw-away Compose project (`ilios-smoke`), waits for the
health check, queries readiness and `/api/v1/setup/status`, and removes the
project including its volumes (unless `--keep`). It never touches a project
named `ilios`.

Data lives in the two named volumes. Back up both together
([BACKUP_RESTORE.md](BACKUP_RESTORE.md)). `docker compose down` keeps them;
`docker compose down -v` **deletes** them.

Optional local LLM (built, not verified):

```sh
docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d
docker compose -f docker-compose.yml -f docker-compose.ollama.yml exec ollama ollama pull <model>
```

Then add an AI provider of kind `ollama` with base URL `http://ollama:11434`
([../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md#8-ai-analysis-optional)).
The Ollama container is not published; it needs outbound access to pull
models.

The image's `HEALTHCHECK` (and the install/upgrade scripts) probe
`https://127.0.0.1:8443/health/ready`. The server answers `/health` and
`/health/ready` both at the root and under `/api/v1` (see
[§13](#13-checking-the-installation)).

## 5. Server: native Linux

### 5.1 Debian/Ubuntu package (verified) or RPM (verified without systemd)

```sh
sudo apt install ./ilios-server_<v>-1_amd64.deb          # or: sudo dnf install ./ilios-server-<v>-1.x86_64.rpm
sudo ilios-server-setup-db                                # local PostgreSQL; or set [database] url yourself
sudoedit /etc/ilios/server.toml                           # hostnames, public_grpc_url
sudo -u ilios ilios-server --config /etc/ilios/server.toml config check
sudo systemctl enable --now ilios-server
```

The package installs `/usr/bin/ilios-server`, the UI in
`/usr/share/ilios/web`, `/usr/sbin/ilios-server-setup-db`, the unit
`/usr/lib/systemd/system/ilios-server.service`, the conffile
`/etc/ilios/server.toml` (0640 `root:ilios`), the system user/group `ilios`
and `/var/lib/ilios` (0700). The service is **not** enabled or started on
first install. The packaged `server.toml` contains a placeholder database URL
(`NOT-CONFIGURED`); the server refuses to start until it is replaced.

Secrets can be kept out of `server.toml` in `/etc/ilios/server.env`
(0640 `root:ilios`, read by the unit as `EnvironmentFile`), for example
`ILIOS_DATABASE__URL=...` or `ILIOS_MASTER_KEY=...`.

### 5.2 Release tarball + install script (verified)

```sh
tar xzf ilios-<version>-linux-x86_64.tar.gz
cd ilios-<version>-linux-x86_64
sudo ./install/install-server.sh --create-local-db --hostname ilios.example.org
#   or, with an existing database:
# a command line is visible to other users, an environment variable is not
read -rs ILIOS_DATABASE__URL   # postgres://ilios:SECRET@db.example.org:5432/ilios?sslmode=require
export ILIOS_DATABASE__URL
sudo --preserve-env=ILIOS_DATABASE__URL ./install/install-server.sh --hostname ilios.example.org
```

Options (`install-server.sh --help`): `--from DIR`, `--db-url URL`,
`--create-local-db`, `--db-name NAME` (default `ilios`), `--db-user NAME`
(default `ilios`), `--hostname NAME` (repeatable; `localhost` is always
included), `--http-port N` (8443), `--grpc-port N` (8444), `--no-start`,
`--no-enable`.

It creates the `ilios` user, installs the binary and UI, `/etc/ilios`
(0755), `/etc/ilios/server.toml` (0640 `root:ilios`, never overwritten if it
exists), `/var/lib/ilios` (0700), the hardened unit, optionally the database,
then enables and starts the service and waits for readiness. It refuses to
run if `/usr/bin/ilios-server` belongs to an installed package.

### 5.3 By hand

```sh
sudo install -m 0755 bin/ilios-server /usr/bin/ilios-server
sudo mkdir -p /usr/share/ilios && sudo cp -r web /usr/share/ilios/web
sudo groupadd --system ilios
sudo useradd --system --gid ilios --home-dir /var/lib/ilios --no-create-home --shell /usr/sbin/nologin ilios
sudo install -d -m 0755 /etc/ilios
sudo install -m 0640 -o root -g ilios config/server.example.toml /etc/ilios/server.toml
sudoedit /etc/ilios/server.toml   # data_dir, database url, hostnames, public_grpc_url, static_dir = "/usr/share/ilios/web"
sudo install -m 0644 systemd/ilios-server.service /usr/lib/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now ilios-server
```

The unit runs `/usr/bin/ilios-server --config /etc/ilios/server.toml run`
as `ilios` with `Type=notify` and `StateDirectory=ilios` (creates
`/var/lib/ilios`, 0700). Local changes belong in a drop-in
(`systemctl edit ilios-server`). `systemd-analyze security ilios-server`
rated the unit 1.1 ("OK") in the DEVOPS run.

## 6. Server: native Windows

The simplest path is the MSI wizard (section 6.2): double-click, answer three
pages, done. CI installs the MSI on a clean computer, but without the pages.

The install scripts need an elevated **PowerShell 7** (`pwsh`).
Windows PowerShell 5.1, the blue console a fresh Windows opens by default,
refuses to load scripts ("running scripts is disabled on this system"): start
`pwsh` inside the elevated window first, or prefix the script with `pwsh` as
the examples below do. The scripts support `-WhatIf`, which prints the plan
without elevation.

The install scripts were run once, on 2026-12-19, on Windows 10 Home in an
elevated PowerShell 7: the server and both agent services were installed and
started, the server reported ready and the agent connected. The uninstall
scripts have **not been run**.

### 6.1 Install script (run once, see above)

```powershell
Expand-Archive .\ilios-<version>-windows-x86_64.zip -DestinationPath C:\Temp
cd C:\Temp\ilios-<version>-windows-x86_64
pwsh .\install\install-server.ps1 -DbUrl "postgres://ilios:SECRET@127.0.0.1:5432/ilios" -Hostname ilios.example.org -WhatIf
pwsh .\install\install-server.ps1 -DbUrl "postgres://ilios:SECRET@127.0.0.1:5432/ilios" -Hostname ilios.example.org
```

Parameters: `-From`, `-InstallDir` (default `%ProgramFiles%\ILIOS`), `-DbUrl`
(needed when `server.toml` does not exist yet), `-Hostname` (array),
`-HttpPort` (8443), `-GrpcPort` (8444), `-FirewallProfile` (default
`Domain`,`Private`), `-NoFirewall`, `-NoStart`.

It copies `ilios-server.exe` and `web\` to `%ProgramFiles%\ILIOS`, creates
`%ProgramData%\ILIOS\server\` and `...\server\data\` with an ACL for SYSTEM
and Administrators only, writes `server.toml` if missing, registers the
service through the binary (`ilios-server.exe --config <server.toml> service
install`: automatic start, LocalSystem), adds the inbound firewall rule
"ILIOS Server", starts the service and waits for readiness.

A Windows service discards stdout, so the script creates `...\server\logs\` (same
ACL) and writes a `logging.file` entry into the `server.toml` it generates:

```toml
[logging]
level = "info"
format = "text"
file = 'C:\ProgramData\ILIOS\server\logs\ilios-server.log'
```

The MSI creates the same `logs` folder and its example configuration carries the
same line; for a by-hand installation add it yourself.

### 6.2 MSI: a setup wizard (installation verified without the pages)

Double-click `ilios-server-<v>-x64.msi`. Windows asks for administrator
approval by itself; no PowerShell is needed. PostgreSQL 14 or newer must be
installed already, on this computer or on another one: Setup does not install
PostgreSQL.

The wizard has three pages between Welcome and Install:

1. **Database.** The PostgreSQL server's address and port, then one of
   * *Create the ILIOS database for me*: the PostgreSQL administrator's name
     (default `postgres`) and password. Setup creates the role and the
     database `ilios` with a generated password; the administrator's password
     is used once and not stored. A role `ilios` that exists already gets a
     new password and an existing database `ilios` is taken over, so do not
     choose this on a PostgreSQL that another ILIOS server uses.
   * *Use a database and a user that exist already*: database, user, password.
2. **Server address.** The name agents and browsers use to reach this server
   (default: the computer's name). It goes into the TLS certificate and into
   every enrollment bundle; `localhost` always works on the server itself.
3. **Ready to install.**

Setup then copies the files, registers the service `ilios-server`
(LocalSystem, automatic start, restart after a failure), adds the firewall
rule for TCP 8443 and 8444 (domain and private profiles), creates the
database (if asked), applies the migrations, writes
`%ProgramData%\ILIOS\server\server.toml`, starts the service and waits until
it runs. The last page offers to open `https://localhost:8443`, where the
first administrator is created (section 7); the Start menu gets an
"ILIOS console" link.

If any step fails, Setup shows an error, rolls everything back and leaves the
reason in `%ProgramData%\ILIOS\setup-error.txt` — for example a rejected
password, or "no PostgreSQL server answers at localhost:5432".

Reinstalling or updating: tick "ILIOS Server is set up on this computer
already" on the database page. An existing `server.toml` is never changed,
with or without the box; Setup only replaces the program and starts the
service with it. With the box ticked on a computer that has no configuration,
Setup stops with an error and installs nothing.

Unattended (a password on a command line is visible in process lists while
`msiexec` runs):

```powershell
msiexec /i ilios-server-<v>-x64.msi /qn DB_ADMIN_PASSWORD=... SERVER_ADDRESS=ilios.example.org
msiexec /i ilios-server-<v>-x64.msi /qn DB_MODE=existing DB_NAME=ilios DB_USER=ilios DB_PASSWORD=...
```

Other properties: `DB_HOST` (default `localhost`), `DB_PORT` (`5432`),
`DB_ADMIN_USER` (`postgres`). Unattended **without** database properties
nothing is configured and the service is not started: create `server.toml`
from `server.example.toml`, then `Start-Service ilios-server`.

What has been checked: CI installs the MSIs for real on a clean Windows Server
2025 (`scripts/e2e/windows-msi.ps1`, without a window; all steps passed on
2026-12-23): the server MSI of 0.1.2 creates the database and the
configuration in a local PostgreSQL, and the service answers; an update while
the database is down is refused with the reason, and the previous version runs
again (321 s, of which one minute is the wait for the database); the update
works once the database is up; uninstalling removes the service and keeps the
configuration.

Both MSIs pass `wix msi validate`; every wizard page was opened and walked
through without installing; the commands the installer runs for the database
and `server.toml` were run by hand against a real PostgreSQL, with answer
files written the way Windows Installer writes them: right and wrong
passwords, no password, an unreachable server, an existing configuration. On
2026-12-20 the wizard was installed on Windows 10 Home over a server that was
set up already, twice: it kept `server.toml`, replaced the program and started
the service, and the server answered ready.

What has **not** been checked: a first installation through the pages of the
wizard, and a first installation of the newest build (the test starts with the
latest release and updates it). The first MSI of 0.1.0 (no wizard) was
installed on 2026-12-20 on Windows 10 Home: it copied the files and registered
the service, but showed no window and did not start the service, which is what
this wizard replaces. The MSIs are not signed, so Windows shows "unknown
publisher".

### 6.3 By hand (service registration not verified)

```powershell
New-Item -ItemType Directory -Force "$env:ProgramData\ILIOS\server" | Out-Null
.\ilios-server.exe config example | Set-Content "$env:ProgramData\ILIOS\server\server.toml"
notepad "$env:ProgramData\ILIOS\server\server.toml"
.\ilios-server.exe --config "$env:ProgramData\ILIOS\server\server.toml" config check
.\ilios-server.exe --config "$env:ProgramData\ILIOS\server\server.toml" service install
.\ilios-server.exe service start
```

`service install` registers `ilios-server` (automatic start, LocalSystem)
running `<exe> --config <absolute path> service run`. Other subcommands:
`service uninstall | start | stop`. On Linux the `service` subcommands refuse
and point to systemd.

Running in the foreground (verified on Windows during development):

```powershell
.\ilios-server.exe --config C:\path\server.toml run
```

## 7. First start and first-run setup

1. On first start the server creates, in `data_dir`: `master.key` (unless
   `ILIOS_MASTER_KEY` is set), the agent CA, the Ed25519 update-signing key
   and the HTTPS/gRPC server certificate for `server.hostnames`. It logs
   `created the agent CA` with the fingerprint, and on every start
   `agent gRPC listening on <addr> (TLS, agent CA <fingerprint>)`.
   **Back up `data_dir` and the database now** ([BACKUP_RESTORE.md](BACKUP_RESTORE.md)):
   without `master.key` the stored secrets cannot be decrypted.
2. Fetch the CA and compare its fingerprint with the log line:

   ```sh
   curl -sk https://ilios.example.org:8443/api/v1/pki/ca
   # {"ca_pem": "...", "fingerprint_sha256": "...", "grpc_url": "..."}
   ```

   With `http.tls = "internal"` browsers must trust this CA (import `ca_pem`
   into the OS or browser trust store) or show a certificate warning. With
   Windows `curl.exe` (Schannel) use `--cacert ca.pem --ssl-no-revoke`: the
   internal CA publishes no CRL/OCSP. The page `https://<server>:8443/trust`,
   linked from the sign-in page, offers the certificate, compares the fingerprint
   and lists the steps for Windows, Linux, macOS and Firefox.
3. Create the first administrator. `GET /api/v1/setup/status` returns
   `{"needs_setup": true}` while no user exists. Open
   `https://ilios.example.org:8443/` (the UI offers setup), or:

   ```sh
   curl --cacert ca.pem -X POST https://ilios.example.org:8443/api/v1/setup \
        -H 'Content-Type: application/json' \
        -d '{"username":"alice","password":"<at least 10 characters>"}'
   ```

   `/setup` works only while no user exists (afterwards 409). Passwords need
   at least 10 characters, must not contain the username and must not be one
   repeated character. Alternatively, on the server host (password read from
   stdin, one line):

   ```sh
   sudo -u ilios ilios-server --config /etc/ilios/server.toml admin create-user --username alice --role admin
   ```

   ```powershell
   .\ilios-server.exe --config "$env:ProgramData\ILIOS\server\server.toml" admin create-user --username alice --role admin
   ```

4. Log in, enable MFA for administrators (Profile page), and consider
   `security.require_mfa_for_admins = true`
   ([../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md#2-account-security)).
5. Create a **system** (a group of monitored hosts) and an **enrollment
   token** for it (UI: Agents → Add computer, or `POST /api/v1/enrollment-tokens`
   with `system_id`, optional `name`, `max_uses`, `expires_in_hours`). The
   response contains the bundle (`ILIOS1.…`) and install command lines.

## 8. Agents: Linux

The enrollment bundle carries the server's gRPC URL, the CA fingerprint and a
one-time token. Treat it as a secret until it is used. `ilios-agent enroll`
accepts it in three mutually exclusive ways:

* `--bundle-file <PATH>` (recommended): surrounding whitespace, CR/LF and a
  byte-order mark are ignored; UTF-8 and UTF-16 with BOM (what Windows
  PowerShell 5 `>` writes) are accepted;
* `--bundle-stdin` (recommended): one line from standard input;
* `--bundle <value>`: still accepted, but the bundle is then visible in process
  listings and kept in shell history.

The install scripts hand the bundle to the agent without putting it on a command
line: `install-agent.ps1 -BundleFile` passes the path through as `--bundle-file`,
and `install-agent.sh` feeds the file to `enroll --bundle-stdin`.

### 8.1 Package (verified for `.deb`; `.rpm` verified without systemd)

```sh
sudo apt install ./ilios-agent_<v>-1_amd64.deb        # or: sudo dnf install ./ilios-agent-<v>-1.x86_64.rpm
sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt
sudo systemctl enable --now ilios-agent-helper ilios-agent
sudo ilios-agent status
```

Enroll **as the service account** (`runuser -u ilios-agent --`), as the
packages and `install-agent.sh` do, so that the identity files in
`/var/lib/ilios-agent` (including the owner-only `agent.key`) belong to the
account the main service runs as. The Linux command lines in the
enrollment-token response (`install.linux`) do the same: they pipe the bundle
into `runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin` and enable
both units.

The package installs `/usr/bin/ilios-agent`, `ilios-agent.service` and
`ilios-agent-helper.service`, the conffile `/etc/ilios/agent.toml`
(0640 `root:ilios-agent`, `update.package = "deb"` / `"rpm"`), the user
`ilios-agent` and `/var/lib/ilios-agent` (0700). Services are not enabled or
started before enrollment.

### 8.2 Install script (verified)

```sh
sudo ./install/install-agent.sh --bundle-file bundle.txt --name web-01
sudo ./install/install-agent.sh --no-enroll          # install only, enroll later
```

Options: `--from DIR`, `--bundle STR`, `--bundle-file F`, `--name NAME`,
`--no-enroll`, `--no-start`. It wraps `ilios-agent service install`, which
copies the binary to `/usr/bin`, creates the system user `ilios-agent`, writes
`/etc/ilios/agent.toml`, creates `/var/lib/ilios-agent` (0700, owned by the
agent user) and installs and enables both units; then it enrolls as the
`ilios-agent` user (skipped if `identity.json` already exists) and starts.

### 8.3 By hand

```sh
sudo ./bin/ilios-agent service install      # binary, user, config, state dir, units
sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin [--name web-01] < bundle.txt
sudo ilios-agent service start
```

Without a bundle: `ilios-agent enroll --server https://ilios.example.org:8444
--token <token> --ca-fingerprint <sha256>` (or `--ca-file ca.pem`). `--force`
replaces an existing identity.

Units: `ilios-agent-helper.service` runs `ilios-agent helper --service` as
root; `ilios-agent.service` runs `ilios-agent run --service --privilege-mode
separated` as `ilios-agent`. Both are `Type=notify`.
`ilios-agent run` in a console is refused while the service runs on the same
`state_dir`; stop the service first. `enroll`, `status` and `collect` work beside it.
`systemd-analyze security` rated the main unit 1.4 ("OK") and the helper 7.0
("MEDIUM": root, needs to install packages and replace the binary).

## 9. Agents: Windows

The install script was run once on a real installation (2026-12-19, Windows 10
Home, elevated PowerShell 7): both services registered and started and the
agent connected. The MSI wizard (section 9.2) is the simpler path but has not
been run end to end. The scripts need PowerShell 7 (section 6).

The enrollment page of the UI shows commands for a host where the agent is
**already installed**. On a host without the agent, run the install script
with the bundle instead (`-BundleFile <file>` or `-Bundle 'ILIOS1…'`); the
first lines of the command block in the UI say the same.

### 9.1 Install script (run once, see above) — recommended

```powershell
pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -WhatIf
pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -Name web-01
```

On a computer that is enrolled already the script keeps the identity and does
not use the bundle; it says so. Add `-Force` to enroll with the bundle anyway
and replace the identity, for example after the agent was revoked or deleted
in the console. This was done once on a real installation (2026-12-20,
Windows 10 Home): the agent had been revoked and deleted in the console and
stayed "not connected"; with `-Force` and a new bundle it enrolled as a new
agent, connected, and delivered the events it had buffered meanwhile.

Parameters: `-From`, `-InstallDir` (default `%ProgramFiles%\ILIOS`),
`-Bundle`, `-BundleFile`, `-Name`, `-NoEnroll`, `-NoStart`.

It copies `ilios-agent.exe` to `%ProgramFiles%\ILIOS`, creates
`%ProgramData%\ILIOS\agent\agent.toml` from the example (kept if present),
restricts the folder to SYSTEM and Administrators, registers both services
through the binary (`ilios-agent.exe service install`, which refuses an executable that others than
administrators can change):

* `ilios-agent-helper` — LocalSystem, privileged collectors;
* `ilios-agent` — `NT SERVICE\ilios-agent` (virtual account), network and identity;

grants the service account read on `agent.toml`, modify on `logs\`, enrolls
with the bundle, then **re-applies the ACL of `state\`** (SYSTEM,
Administrators, `NT SERVICE\ilios-agent` modify) so the service account can
read the identity written by the elevated enrollment, and starts both
services.

### 9.2 MSI: a setup wizard (installation verified without the pages)

1. In the ILIOS console open **Agents → Add computer**, create an
   install code and copy it (one line starting with `ILIOS1.`; Setup calls it the
   enrollment bundle).
2. On the computer to monitor, double-click `ilios-agent-<v>-x64.msi`
   (Windows asks for administrator approval by itself) and paste the bundle
   on the page "Connect this computer to ILIOS".

Setup copies `%ProgramFiles%\ILIOS\ilios-agent.exe`, registers both services
(automatic start, restart on failure after 5 s), writes `agent.toml` (never
overwritten, kept on uninstall, `update.package = "msi"`), enrolls the agent
with the bundle, starts the services and waits until they run. The bundle is
used once and not stored. If a step fails — a used or expired token, a server
that cannot be reached — Setup shows an error, rolls everything back and
leaves the reason in `%ProgramData%\ILIOS\setup-error.txt`.

A bundle pasted in the wizard always wins: if this computer had a connection
before, it is replaced. That is also how to reconnect an agent that was
revoked or deleted in the console (its old identity is refused by the server
and `ilios-agent status` shows "not connected"): create a new token and run
Setup again with the new bundle.

Reinstalling or updating an agent that is connected and should stay so: tick
"No bundle: this computer is connected to ILIOS already" instead of pasting a
bundle; the agent keeps its identity. When Setup finds an installed agent, the
box is ticked already.

Unattended, for deployment tools:

```powershell
msiexec /i ilios-agent-<v>-x64.msi /qn ENROLL_BUNDLE_FILE=C:\path\bundle.txt
```

`ENROLL_BUNDLE=ILIOS1…` works too, but a value on a command line is visible
in process lists. Unattended, an agent that is enrolled already keeps its
identity and the bundle is not used, so a deployment tool can repeat the same
command. Unattended without a bundle the MSI installs the files and
the services and starts them only if the agent is enrolled already; enroll
later with
`& "$env:ProgramFiles\ILIOS\ilios-agent.exe" enroll --bundle-file C:\path\bundle.txt`
and `Start-Service ilios-agent-helper, ilios-agent`.

What has been checked: CI installs the MSIs for real on a clean Windows Server
2025 (`scripts/e2e/windows-msi.ps1`, without a window; all steps passed on
2026-12-23): the agent MSI of 0.1.2 enrolls a computer that never had an
agent; an update with a configuration that cannot be read is refused, and the
previous agent runs again; the update works and keeps the identity; the main
service runs without administrator rights; uninstalling removes both services
and keeps `agent.toml`.

The MSI passes `wix msi validate`; every wizard page was opened and walked
through without installing; the command the installer runs was run by hand
with no bundle and with a damaged one (both stop with a plain reason). On
2026-12-20 an earlier build of this wizard was installed on Windows 10 Home
over an agent set up by the install script: the first attempt stopped with
error 1722 and rolled back; the second installed and started both services,
but kept the computer's old identity although a new bundle had been pasted, so
an agent that had been revoked in the console stayed disconnected. The current
build replaces the identity when a bundle is pasted, and replaces program
files that have the same version number (the likely cause of the first
failure: the old `ilios-agent.exe` was kept and did not know the installer's
options). The current build was then installed the same day over the installed
agent, with a new bundle pasted: Setup replaced the program, enrolled the
computer as a new agent, started both services, and the agent connected and
delivered events; no answers file was left behind.

What has **not** been checked: a first installation through the pages of the
wizard. The MSI is not signed.

After a computer is enrolled anew, the agent tells the server, and the
computer's previous entry is revoked by itself (it stays in the console as
"Revoked" until you delete it). The installation of 2026-12-20 described
above was made before this existed, which is why it left a second, active
entry behind.

The command lines shown by the server for Windows (`install.windows` in the
enrollment-token response, `crates/ilios-server/src/api/enrollment.rs`) are
for a computer where the agent is installed already: they pipe the bundle
into `enroll --bundle-stdin`, set the ACL of the state folder and run
`service start`.

### 9.3 Foreground / development

```powershell
.\ilios-agent.exe --config .\agent.toml enroll --bundle-file .\bundle.txt
.\ilios-agent.exe --config .\agent.toml run
.\ilios-agent.exe --config .\agent.toml status
```

Unelevated, the agent runs and reports which capabilities are limited (for
example the Security event log is `unavailable` with `ERROR_ACCESS_DENIED`).

## 10. Server configuration reference (`server.toml`)

Default location: `/etc/ilios/server.toml` (Linux),
`%ProgramData%\ILIOS\server\server.toml` (Windows), or `--config <file>` /
`ILIOS_CONFIG`. A missing default file means built-in defaults. Every key can
be overridden with `ILIOS_<SECTION>__<KEY>` (double underscore), e.g.
`ILIOS_DATABASE__URL`, `ILIOS_HTTP__TLS=off`. List values accept TOML syntax
or a comma-separated string (`ILIOS_SERVER__HOSTNAMES="ilios.example.org,192.0.2.10"`).
Unknown sections or keys are errors. `ilios-server config example` prints the
full commented file; `ilios-server config check` validates and prints the
effective values with secrets masked.

| Key | Default | Meaning |
|---|---|---|
| `server.data_dir` | `/var/lib/ilios` (Linux), `%ProgramData%\ILIOS\server\data` (Windows) | `master.key`, `tls/`, `updates/`, `plugins/`. Key material: owner-only, back it up. |
| `server.hostnames` | `["localhost"]` | DNS names / IPs that agents and browsers use. SANs of the server certificate; it is re-issued when the list changes. ASCII only (use punycode). |
| `server.public_grpc_url` | `https://localhost:8444` | URL embedded in enrollment bundles; must match a hostname and the reachable gRPC port. |
| `database.url` | `postgres://ilios:change-me@127.0.0.1:5432/ilios` (example) | PostgreSQL connection URL. Keep it out of the file with `ILIOS_DATABASE__URL`. |
| `database.max_connections` | `20` | Connections in total: two fifths for events, detection and notifications, the rest for the API and the UI (at least two each). One more reserves the database for this server. |
| `database.connect_timeout_secs` | `10` | Connection timeout. A starting server waits up to 5 minutes for a database that does not answer yet. |
| `http.bind` | `0.0.0.0:8443` | REST API, WebSocket and UI listener. |
| `http.tls` | `internal` | `internal`: certificate from the ILIOS CA. `files`: `cert_file`/`key_file` (PEM; chain may hold intermediates) — implemented, not verified. `off`: plain HTTP, only behind a TLS-terminating reverse proxy or for development (no HSTS, cookie without `Secure`). |
| `http.cert_file`, `http.key_file` | `""` | PEM files for `tls = "files"`. |
| `http.static_dir` | `web/dist` | Built UI. When missing, `/` shows a "UI not built" page and the API keeps working. Packages use `/usr/share/ilios/web`. |
| `http.trusted_proxies` | `[]` | IPs/CIDRs whose `X-Forwarded-For` is trusted. Empty: the TCP peer is the client. |
| `http.max_body_bytes` | `2097152` | Maximum JSON request body (413 above). |
| `http.max_upload_bytes` | `536870912` | Maximum agent-update upload. |
| `http.request_timeout_secs` | `30` | Request timeout (uploads and the WebSocket are exempt). |
| `http.max_connections`, `http.max_connections_per_client` | `2048`, `256` | Connections in total and per client address (IPv6: per /64). `trusted_proxies` have no per-client limit. |
| `grpc.max_connections`, `grpc.max_connections_per_client` | `8192`, `1024` | The same for agents. Raise the second when more agents share one address behind NAT. |
| `grpc.bind` | `0.0.0.0:8444` | Agent listener: Enrollment (TLS + token) and AgentLink (mutual TLS). |
| `security.session_idle_minutes` | `30` | Session idle expiry. |
| `security.session_absolute_hours` | `12` | Session absolute expiry. |
| `security.login_max_failures` | `5` | Failed logins before lockout. |
| `security.login_lockout_minutes` | `15` | Lockout duration (423 `account_locked`). |
| `security.require_mfa_for_admins` | `false` | Administrators without MFA can only enrol MFA (and log out). |
| `security.rate_limit_per_minute` | `600` | Requests per minute per client IP, API in general. |
| `security.auth_rate_limit_per_minute` | `20` | Per client IP: login, setup, MFA verify, password change, MFA disable, enrollment. |
| `retention.events_days` | `30` | Initial value of the runtime setting `retention.events_days`. |
| `retention.metrics_days` | `14` | Initial value of the runtime setting `retention.metrics_days`. |
| `telemetry.otlp_endpoint` | `""` | OpenTelemetry export is **not implemented**; a non-empty value is rejected at start. |
| `logging.level` | `info` | tracing filter directive; `RUST_LOG` overrides it. |
| `logging.format` | `text` | `text` or `json` (JSON: implemented, not verified). |
| `logging.file` | `""` | Optional log file written in addition to stdout (env `ILIOS_LOGGING__FILE`). The parent directory is created; lines carry no colour codes; at 10 MiB the file is rotated to `<file>.1` … `<file>.5` (the oldest is deleted). A directory path is rejected by `config check`. Set it for a Windows service, where stdout is discarded. |

Neither binary writes ANSI colour codes when its output is not a terminal.

Outside `server.toml`:

* `ILIOS_MASTER_KEY` — base64 of 32 bytes; if set, used instead of
  `<data_dir>/master.key`.
* Runtime settings (stored in the database, changed in the UI or with
  `PUT /api/v1/settings/{key}`): see
  [../admin/ADMIN_GUIDE.md §13](../admin/ADMIN_GUIDE.md#13-retention-and-settings-reference).

Minimal production example:

```toml
[server]
data_dir = "/var/lib/ilios"
hostnames = ["ilios.example.org", "192.0.2.10"]
public_grpc_url = "https://ilios.example.org:8444"

[database]
url = "postgres://ilios:CHANGE-ME@127.0.0.1:5432/ilios"

[http]
bind = "0.0.0.0:8443"
tls = "internal"
static_dir = "/usr/share/ilios/web"

[grpc]
bind = "0.0.0.0:8444"

[security]
require_mfa_for_admins = true
```

## 11. Agent configuration reference (`agent.toml`)

Default location: `/etc/ilios/agent.toml` (Linux),
`%ProgramData%\ILIOS\agent\agent.toml` (Windows), or `--config <file>` /
`ILIOS_AGENT_CONFIG`. Only local settings live here; modules, privacy,
batching and buffer size are managed centrally by the server
([../admin/ADMIN_GUIDE.md §4](../admin/ADMIN_GUIDE.md#4-agent-configuration)).
Example: `crates/ilios-agent/dist/agent.toml.example` (`config/agent.toml.example`
in releases).

| Key | Default | Env override | Meaning |
|---|---|---|---|
| `server_url` | from `identity.json` | `ILIOS_AGENT_SERVER_URL` | gRPC URL of the server; normally taken from the enrollment bundle. Set only to override. |
| `state_dir` | `/var/lib/ilios-agent`, `%ProgramData%\ILIOS\agent\state` | `ILIOS_AGENT_STATE_DIR` | Identity (`agent.key`, `agent.crt`, `ca.crt`, `identity.json`), `buffer.db`, `config.json`, `privacy.salt`, `status.json`, `modules/`, `updates/`. |
| `helper_state_dir` | `<state_dir>-helper` | `ILIOS_AGENT_HELPER_STATE_DIR` | Folder of the privileged helper: pinned update key (`update.pub`), agent id and server address pinned with it (`server.json`), staged packages, state of host actions (`response`), state of its modules. Must be writable by root / Administrators only. |
| `log_level` | `info` | `ILIOS_AGENT_LOG_LEVEL` | `error`…`trace` or a tracing filter. `ILIOS_AGENT_LOG` also sets the filter. |
| `log_format` | `text` | `ILIOS_AGENT_LOG_FORMAT` | `text` or `json`. |
| `privilege_mode` | `single` | `ILIOS_AGENT_PRIVILEGE_MODE` | `single` (one process) or `separated` (unprivileged main + privileged helper). The installed services always start the main process with `--privilege-mode separated`. |
| `ipc_endpoint` | `/run/ilios-agent/helper.sock`, `\\.\pipe\ilios-agent-helper` | `ILIOS_AGENT_IPC_ENDPOINT` | Helper IPC endpoint. |
| `agent_user` | `ilios-agent` | `ILIOS_AGENT_AGENT_USER` | Account of the main process; the helper accepts only this account. |
| `helper_modules` | `[]` | — | Module ids that must run in the helper in addition to those whose manifest permissions require elevation. |
| `shutdown_timeout_secs` | `10` | `ILIOS_AGENT_SHUTDOWN_TIMEOUT_SECS` | Time modules get to stop. |
| `compression` | `true` | `ILIOS_AGENT_COMPRESSION` | gzip on the gRPC channel (falls back if the server refuses). |
| `update.enabled` | `true` | `ILIOS_AGENT_UPDATE_ENABLED` | Download, verify (SHA-256 + Ed25519) and apply updates announced by the server. |
| `update.allow_package_updates` | `false` | `ILIOS_AGENT_ALLOW_PACKAGE_UPDATES` | Allow deb/rpm/msi installation through the helper (implemented, not verified). |
| `update.package` | `binary` (packages set `deb`, `rpm`, `msi`) | `ILIOS_AGENT_PACKAGE` | How this agent was installed. |

Note on updates: with the defaults, an agent applies a **binary** update
published on its server automatically after verifying the signature.
Publishing an update needs the `updates:manage` permission, which only the
`admin` role has. Set `update.enabled = false` on hosts where this is not
wanted ([../security/THREAT_MODEL.md](../security/THREAT_MODEL.md)).

## 12. Network ports and firewalls

| Port | Direction | Used by |
|---|---|---|
| 8443/tcp (`http.bind`) | browsers, API clients → server | REST API, WebSocket, UI |
| 8444/tcp (`grpc.bind`) | agents → server | Enrollment and AgentLink |
| 5432/tcp | server → PostgreSQL | only if the database is remote |

The agent opens no listening port. The Windows install script and MSI add an
inbound rule for both server ports; on Linux open them yourself, e.g.:

```sh
sudo ufw allow 8443/tcp && sudo ufw allow 8444/tcp
```

```powershell
New-NetFirewallRule -DisplayName "ILIOS Server" -Direction Inbound -Protocol TCP -LocalPort 8443,8444 -Action Allow
```

## 13. Checking the installation

Server:

```sh
curl -sk https://127.0.0.1:8443/api/v1/health          # {"status":"ok","version":"..."}
curl -sk https://127.0.0.1:8443/api/v1/health/ready    # 200 when the database is reachable and migrated, else 503
systemctl status ilios-server ; journalctl -u ilios-server -e
```

```powershell
curl.exe -sk https://127.0.0.1:8443/api/v1/health/ready
Get-Service ilios-server
```

On the server host, `ilios-server --config <server.toml> healthcheck` prints
`ready` and exits 0 when the server answers `/health/ready` with status `ok`;
it trusts only the server's own configured certificate (no `-k`). See
[../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md#14-health-and-monitoring).

Agent:

```sh
sudo ilios-agent status            # identity, server, last contact, last error, buffer, module health
sudo ilios-agent modules           # manifests and live capability probe
sudo ilios-agent collect --module agent.metrics --seconds 5   # one collector, events as JSON lines
```

```powershell
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" status
Get-Service ilios-agent, ilios-agent-helper
```

Under the Windows service manager the agent logs to `<parent of state_dir>\logs\agent.log`
(default `%ProgramData%\ILIOS\agent\logs\`) and the privileged helper to
`<helper_state_dir>\logs\helper.log` (default `%ProgramData%\ILIOS\agent\state-helper\logs\`), a
folder that only administrators can open. A `helper.log` in the first folder is from version 0.1.3
or earlier. A log is rotated when it reaches 10 MiB
(one old file `*.log.1` kept); there is no Event Log integration. On Linux use
`journalctl -u ilios-agent -u ilios-agent-helper`.

In the UI the agent appears under Agents as online once it has connected;
the troubleshooting section of the
[administrator guide](../admin/ADMIN_GUIDE.md#15-troubleshooting) lists the
enrollment and connection error messages.
