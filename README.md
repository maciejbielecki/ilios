# ILIOS

**Autonomous Infrastructure Security & Monitoring Platform**

ILIOS is a self-hosted security monitoring platform for Windows and Linux
infrastructure. Native agents collect security telemetry on each host and send
it over mutual TLS to a central management server. The server stores the
events in PostgreSQL, runs deterministic detection rules and behavioural
analysis, groups detections into incidents, can ask a language model of your
choice for an advisory analysis, and sends notifications. Administrators work
in a web UI or through a REST API.

Version 0.1.3. Licence: AGPL-3.0-or-later. Source code and issue tracker:
<https://github.com/maciejbielecki/ilios>.

## Principles

* Free and open source (AGPL-3.0-or-later). There is no commercial edition, no
  paid feature, no subscription and no artificial limit.
* Self-hosted. No mandatory cloud service, external account or external AI
  provider. AI analysis is optional and off until an administrator configures
  it; local models (Ollama, LM Studio, vLLM, LocalAI) are supported, and a
  local-only mode refuses every provider whose address is not inside your
  network (checked before every request; an administrator can explicitly
  trust other endpoints).
* No telemetry to the developers. The server connects only to the services an
  administrator configures (LLM providers, notification channels, threat and
  vulnerability lists, a login provider); agents
  connect only to their own server.
* Administrators control all collected data: what each agent collects
  (per-system and per-agent module configuration, privacy settings), what may
  be sent to a model (data policy per local/external provider), and how long
  it is kept.
* Agents run natively as Windows services or systemd units. Docker is never
  needed on a monitored machine.
* Windows and Linux are both first-class, for the server and for the agents.
* Honest capability reporting: each collector reports per capability whether
  it is `supported`, `limited`, `unavailable` or `not_implemented` on that
  host.

## Capabilities

Server (Windows or Linux): HTTPS REST API and web UI, agent enrollment with a
pinned internal CA and one-time tokens, mutual-TLS agent link, ingestion with
idempotent at-least-once delivery, layered module configuration
(global → system → agent) with ready-made collection profiles, staged agent
updates, a syslog receiver for devices without an agent, a YAML detection-rule language (match, threshold,
sequence, absence) with 60 built-in rules and import of Sigma rules, behaviour
baselines, threat intelligence indicators and lists, OSV vulnerability matching against software
inventory, incidents with timeline, comments, decisions and merge, a
remediation catalog with mandatory human approval (including actions an agent
carries out, such as isolating its computer; off until enabled on that
computer), maintenance windows, AI analysis with
verification by a second model, 8 notification channel kinds, a periodic
summary, reports, signed WebAssembly detection plugins, RBAC with four roles,
TOTP MFA, passkeys, login through OpenID Connect, API tokens and a keyed,
hash-chained audit log. The web UI is available in English and Polish.

Agent support matrix (status as recorded in
[docs/VERIFIED_FEATURES.md](docs/VERIFIED_FEATURES.md); "verified" means run
for real on that OS):

| Area | Windows | Linux |
|---|---|---|
| Enrollment, mTLS link, offline buffer and redelivery | verified | verified |
| Processes | `windows.process`: verified; polls the process list every 2 s by default (ETW is not implemented), so very short-lived processes can be missed | `linux.process`: verified (netlink proc connector); outside the initial PID namespace (containers, WSL2) it falls back to `/proc` polling every 2 s, where very short-lived processes can be missed |
| Files | `windows.filesystem`, `agent.fim`: verified | `linux.filesystem`, `agent.fim`: verified |
| Network connections / listeners | `windows.network`: verified (polls every 2 s by default; short connections can be missed) | `linux.network`: verified (procfs snapshots); DNS via systemd-resolved: limited |
| Authentication / accounts | Security event log: implemented, not verified (needs Administrator); `windows.accounts` (change detection needs Administrator): partial | `linux.auth`, `linux.security_config`: verified |
| System logs | `windows.eventlog` (System, Application, PowerShell, Defender, Firewall, …): verified | `linux.journald`: verified; `linux.syslog`: partial; `linux.auditd`: implemented, not verified |
| Services / scheduled tasks | `windows.services`, `windows.scheduled_tasks`: verified | `linux.systemd`, `linux.cron`: verified |
| Registry | `windows.registry`: verified | — |
| Kernel | ETW (`windows.etw`): not implemented | `linux.kernel`: verified (kmsg); module load/taint: not verified |
| Security posture | `windows.defender`, `windows.firewall`: partial; `windows.powershell`: verified | `linux.ebpf` assessment: verified (no eBPF sensors) |
| Containers | — | `linux.containers`: implemented, not verified |
| Software inventory | `windows.software`: partial | `linux.packages`: verified (dpkg), rpm not verified |
| Metrics, log files, databases, health checks, secrets, config drift (`agent.*`) | verified | verified |
| Service installation | verified (MSI, on Windows Server 2025 in CI) | verified (systemd) |

The full list of collectors, event types and fields is in
[docs/architecture/EVENT_VOCABULARY.md](docs/architecture/EVENT_VOCABULARY.md).

## Architecture at a glance

```mermaid
flowchart LR
  subgraph Host["Monitored host (Windows or Linux)"]
    C["collectors<br/>windows.* / linux.* / agent.*"] --> P["privacy stage"] --> B["SQLite buffer"] --> T["transport"]
  end
  T -- "gRPC :8444, mutual TLS" --> I
  subgraph Server["ilios-server (Windows or Linux)"]
    I["ingest"] --> DB[("PostgreSQL")]
    I --> D["detection engine<br/>rules, behaviour, threat intel, plugins"]
    D --> INC["incidents"]
    INC --> BUS{{"event bus"}}
    BUS --> AI["AI analysis (optional)"]
    BUS --> N["notifications"]
    BUS --> WS["WebSocket"]
  end
  AI -. "configured LLM providers (local or external)" .-> LLM["LLM"]
  N -. "configured channels" .-> CH["Telegram, Discord, Slack, Matrix,<br/>SMTP, Gotify, ntfy, webhook"]
  U["Browser / API client"] -- "HTTPS :8443, REST + UI" --> Server
```

Details: [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md).

## Quick start

Each path ends with a running server on `https://<host>:8443/` (UI and API)
and agents connecting to port 8444. The full procedures, including packages
and MSIs, are in [docs/install/INSTALL.md](docs/install/INSTALL.md).

Get the source:

```sh
git clone https://github.com/maciejbielecki/ilios.git
cd ilios
```

### 1. Server with Docker Compose

Verified with the throw-away smoke test (`deploy/docker/smoke-test.sh`); first-admin
setup and agent enrollment against the container were not exercised.

```sh
cd deploy/docker
cp .env.example .env      # set POSTGRES_PASSWORD, ILIOS_HOSTNAMES, ILIOS_PUBLIC_GRPC_URL
docker compose up -d --build
docker compose ps         # wait for "healthy"
docker compose logs server | grep "agent CA"
```

### 2. Server on Linux (native, systemd)

From a release archive (verified on Ubuntu under WSL2):

```sh
tar xzf ilios-0.1.3-linux-x86_64.tar.gz && cd ilios-0.1.3-linux-x86_64
sudo ./install/install-server.sh --create-local-db --hostname ilios.example.org
```

This needs a local PostgreSQL server for `--create-local-db`; use
`--db-url` for an existing database. With the `.deb`:
`sudo apt install ./ilios-server_0.1.3-1_amd64.deb && sudo ilios-server-setup-db`,
then set `hostnames` / `public_grpc_url` in `/etc/ilios/server.toml` and
`sudo systemctl enable --now ilios-server`.

### 3. Server on Windows (native service)

Needs PostgreSQL 14 or newer, on this computer or another one. Two ways:

* **MSI wizard**: double-click `ilios-server-0.1.3-x64.msi`, enter the
  PostgreSQL administrator's password (Setup creates the database) and the
  server's address. Setup starts the service and opens the console. CI
  installs, updates and uninstalls the MSI without a window; a first
  installation through the wizard's pages has **not been verified** yet. The
  installers are not signed.
* **Install script**, run once on Windows 10 (server and agent services up,
  agent connected). Needs an elevated PowerShell 7 (`pwsh`; Windows
  PowerShell 5.1 refuses to load the scripts) and an existing database:

```powershell
Expand-Archive .\ilios-0.1.3-windows-x86_64.zip -DestinationPath C:\Temp
cd C:\Temp\ilios-0.1.3-windows-x86_64
pwsh .\install\install-server.ps1 -DbUrl "postgres://ilios:SECRET@127.0.0.1:5432/ilios" -Hostname ilios.example.org
```

### First login

1. Compare the CA fingerprint from the server log line
   `agent gRPC listening on … (TLS, agent CA <fingerprint>)` with
   `GET https://<host>:8443/api/v1/pki/ca`.
2. Open `https://<host>:8443/` and create the first administrator (or run
   `ilios-server admin create-user --username <name>`, password on stdin).
3. Back up the server data directory (it holds the master key) together with
   the database: [docs/install/BACKUP_RESTORE.md](docs/install/BACKUP_RESTORE.md).

## Enrolling an agent

1. In the UI create a **system**, then an **enrollment token** for it (or
   `POST /api/v1/enrollment-tokens`). You get a one-time bundle `ILIOS1.…`
   that contains the server's gRPC URL, the CA fingerprint the agent pins, and
   the token.
2. Install and enroll the agent on the host:

   Linux (`.deb`; the install script `install/install-agent.sh --bundle-file bundle.txt` does the same):

   ```sh
   sudo apt install ./ilios-agent_0.1.3-1_amd64.deb
   sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt
   sudo systemctl enable --now ilios-agent-helper ilios-agent
   sudo ilios-agent status
   ```

   Windows: double-click `ilios-agent-0.1.3-x64.msi` and paste the bundle
   (CI installs it without the wizard's pages), or use the script, which was run once
   (elevated PowerShell 7):

   ```powershell
   pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt
   & "$env:ProgramFiles\ILIOS\ilios-agent.exe" status
   ```

   The bundle is a secret: pass it with `--bundle-file` or `--bundle-stdin`
   rather than `--bundle <value>`, which shows it in process listings.

3. The agent appears under **Agents**. Configure its modules per system or per
   agent under **Modules**.

The agent never trusts the server without the pinned CA fingerprint, stores
its private key with owner-only permissions, and runs privileged collectors
in a separate helper process.

## Documentation

| Document | Contents |
|---|---|
| [docs/install/INSTALL.md](docs/install/INSTALL.md) | installation of server and agents, configuration reference |
| [docs/install/UPGRADE.md](docs/install/UPGRADE.md), [UNINSTALL.md](docs/install/UNINSTALL.md), [BACKUP_RESTORE.md](docs/install/BACKUP_RESTORE.md) | operations |
| [docs/admin/ADMIN_GUIDE.md](docs/admin/ADMIN_GUIDE.md) | users and roles, agents, module configuration, detection rules, incidents, remediation, AI, notifications, plugins, reports, audit, troubleshooting |
| [docs/security/SECURITY.md](docs/security/SECURITY.md) | security architecture, hardening checklist, reporting vulnerabilities |
| [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) | threat model and residual risks |
| [docs/api/REST.md](docs/api/REST.md) | REST API and WebSocket reference |
| [docs/api/AGENT_PROTOCOL.md](docs/api/AGENT_PROTOCOL.md) | agent gRPC protocol and enrollment bundle |
| [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) | architecture |
| [docs/architecture/EVENT_VOCABULARY.md](docs/architecture/EVENT_VOCABULARY.md) | event model and vocabulary per collector |
| [docs/development/DEVELOPMENT.md](docs/development/DEVELOPMENT.md) | building, testing, extending |
| [docs/ROADMAP.md](docs/ROADMAP.md) | what is planned for the next release |
| [docs/modules/PLUGIN_DEVELOPMENT.md](docs/modules/PLUGIN_DEVELOPMENT.md), [MODULE_CONTRACT.md](docs/modules/MODULE_CONTRACT.md) | writing signed WebAssembly plugins |
| [docs/VERIFIED_FEATURES.md](docs/VERIFIED_FEATURES.md) | what has been verified, how, and known limitations |
| [CONTRIBUTING.md](CONTRIBUTING.md) | contribution and engineering rules |

## Project status

ILIOS 0.1.3 is an early release; treat it as such. Every component carries a
status file under [docs/status/](docs/status/); they are merged in
[docs/VERIFIED_FEATURES.md](docs/VERIFIED_FEATURES.md). In short:

* Verified on real systems: server on Windows with a Windows agent; server on
  Linux with Linux and Windows agents (pinned-CA enrollment, mTLS, telemetry
  from the native collectors of both OSes); offline buffering and redelivery
  after a server outage; a real detection → incident on Windows; Linux
  installation with scripts and `.deb` packages; the Windows MSIs without a
  window (install, refused update, update, uninstall); the Docker Compose smoke test;
  backup and restore on Linux and Windows (Windows: unelevated, not with the
  service).
* Not verified yet: what needs Administrator on Windows apart from the MSIs
  (what the Security event log and the account/firewall/Defender change
  collection deliver, the uninstall scripts); AI analysis with a cloud model or a capable local one (one
  small local model, qwen2.5:1.5b on Ollama, was run end to end; see
  [VERIFIED_FEATURES](docs/VERIFIED_FEATURES.md); no cloud LLM was contacted); real
  chat/e-mail services (protocol-level mocks only); a version-to-version
  upgrade under a service manager; isolating a Windows computer, passkeys
  with a real authenticator and real OpenID Connect providers
  ([what was added after 0.1.3](docs/VERIFIED_FEATURES.md#added-after-013)).
* Not implemented: OpenTelemetry export, Windows ETW collection, eBPF
  sensors, automatic (approval-free) remediation.

## Licence

ILIOS is licensed under the GNU Affero General Public License v3.0 or later
([LICENSE](LICENSE)). If you run a modified version as a network service, the
AGPL requires you to offer its source code to its users. The source of the
unmodified version is published at <https://github.com/maciejbielecki/ilios>. Third-party
dependency licences are reviewed in
[docs/legal/LICENSE_REVIEW.md](docs/legal/LICENSE_REVIEW.md).
