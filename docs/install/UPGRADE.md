# Upgrading ILIOS

Verification state (from [../status/devops.md](../status/devops.md)): **no
upgrade of a running installation from 0.1.0 to 0.1.1 has been performed**. The upgrade scripts
were tested with stand-ins for the server, the service manager and PostgreSQL
(`scripts/test/`: every step failing once, a failure after the migration, the way back twice),
not on an installation. CI updates the Windows MSIs of 0.1.2 on a clean computer (2026-12-23). What else was verified: re-installing the same `.deb` over itself restarts running services
and keeps conffiles. Read this whole page before upgrading and take a backup
first ([BACKUP_RESTORE.md](BACKUP_RESTORE.md)).

## Principles

* Database migrations are embedded in `ilios-server` and run automatically at
  start (`ilios-server migrate` runs them and exits). They are
  **forward-only**: an older binary may refuse a database that a newer binary
  has migrated. A rollback after migration therefore needs the pre-upgrade
  database backup.
* The data directory (`master.key`, CA, update key, plugins) is never
  rewritten by an upgrade. Agents stay enrolled; their certificates chain to
  the same CA.
* `server.toml` is kept (it is a conffile in the packages and is never
  overwritten by the install scripts). Validate it with the new binary before
  switching: unknown keys are errors.
* Upgrade the server first, then the agents.

## Server

### Linux, installed with `install-server.sh` (tested with stand-ins only)

```sh
tar xzf ilios-<new>-linux-x86_64.tar.gz
sudo ./ilios-<old>-linux-x86_64/ops/upgrade-server.sh --from /path/to/ilios-<new>-linux-x86_64 \
     [--backup-dir /var/backups/ilios] [--config /etc/ilios/server.toml] \
     [--no-event-data] [--skip-space-check] [--pg-dump "CMD"]
```

Steps performed: preflight (the new binary runs, `config check` accepts
the config, run as user `ilios`, and `backup.sh --check` finds the database
and enough space) → stop the service → backup with
`ops/backup.sh` (server stopped, so consistent) → keep the current binary, UI
and unit as `*.prev` → install the new ones → start (migrations run,
`Type=notify` waits for READY) → wait for readiness. If the new version does
not become ready, the previous version is put back automatically. When
an earlier step fails, for example the backup, the old version is started
again. The options in the last line are those of `backup.sh`
([BACKUP_RESTORE.md](BACKUP_RESTORE.md)).

**When the new version fails after it has migrated the database**, the old one
is back in place but cannot start, because it refuses the newer schema. The
script then stops the server and prints these commands, with the names of your
database and of the archive it has just made:

```sh
sudo systemctl stop ilios-server
sudo -u postgres psql -c 'ALTER DATABASE "ilios" RENAME TO "ilios_failed_<time>"'
sudo -u postgres createdb -O 'ilios' 'ilios'
sudo ops/upgrade-server.sh --rollback --restore-db /var/backups/ilios/ilios-backup-<host>-<ts>.tar.gz
```

The last one first checks that the database is empty and changes nothing if it
is not. Then it puts the previous version in place, restores the dump
(`restore.sh --database-only`, which drops nothing), accepts the earlier end of
the audit log when the version knows that, and starts the server. If it fails,
remove the cause and repeat it. Everything the server stored after the backup is
only in the renamed database; drop that one when you no longer need it. For
PostgreSQL client tools that are not on the `PATH`, add `--pg-restore "CMD"` and
`--psql "CMD"`.

To go back later, when the new version runs but you do not want it, use the same
four commands. `sudo ops/upgrade-server.sh --rollback` alone is enough if the
new version had no migrations. The `*.prev` files stay after a rollback.

The script refuses to run on package-managed installs.

### Linux, `.deb` / `.rpm`

```sh
sudo ops/backup.sh --out /var/backups/ilios      # or /path/to/release/ops/backup.sh
sudo apt install ./ilios-server_<new>-1_amd64.deb
# or
sudo dnf upgrade ./ilios-server-<new>-1.x86_64.rpm
```

The package restarts a running server (`systemctl try-restart`) and prints a
warning when it does not run afterwards; the
conffile `/etc/ilios/server.toml` is kept. For a rollback, install the old
package version, then, if the new one had migrated the database, restore the
backup:

```sh
sudo systemctl stop ilios-server
sudo -u postgres psql -c 'ALTER DATABASE "ilios" RENAME TO "ilios_failed_upgrade"'
sudo -u postgres createdb -O ilios ilios
sudo ops/restore.sh /var/backups/ilios/ilios-backup-<host>-<ts>.tar.gz --database-only
sudo systemctl start ilios-server
```

`restore.sh` says what to do about the audit log before the start.

### Windows, installed with `install-server.ps1` (tested with stand-ins only)

```powershell
pwsh ops\upgrade-server.ps1 -From C:\Temp\ilios-<new>-windows-x86_64 -BackupDir D:\backups [-PgBin <dir> | -PgWslDistro <distro> | -PgDocker <container>]
```

Same sequence as on Linux (preflight, stop, `backup.ps1`, keep
`ilios-server.exe.prev` / `web.prev`, copy, start, wait for readiness,
automatic put-back on failure, also when the backup fails).

When the new version fails after it has migrated the database, the script
prints the way back, as on Linux:

```powershell
Stop-Service ilios-server
# in psql, as a PostgreSQL administrator:
#   ALTER DATABASE "ilios" RENAME TO "ilios_failed_<time>";
#   CREATE DATABASE "ilios" OWNER "ilios" ENCODING 'UTF8' TEMPLATE template0;
& ops\upgrade-server.ps1 -Rollback -RestoreDb 'D:\backups\ilios-backup-<host>-<ts>.tar.gz' [-PgBin <dir> | ...]
```

The last command can be repeated and changes nothing while the database is not
empty. `-Rollback` alone puts back only the program.

Needs an elevated PowerShell. `pg_dump` must
be available (`-PgBin`, `-PgWslDistro` or `-PgDocker`, see
[BACKUP_RESTORE.md](BACKUP_RESTORE.md)). Parameters: `-From`, `-BackupDir`
(default `%ProgramData%\ILIOS\backups`), `-Rollback`, `-RestoreDb`,
`-InstallDir`, `-Config`, `-PgBin`, `-PgWslDistro`, `-PgDocker`,
`-NoEventData`, `-SkipSpaceCheck`.

### Windows, MSI

Back up with `ops\backup.ps1`, then run the new MSI (major upgrade). The MSI
starts the service at the end only if `server.toml` exists.

From 0.1.2 on, an upgrade that fails puts the previous version back; its
reason is in `%ProgramData%\ILIOS\setup-error.txt`. CI tries this with
`scripts/e2e/windows-msi.ps1`. Older MSIs removed the previous version first
and left the computer with none when a later step failed. The configuration and
the agent's identity stay in `%ProgramData%\ILIOS` in both cases. The agent MSI
of 0.1.1 was withdrawn: its service did not start under its own account.

**The database is not part of what the MSI puts back.** The installer waits as
long as the starting service reports progress (up to 2 hours), so a slow
migration no longer ends the upgrade; versions up to 0.1.3 gave up after 60
seconds. A database that does not answer is waited for one minute, then the
upgrade is refused. Windows Installer can need some more minutes to put the
previous version back while the database is down. If the new version fails after its
migrations, the previous version is installed again but refuses the migrated
database and does not run. Then restore the backup from before the upgrade:

```powershell
Stop-Service ilios-server
# in psql, as a PostgreSQL administrator:
#   ALTER DATABASE "ilios" RENAME TO "ilios_failed_upgrade";
#   CREATE DATABASE "ilios" OWNER "ilios" ENCODING 'UTF8' TEMPLATE template0;
& ops\restore.ps1 D:\backups\ilios-backup-<host>-<ts>.tar.gz -DatabaseOnly [-PgBin <dir> | -PgWslDistro <distro> | -PgDocker <container>]
Start-Service ilios-server
```

`restore.ps1` says what to do about the audit log before the start.

### Docker Compose (not verified)

```sh
cd deploy/docker
docker compose exec server true      # make sure it runs, then back up (BACKUP_RESTORE.md)
git pull                             # or unpack the new source tree
docker compose up -d --build
docker compose ps
```

The volumes `db-data` and `server-data` are kept. Do not use
`docker compose down -v`.

### After a server upgrade

* Check readiness: `curl -sk https://127.0.0.1:8443/api/v1/health/ready`.
* Check that the CA fingerprint in the start-up log
  (`agent gRPC listening on … (TLS, agent CA <fingerprint>)`) is unchanged.
* `GET /api/v1/audit/verify` should still report `ok: true`.
* Built-in detection rules are refreshed from the new rule pack at start.
  Rules you disabled stay disabled and rules you overrode are not
  overwritten; unchanged built-ins get the new version.
* `ilios-server --config <server.toml> healthcheck` on the server host is an
  alternative readiness check that trusts only the server's own certificate
  ([../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md#14-health-and-monitoring)).

### Upgrading from a build without the four-eyes, update and AI-egress controls

Builds before migration `0011_llm_provider_trust.sql` lack three
authorization controls. After upgrading to a build that has them:

* **Migration 0011 runs at start** and adds `llm_providers.trusted_endpoint`
  (`false` for every existing provider; `is_local` is kept as stored).
* **Operators can no longer publish agent updates.** Uploading and deleting
  updates now needs `updates:manage`, which only `admin` holds. Automation
  that published updates with an operator's API token (for example
  `publish-agent-update.sh` / `.ps1`) must use an administrator's token.
  Existing uploaded updates are unchanged.
* **Operators can no longer change egress-relevant AI policy.** `local_only`
  and the `external.*` / `local.*` data-policy fields (through `PUT /ai/policy`
  or `PATCH /modules/ai.analysis`) and `trusted_endpoint` need `ai:egress`
  (admin only). Other AI settings stay on `ai:write`.
* **Providers marked local with a non-local address are blocked.** Every
  request to a provider with `is_local = true` whose address is not loopback,
  private, link-local, CGNAT or ULA (or a host name resolving only to such
  addresses) is refused and recorded as `blocked_by_policy` until an
  administrator corrects its `base_url`, clears `is_local`, or sets
  `trusted_endpoint`.
* **Self-approval of remediation stops working.**
  `remediation.require_distinct_approver` defaults to `true`, so a user who
  proposed a remediation gets 409 `self_approval_forbidden` when approving
  it. A site with a single administrator must create a second administrator
  for approvals or set the setting to `false`.

What an administrator should check after this upgrade:

1. `GET /api/v1/ai/providers`: every provider with `is_local: true`. Fix or
   trust those whose address is outside your network; look for
   `blocked_by_policy` in **AI → Recent analyses**.
2. `GET /api/v1/remediation/settings`: decide on
   `require_distinct_approver` and make sure at least two people can
   approve if it stays on.
3. API tokens and scripts that upload agent updates: they now need an
   administrator's token.
4. The audit log (`GET /api/v1/audit/verify`) still reports `ok: true`.

### Upgrading from 0.1.3 or older: sessions, tokens and addresses

0.1.3 was a version of the source code only; the release before 0.2.0 is 0.1.2.

The migrations run at start. What behaves differently afterwards:

* **API tokens can do less.** Scripts can no longer manage users, sessions and
  other tokens, approve remediations, or change security, retention,
  notification, monitoring and AI egress settings, or add an AI provider or
  change its address (403 `session_required`).
  Existing tokens keep their lifetime; new ones end after 90 days unless
  created otherwise. Changing the password revokes them.
* **Password again.** Managing users and creating tokens asks for the password
  when the login is older than 10 minutes. Sessions open during the upgrade are
  asked at once.
* **LLM providers and notification channels with a link-local address**
  (`169.254.0.0/16`, `fe80::/10`) stop working; give the server another address.
  Private and loopback addresses keep working.
* **Many agents or users behind one address**: see
  `http.max_connections_per_client` and `grpc.max_connections_per_client`; list
  reverse proxies in `http.trusted_proxies`.
* **Audit log**: the first start creates `audit-chain.tail` in the data directory
  and records `audit.tail_created` once. After restoring a database run
  `ilios-server admin accept-audit-tail`
  ([BACKUP_RESTORE.md](BACKUP_RESTORE.md#after-a-restore)). This also applies to
  a rollback to the database from before the upgrade, once you start the new
  version again.

* **One server per database.** A second `ilios-server` on the same database waits a
  minute and then ends with an error.
* **Vulnerabilities**: packages of Debian, Ubuntu, AlmaLinux and Rocky Linux match only
  advisories of their own release, also those imported by hand. Some findings may
  disappear.
* **Agents that go offline** are reported by a notification policy with that trigger whatever its lowest
  severity is.
* **Secrets that agents up to 0.1.3 stored unmasked** stay in the database until
  retention deletes the events. Change passwords that you find there.

### Upgrading from 0.2.0 or older: publishing agent builds, login provider

* **API tokens that publish or delete agent builds, or start, pause, continue or
  give up a rollout, need the scope `updates:manage`.** A token without scopes
  gets 403 there from now on. Create one with this scope for
  `publish-agent-update.ps1`/`.sh`.
* With `password_for_linked: false` a passkey no longer opens a linked account
  either (administrators excepted), and people whose account the login provider
  made cannot remove the link.
* Disks above 90 % now open an incident, at 99 % one of high severity. The
  agents report a disk when it passes the limit, so one that is full already
  shows up after the next start of its agent.

### Upgrading from a build with the unkeyed audit chain

Builds before the keyed audit chain hashed `audit_log` with plain SHA-256.
The **first start of the new build re-seals the chain once**: before it
serves anything (and also if `ilios-server admin ...` runs first) it
verifies the old chain, rewrites `prev_hash` / `hash` of every audit row with
an HMAC keyed from the master key, and writes one audit entry
`audit.chain_rekeyed` with `details.resealed_rows`,
`details.legacy_chain_verified` and `details.legacy_first_broken_id`. Then it
creates `<data_dir>/audit-chain.keyed`; later starts skip the step.

* It is one database transaction: if the server is stopped half-way nothing
  is changed and the next start does it again.
* The time grows linearly with the number of audit rows (two reads of the
  table and one batched update per 2 000 rows, in one transaction). It was
  not measured on a large table. Every row is rewritten once, so the table
  temporarily needs about twice its disk space until autovacuum reclaims the
  old row versions. Other server processes on the same database wait for
  their audit writes until it finishes.
* Read that entry once after the upgrade:
  `GET /api/v1/audit?action=audit.chain_rekeyed`. `legacy_chain_verified:
  false` means the audit log had already been changed before the upgrade
  (from row `legacy_first_broken_id` on); the re-sealed chain verifies again,
  so compare with an earlier export of the log if you have one.
* Upgrade every server process that uses the same database together: an old
  binary still appending plain SHA-256 rows breaks the keyed chain.
* `ilios-server admin ...` now needs the server's master key (`master.key` in
  `server.data_dir`, or `ILIOS_MASTER_KEY`); it no longer runs with a config
  that points to another data directory.
* Rolling back and restoring the pre-upgrade database dump: before starting
  the new build again on that database, delete `<data_dir>/audit-chain.keyed`;
  otherwise the restored unkeyed chain is not re-sealed and verifies as broken
  from its first row.

## Agents

Three ways, in order of convenience:

1. **Signed update through the server** (binary updates verified in tests
   against a temporary target; a live service restart is not verified).
   Publish the new agent binary; agents with `update.enabled = true` (the
   default) download it, verify SHA-256 and the Ed25519 signature against the
   key pinned at enrollment, replace the binary and exit with code 75 so that
   the service manager restarts them.

   ```sh
   export ILIOS_API_TOKEN=ilios_pat_...        # API token of an administrator (updates:manage)
   ops/publish-agent-update.sh --server https://ilios.example.org:8443 --ca ca.pem \
       --file ilios-<new>-linux-x86_64/bin/ilios-agent --version <new> --os linux --arch x86_64 --package binary
   ```

   ```powershell
   $env:ILIOS_API_TOKEN = "ilios_pat_..."
   pwsh ops\publish-agent-update.ps1 -Server https://ilios.example.org:8443 -CaFile ca.pem `
       -File ilios-<new>-windows-x86_64\ilios-agent.exe -Version <new> -Os windows -Arch x86_64 -Package binary
   ```

   The script sends `POST /api/v1/agent-updates` (multipart: `version`, `os`,
   `arch`, `package`, optional `release_notes`, `file`) and exits 0 only if
   the server's SHA-256 of the stored file equals the local one. The `.sh`
   and `.ps1` versions were both verified (WSL and Windows).
   Package updates (`--package deb|rpm|msi`) are applied only on agents with
   `update.allow_package_updates = true` and are *implemented, not verified*;
   otherwise the agent reports that a manual installation is required.
   Agents check that the build is newer than the installed one. After the
   upgrade from 0.1.0 the helper takes the update key over from the enrollment at
   its first start and pins it in `/var/lib/ilios-agent-helper` (Windows:
   `%ProgramData%\ILIOS\agent\state-helper`). Later changes need
   `ilios-agent pin-update-key` as root / Administrator.
   On Windows the running executable is moved aside to `.exe.old` (code path
   unit-tested only). A binary update that does not work is undone by the agent
   ([../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md), section 3.6); this needs
   a version after 0.1.3 on both sides of the update.

2. **Package manager**: `sudo apt install ./ilios-agent_<new>-1_amd64.deb` /
   `sudo dnf upgrade ./ilios-agent-<new>-1.x86_64.rpm` (restarts running
   services, keeps `/etc/ilios/agent.toml` and the identity); on Windows run
   the new MSI (it restarts the services when the agent is enrolled).

3. **Install script again**: `sudo ./install/install-agent.sh --no-enroll`
   (Linux; already-enrolled agents keep their identity) or
   `pwsh .\install\install-agent.ps1 -NoEnroll` (Windows; stops the services,
   replaces the binary, keeps the identity).

### Agents of 0.1.3 or older

* **Linux, updated through the server with a `binary` build: renew the service
  units once.** Such an update replaces the program only. The old unit of the helper has
  `PrivateNetwork=yes`: the network and process modules see an empty network and say
  so in their status, and `isolate_host` is unavailable. On each such computer run

  ```sh
  sudo ilios-agent service install
  ```

  It writes both units (where the package put them, if the agent came as a package), keeps the configuration, the
  identity and changes made with `systemctl edit`, and restarts the services if they
  run. Installing the `.deb` or `.rpm` of the new version or running `install-agent.sh` does it as well.
* **Packages are not offered to them.** `deb`, `rpm` and `msi` builds would be installed by
  the old helper, whose installer is killed or blocked when the package restarts the
  service. The server does not offer them, and a rollout lists the computers as "by hand" with this
  reason. Install the package there yourself (method 2 above), or publish a `binary` build.

The identity, buffered events and cached configuration in the state directory
survive all three methods. Events produced while the agent is stopped are not
collected, but events already buffered are delivered after the restart.
