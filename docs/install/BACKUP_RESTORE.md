# Backup and restore

## What must be backed up

| Item | Where | Why |
|---|---|---|
| PostgreSQL database | `[database] url` | all events, incidents, rules, users, audit log, configuration, encrypted secrets |
| Server data directory | `server.data_dir` (`/var/lib/ilios`, `%ProgramData%\ILIOS\server\data`, Docker volume `server-data`) | `master.key`, `tls/`, `updates/` (signed agent builds), `plugins/`, `audit-chain.keyed` (marks the audit chain as sealed with the audit key), `audit-chain.tail` (sealed mark of the newest audit entry) |
| Configuration | `server.toml`, Linux `/etc/ilios/server.env` | database URL, hostnames, ports |
| `ILIOS_MASTER_KEY` | wherever you keep it, if you use the variable instead of `master.key` | same as `master.key` |

**The database and the data directory belong together.** The master key
decrypts every secret in the database (agent CA private key, update-signing
key, MFA secrets, LLM provider keys, notification channel credentials). A
database restored without its master key cannot be used: the server refuses
to start ("secret could not be decrypted (wrong master key…)", observed in
the DEVOPS restore test). Losing the CA key means every agent must be
re-enrolled.

A backup archive therefore contains **key material**. Store it like a private
key: encrypted, access-restricted, off the host.

Agents need no backup for the server's sake. An agent's state directory holds
its identity and undelivered events; if it is lost, re-enroll the agent.

## Scripts

Verification state (from [../status/devops.md](../status/devops.md)):

| Script | State |
|---|---|
| `scripts/ops/backup.sh`, `restore.sh` (Linux) | verified (WSL2): backup with the server running; restore into an empty database and empty data directory; same CA fingerprint afterwards, admin login works, a new agent enrolls, the stored update key produces a byte-identical signature; restore into a non-empty database refused |
| `scripts/ops/backup.ps1`, `restore.ps1` (Windows) | verified (2026-12-18) unelevated, with the server as a plain process and `pg_dump`/`pg_restore` via `-PgWslDistro`: backup while running; restore into an empty database refused when non-empty, succeeded when empty; same CA fingerprint, identical update signature. Not tested with the Windows service (needs Administrator) |

Both produce and accept the same archive format, so a backup taken on one OS
can be restored on the other.

### Archive format

`ilios-backup-<host>-<UTC timestamp>.tar.gz` (mode 0600 on Linux; on Windows
an ACL for SYSTEM, Administrators and the current user) containing:

```
manifest.json          format "ilios-backup/1"
SHA256SUMS
database.dump          pg_dump custom format
config/server.toml     [config/server.env]
data/...               copy of the data directory
```

## Backup

### Linux

```sh
sudo /path/to/release/ops/backup.sh --out /var/backups/ilios
```

Options: `--config` (default `/etc/ilios/server.toml`), `--out DIR`,
`--db-url URL`, `--data-dir DIR`, `--pg-dump "CMD"` (a different client,
e.g. `/usr/lib/postgresql/18/bin/pg_dump`, or a container command such as
`docker exec -i ilios-db-1 pg_dump`; the URL is then resolved inside it).
The password in the URL is handed to the PostgreSQL tools in `PGPASSWORD`, not
on their command line. A wrapper given with `--pg-dump` must pass that variable
on (`docker exec` is handled; `sudo` needs `--preserve-env=PGPASSWORD`).

`--no-event-data` leaves out the collected events, usually most of the
database; incidents, detections and the event copies attached to incidents
stay in. The archive is prepared inside the output directory, which must have
room for it twice; the script estimates that first (`--skip-space-check`
turns this off, `--check` does only the checks).

The database URL is taken from `--db-url`, `$ILIOS_DATABASE__URL`,
`/etc/ilios/server.env`, then `[database] url`; the data directory from
`--data-dir`, `$ILIOS_SERVER__DATA_DIR`, `[server] data_dir`, then
`/var/lib/ilios`.

The dump is always a consistent snapshot. The data directory changes rarely
(certificate renewal, update uploads, plugin installs); for a fully
consistent pair stop the server first (`systemctl stop ilios-server`).

### Windows

```powershell
pwsh ops\backup.ps1 -OutDir D:\backups
pwsh ops\backup.ps1 -OutDir D:\backups -PgWslDistro Ubuntu
```

Parameters: `-Config` (default `%ProgramData%\ILIOS\server\server.toml`),
`-OutDir`, `-DbUrl`, `-DataDir`, `-ServerExe`, and for `pg_dump` (usually not
installed on a Windows server host; it is searched on `PATH` and in
`%ProgramFiles%\PostgreSQL\<ver>\bin`): `-PgBin <dir>`, `-PgWslDistro
<distro>` or `-PgDocker <container>`. The client must be at least as new as
the PostgreSQL server. Run elevated: the data directory is readable only by
SYSTEM and Administrators. For a consistent pair stop the service first
(`Stop-Service ilios-server`). `-NoEventData`, `-SkipSpaceCheck` and
`-CheckOnly` correspond to the Linux options.

### Docker Compose (not verified)

The Linux script can dump through the database container and read the data
volume from the host; for example (container and volume names follow the
Compose project name `ilios`):

```sh
docker compose -f deploy/docker/docker-compose.yml stop server
sudo scripts/ops/backup.sh --pg-dump "docker exec -i ilios-db-1 pg_dump" \
     --db-url "postgres://ilios:<POSTGRES_PASSWORD>@127.0.0.1:5432/ilios" \
     --data-dir "$(docker volume inspect -f '{{ .Mountpoint }}' ilios_server-data)" \
     --out /var/backups/ilios
docker compose -f deploy/docker/docker-compose.yml start server
```

This combination has not been run; check the archive (`tar tzf`) after the
first use.

## Restore

Preconditions (checked by both scripts):

* the server is stopped;
* the target database exists and is **empty** (no tables in schema
  `public`) — create it first, e.g. `sudo -u postgres createdb -O ilios ilios`;
* the target data directory is empty or does not exist.

The database may use the PostgreSQL extension `pg_trgm`. On distributions that
package it separately (`postgresql-contrib`), install that on the target first.

Steps: verify `SHA256SUMS` → `pg_restore --no-owner --single-transaction`
into the target database → copy `data/` into the data directory with
owner-only permissions → optionally restore `config/server.toml`. Then start
the server: it runs pending migrations and must decrypt its CA and update keys
with the restored master key, or it refuses to start.

### Linux

```sh
sudo systemctl stop ilios-server
sudo -u postgres createdb -O ilios ilios                     # empty target database
sudo ops/restore.sh /var/backups/ilios/ilios-backup-<host>-<ts>.tar.gz [--restore-config]
sudo systemctl start ilios-server
curl -sk https://127.0.0.1:8443/api/v1/health/ready
```

Options: `--config`, `--db-url URL`, `--data-dir DIR`, `--owner USER`
(default `ilios`; files 0600, directories 0700), `--pg-restore "CMD"`,
`--psql "CMD"`, `--restore-config` (the existing file is kept as
`server.toml.pre-restore`), `--database-only` (used by the upgrade
rollback), `--work-dir DIR` (where the archive is unpacked; default: a private
folder next to the archive, removed at the end), `--check` (only checks that the
target database can be reached and is empty).

### Windows

```powershell
Stop-Service ilios-server
pwsh ops\restore.ps1 D:\backups\ilios-backup-<host>-<ts>.tar.gz -PgWslDistro Ubuntu [-RestoreConfig]
Start-Service ilios-server
curl.exe -sk https://127.0.0.1:8443/api/v1/health/ready
```

Parameters: `-Archive` (positional), `-Config`, `-DbUrl`, `-DataDir`,
`-DataDirAccount` (additional accounts for the data directory ACL when the
server does not run as LocalSystem), `-RestoreConfig`, `-DatabaseOnly`,
`-WorkDir`, `-CheckOnly` (as `--work-dir` and `--check` above),
`-PgBin`, `-PgWslDistro`, `-PgDocker`.

### After a restore

* The start-up log line `agent gRPC listening on … (TLS, agent CA <fingerprint>)`
  must show the same fingerprint as before. If it does, enrolled agents
  reconnect without re-enrollment and deliver what they buffered meanwhile.
* Run `GET /api/v1/audit/verify`. The audit chain is sealed with a key derived from
  the master key, so it verifies only with the master key it was written under.
* **Accept the end of the audit log.** The server cannot tell a restored older
  database from one whose newest audit entries were deleted, so it reports
  `"tail": "truncated"` and opens a critical incident until you confirm the
  restore. Best do it before the first start:

  ```sh
  sudo -u ilios ilios-server -c /etc/ilios/server.toml admin accept-audit-tail
  ```

  ```powershell
  & "$env:ProgramFiles\ILIOS\ilios-server.exe" -c "$env:ProgramData\ILIOS\server\server.toml" admin accept-audit-tail
  ```

  The command changes nothing when the mark fits. Otherwise it records the old
  mark in the audit log (`audit.tail_accepted`). It is also needed after a full
  restore: the mark in the archive can be some seconds newer than the dump. The
  restore scripts do not run it; the rollback of `upgrade-server.sh` / `.ps1` with
  a database does, because it starts the server itself.
* A full restore brings back the data directory of the backup, including
  `audit-chain.keyed` (or its absence, for a backup taken before the keyed
  chain existed: the first start then re-seals the chain, see
  [UPGRADE.md](UPGRADE.md)). With `--database-only` / `-DatabaseOnly` the
  data directory is not touched: if you restore a dump from before the keyed
  chain into an installation that already has the marker, delete
  `audit-chain.keyed` before starting the server, otherwise the chain is
  reported as broken from its first row. Not exercised in a test.
* Data created after the backup is lost, including agents enrolled after it
  (re-enroll them) and agent certificates renewed after it (those agents
  present a certificate whose serial the restored database does not know;
  re-enroll them with `ilios-agent enroll --force`). The second case follows
  from the server's serial check and has not been tested.

## Schedules

Neither script schedules itself. Use a systemd timer or cron (Linux) or a
Task Scheduler task (Windows), and copy the archives off the host. Test a
restore into a scratch database regularly.
