# Status: DEVOPS work package (build, packaging, deployment, operations, CI)

Owned paths: `deploy/**`, `packaging/**`, `scripts/build/**`, `scripts/install/**`,
`scripts/ops/**`, `.github/**`, `.dockerignore`, this file.

Test machine: Windows 10 Home 19045 (PowerShell 7.7, **not elevated**), Rust stable
`x86_64-pc-windows-gnu`, Node 26; WSL2 Ubuntu 26.04 (root, systemd, glibc 2.43, rpm 6.0.1,
PostgreSQL 18); Docker Desktop 29.9.1. Version built: 0.1.0.

Dates: the machine was restarted between 2026-12-17 and 2026-12-18. **Rows marked (12-18) were
re-run on 2026-12-18 with artefacts rebuilt from the current tree** (root JSON health probes,
`--bundle-file`/`--bundle-stdin`, `[logging] file`, no ANSI on non-TTY, THIRD-PARTY-NOTICES.md,
no invented project URL). Rows marked (12-17) were observed before the restart with the older
build and were not re-run; where that matters it is said in the row.

Important correction: before the server fix of 2026-12-18 the root paths `/health` and
`/health/ready` were answered by the UI fallback with `200 text/html`. Every "ready 200" recorded
on 2026-12-17 at the root path therefore proved nothing about readiness. All readiness checks
below were redone on 12-18 against the real probes, and the scripts now also check the JSON body.

Status words: **verified** = run for real, result stated; **built, not verified** = artefact
exists and was inspected, the run-time part could not be executed here (reason given);
**not done**.

## Features

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Windows release build `scripts/build/build-release.ps1` | verified (12-18) | exit 0 in 252 s: `ilios-server.exe` 28.6 MiB, `ilios-agent.exe` 16.7 MiB, web 1.9 MiB, `ilios-0.1.0-windows-x86_64.zip` 20.8 MiB + `.sha256`; zip top level: both exes, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `SHA256SUMS` | Started only after no cargo/rustc was running and Windows had > 3 GB free (waited; dropped the WSL page cache with `echo 1 > /proc/sys/vm/drop_caches`) |
| Linux release build `scripts/build/build-release.sh` | verified (12-18, WSL) | exit 0 (cargo 2 min 27 s): `bin/ilios-server` 26.9 MiB, `bin/ilios-agent` 17.4 MiB, web 1.9 MiB, `ilios-0.1.0-linux-x86_64.tar.gz` 19.4 MiB; tarball top level contains `LICENSE`, `THIRD-PARTY-NOTICES.md`, `SHA256SUMS` | Needs glibc >= 2.34 (see limitations) |
| Dependency policy `scripts/build/check-deps.sh` | verified (12-18) | `dependency policy OK: 546 unique normal dependencies, no aws-lc / openssl / native-tls (openssl-probe present: allowed)` | |
| Docker image `deploy/docker/Dockerfile` | verified (12-18) | built from the current tree by `smoke-test.sh`: **187.1 MiB**, user `uid=10001(ilios)`; HEALTHCHECK is now `curl -fsk https://127.0.0.1:8443/health/ready \| grep -q '"status":"ok"'` and the container became `healthy` through it (health log exit codes `0 0 0 0`); labels: title, description, licenses only (no source URL); `/usr/share/doc/ilios-server` has `LICENSE` + `THIRD-PARTY-NOTICES.md`; `docker logs` of the server contain **0** ANSI escape bytes | Health check still uses `curl -k` inside the image (an `ilios-server healthcheck` subcommand does not exist yet) |
| Compose `deploy/docker/docker-compose.yml` + `smoke-test.sh` | verified (12-18) | project `ilios-smoke`, ports 11443/11444, random `POSTGRES_PASSWORD`: `GET /health/ready` → `200 application/json {"database":true,"migrated":true,"status":"ok"}`; `GET /health` → `200 application/json {"status":"ok","version":"0.1.0"}`; `GET /health/nope` → `404`; **db container stopped** → `/health/ready` `503 application/json {"database":false,"migrated":false,"status":"unavailable"}`, started again → 200; setup/status `{"needs_setup":true}`; UI `200 text/html`; CA fingerprint from the API found in the server log; data volume `master.key` 0600, `tls`/`plugins` 0700, owner 10001; `SMOKE TEST PASSED` | Without `POSTGRES_PASSWORD` compose refuses (12-17) |
| Compose end to end with a native agent | verified (12-18) | on the stack above, from Windows: `POST /api/v1/setup` → 201 (then `needs_setup:false`), login, `POST /systems`, `POST /enrollment-tokens` → bundle written to a file; the freshly built `ilios-agent.exe` (plain process, scratch `state_dir`, `privilege_mode = "single"`) ran `enroll --bundle-file` against the published gRPC port `https://localhost:11444` → `enrolled: agent 01a288b8-…`; `GET /agents` → `devops-docker-win status=active online=True`; `GET /events?agent_id=…` → **9 events ingested**; agent stdout/stderr redirected to files: 0 ANSI bytes. Then `docker compose down -v` (volumes deliberately removed: throw-away project) | Odd: `ilios-agent status` in the same run printed `connection: not connected, sent: 0 events` although the server showed the agent online with events; probably a stale status snapshot. Reported to MASTER, not investigated |
| Ollama overlay `deploy/docker/docker-compose.ollama.yml` | built, not verified | `docker compose … -f docker-compose.ollama.yml config --quiet` OK (12-17) | Not started: needs a multi-GB model pull |
| `.dockerignore` | verified (12-18) | context excludes target/, node_modules, dist/, .env*, keys; `THIRD-PARTY-NOTICES.md` is included (copied into the image) | |
| systemd unit `deploy/systemd/ilios-server.service` (Type=notify, hardened) | verified (12-18, WSL) | `Type=notify`, `active (running)`, `User=ilios`; `systemd-analyze security ilios-server` → **1.1 OK** | `Documentation=` line (invented URL) removed |
| `scripts/install/install-server.sh` / `uninstall-server.sh` | verified (12-18, WSL) | `--create-local-db --db-name ilios_devops --http-port 11443 --grpc-port 11444` → install waited for `"status":"ok"`; probes as in the Docker row (`/health/ready` JSON 200, `/health` JSON 200, `/health/nope` 404, `/` `200 text/html`). **503 proof without touching the shared PostgreSQL service:** `ALTER ROLE ilios_devops NOLOGIN` + terminate that role's sessions → `503 application/json {"database":false,"migrated":false,"status":"unavailable"}` while systemd still said `active`; `LOGIN` restored → 200. `uninstall-server.sh --purge --drop-db` → binary, web, unit, config, data, user, DB and role gone | A plain run of the new binary with stdout redirected: 0 ANSI bytes. (`journalctl -u ilios-server` still showed escape codes from the 12-17 runs of the old binary) |
| `scripts/install/install-agent.sh` / `uninstall-agent.sh` | verified (12-18, WSL) | `--bundle-file bundle.txt` (file 0600 root-only): the script feeds it to `runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin`, so the agent account never opens the file and the bundle is never an argument → `enrolled`; services active, `StatusText=connected; … sent 32`, `agent.key` 0600 ilios-agent; `GET /agents` → online; 31 events for the agent; `--purge` removes units, binary, state, config, user | A 0.2 s `ps` poll during enrollment saw no `enroll` command line at all (too short-lived), so the "no bundle in ps" claim rests on the code path (`--bundle-stdin`), not on that poll |
| Debian packages `packaging/deb/build-deb.sh` | verified (12-18, WSL) | `ilios-server_0.1.0-1_amd64.deb` 8.8 MB, `ilios-agent_0.1.0-1_amd64.deb` 5.6 MB; `Depends: libc6 (>= 2.34), passwd, systemd`, no `Homepage`; `/usr/share/doc/<pkg>/{copyright,THIRD-PARTY-NOTICES.md}`. `dpkg -i` → services **disabled/inactive**; `ilios-server-setup-db` → DB + URL; `enable --now` → `{"database":true,"migrated":true,"status":"ok"} 200 application/json`, security 1.1; agent `enroll --bundle-stdin < bundle.txt` → enrolled, `enable --now` → `connected` (security 1.4), online; re-`dpkg -i` restarts running services (new PIDs, still ready), conffile kept; `dpkg --purge` (+ `ILIOS_PURGE_DATA=yes`) → nothing left | Post-install hints now show `--bundle-stdin < bundle.txt` |
| RPM packages `packaging/rpm/build-rpm.sh` | built (12-18); install verified on 12-17 only | 12-18: `ilios-server-0.1.0-1.x86_64.rpm` 8.8 MB, `ilios-agent-0.1.0-1.x86_64.rpm` 5.6 MB; `URL` tag absent (`(none)`), `%license LICENSE`, `%doc THIRD-PARTY-NOTICES.md`. 12-17 (older build): AlmaLinux 9.9 container (glibc 2.34, rpm 4.16): `dnf install` both, `rpm -V` clean, users + modes, `config check`, agent runs, `dnf remove` leaves nothing | Not re-installed in a container on 12-18 (only the URL tag, doc file and enrollment hint changed). No systemd in the container: unit start not exercised for rpm. rpm 6 fixes from 12-17 kept (sysusers.d provides `user(ilios)`, weak `GLIBC_2.39` filtered) |
| Windows scripts `packaging/windows/install-*.ps1`, `uninstall-*.ps1` | built, not verified (needs Administrator) | 12-18 `-WhatIf` (unelevated, exit 0): install-server plans `server\`, `data\` **and `logs\`** with SYSTEM + Administrators ACL and writes `[logging] file = 'C:\ProgramData\ILIOS\server\logs\ilios-server.log'`; that generated config passes `ilios-server config check` with the new exe; install-agent plans `enroll with --bundle-file '<path>'` (`-Bundle` → `--bundle-stdin`), creates `logs\` and grants the service account modify, keeps the `icacls state\* /reset` step; uninstall plans OK; a real unelevated run exits 1 | Readiness wait now requires `"status":"ok"` |
| WiX MSIs `packaging/windows/build-msi.ps1` | built, not verified (needs Administrator) | 12-18: `ilios-agent-0.1.0-x64.msi` 5.9 MiB, `ilios-server-0.1.0-x64.msi` 10.4 MiB; `wix msi validate` exit 0 for both; no `ARPURLINFOABOUT`; files `THIRD-PARTY-NOTICES-ilios-<x>.md` next to the license; `MsiLockPermissionsEx` (read through the Windows Installer COM API): server `server\`, `data\`, `logs\` = `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`; agent `state\` and `logs\` add `0x1301bf` (modify) for `S-1-5-80-3618280249-…-1159022427` (NT SERVICE\ilios-agent), `agent.toml` read for it. The server MSI's `server.example.toml` has `[logging] file = 'C:\ProgramData\ILIOS\server\logs\ilios-server.log'` | Unsigned |
| Backup/restore Linux `backup.sh` / `restore.sh` | verified (12-17, before the restart) | restore into an empty DB → same CA fingerprint, byte-identical Ed25519 update signature, new agent enrolls; non-empty DB refused; wrong master key → server refuses to start | Not re-run on 12-18 (scripts unchanged except a restore hint). The 12-17 readiness checks used the old root path (see correction above); the decryption proofs did not depend on it |
| Backup/restore Windows `backup.ps1` / `restore.ps1` | verified (12-18 morning, older binary) | unelevated plain process on 11443/11444, pg tools via `-PgWslDistro Ubuntu`: archive ACL user/Administrators/SYSTEM; non-empty DB refused (exit 1); restore into empty DB → same CA fingerprint, identical Ed25519 signature | Ran before the probe fix; its "ready" wait hit the old root path, but the fingerprint and signature proofs are API-based |
| Agent update publishing `publish-agent-update.sh` / `.ps1` | verified (sh 12-17 WSL, ps1 12-18 Windows) | `OK: server stored and signed …` (server SHA-256 compared with local) | |
| Upgrade/rollback `upgrade-server.sh` / `.ps1` | built, not verified | parse OK; readiness wait now requires `"status":"ok"` | Only one version exists |
| CI `.github/workflows/ci.yml`, `release.yml` | built, not verified on GitHub | YAML parsed (12-18); actions only `actions/*`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`; the Docker job runs `smoke-test.sh` with the JSON-probe and 503 checks | **Never executed on GitHub** |

## Local equivalents of the CI steps

| CI step | Local result |
|---|---|
| `cargo fmt --all --check` | **passes** (run by DEVOPS on Windows, 12-18, with the new `rustfmt.toml`) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passes on Windows **according to MASTER** (not re-run by DEVOPS: `--workspace` is MASTER's job here). On 12-17 DEVOPS saw 26 errors in ilios-server and 7 in ilios-agent |
| `cargo test --workspace` | run by MASTER on Windows and Linux (not by DEVOPS) |
| dependency policy | OK (12-18) |
| web `npm ci / typecheck / lint / test / build` | 12-17: all exit 0, 51 tests; 12-18: `npm ci` + `npm run build` inside both release builds and the Docker image |
| Docker job | `smoke-test.sh` PASSED (12-18) |
| packaging lint (`bash -n` on 14 scripts, PowerShell ParseFile on 11) | 0 errors (12-18) |

## How to deploy

**Build artefacts** (repo root):

```
pwsh scripts/build/build-release.ps1                                   # dist\windows-x86_64 + zip
pwsh scripts/dev/wsl-run.ps1 "bash scripts/build/build-release.sh"     # dist/linux-x86_64 + tar.gz
pwsh scripts/dev/wsl-run.ps1 "bash packaging/deb/build-deb.sh --release dist/linux-x86_64"
pwsh scripts/dev/wsl-run.ps1 "bash packaging/rpm/build-rpm.sh --release dist/linux-x86_64"
pwsh packaging/windows/build-msi.ps1          # WiX 5.0.2 dotnet tool from nuget.org into dist\.tools\wix
bash scripts/build/check-deps.sh
bash deploy/docker/smoke-test.sh              # Docker: build + probes + down -v
```

**Docker** (`deploy/docker`): `cp .env.example .env`, set `POSTGRES_PASSWORD` (required),
`ILIOS_HOSTNAMES`, `ILIOS_PUBLIC_GRPC_URL`; `docker compose up -d --build --wait`. Compare the CA
fingerprint in `docker compose logs server` with `GET /api/v1/pki/ca`, open `https://<host>:8443/`,
create the first administrator. Agents are native: enroll them against port 8444 with
`ilios-agent enroll --bundle-file bundle.txt`. Back up the `server-data` volume (master key) together
with a `pg_dump` of the `db` service. Optional local LLM: `-f docker-compose.ollama.yml`.

**Native Linux (tarball)**: `sudo install/install-server.sh --from <tree> --create-local-db
[--hostname h] [--http-port p --grpc-port p]`; agents: `sudo install/install-agent.sh --from <tree>
--bundle-file bundle.txt`. Uninstall: `uninstall-*.sh [--purge] [--drop-db]`.

**deb / rpm**: install (service stays disabled), `sudo ilios-server-setup-db` (or edit
`[database] url`), set hostnames / `public_grpc_url`, `sudo systemctl enable --now ilios-server`.
Agent: `sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt`, then
`sudo systemctl enable --now ilios-agent-helper ilios-agent`. Logs go to journald; an extra log file
is optional (commented `[logging] file` in `/etc/ilios/server.toml`, needs `LogsDirectory=ilios`
via `systemctl edit`). deb purge keeps `/var/lib/ilios` unless `ILIOS_PURGE_DATA=yes`; rpm erase
always keeps it.

Readiness everywhere: `curl -sk https://127.0.0.1:8443/health/ready` → `200` with
`{"status":"ok",...}`; `503` with `"status":"unavailable"` while the database is unreachable or not
migrated.

## Windows: exact elevated commands (not verified, need Administrator)

Elevated PowerShell 7, inside the extracted `ilios-0.1.0-windows-x86_64\` (each script also takes
`-WhatIf`, verified unelevated):

```
.\install\install-server.ps1 -DbUrl 'postgres://ilios:<password>@<db-host>:5432/ilios' -Hostname ilios.example.org
    # creates %ProgramData%\ILIOS\server\{data,logs}; service log: ...\server\logs\ilios-server.log
.\install\install-agent.ps1 -BundleFile C:\path\bundle.txt -Name <agent-name>
    # runs ilios-agent.exe enroll --bundle-file C:\path\bundle.txt; agent logs: %ProgramData%\ILIOS\agent\logs\
.\install\uninstall-agent.ps1  [-RemoveData]
.\install\uninstall-server.ps1 [-RemoveData]
```

MSIs (elevated):

```
msiexec /i ilios-server-0.1.0-x64.msi /qn /l*v server-install.log
  # starts only if %ProgramData%\ILIOS\server\server.toml exists. First install:
  Copy-Item "$env:ProgramData\ILIOS\server\server.example.toml" "$env:ProgramData\ILIOS\server\server.toml"
  # edit [database] url and [server] hostnames/public_grpc_url; keep the [logging] file line
  & 'C:\Program Files\ILIOS\ilios-server.exe' --config "$env:ProgramData\ILIOS\server\server.toml" config check
  Start-Service ilios-server
msiexec /i ilios-agent-0.1.0-x64.msi /qn /l*v agent-install.log
  & 'C:\Program Files\ILIOS\ilios-agent.exe' enroll --bundle-file C:\path\bundle.txt
  icacls "$env:ProgramData\ILIOS\agent\state\*" /reset /T      # not yet confirmed unnecessary
  Start-Service ilios-agent-helper, ilios-agent
msiexec /x ilios-agent-0.1.0-x64.msi /qn     # agent.toml, state\ and logs\ are kept
msiexec /x ilios-server-0.1.0-x64.msi /qn    # server.toml, data\ and logs\ are kept
```

Check afterwards: `Get-Service ilios-*`; `curl.exe -sk https://127.0.0.1:8443/health/ready` (expect
`"status":"ok"`); `Get-NetFirewallRule -Name ILIOS-*` (script) or the "ILIOS Server" rules (MSI);
`icacls "$env:ProgramData\ILIOS\server"`; the log files above.

## Backup, restore, upgrade, rollback

- Backup (server may run): `sudo ops/backup.sh --out /var/backups/ilios` /
  `.\ops\backup.ps1 -OutDir D:\backup [-PgBin <dir> | -PgWslDistro <distro> | -PgDocker <container>]`.
  The archive contains the **master key and the DB password**: encrypt it and keep it off-host.
- Restore: stop the server, create an **empty** database and an empty data dir, then
  `sudo ops/restore.sh ARCHIVE [--restore-config]` / `.\ops\restore.ps1 ARCHIVE [-RestoreConfig]`;
  start; readiness JSON ok; the CA fingerprint must be unchanged.
- Upgrade (native): `sudo ops/upgrade-server.sh --from <new tree>` / `.\ops\upgrade-server.ps1 -From <dir>`:
  preflight config check with the new binary → stop → backup → keep `*.prev` → install → start
  (migrations) → wait for `"status":"ok"`; automatic binary rollback if not ready.
- Rollback: `--rollback` / `-Rollback` puts back `.prev`. Migrations are forward-only: if the new
  version migrated the DB, also recreate it empty and `--restore-db ARCHIVE` / `-RestoreDb ARCHIVE`.
- Packages: back up, then `apt install ./ilios-server_<v>.deb` / `dnf upgrade ./…rpm` (a running
  server is restarted; verified with a same-version deb reinstall).
- **Not verified:** the upgrade scripts (one version only).

## Limitations

- GitHub Actions never ran; the Windows GNU job's MinGW / PostgreSQL steps are runner assumptions.
- Windows service installs, MSI installs and firewall rules: not verified (no Administrator). In
  particular not verified: that the service actually writes `logs\ilios-server.log`, that the agent
  services can write `agent\logs\`, and whether the `icacls … /reset` step is still needed after the
  `secure_state.rs` rework.
- RPMs: last container install was on 12-17 with the older build; no systemd in the container.
- Agent binary has a weak `GLIBC_2.39` reference: runs on glibc 2.34 but prints
  `weak version 'GLIBC_2.39' not found` to stderr (seen 12-17 on AlmaLinux 9).
- Unsigned binaries, packages and MSIs.
- Docker: image only built for linux/amd64; Ollama overlay not started.
- Linux backup/restore not re-run after the restart (12-17 evidence only).

## Requests to MASTER

1. `ilios-server healthcheck` subcommand, so the image needs no `curl -k`.
2. Agent on Windows: `ilios-agent status` printed `not connected, sent 0` while the server showed the
   same agent online with 9 events (12-18, plain process, `privilege_mode = "single"`).
3. VERSIONINFO resource in the Windows binaries.
4. Signing keys / certificates for deb, rpm and MSI if releases are to be signed.
5. Confirm (elevated) whether the installers' `icacls state\* /reset /T` step is still needed.

Done by MASTER since the last report (thanks): fmt/clippy clean, root JSON probes, `--bundle-file` /
`--bundle-stdin`, `[logging] file`, Windows agent log dir, no ANSI on non-TTY, `.gitattributes`,
`THIRD-PARTY-NOTICES.md`.

## Side effects left on this machine (12-18)

- WSL apt packages installed by DEVOPS on 12-17: `nodejs` (22.22.1), `npm` (9.2.0), `rpmlint` (2.7.0).
- Build outputs (git-ignored): `dist/windows-x86_64`, `dist/linux-x86_64`, `dist/packages` (debs,
  rpms, MSIs, `SHA256SUMS-*.txt`), the release zip / tar.gz, `dist/.work` (web build copies with
  node_modules), `dist/.tools/wix` (WiX 5.0.2 + Firewall/Util extensions).
- Docker: Docker Desktop was **not running** before; started for the test and **quit** afterwards
  (which also stopped other, unrelated containers again, as before the test; none were
  modified). Removed: containers, volumes and networks of project `ilios-smoke`, images
  `ilios-server:smoke`, `almalinux:9`, `postgres:18-alpine`, and the BuildKit cache records of the
  ILIOS Dockerfile (pruned one by one by id: ilios stages, its cargo/npm cache mounts, the
  node:24-trixie-slim and rust:1-trixie pulls) — 35.3 GB of other projects' cache untouched. Two
  tiny records (`[web 2/6] WORKDIR /web`, `[web 3/6] COPY web/package.json…`, < 200 kB) refused to
  prune. While pruning by pattern one id of another project's record (an arduino-cli apt layer) was
  matched by mistake; the prune did not remove it (it is still listed).
- WSL: no ILIOS users, units, packages, `/etc/ilios`, `/var/lib/ilios*`, `ilios_devops*` databases
  or roles; ports 11443/11444 free. Windows: no services, firewall rules, test processes or scratch
  directories outside the session scratchpad.
