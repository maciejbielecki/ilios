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
| Windows release build `scripts/build/build-release.ps1` | verified (12-18, part 2b) | exit 0 in 465 s with `CARGO_BUILD_JOBS=2`: `ilios-0.1.0-windows-x86_64.zip` 21,960,487 bytes (+ `.sha256`); exes carry VERSIONINFO 0.1.0.0; zip has LICENSE, THIRD-PARTY-NOTICES.md, THIRD-PARTY-LICENSES.txt | Generates THIRD-PARTY-LICENSES.txt (runs `cargo fetch --locked` first) |
| Linux release build `scripts/build/build-release.sh` | verified (12-18, part 2b, WSL) | exit 0 in 584 s with `CARGO_BUILD_JOBS=2`: `bin/ilios-agent` 17.4 MiB, `ilios-0.1.0-linux-x86_64.tar.gz` 19.5 MiB (`sha256sum -c` OK) with LICENSE, NOTICES, THIRD-PARTY-LICENSES.txt | Needs glibc >= 2.34 (see limitations) |
| Dependency policy `scripts/build/check-deps.sh` | verified (12-18) | `dependency policy OK: 546 unique normal dependencies, no aws-lc / openssl / native-tls (openssl-probe present: allowed)` | |
| Docker image `deploy/docker/Dockerfile` | verified (12-18, part 2b) | 170.9 MiB, user `uid=10001(ilios)`, no curl; HEALTHCHECK `ilios-server healthcheck --timeout-secs 4` (binary probe trusting only the server's own certificate); `THIRD-PARTY-LICENSES.txt` generated in the build stage and shipped in `/usr/share/doc/ilios-server/`; optional `--build-arg BUILD_JOBS=N` (Compose: `ILIOS_BUILD_JOBS`). Details: Part 2b, step 6 | Built for linux/amd64 only |
| Compose `deploy/docker/docker-compose.yml` + `smoke-test.sh` | verified (12-18) | project `ilios-smoke`, ports 11443/11444, random `POSTGRES_PASSWORD`: `GET /health/ready` → `200 application/json {"database":true,"migrated":true,"status":"ok"}`; `GET /health` → `200 application/json {"status":"ok","version":"0.1.0"}`; `GET /health/nope` → `404`; **db container stopped** → `/health/ready` `503 application/json {"database":false,"migrated":false,"status":"unavailable"}`, started again → 200; setup/status `{"needs_setup":true}`; UI `200 text/html`; CA fingerprint from the API found in the server log; data volume `master.key` 0600, `tls`/`plugins` 0700, owner 10001; `SMOKE TEST PASSED` | Without `POSTGRES_PASSWORD` compose refuses (12-17) |
| Compose end to end with a native agent | verified (12-18) | on the stack above, from Windows: `POST /api/v1/setup` → 201 (then `needs_setup:false`), login, `POST /systems`, `POST /enrollment-tokens` → bundle written to a file; the freshly built `ilios-agent.exe` (plain process, scratch `state_dir`, `privilege_mode = "single"`) ran `enroll --bundle-file` against the published gRPC port `https://localhost:11444` → `enrolled: agent 01a288b8-…`; `GET /agents` → `devops-docker-win status=active online=True`; `GET /events?agent_id=…` → **9 events ingested**; agent stdout/stderr redirected to files: 0 ANSI bytes. Then `docker compose down -v` (volumes deliberately removed: throw-away project) | Odd: `ilios-agent status` in the same run printed `connection: not connected, sent: 0 events` although the server showed the agent online with events; probably a stale status snapshot. Reported to MASTER, not investigated |
| Ollama overlay `deploy/docker/docker-compose.ollama.yml` | built, not verified | `docker compose … -f docker-compose.ollama.yml config --quiet` OK (12-17) | Not started: needs a multi-GB model pull |
| `.dockerignore` | verified (12-18) | context excludes target/, node_modules, dist/, .env*, keys; `THIRD-PARTY-NOTICES.md` is included (copied into the image) | |
| systemd unit `deploy/systemd/ilios-server.service` (Type=notify, hardened) | verified (12-18, WSL) | `Type=notify`, `active (running)`, `User=ilios`; `systemd-analyze security ilios-server` → **1.1 OK** | `Documentation=` line (invented URL) removed |
| `scripts/install/install-server.sh` / `uninstall-server.sh` | verified (12-18, WSL) | `--create-local-db --db-name ilios_devops --http-port 11443 --grpc-port 11444` → install waited for `"status":"ok"`; probes as in the Docker row (`/health/ready` JSON 200, `/health` JSON 200, `/health/nope` 404, `/` `200 text/html`). **503 proof without touching the shared PostgreSQL service:** `ALTER ROLE ilios_devops NOLOGIN` + terminate that role's sessions → `503 application/json {"database":false,"migrated":false,"status":"unavailable"}` while systemd still said `active`; `LOGIN` restored → 200. `uninstall-server.sh --purge --drop-db` → binary, web, unit, config, data, user, DB and role gone | A plain run of the new binary with stdout redirected: 0 ANSI bytes. (`journalctl -u ilios-server` still showed escape codes from the 12-17 runs of the old binary) |
| `scripts/install/install-agent.sh` / `uninstall-agent.sh` | verified (12-18, WSL) | `--bundle-file bundle.txt` (file 0600 root-only): the script feeds it to `runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin`, so the agent account never opens the file and the bundle is never an argument → `enrolled`; services active, `StatusText=connected; … sent 32`, `agent.key` 0600 ilios-agent; `GET /agents` → online; 31 events for the agent; `--purge` removes units, binary, state, config, user | A 0.2 s `ps` poll during enrollment saw no `enroll` command line at all (too short-lived), so the "no bundle in ps" claim rests on the code path (`--bundle-stdin`), not on that poll |
| Debian packages `packaging/deb/build-deb.sh` | verified (12-18, WSL) | `ilios-server_0.1.0-1_amd64.deb` 8.8 MB, `ilios-agent_0.1.0-1_amd64.deb` 5.6 MB; `Depends: libc6 (>= 2.34), passwd, systemd`, no `Homepage` (set on 12-19, see "Project address"); `/usr/share/doc/<pkg>/{copyright,THIRD-PARTY-NOTICES.md}`. `dpkg -i` → services **disabled/inactive**; `ilios-server-setup-db` → DB + URL; `enable --now` → `{"database":true,"migrated":true,"status":"ok"} 200 application/json`, security 1.1; agent `enroll --bundle-stdin < bundle.txt` → enrolled, `enable --now` → `connected` (security 1.4), online; re-`dpkg -i` restarts running services (new PIDs, still ready), conffile kept; `dpkg --purge` (+ `ILIOS_PURGE_DATA=yes`) → nothing left | Post-install hints now show `--bundle-stdin < bundle.txt` |
| RPM packages `packaging/rpm/build-rpm.sh` | built (12-18); install verified on 12-17 only | 12-18: `ilios-server-0.1.0-1.x86_64.rpm` 8.8 MB, `ilios-agent-0.1.0-1.x86_64.rpm` 5.6 MB; `URL` tag absent (`(none)`; set on 12-19, see "Project address"), `%license LICENSE`, `%doc THIRD-PARTY-NOTICES.md`. 12-17 (older build): AlmaLinux 9.9 container (glibc 2.34, rpm 4.16): `dnf install` both, `rpm -V` clean, users + modes, `config check`, agent runs, `dnf remove` leaves nothing | Not re-installed in a container on 12-18 (only the URL tag, doc file and enrollment hint changed). No systemd in the container: unit start not exercised for rpm. rpm 6 fixes from 12-17 kept (sysusers.d provides `user(ilios)`, weak `GLIBC_2.39` filtered) |
| Windows scripts `packaging/windows/install-*.ps1`, `uninstall-*.ps1` | built, not verified (needs Administrator) | 12-18 `-WhatIf` (unelevated, exit 0): install-server plans `server\`, `data\` **and `logs\`** with SYSTEM + Administrators ACL and writes `[logging] file = 'C:\ProgramData\ILIOS\server\logs\ilios-server.log'`; that generated config passes `ilios-server config check` with the new exe; install-agent plans `enroll with --bundle-file '<path>'` (`-Bundle` → `--bundle-stdin`), creates `logs\` and grants the service account modify, keeps the `icacls state\* /reset` step; uninstall plans OK; a real unelevated run exits 1 | Readiness wait now requires `"status":"ok"` |
| WiX MSIs `packaging/windows/build-msi.ps1` | built, not verified (needs Administrator) | 12-18: `ilios-agent-0.1.0-x64.msi` 5.9 MiB, `ilios-server-0.1.0-x64.msi` 10.4 MiB; `wix msi validate` exit 0 for both; no `ARPURLINFOABOUT` (set on 12-19, see "Project address"); files `THIRD-PARTY-NOTICES-ilios-<x>.md` next to the license; `MsiLockPermissionsEx` (read through the Windows Installer COM API): server `server\`, `data\`, `logs\` = `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`; agent `state\` and `logs\` add `0x1301bf` (modify) for `S-1-5-80-3618280249-…-1159022427` (NT SERVICE\ilios-agent), `agent.toml` read for it. The server MSI's `server.example.toml` has `[logging] file = 'C:\ProgramData\ILIOS\server\logs\ilios-server.log'` | Unsigned |
| Backup/restore Linux `backup.sh` / `restore.sh` | verified (12-17, before the restart) | restore into an empty DB → same CA fingerprint, byte-identical Ed25519 update signature, new agent enrolls; non-empty DB refused; wrong master key → server refuses to start | Not re-run on 12-18 (scripts unchanged except a restore hint). The 12-17 readiness checks used the old root path (see correction above); the decryption proofs did not depend on it |
| Backup/restore Windows `backup.ps1` / `restore.ps1` | verified (12-18 morning, older binary) | unelevated plain process on 11443/11444, pg tools via `-PgWslDistro Ubuntu`: archive ACL user/Administrators/SYSTEM; non-empty DB refused (exit 1); restore into empty DB → same CA fingerprint, identical Ed25519 signature | Ran before the probe fix; its "ready" wait hit the old root path, but the fingerprint and signature proofs are API-based |
| Agent update publishing `publish-agent-update.sh` / `.ps1` | verified (sh 12-17 WSL, ps1 12-18 Windows) | `OK: server stored and signed …` (server SHA-256 compared with local) | |
| Upgrade/rollback `upgrade-server.sh` / `.ps1` | tested with stand-ins (12-23), not on an installation | `scripts/test/ops-linux.sh`, `ops-windows.ps1`: success, every changing command failing once, failure before and after the migration, the printed way back repeated | |
| CI `.github/workflows/ci.yml`, `release.yml` | built, not verified on GitHub | YAML parsed (12-18); actions only `actions/*`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`; the Docker job runs `smoke-test.sh` with the JSON-probe and 503 checks | **Never executed on GitHub** |

## Third-party licence texts (2026-12-18, part 1: generator + wiring, no rebuild yet)

| Item | Status | Evidence |
|---|---|---|
| Generator `scripts/build/gen-third-party-licenses.mjs` | verified (Windows + WSL) | Windows: 389 crates + 83 npm packages, 287 distinct texts, 964,415 bytes, 3 s. WSL (same `/mnt/f` tree and `web/node_modules`): 391 crates (adds `rustix 1.1.6`, `linux-raw-sys 0.12.1`, which are Linux-host build-script deps), 290 texts, 979,797 bytes. For the 472 common packages the file names and SHA-256 of every text are identical. `--check` passes against its own output. A missing `node_modules` package exits 1 with the package name; a missing crate source fails `cargo tree --offline`. In WSL the Windows-only crate sources were not in root's registry at first: `cargo fetch --locked` downloaded them, and both build scripts and CI now run `cargo fetch --locked` before the generator. The generator itself never downloads |
| Packages without own licence file | verified (generator run, Windows + WSL) | 9 crates, all covered without invented text: (a) same-repository texts for asn1-rs-impl (asn1-rs 0.7.2), tonic-prost and tonic-prost-build (tonic 0.14.11), winapi-x86_64-pc-windows-gnu (winapi 0.3.9); (b) Apache-2.0 elected, canonical text T0006 (complete licence with only the `[yyyy]` placeholder, shipped by 94 packages), with the manifest authors, for wasmi, wasmi_collections, wasmi_core, wasmi_ir 2.0.6 and wasmparser 0.228.0; (c) none. File now 967,664 bytes (Windows) / 983,216 (WSL); `--check` passes; the 472 common packages are identical between hosts. All 83 npm packages ship their own file |
| Release zip / tar.gz | wired, not yet rebuilt | `build-release.ps1` / `.sh` generate `dist/.work/THIRD-PARTY-LICENSES.txt` after the UI build (with the `npm ci` copy) and stage it next to `LICENSE` |
| deb / rpm | verified with a scratch copy of the release tree plus the generated file | built in WSL: `/usr/share/doc/ilios-{server,agent}/THIRD-PARTY-LICENSES.txt` in both formats (`%doc` in rpm); without the file `build-deb.sh` stops with `…/THIRD-PARTY-LICENSES.txt missing` |
| MSIs | verified with a scratch copy | `build-msi.ps1` exit 0, `wix msi validate` exit 0; File table holds `THIRD-PARTY-LICENSES-ilios-{agent,server}.txt` (964,415 bytes) |
| Docker image | wired, not built (Docker not started in part 1) | build stage: `cargo fetch --locked`, then the generator (node binary copied from the web stage, `/web` tree with `node_modules`); runtime copies it to `/usr/share/doc/ilios-server/` |
| CI / release workflow | wired, not run | `ci.yml` (rust-linux): setup-node, `cargo fetch`, `npm ci`, generate to `$RUNNER_TEMP`. `release.yml`: the build scripts generate it; the Linux job uploads `dist/THIRD-PARTY-LICENSES.txt` as a standalone release asset. YAML parsed |

Decision: **generated at release time, not committed.** It is about 1 MB and changes with every
`Cargo.lock` / `package-lock.json` update; the CI step proves it can be generated from the
committed lock files. Output goes to `dist/.work/` (already ignored by `/dist/`).

## Part 2a (2026-12-18): readiness via `ilios-server healthcheck`, rpm systemd test (no rebuild)

| Item | Status | Evidence |
|---|---|---|
| Docker HEALTHCHECK `["/usr/bin/ilios-server","healthcheck","--timeout-secs","4"]`, curl removed from the runtime image | built, not verified (no Docker in 2a) | `smoke-test.sh` now requires `healthy`, runs the healthcheck by hand inside the container (`ready`; exit 1 while the db container is stopped), fails if curl is in the image, and still checks content type / 404 / 503 from outside |
| `install-server.sh`, `upgrade-server.sh` (as user `ilios`), `install-server.ps1`, `upgrade-server.ps1`: wait loop on `healthcheck --timeout-secs 3` (30 s / 60 s), last reason in the error | built, not verified | `bash -n` / PowerShell parser clean. Failure paths exercised with the current debug binary: a missing certificate and a refused connection give exit 1 with one line, which the PowerShell loop captures |
| Restore hints (`restore.sh`, `restore.ps1`) | done | now print the `healthcheck` command |
| deb/rpm: `curl` dropped from Recommends | done | the packages ship no script that uses curl |
| `packaging/rpm/test-rpm-systemd.sh` | prepared, not run | `bash -n` on the script and on its in-container part. AlmaLinux 9 `-init` container (`--privileged --cgroupns=private`, no published ports, unique name, label `ilios.devops.test=rpm-systemd`, `docker rm -f -v` in an EXIT trap). Inside: PostgreSQL 16, both rpms, setup-db, enable --now, healthcheck + JSON probes (503 while PostgreSQL is stopped), admin/token via the API with the CA pinned after a journal fingerprint check, `enroll --bundle-file`, agent online, `dnf remove`, then checks for leftovers |
## Part 2b (2026-12-18, afternoon): rebuild and verification on the frozen code

Memory was tight: about 0.4–1 GB free, because an unrelated user process held about 6 GB. Steps
ran strictly one at a time with `CARGO_BUILD_JOBS=2`.

| Step | Status | Evidence |
|---|---|---|
| 1. Windows release `build-release.ps1` | verified | Exit 0 in 465 s. `dist/ilios-0.1.0-windows-x86_64.zip` is 21,960,487 bytes; its `.sha256` matches. VERSIONINFO on both exes: FileVersion/ProductVersion `0.1.0` (`0.1.0.0`), product `ILIOS`, descriptions `ILIOS Server` / `ILIOS Agent`, copyright `ILIOS contributors; licensed under AGPL-3.0-or-later`, OriginalFilename correct, not prerelease. The zip holds `LICENSE` (34,523), `THIRD-PARTY-NOTICES.md` (19,854) and `THIRD-PARTY-LICENSES.txt` (967,664). `ilios-server version` prints `0.1.0 (agent contract 1)`; `healthcheck --help` is present |
| 2. WSL release `build-release.sh`, deb, rpm | verified | `build-release.sh` exit 0 in 584 s; `bin/ilios-agent` is 17.4 MiB. `ilios-0.1.0-linux-x86_64.tar.gz` (19.5 MiB) passes `sha256sum -c` and contains LICENSE, THIRD-PARTY-NOTICES.md and THIRD-PARTY-LICENSES.txt (Linux-host set: 391 crates, 983,216 bytes). Packages: `ilios-server_0.1.0-1_amd64.deb` 8,831,472 bytes, `ilios-agent_0.1.0-1_amd64.deb` 5,622,432, `ilios-server-0.1.0-1.x86_64.rpm` 8,793,008, `ilios-agent-0.1.0-1.x86_64.rpm` 5,631,088. Both formats have `/usr/share/doc/<pkg>/THIRD-PARTY-LICENSES.txt` (`%doc` in rpm). deb: Depends `libc6 (>= 2.34), passwd, systemd`, server Recommends `postgresql (>= 14)`. rpm: highest GLIBC requirement `GLIBC_2.34` (weak 2.39 filtered); server Recommends `postgresql-server >= 14`, `postgresql-contrib >= 14` |
| 3. MSIs `build-msi.ps1` | verified | Exit 0. `wix msi validate` exit 0 for both. `ilios-server-0.1.0-x64.msi` 11,014,144 bytes, `ilios-agent-0.1.0-x64.msi` 6,279,168. File table: the exes are versioned (`0.1.0.0`), plus `THIRD-PARTY-LICENSES-ilios-<x>.txt` (967,664), NOTICES and LICENSE. `RemoveExistingProducts` is at 1401, right after `InstallValidate` (1400) |
| 4a. WSL native install (`install-server.sh` / `install-agent.sh` from `dist/linux-x86_64`) with `healthcheck` as the readiness proof | verified | `install-server.sh` exit 0 ("running and ready", its wait is the healthcheck). `ilios-server --config /etc/ilios/server.toml healthcheck` prints `ready`, exit 0, both as `ilios` and as root. `/health/ready` 200 JSON ok, `/health` 200, `/health/nope` 404. Not-ready case: role `NOLOGIN` and its sessions terminated (the shared PostgreSQL keeps running) → `healthcheck` exit 1, `not ready: HTTP 503 … (status=unavailable database=false migrated=false)`, while systemd still reports `active`; `LOGIN` again → `ready`. Admin setup 201; `install-agent.sh --bundle-file` enrolled; agent `active`, online, 22 events. Uninstall with `--purge` / `--drop-db` leaves no users, units, DB/role or ports. The script's check of the CA fingerprint in the journal did not print a match (not investigated here; the Docker step checks the same thing). The native install puts no LICENSE/notices under `/usr/share/doc` (they stay in the release tree). *(2026-12-19: no longer true; install-server.sh / install-agent.sh now install them and the uninstall scripts remove them, see Part 3, step 3.)* |
| 4b. deb cycle with `healthcheck` | verified | `dpkg -i` leaves the server disabled/inactive. The doc dir holds THIRD-PARTY-LICENSES.txt (983,216), NOTICES and copyright. New `ilios-server-setup-db`: role, database, `pgcrypto extension present`, URL written, `test connection … ok`, exit 0. `enable --now`, then `healthcheck` → `ready`. Role NOLOGIN → exit 1 with 503 JSON `unavailable`; LOGIN → `ready`. `systemd-analyze security` 1.1 OK. Agent deb: `enroll --bundle-file` as `ilios-agent`, both units active, online, 24 events. Purge: no packages, units, users or ports left; scratch DB and role dropped |
| 5. rpm under systemd: `packaging/rpm/test-rpm-systemd.sh` (AlmaLinux `almalinux/9-init`, systemd as PID 1) | verified after one fix | **PostgreSQL used: 16.16** (AppStream module `postgresql:16`); the project's other runs use PostgreSQL 18. The documented minimum is 14 (`0001_init.sql`, INSTALL.md), so 16 satisfies it. The migrations need the `pgcrypto` extension, which EL9 ships in `postgresql-contrib` (now a Recommends of the rpm). Results: units installed but disabled; accounts from `%pre`; `rpm -V` clean. **setup-db against the EL9 default `pg_hba.conf` (ident on 127.0.0.1) exits 1** with `Ident authentication failed` and prints the exact `host ilios ilios 127.0.0.1/32 scram-sha-256` line; after that line is added and PostgreSQL reloaded, setup-db reports `test connection … ok`. `enable --now` (Type=notify), then `healthcheck` → `ready`; exposure 1.1 OK. The CA fingerprint matches the journal; probes return 200 / 200 / 404. With PostgreSQL stopped, `/health/ready` gives 503 JSON `unavailable` and `healthcheck` exits 1 (`no answer … within 3 s`: the server's readiness answer took longer than the 3 s probe timeout while the database was down); after a restart it is `ready`. `enroll --bundle-file` as `ilios-agent`, helper and agent active, agent online (exposure 1.4 OK). `dnf remove` leaves no package files, units or open ports. Kept on purpose: `/etc/ilios` with `server.toml.rpmsave`, `/var/lib/ilios*`, both users; after their manual removal nothing is left. The container was removed (label check: 0 left). **Failure and fix:** the first run found `/usr/share/doc/ilios-server` left after removal, because the spec did not own its doc/licence directories. Fixed with `%dir` for `/usr/share/doc/ilios-<x>` and `/usr/share/licenses/ilios-<x>`; the rpms were rebuilt (server 8,793,240 bytes, agent 5,631,320; `SHA256SUMS-rpm.txt` matches) and the rerun passed. Known: `ilios-agent enroll` prints `weak version 'GLIBC_2.39' not found` on EL9 (harmless, see Limitations) |
| 6. Docker: `smoke-test.sh` + first admin + Windows release agent | verified after one fix | Image built with `ILIOS_BUILD_JOBS=2` (new optional build argument `BUILD_JOBS`, build stage only): **170.9 MiB**, user `uid=10001(ilios)`. HEALTHCHECK is `["CMD","/usr/bin/ilios-server","healthcheck","--timeout-secs","4"]`; the container is `healthy`, the in-container `healthcheck` prints `ready`, and the image has no curl. From outside: `/health/ready` 200 JSON ok, `/health` 200, `/health/nope` 404. DB container stopped → 503 JSON `unavailable` and the in-container healthcheck exits 1 (`not ready: HTTP 503 …`); DB started → 200 and `healthy` again. `setup/status` `needs_setup:true`; UI 200 text/html; the CA fingerprint from the API matches the server log; data volume holds `master.key`, `plugins/`, `tls/` (0600/0700, 10001). `/usr/share/doc/ilios-server/` has LICENSE, NOTICES and THIRD-PARTY-LICENSES.txt (983,216). Then `POST /api/v1/setup` 201, a system and an enrollment token through the API, and `dist/windows-x86_64/ilios-agent.exe` (0.1.0, plain process, scratch state dir) `enroll --bundle-file` against `localhost:11444` → online, 10 events, 0 ANSI bytes. Finally `down -v`. **Failure and fix:** the first run failed `readiness probe is not a JSON 200 ok` with an empty body. Cause: part 2a had exported `MSYS_NO_PATHCONV=1` for the whole script, so Git Bash's native curl wrote `-o /tmp/…` to `C:\tmp`. Fixed with a `dexec` helper that disables the conversion for `docker exec` only; the stray file was not created (C:\tmp has none). A second attempt reused the kept DB volume with a new random password, so the server was correctly `unhealthy`; after `down -v` the third run passed |
| 7. Cleanup | verified | Compose project `ilios-smoke`: containers, both volumes and both networks removed. Images removed: `ilios-server:smoke`, `postgres:18-alpine`, `almalinux/9-init` (none was present before; `postgres:18` and `rust:1.99-trixie` belong to others and were untouched). Build cache: 16 new records pruned by id (two passes), back to the 696 records present before. The rpm-test containers were removed by their trap (label check: 0). Docker Desktop stopped with `docker desktop stop`, since it was not running before; the unrelated containers it auto-started stopped with it and were not otherwise touched. WSL: no ILIOS users, units, packages, `/etc/ilios`, `/var/lib/ilios*`, `ilios_devops*` databases or roles, and ports 11443/11444 are free. Windows: the test agent process was stopped and its scratch dir deleted |
## Part 3 (2026-12-19): rebuild and re-verification after the keyed audit chain

The tree was commit a9e0c6d plus this round's uncommitted changes. It was built with
`CARGO_BUILD_JOBS=2`, one heavy job at a time (about 2 GB free).

| Step | Status | Evidence |
|---|---|---|
| 1. Windows release + MSIs | verified | `build-release.ps1` exit 0 in 430 s. `ilios-0.1.0-windows-x86_64.zip` is 21,966,061 bytes and its `.sha256` matches. `ilios-server.exe` 30,247,936 and `ilios-agent.exe` 17,533,440, both VERSIONINFO 0.1.0. The zip holds LICENSE (34,523), NOTICES (19,854) and THIRD-PARTY-LICENSES.txt (967,664). The UI bundle built from the scratch copy contains the source link `https://github.com/maciejbielecki/ilios`. `build-msi.ps1` exit 0; `wix msi validate` exit 0 for both. `ilios-server-0.1.0-x64.msi` 10,956,800 bytes (sha256 `b24562b7…`), `ilios-agent-0.1.0-x64.msi` 6,287,360 (`819c7d16…`); `SHA256SUMS-msi.txt` matches. Exes are versioned `0.1.0.0` in the File table; licences files present; `ARPURLINFOABOUT` is `https://github.com/maciejbielecki/ilios`, `ARPHELPLINK` is `…/issues`; `RemoveExistingProducts` is at 1401 |
| 2. Linux release, deb, rpm (WSL) | verified | `build-release.sh` exit 0 in 358 s. `ilios-0.1.0-linux-x86_64.tar.gz` 20,589,346 bytes (`sha256sum -c` OK); `bin/ilios-server` 28,731,432, `bin/ilios-agent` 18,227,024; the tarball holds LICENSE, NOTICES and THIRD-PARTY-LICENSES.txt. Packages: `ilios-server_0.1.0-1_amd64.deb` 8,970,500, `ilios-agent_0.1.0-1_amd64.deb` 5,626,520, `ilios-server-0.1.0-1.x86_64.rpm` 8,914,304, `ilios-agent-0.1.0-1.x86_64.rpm` 5,637,640; `SHA256SUMS-deb.txt` / `-rpm.txt` check OK. deb `Homepage` and rpm `URL` are `https://github.com/maciejbielecki/ilios`. Both agent units carry `Documentation=https://github.com/maciejbielecki/ilios`. THIRD-PARTY-LICENSES.txt (983,216) is in the doc dir of all four packages |
| 3. Native script install (WSL, ports 11443/11444, scratch DB `ilios_devops`) | verified | `install-server.sh` exit 0 and printed "licence texts in /usr/share/doc/ilios-server". `healthcheck` prints `ready` as `ilios` and as root; the CA fingerprint matches the journal (this check found no match on 12-18). Probes return 200/200/404. Marker `/var/lib/ilios/audit-chain.keyed` is 0600 ilios, 180 bytes. `/usr/share/doc/ilios-server` and `/usr/share/doc/ilios-agent` each hold LICENSE (34,523), THIRD-PARTY-LICENSES.txt (983,216) and NOTICES (19,854), root 0644. Role NOLOGIN → `healthcheck` exit 1 (`HTTP 503 … unavailable`) while systemd still reports `active`; LOGIN → `ready`. Admin setup 201; `GET /api/v1/audit/verify` returns `{"ok":true,"entries":2}`, and `{"ok":true,"entries":5}` after the agent steps. `install-agent.sh --bundle-file` enrolled the agent: online, 21 events. `ilios-agent status`: `running … mode separated, helper connected`, `connection: connected`. `uninstall-agent.sh --purge` and `uninstall-server.sh --purge --drop-db` removed both doc directories too; afterwards there are no ilios paths, users or units, no DB or role, and the ports are free. MASTER's install/uninstall changes work as written; nothing needed fixing |
| 4. deb cycle | verified | Server installed disabled; doc dir holds THIRD-PARTY-LICENSES.txt, NOTICES and copyright. `setup-db` reports pgcrypto and `test connection … ok`. `healthcheck` → `ready`; exposure 1.1 OK. NOLOGIN → exit 1 with 503 `unavailable`; LOGIN → `ready`. `/audit/verify` returns `{"ok":true,"entries":2}`; marker present (0600 ilios). Agent `enroll --bundle-file` as `ilios-agent`: online, 33 events; `status` `connection: connected`. `/audit/verify` at the end: `{"ok":true,"entries":5}`. Purge left no packages, units, users or ports |
| 7. Upgrade path (deb, kept copy of the 12-19 morning packages, built before the keyed chain) | verified | The old `ilios-server` deb (sha256 `0b207da9…`) plus old agent: running, no marker, `/audit/verify` `{"ok":true,"entries":2}`, agent online, 5 audit rows. `dpkg -i` of the current debs over the running install restarted the server (pid 19818 → 20172), then `healthcheck` → `ready`. The journal shows `re-sealing the legacy audit chain with the audit key rows=5 legacy_verified=true` and `audit chain re-sealed`; marker written (0600 ilios, 180 bytes). `/audit/verify` returns `{"ok":true,"entries":7}`. The agent stays online, `status` `connected`, 82 events sent. A further restart logged no second re-seal, and `/audit/verify` returned `{"ok":true,"entries":8}`. Purge was clean |
| 5. rpm under systemd (`packaging/rpm/test-rpm-systemd.sh --remove-image`) | verified | PostgreSQL 16.16 (AppStream). `setup-db` against the EL9 default pg_hba exits 1 with the scram line, then passes after the line is added. `healthcheck` → `ready`; exposure 1.1 OK; CA fingerprint matches the journal; probes 200/200/404. PostgreSQL stopped → 503 and `healthcheck` exit 1 (`no answer … within 3 s`, as on 12-18); back → `ready`. **New checks in the script this round:** `/api/v1/audit/verify` must be ok after the first admin (`{"ok":true,"entries":2}`) and at the end (`{"ok":true,"entries":5}`); marker 0600 ilios:ilios, 180 bytes; `ilios-agent status` must say `connection: connected` (it did). Agent online, exposure 1.4 OK; `dnf remove` plus manual removal of the kept data leaves nothing. Container and `almalinux/9-init` image removed (label check: 0, image: 0). Runs: the first run (old script without the new checks) passed. The second failed only because of my new `status` pattern (`": connected"` versus the actual two spaces); I fixed it to a regex and the third run passed. Still printed on EL9: weak `GLIBC_2.39` warning from `ilios-agent` |
| 6. Container (`smoke-test.sh --keep`, `ILIOS_BUILD_JOBS=2`, then first admin and the Windows release agent) | verified | Smoke test passed. Image `ilios-server:smoke` **161.2 MiB**. `docker image inspect` labels: `org.opencontainers.image.source` and `org.opencontainers.image.url` are both `https://github.com/maciejbielecki/ilios`, plus title, description and licenses. HEALTHCHECK `ilios-server healthcheck --timeout-secs 4`; the container is `healthy` and the in-container check prints `ready`. DB container stopped → 503 from outside and the in-container check exits 1 (`HTTP 503`); DB back → 200 and `healthy`. UI 200 text/html; CA fingerprint matches the log. The data volume holds `audit-chain.keyed` (0600 10001), `master.key`, `plugins/`, `tls/`; `/usr/share/doc/ilios-server/` holds the three licence files. `POST /api/v1/setup` 201; `GET /api/v1/audit/verify` returns `{"ok":true,"entries":2}`. A system and a token through the API; `dist/windows-x86_64/ilios-agent.exe` `enroll --bundle-file` against `localhost:11444` → online, 6 events. `/audit/verify` at the end returns `{"ok":true,"entries":5}`; 0 ANSI bytes. Then `down -v` |
| Cleanup (part 3) | done, with one unexplained change | Compose project `ilios-smoke`: 2 containers, 2 volumes and 2 networks removed. Images `ilios-server:smoke`, `postgres:18-alpine` and `almalinux/9-init` removed; none was present before. Docker Desktop was **left running** (it was running before; not started or stopped by me). No container, image, volume or network outside my Compose project and the labelled rpm-test containers was touched. Build cache: all 37 records my builds added were pruned by id. **However, 63 of the 696 records present before the build are gone (633 remain).** My prunes used exact `--filter id=<new id>` only, so the likely cause is BuildKit's automatic garbage collection (`buildx inspect` shows GC policies with 48 h / 1440 h keep durations) running while my build added about 1 GB. I cannot tell which records they were. WSL: every test removed its packages, users, units, `/etc/ilios`, `/var/lib/ilios*`, doc dirs and scratch DBs/roles (`ilios_devops`, `ilios_devops_deb`, `ilios_devops_upg`); the databases `ilios`, `ilios_test`, `ilios_e2e_*` and `/root/ilios-e2e` were not touched |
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

Readiness everywhere: `ilios-server --config <server.toml> healthcheck [--timeout-secs N]` (Linux:
as user `ilios`, e.g. `sudo -u ilios ilios-server --config /etc/ilios/server.toml healthcheck`). It
asks `GET /health/ready` on the configured bind address, trusting exactly the server's own
certificate, prints `ready` and exits 0 only on `200 {"status":"ok"}`; otherwise one line on stderr
and exit 1. The HTTP endpoint itself answers `503` with `"status":"unavailable"` while the database
is unreachable or not migrated.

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

Check afterwards: `Get-Service ilios-*`; `& 'C:\Program Files\ILIOS\ilios-server.exe' --config "$env:ProgramData\ILIOS\server\server.toml" healthcheck`
(expect `ready`); `Get-NetFirewallRule -Name ILIOS-*` (script) or the "ILIOS Server" rules (MSI);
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
  (migrations) → wait for `"status":"ok"`; the previous version is put back if not ready.
- Rollback: `--rollback` / `-Rollback` puts back `.prev` (kept, so it can be repeated). Migrations are forward-only: if the new
  version migrated the DB, also recreate it empty and `--restore-db ARCHIVE` / `-RestoreDb ARCHIVE`.
- Packages: back up, then `apt install ./ilios-server_<v>.deb` / `dnf upgrade ./…rpm` (a running
  server is restarted; verified with a same-version deb reinstall).
- **Not verified:** the upgrade scripts on a real installation (`scripts/test` uses stand-ins).
- Neither the upgrade nor the restore scripts assume a migration count. The server runs every
  pending migration at start-up (0011 is the newest today), and readiness is the binary's own
  `healthcheck`, which is ready only when that binary's migrations are applied.
- MSI upgrades with versioned exes (VERSIONINFO since 12-18, file version = crate version `x.y.z.0`).
  Both MSIs use `<MajorUpgrade>` with WiX's default schedule; checked in the built MSIs:
  - `RemoveExistingProducts` runs at sequence 1401, right after `InstallValidate` (1400) and before
    `InstallInitialize`/`InstallFiles`. The old product is therefore removed completely before the
    new files are copied, so the file-versioning rules never compare old and new exes, and an
    upgrade to a higher ProductVersion always installs the new binaries. `REINSTALLMODE` is not
    set; it only matters for a repair of the same product.
  - Downgrades are blocked (`WIX_DOWNGRADE_DETECTED`).
  - The Upgrade table detects only lower versions (`VersionMax` exclusive). Installing a rebuilt
    MSI with the **same** version next to an installed one therefore does not upgrade it. Bump
    the version for every release; `build-msi.ps1` already rejects pre-release versions.
  - Not verified by an actual upgrade (needs Administrator and two versions).

## Limitations

- GitHub Actions never ran; the Windows GNU job's MinGW / PostgreSQL steps are runner assumptions.
- Windows service installs, MSI installs and firewall rules: not verified (no Administrator). In
  particular not verified: that the service actually writes `logs\ilios-server.log`, that the agent
  services can write `agent\logs\`, and whether the `icacls … /reset` step is still needed after the
  `secure_state.rs` rework.
- RPMs: verified under systemd on AlmaLinux 9 (12-18, part 2b, step 5).
- Agent binary has a weak `GLIBC_2.39` reference: runs on glibc 2.34 but prints
  `weak version 'GLIBC_2.39' not found` to stderr (seen 12-17 on AlmaLinux 9).
- EL9 (rpm): PostgreSQL's default `pg_hba.conf` uses `ident` for 127.0.0.1, so the URL written by
  `ilios-server-setup-db` (password over 127.0.0.1) does not authenticate until `ident` is changed to
  `scram-sha-256` for host lines (the rpm systemd test does this). Debian's default already allows it.
- Unsigned binaries, packages and MSIs.
- Docker: image only built for linux/amd64; Ollama overlay not started.
- Linux backup/restore not re-run after the restart (12-17 evidence only).

- `ilios-server healthcheck` while PostgreSQL is stopped on the same host (EL9 rpm test): exit 1 with
  `no answer … within 3 s`, because `/health/ready` itself took longer than 3 s to answer 503 there. It
  still reports not-ready correctly. With a role locked (WSL) or the DB container stopped (Docker),
  it answered `HTTP 503` within the timeout.

## Requests to MASTER

1. Agent on Windows: `ilios-agent status` prints `connection: not connected, sent: 0 events` while the server shows
   the same agent online with events (seen again in part 2b with the final code: online, 10 events;
   plain process, `privilege_mode = "single"`). *(2026-12-19, part 3: `status` now says `connection: connected` on Linux (deb, rpm, native) and on Windows; on Windows in single mode it still printed `sent: 0 events` while the server held 6 events from it. MASTER, same day: the counter is refreshed by the 5 s status write, not by the write on a link change, so it lags right after a connect; a Windows agent in single mode showed `sent: 12 events` 6 s after its start and 20 at 35 s.)*
2. Signing keys / certificates for deb, rpm and MSI if releases are to be signed.
3. Confirm (elevated) whether the installers' `icacls state\* /reset /T` step is still needed.

Done by MASTER since the last report (thanks): fmt/clippy clean, root JSON probes, `--bundle-file` /
`--bundle-stdin`, `[logging] file`, Windows agent log dir, no ANSI on non-TTY, `.gitattributes`,
`THIRD-PARTY-NOTICES.md`, `ilios-server healthcheck`, VERSIONINFO in the Windows exes, `*.mjs text eol=lf`.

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
- Part 2b (12-18 afternoon):
  - Fresh artefacts in `dist/`: zip, tar.gz, 2 debs, 2 rpms (rebuilt after the `%dir` fix), 2 MSIs,
    and `SHA256SUMS-{deb,rpm,msi}.txt`.
  - WSL root's cargo registry gained the Windows-target crate sources (`cargo fetch`, part 1).
  - Docker: Desktop was not running, was started, and was stopped at the end. All `ilios-smoke`
    containers, volumes and networks were removed, plus the images `ilios-server:smoke`,
    `postgres:18-alpine` and `almalinux/9-init`, and the 16 new build-cache records (the cache is
    back to its earlier 696 records).
  - Nothing of ILIOS is left in WSL or on Windows outside `dist/` and the session scratchpad.

## Project address (2026-12-19, MASTER)

The project now has a public repository, <https://github.com/maciejbielecki/ilios>, and the address is
written into the package metadata (the list of places is in `docs/development/DEVELOPMENT.md`).
All artefacts were rebuilt and the address was read back out of them:

| Artefact | Result |
|---|---|
| `.deb` (both) | `dpkg-deb -f … Homepage` returns the address; the packaged units carry `Documentation=` |
| `.rpm` (both) | `rpm -qp --qf %{URL}` returns the address; the agent units carry `Documentation=` |
| MSI (both) | Property table: `ARPURLINFOABOUT` = the address, `ARPHELPLINK` = `…/issues`; `build-msi.ps1` exit 0 |
| Linux agent binary | the two embedded unit texts carry `Documentation=`; `cargo test -p ilios-agent service` passes on Linux |
| zip, tar.gz, checksum files | regenerated; every checksum matches |

Not repeated with these builds: installing the packages (last done on 12-18) and the Docker image build
(the two new image labels are not built). On Windows cargo did not rebuild `ilios-server.exe` (the file is
the 12-18 build); the agent was rebuilt because it embeds the unit files.
- Part 3 (2026-12-19):
  - `dist/` holds fresh artefacts: zip, tar.gz, 2 MSIs, 2 debs, 2 rpms and their `SHA256SUMS-*.txt`.
  - The session scratchpad keeps a copy of the 12-19 morning debs and rpms (`old-1219`) that were
    used for the upgrade test.
  - Docker: left running as found. My containers, volumes, networks, images and new build-cache
    records were removed; 63 earlier cache records disappeared during the build, probably through
    BuildKit's own GC (see the Part 3 table).
  - WSL: nothing of ILIOS is left from these tests.
