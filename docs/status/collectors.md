# Work package COLLECTORS — `crates/ilios-collectors`

Status as of 2026-12-17.

`verified` means: run on **both** Windows 10 (host, `x86_64-pc-windows-gnu`)
and Linux (WSL Ubuntu, root, systemd) through the automated tests listed and,
where stated, through `examples/collect.rs`. Nothing has been exercised against
a production database server or a real web application. The database adapters
are verified against realistic log samples (written from each engine's
documented log formats) fed through real files.

`collectors()` returns 7 modules: `agent.metrics`, `agent.fim`,
`agent.healthcheck`, `agent.logfile`, `agent.database`, `agent.secrets`,
`agent.config_drift`. Every module has a full manifest (description, JSON
Schema, default settings, capabilities, permissions, Markdown docs), checked by
`lib::tests::manifests_are_valid_and_unique`. Each module also has an honest
`probe()`, strict settings parsing (`deny_unknown_fields` plus range/regex/URL
validation, with errors prefixed by the module id), cancellation in every loop
and state under `ctx.state_dir`.

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| **agent.metrics**: CPU total/per-core, memory, swap, per-mount disk usage, disk I/O, per-interface rates and errors, process count, uptime | verified | unit tests; `collect agent.metrics` on both OSes (output below) | sysinfo 0.38; disk I/O only where the OS reports counters (the probe checks this) |
| metrics: load average | verified (Linux) | example on WSL shows `cpu.load1/5/15` | Windows: probe reports `metrics.load` unavailable (no load average) |
| metrics: edge-triggered threshold alerts (`performance_anomaly`, raised/cleared, N consecutive samples, hysteresis) | verified | `metrics::tests` threshold state machine; real alert seen on WSL | read-only mounts never raise disk alerts (WSL's 100%-full kernel-header image produced a false alert before this fix) |
| **agent.fim**: SHA-256 baseline, realtime (notify: ReadDirectoryChangesW / inotify), debounce, periodic rescan, rename pairing | verified | `tests/fim.rs` (realtime create/modify/rename/delete/restart, rescan-only); example on both OSes | the baseline persists in `fim_baseline.json`; changes made while the agent was stopped are reported on start |
| fim: `file_create/modify/delete/rename/permission_change`, `integrity_violation` | verified | as above; Linux-only test for chmod (tag `exec_bit_added`) and unreadable dirs | `integrity_violation` = content hash changed; `file_modify` = metadata-only change of an unhashed file or a symlink retarget |
| fim: suspicious executables in temp/world-writable dirs, downloads | verified | `tests/fim.rs`; WSL example (`/tmp/ilios-demo-dropper` → high-severity `file_create`) | Windows: no exec bit, detection by PE/script magic plus extension (probe: limited) |
| fim: permission errors degrade instead of failing | verified | Linux test (unreadable dir → health degraded); Windows example (non-elevated, `C:\Windows\Temp` → degraded, probe `limited` + `requires_privilege`) | sockets/FIFOs/devices are not opened (they were reported as unreadable before) |
| **agent.healthcheck**: `http` (status set, body regex on the first 1 MiB, TLS verify on/off, headers marked sensitive, redirects), `tcp`, `process` | verified | `tests/healthcheck.rs` with an in-process HTTP server, a closed port, the test process itself and a missing process; HTTPS against a non-TLS server fails cleanly | reqwest + rustls/ring (provider installed by the module); no command-execution check type (the schema rejects unknown types) |
| healthcheck: `health_failed`/`health_ok` (failure/success thresholds, `recovered`), `api_unavailable`, `app_restart`, latency metrics, latency `performance_anomaly` against a rolling baseline | verified | integration test (down → `api_unavailable` → recovery) + unit tests (state machine, baseline, restart detection) | field names follow MASTER's message: `check`, `target`, `latency_ms`, `app` (restart) |
| healthcheck: process matching on Linux | verified | Linux integration test | Linux truncates `comm` to 15 bytes, so matching also uses the executable's file name |
| **agent.logfile**: glob tailing, rotation (rename + truncate), persisted offsets, UTF-8/UTF-16 + BOM, multiline groups, long-line truncation | verified | `tests/logfile.rs` + `tail::tests` on both OSes | Windows file identity = hash of the first 256 bytes read from the open handle (no inode) |
| logfile: parsers (regex with named groups, JSON, nginx/apache access and error, syslog RFC 3164/ISO, `LEVEL message`), level → severity, `log`/`application app_error` | verified | `logparse::tests` table tests with realistic samples | `raw` only when `privacy.collect_raw` |
| logfile: per-source rate limit (token bucket) with start/summary events | verified | `rate_limit_summary_and_truncation` | |
| **agent.database**: adapter trait + registry; tailing, multiline records, persisted offsets, auto-discovery of default log locations | verified | `tests/database.rs` (four engines' log files at once, UTF-16 ERRORLOG) | |
| database: PostgreSQL (stderr with any common `log_line_prefix`, csvlog, jsonlog, `log_statement`, duration, `log_connections`, pgaudit, auth failures, `pg_hba`, permission denied) | verified | `postgres::tests::samples` + integration | |
| database: MySQL/MariaDB (general log 5.x/8.x with connection-id attribution, Enterprise audit JSON, Percona audit JSON, MariaDB `server_audit`, error-log `Access denied`, start/shutdown) | verified | `mysql::tests::samples` + integration | |
| database: SQL Server ERRORLOG (login failures with reason/client, `sp_configure` with dangerous options → high, backup/restore, DBCC, DB options, log cycling, audit stop) | verified | `mssql::tests::samples` + integration | ERRORLOG only; SQL Server Audit (`.sqlaudit`) is binary and not read |
| database: MongoDB (4.4+ JSON log auth failures, slow-query/command entries, drop messages; Enterprise/Percona audit `atype`) | verified | `mongodb::tests::samples` + integration | command values are always reduced to their shape (`"?"`), because documents carry data and `pwd` |
| database: classification (`db_login_failed`, `db_user_create/delete`, `db_permission_change`, `db_schema_change`, `db_admin_operation`, `db_bulk_read`, sampled `db_query`) + tags (`sqli_suspected`, `stacked_query`, `schema_probe`, `privilege_probe`, `command_execution`, `file_access`, …) | verified | `sql::tests` classification/heuristics tables + integration | `db.statement_class` ∈ auth/dcl/ddl/admin/read/write/other (MASTER request); fields are dotted keys (`db.engine`, …) |
| database: literal masking (on by default), password clauses always redacted, `raw` only with `collect_raw` and masking off | verified | `sql::tests::masking`, `database::tests::masking_sampling_and_password_redaction`, integration no-leak assertion | |
| **agent.secrets**: private keys, AWS/Azure/GCP/GitHub/GitLab/Slack/Stripe/OpenAI/Anthropic/npm/Telegram/JWT, URL credentials, password assignments (entropy + placeholder gate), world-readable `.env` (Unix) | verified | `secrets::tests` + `tests/secrets.rs` (Linux: 2 tests, incl. the `.env` mode check) | events carry type/line/salted fingerprint only; the test asserts that no secret appears in the serialized event; dedup via `secrets_state.json`; Windows: the `.env` permission check is unavailable (ACLs) |
| **agent.config_drift**: baseline, `config_change` (+/- line counts, unified diff capped and passed through secret redaction), `config_drift` / resolved, accept-as-baseline via `revision` | verified | `config_drift::tests` + `tests/config_drift.rs` | |
| `examples/collect.rs` (probe + events as JSON lines + final health) | verified | run for metrics and fim on both OSes | |
| Warning-free build, clippy clean | verified | `cargo build/clippy -p ilios-collectors --all-targets` (Windows) | 3 targeted `#[allow]`s: `too_many_arguments` (logfile `record_event`), `result_unit_err` (rate limiter), `deprecated` (ring provider, see below) |
| No aws-lc / openssl / native-tls | verified | `cargo tree -p ilios-collectors -e normal --prefix none \| Select-String 'aws-lc\|openssl\|native-tls'` → empty | |

Test counts: Windows 60 (51 unit + 9 integration), Linux 62 (two extra Unix-only
integration tests: FIM permission/unreadable dir and the secrets `.env` mode check).

## Reproduce

```powershell
cargo test -p ilios-collectors
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-collectors
cargo clippy -p ilios-collectors --all-targets
cargo tree -p ilios-collectors -e normal --prefix none | Select-String 'aws-lc|openssl|native-tls'
# one module standalone: <id> [settings.json|-] [seconds] [state_dir]
cargo run -p ilios-collectors --example collect -- agent.metrics metrics.json 5
cargo run -p ilios-collectors --example collect -- agent.fim fim.json 12
```

Real output (trimmed to 260 characters per line):

Windows (`{"interval_secs": 2}`; FIM on a scratch directory, file created → appended → deleted):

```
probe: {"id":"metrics.load","status":"unavailable","mechanism":"","detail":"Windows has no load average","requires_privilege":false}
{"id":"01a2845d-9e1d-750d-9e0b-5c28f9650e67","ts":"2026-12-17T14:17:37.565603600Z",...,"os":"windows",...,"module":"agent.metrics","category":"metric","action":"metrics_sample",...,"message":"43 metric samples","metrics":[{"name":"cpu.usage_pct","value":10.06,"unit":"percent"},...
health: {"state":"healthy","detail":"","since":"2026-12-17T14:17:35.541377800Z","events_emitted":2,"events_dropped":0,"errors":0,"restarts":0,...}
probe: {"id":"file.realtime","status":"supported","mechanism":"ReadDirectoryChangesW","detail":"","requires_privilege":false}
{...,"module":"agent.fim","category":"file","action":"file_create","outcome":"unknown","severity":"low","message":"file created: C:\\Users\\...\\fimroot\\app.conf",...
{...,"module":"agent.fim","category":"file","action":"integrity_violation","outcome":"unknown","severity":"medium","message":"content changed (sha256 differs from baseline): ...\\fimroot\\app.conf",...
{...,"module":"agent.fim","category":"file","action":"file_delete","outcome":"unknown","severity":"low","message":"file deleted: ...\\fimroot\\app.conf",...
health: {"state":"degraded","detail":"1 path(s) unreadable (e.g. C:\\Windows\\Temp: Odmowa dostępu. (os error 5)) | not watched in real time (rescan only): C:\\Windows\\Temp: ...",...}
```

(The Windows FIM run is degraded by design: the default `suspicious_dirs`
include `C:\Windows\Temp`, which a non-elevated process cannot read.)

Linux (WSL; FIM: create → append → `chmod 0777` → drop an ELF into `/tmp` → delete):

```
probe: {"id":"metrics.load","status":"supported","mechanism":"sysinfo","detail":"","requires_privilege":false}
{"id":"01a2845e-508b-71b7-95bc-63818a05e335",...,"os":"linux",...,"action":"metrics_sample",...,"message":"35 metric samples","metrics":[{"name":"cpu.usage_pct","value":0.37,"unit":"percent"},{"name":"cpu.count","value":8.0,"unit":"count"},{"name":"cpu.load1","value":1.41},...
health: {"state":"healthy","detail":"",...,"events_emitted":2,"events_dropped":0,"errors":0,...}
probe: {"id":"file.realtime","status":"supported","mechanism":"inotify","detail":"","requires_privilege":false}
{...,"module":"agent.fim","category":"file","action":"file_create",...,"message":"file created: /tmp/ilios-collect.iVBC/fimroot/app.conf",...,"owner":"0:0","mode":"0644",...
{...,"module":"agent.fim","category":"file","action":"integrity_violation",...,"message":"content changed (sha256 differs from baseline): /tmp/ilios-collect.iVBC/fimroot/app.conf",...
{...,"module":"agent.fim","category":"file","action":"file_permission_change",...,"message":"permissions/owner changed: /tmp/ilios-collect.iVBC/fimroot/app.conf (0644 -> 0777)",...
{...,"module":"agent.fim","category":"file","action":"file_create",...,"severity":"high","message":"executable created in temp/world-writable location: /tmp/ilios-demo-dropper",...,"mode":"0755","executable":true,...
{...,"module":"agent.fim","category":"file","action":"file_delete",...,"message":"file deleted: /tmp/ilios-collect.iVBC/fimroot/app.conf",...
health: {"state":"healthy","detail":"",...,"events_emitted":5,"events_dropped":0,"errors":0,...}
```

No WSL packages were installed by this work package.

## Known limitations

* Windows: FIM compares file attributes only. ACL and owner changes belong to
  `windows.filesystem` (platform team). There is no exec bit, so executables
  are recognised by magic bytes and extension.
* `notify` can lose events under heavy load. On overflow FIM runs an immediate
  rescan, and periodic rescans (hourly by default) catch anything else.
* On an access-denied path, `notify` on Windows reports `PathNotFound`. The
  health detail repeats that text as-is.
* The logfile and database tailers poll every 0.5–1 s instead of using
  notify. Rotation by copy-truncate can lose lines written between the copy
  and the truncate (true of every tailer).
* Database: SQL Server Audit files (`.sqlaudit`, binary), Oracle and
  Windows-event-log-based DB auditing are not implemented. The heuristics are
  regex-based, not a SQL parser. MySQL user attribution in the general log
  needs the `Connect` line to have been seen, so the first records after an
  agent restart may have no user.
* The healthcheck `body_regex` sees only the first 1 MiB of the body.
  Latency includes DNS and the TLS handshake.
* `agent.secrets` scans text files of 1 MiB or less by default, and does not
  look inside binary or compressed files.

## Requests to MASTER

1. **MSRV**: workspace `rust-version = 1.88` pins `sysinfo` at 0.38 (0.39+
   needs 1.95) and `notify` at 8 (9 needs 1.91). Please consider raising
   `rust-version`. The crate will then move to the current versions.
2. **Vocabulary**: these actions are emitted but not in the `event.rs` table.
   Please add them, or name replacements:
   * `metrics_sample` (category `metric`; also used by the healthcheck metric events).
   * `log_record` and `log_rate_limited` (category `log`).
3. **rustls 0.23.48** deprecates `rustls::crypto::ring::default_provider()`.
   Following CONTRIBUTING rule 1, the crate keeps ring and installs it in
   `healthcheck::ensure_crypto_provider()` under `#[allow(deprecated)]`, the
   same as `ilios-ai`. A workspace-wide decision would be welcome.
4. **Field naming**: healthcheck now uses flat keys (`check`, `target`,
   `latency_ms`, `app`, …) and database uses dotted keys (`db.engine`,
   `db.statement_class`, …), as requested. `agent.metrics` threshold alerts
   (`performance_anomaly`) carry `metric`, `value`, `limit`, `samples`,
   `labels`, `state`. Tell me if the rules expect other names there.
