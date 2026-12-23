# ILIOS verified features

> Assembled on 2026-12-17/18 from the team status files in [`docs/status/`](status/). The project lead's own
> end-to-end checks are in the [MASTER verification](#master-verification) section at the end.

One table per area. The **Status** column keeps each team's wording; no status has been upgraded. Where two
status files disagree, the weaker claim is shown and a note (D1, D2, …) in
[Disagreements](#disagreements-between-status-files) explains it. **OS**: `both` = run on Windows 10 and on
Linux (WSL Ubuntu); `linux.*` rows are Linux, `windows.*` rows are Windows.

## Status legend

| Status | Meaning |
|---|---|
| `verified` (with qualifiers such as `(unit)`, `(WSL)`, `(Linux)`) | exercised by tests and/or a real run as described in the Evidence column |
| `verified (mock)` / `implemented, verified against mocks only` | verified only against in-process mock servers, never a real third-party service |
| `partial` | part verified, part not (see Evidence) |
| `implemented, not verified` / `built, not verified` | code or artefact exists; not exercised |
| `not verified` | not exercised, usually needs Administrator or an external service |
| `not implemented` | not in the code |

Mixed rows (for example `verified (journal) / implemented, not verified (file fallback)`) are kept as written.

## Verified by MASTER on real systems

MASTER (the project lead) ran the product end to end on this machine: Windows 10 Home 19045 (unelevated
PowerShell session) and Ubuntu 26.04 under WSL2 (root, systemd, PostgreSQL 18). The complete list, with what
was observed, is in [MASTER verification](#master-verification) at the end of this file. In short:

* `ilios-server` runs natively on Windows and on Linux; Windows and Linux agents enroll with a pinned CA,
  talk mTLS and deliver native telemetry; one server holds agents of both operating systems.
* Detection rule → incident → AI analysis → notification works on both servers with real telemetry.
* The web UI shows real data on every page; health probes, RBAC-guarded API and audit log work.
* The authorization controls added on 2026-12-18 hold on a live server: four-eyes approval of remediation,
  administrator-only agent updates and AI egress, and the address check for "local" LLM providers.
* The audit log is sealed with a key derived from the master key (2026-12-19): on both test servers the existing
  log was re-sealed at the first start with the new build and verifies.
* 661 (Windows) and 676 (Linux) automated tests pass; `cargo fmt --check` and `cargo clippy -D warnings` are
  clean on both.

Not verified anywhere:

* On Windows with Administrator rights: the MSI packages, the uninstall scripts, and what the elevated
  collectors deliver (Security event log, account/firewall/Defender change collection). The script install of
  the server and agent services was run once on 2026-12-19 (see MASTER verification).
* Kernel ETW tracing (`windows.etw`) is not implemented.
* A cloud LLM, a local model larger than 1.5 B parameters, and real third-party chat services. One small local
  model (qwen2.5:1.5b on Ollama 0.40.25) was run end to end on 2026-12-19; see MASTER verification.
* Linux agent → Windows server (WSL2 cannot reach the Windows loopback without a firewall rule).
* The Linux netlink process connector in an initial PID namespace (WSL2 and containers are not one).
* The release workflow in a private repository on GitHub since it skips the build attestation there (see Packaging).

## Agent core (`ilios-agent`)

Source: [agent-core](status/agent-core.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| CLI `run`, `helper`, `enroll`, `status [--json]`, `modules [--json]`, `collect`, `service …`, `version` | both | verified | Ran every command on Windows and WSL (see D7 for the `modules` output) |
| `agent.toml` + per-OS defaults + `ILIOS_AGENT_*` env overrides | both | verified | unit tests `config::*`; real runs with custom configs |
| Enrollment (bundle / server+token+fingerprint / `--ca-file`), P-256 key + CSR, CA pinning, identity files, `--force` | both | verified | `tests/transport.rs::enrollment_pinning_and_errors` |
| `enroll --force` retires the previous identity on the server (`AgentLink.Retire`) | both | verified | `tests/transport.rs::enrollment_pinning_and_errors` against the mock (Windows + Linux): the old agent is retired with the new id; an identity the server refuses retires nothing and the enrollment still succeeds. 2026-12-20, release build on Windows against a scratch server: after `enroll --force --installer-answers` the server listed the old agent `revoked` and the new one `active`, the revoke reason named the new agent, the audit log had `agent.replace`, and the agent connected with the new identity. Not run: through the installed MSI or `install-agent.ps1`, and against a server older than this call (expected: a logged warning, enrollment succeeds) |
| Enrollment bundle off the command line: `--bundle-file`, `--bundle-stdin`, `--bundle` kept (mutually exclusive) | both | verified | `enroll::tests::bundle_text_is_trimmed_and_decoded`, `bundle_from_file_and_stdin`; built binary, all three forms |
| No ANSI colour codes in redirected logs | both | verified | `logging::tests::ansi_only_for_text_on_a_unix_terminal`; redirected runs with 0 ESC bytes |
| Windows key/state ACL hand-off to the service account after an elevated enroll | Windows | verified once through `install-agent.ps1` (2026-12-19) | `secure_state::tests::*` unelevated and on the elevated CI runner; on a real install the agent service, running as `NT SERVICE\ilios-agent`, connected with the identity enrolled by the elevated script, and an ordinary user is denied `agent.key`. The elevated `enroll` without the script (MSI path) was not run |
| Actionable enroll/run errors (unknown CA, name mismatch, used/expired token, clock, revoked) | both | verified (CA, name, token, revoked), implemented, not verified (clock skew/expired cert) | integration tests assert the hint text |
| mTLS AgentLink via tokio-rustls custom connector (rustls + ring only) | both | verified | all transport tests against the in-process mock server (see D6) |
| Hello after every (re)connect, on `resend_hello`, after config / helper state change | both | verified | lifecycle test counts Hellos |
| Heartbeat with `AgentHealth` (buffer stats, applied config version, module health) | both | verified | lifecycle test (`applied_config_version == 2` in heartbeat) |
| Batching (`batch_max_events`, `batch_max_delay_ms`, 16 MiB cap) + gzip (see D1) | both | verified | lifecycle test (gzip-encoded requests counted by mock) |
| At-least-once delivery; delete only acked | both | verified | outage test; `rejected_events_are_dropped_not_retried` |
| Server outage → buffered → reconnect with backoff + jitter → drained | both | verified | lifecycle test stops and restarts the mock |
| Live config (`GetConfig` on new version, restart only changed modules, privacy change applied) | both | verified | lifecycle test v1→v2 |
| Certificate renewal (server flag or < 1/3 lifetime), new key, atomic swap, reconnect | both | verified (server flag), implemented, not verified (1/3-lifetime trigger) | lifecycle test (new serial in next Hello); `identity::renewal_due` unit test |
| Clock-skew warning (> 30 s vs server time) | both | implemented, not verified | — |
| Not-enrolled start: buffer locally, pick up identity when it appears | both | verified | `not_enrolled_buffers_then_delivers_after_enrollment` + real runs |
| Revoked identity: keep buffering, actionable error, resume | both | verified | `revoked_agent_keeps_buffering_with_actionable_error` |
| SQLite buffer (WAL, ordered, bounded, evict oldest lowest-severity, `dropped_events`, `buffer_overflow`) | both | verified | unit tests `buffer::*` (5) |
| Module runtime: registry, manifest checks, probe, enable, supervision with backoff, panic isolation, hot reconfig, orderly shutdown | both | verified | unit tests `runtime::*` with fake collectors; real runs (release builds abort on panic, see limitations) |
| Privacy stage (redaction regexes, cmdline/raw switches, length limit, salted username pseudonyms) | both | verified | unit tests `privacy::*`; lifecycle test |
| Agent self-events `agent_start`, `agent_stop`, `module_failed`, `config_applied`, `buffer_overflow` (+ `certificate_renewed`, `update_rejected`) | both | verified (start, stop, config_applied, module_failed, update_rejected), implemented, not verified (`buffer_overflow` event end-to-end) | lifecycle / helper tests |
| Privilege separation — Linux (helper root, main unprivileged, Unix socket 0600 + SO_PEERCRED) | Linux | verified | WSL real run with a temporary unprivileged user; IPC unit tests |
| Privilege separation — Windows (named pipe, DACL, client SID check) | Windows | verified (two console processes, same user), not verified (LocalSystem helper + `NT SERVICE\ilios-agent` main) | real run, two console processes |
| IPC framing (length-delimited JSON, 16 MiB cap, cancel-safe reader) | both | verified | unit tests incl. 10 MiB frame, garbage, truncation, cancel-safety regression |
| Helper crash → main keeps running, modules Failed + `module_failed`, reconnect | both | verified | unit test + real runs (kill helper, restart) |
| Linux service: sd_notify READY/WATCHDOG/STOPPING, SIGTERM/SIGINT, hardened units, install/start/stop/uninstall | Linux | verified | WSL real run under systemd |
| Windows service: SCM dispatcher, stop/shutdown, install/uninstall/start/stop | Windows | install and start verified once (2026-12-19); stop and uninstall not run | `ilios-agent` (`NT SERVICE\ilios-agent`, `run --service --privilege-mode separated`) and `ilios-agent-helper` (LocalSystem) registered by `install-agent.ps1`, both Running with automatic start; the agent reported `connected` |
| Secure update: CheckUpdate → resumable DownloadUpdate → SHA-256 + Ed25519 vs pinned key | both | verified | lifecycle test: tampered artifact and wrong-key signature rejected |
| Update apply `binary` (atomic replace + exit 75) | both | verified (in-process, temp target), not verified (live service restart) | lifecycle test replaces a temp "executable" |
| Update apply `deb`/`rpm`/`msi` via helper with `allow_package_updates = true` | both | implemented, not verified | — |
| Footprint (bounded channels, back-pressure, no busy loops) | both | verified | measured idle CPU/memory on both OSes |
| `--no-default-features` build | both | verified | `cargo check -p ilios-agent --no-default-features` |
| No aws-lc / OpenSSL / native-tls | both | verified | `cargo tree -p ilios-agent -e normal --prefix none [--target all]` (only `openssl-probe` on Linux) |

## Collectors (`agent.*`, `crates/ilios-collectors`)

Source: [collectors](status/collectors.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| `agent.metrics`: CPU, memory, swap, disk usage and I/O, interfaces, process count, uptime | both | verified | unit tests; `collect agent.metrics` on both OSes |
| metrics: load average | Linux | verified (Linux) | example on WSL shows `cpu.load1/5/15` (Windows has no load average) |
| metrics: edge-triggered threshold alerts (`performance_anomaly`) | both | verified | `metrics::tests` threshold state machine; real alert on WSL |
| `agent.fim`: SHA-256 baseline, realtime (ReadDirectoryChangesW / inotify), debounce, rescan, rename pairing | both | verified | `tests/fim.rs`; example on both OSes |
| fim: `file_create/modify/delete/rename/permission_change`, `integrity_violation` | both | verified | `tests/fim.rs`; Linux-only test for chmod and unreadable dirs |
| fim: suspicious executables in temp/world-writable dirs, downloads | both | verified | `tests/fim.rs`; WSL example (`/tmp/ilios-demo-dropper`) |
| fim: permission errors degrade instead of failing | both | verified | Linux test (unreadable dir); Windows example (non-elevated, `C:\Windows\Temp`) |
| `agent.healthcheck`: `http`, `tcp`, `process` checks (see D4) | both | `not implemented` per [detect](status/detect.md) limitations; collectors.md: verified | `tests/healthcheck.rs` with in-process HTTP server, closed port, process checks |
| healthcheck: `health_failed`/`health_ok`, `api_unavailable`, `app_restart`, latency metrics and `performance_anomaly` (see D4) | both | `not implemented` per [detect](status/detect.md) limitations; collectors.md: verified | integration test (down → `api_unavailable` → recovery) + unit tests |
| healthcheck: process matching on Linux | Linux | verified | Linux integration test |
| `agent.logfile`: glob tailing, rotation, persisted offsets, UTF-8/UTF-16 + BOM, multiline, truncation | both | verified | `tests/logfile.rs` + `tail::tests` |
| logfile: parsers (regex, JSON, nginx/apache, syslog, `LEVEL message`), level → severity | both | verified | `logparse::tests` table tests |
| logfile: per-source rate limit with start/summary events | both | verified | `rate_limit_summary_and_truncation` |
| `agent.database`: adapter trait + registry, tailing, multiline, offsets, auto-discovery | both | verified | `tests/database.rs` (four engines' log files, UTF-16 ERRORLOG) |
| database: PostgreSQL logs (stderr, csvlog, jsonlog, pgaudit, auth failures, …) | both | verified | `postgres::tests::samples` + integration (realistic samples, no real DB server) |
| database: MySQL/MariaDB (general log, Enterprise/Percona audit JSON, `server_audit`, error log) | both | verified | `mysql::tests::samples` + integration |
| database: SQL Server ERRORLOG | both | verified | `mssql::tests::samples` + integration |
| database: MongoDB (4.4+ JSON log, Enterprise/Percona audit) | both | verified | `mongodb::tests::samples` + integration |
| database: classification (`db_login_failed`, `db_user_create/delete`, …) + tags (`sqli_suspected`, …) | both | verified | `sql::tests` tables + integration |
| database: literal masking, password clauses always redacted, `raw` only with `collect_raw` and masking off | both | verified | `sql::tests::masking`, `database::tests::masking_sampling_and_password_redaction`, integration no-leak assertion |
| `agent.secrets`: private keys, cloud/SaaS tokens, URL credentials, password assignments, world-readable `.env` (Unix) | both | verified | `secrets::tests` + `tests/secrets.rs` (Linux: 2 tests incl. `.env` mode) |
| `agent.config_drift`: baseline, `config_change` (diff, secret-redacted), `config_drift` / resolved, accept via `revision` | both | verified | `config_drift::tests` + `tests/config_drift.rs` |
| `examples/collect.rs` (probe + events as JSON lines + final health) | both | verified | run for metrics and fim on both OSes |
| Warning-free build, clippy clean | both (verified: Windows only) | verified | `cargo build/clippy -p ilios-collectors --all-targets` (Windows) |
| No aws-lc / openssl / native-tls | both | verified | `cargo tree -p ilios-collectors -e normal --prefix none` → empty |

## Linux platform (`linux.*`, `crates/ilios-platform-linux`)

All rows were verified in WSL2 Ubuntu 26.04.1 (systemd, root). The crate compiles to nothing on Windows.

Source: [platform-linux](status/platform-linux.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| Adapter: host_info (hostname, os-release, kernel, arch, IPs, machine-id, virtualization) | Linux | verified | `linux_probe` output |
| Adapter: privilege (euid 0 → Full; capabilities or groups → Partial) | Linux | verified | probe reports `Full` as root; classifier unit-tested |
| Adapter: collectors + typed accessors | Linux | verified | unit test validates all 14 manifests and probes |
| `linux.journald` follow with persisted cursor, restart/backoff, filters | Linux | verified | live run: 138 events |
| Shared parsers (systemd, kernel, cron, package managers, polkit, logind, account tools) | Linux | verified | unit tests with real-format samples, live events |
| `linux.auth` (sshd, sudo, su, login, PAM) from journal; file fallback | Linux | verified (journal) / implemented, not verified (file fallback live; parser unit-tested) | live: failed/invalid/password/publickey logins, su, sudo |
| `linux.syslog` RFC3164/3339/5424 files, rotation-aware offsets, dedupe | Linux | partial | parsers and rotation unit-tested; live reports `standby` because a journal exists |
| `linux.auditd` (log parse, serial reassembly, USER_*/CRED_*, AVC, …) | Linux | implemented, not verified | parser tests incl. real WSL audit.log lines; auditd cannot run in WSL2 |
| `linux.process` netlink proc connector + /proc enrichment; `/proc` polling (2 s) outside the initial PID namespace (see D12) | Linux | verified | live: 743 process_start / 675 process_stop / 17 privilege_change |
| `linux.ebpf` assessment (kernel, BTF, CAP_BPF, lockdown) | Linux | verified | probe detail; eBPF sensors are `not_implemented` |
| `linux.filesystem` inotify recursive, rename pairing, attrib, overflow rescan | Linux | verified | live in `/etc/ilios-fs-test`; live test |
| `linux.network` /proc/net + fd → pid attribution, listeners, aggregation | Linux | verified | live: listener, inbound and outbound connections, close events |
| DNS queries via `resolvectl monitor` | Linux | verified | live: two dns_query events (capability reported `limited` on this host) |
| `linux.systemd` state diff + unit-file baseline | Linux | verified | live: install/start/stop/failed/removal of test units |
| `linux.cron` crontab, cron.d, periodic dirs, user crontabs, anacron, at, timers | Linux | verified (cron) / implemented, not verified (at, anacron, timers live) | live: cron.d create/modify/delete, user crontab, 3 task_run |
| `linux.kernel` /dev/kmsg, OOM, segfault, firewall log, MAC denials; /proc/modules diff → `module_load`/`unload`; taint (see D4) | Linux | `not implemented` per [detect](status/detect.md) limitations for `module_load`; platform-linux.md: verified (kmsg, segfault) / implemented, not verified (module load, taint live) | live: python segfault → `segfault`; module diff unit-tested only |
| `linux.containers` Docker/Podman API events + inspect, posture flags (see D4) | Linux | `not implemented` per [detect](status/detect.md) limitations; platform-linux.md: implemented, not verified | unit tests incl. a mock engine on a real unix socket; no engine socket in the test distro |
| `linux.security_config` passwd/group/shadow metadata, sudoers, sshd_config, pam.d, ld.so.preload, authorized_keys, hosts, sysctls, MAC | Linux | verified | live: user/group changes, sudoers NOPASSWD, SSH key add/remove, /etc/hosts |
| `linux.packages` dpkg/rpm inventory, install/upgrade/remove | Linux | verified (dpkg) / implemented, not verified (rpm) | live: inventory 3×, sshpass install/remove |

## Windows platform (`windows.*`, `crates/ilios-platform-windows`)

All rows were run on Windows 10 22H2, **not elevated**. The crate compiles to nothing on Linux.

Source: [platform-windows](status/platform-windows.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| Adapter: host_info, privilege, typed accessors | Windows | verified | `win_probe`; `adapter_lists_all_modules_with_valid_manifests` (13 manifests) |
| `windows.eventlog` System, Application, PowerShell, Defender, Firewall, LSM channels | Windows | verified | live run; `live_subscription_delivers_application_event`; bookmarks resumed |
| `windows.eventlog` normalization table | Windows | verified (offline) | 28 captured+sanitized fixtures, 13 documented Security samples, 25 unit tests |
| `windows.eventlog` Security channel (4624/4625/4688/4720…/1102 …) | Windows | implemented, not verified (needs Administrator) | probe reports `unavailable` with `ERROR_ACCESS_DENIED` |
| TaskScheduler/Operational, DNS-Client/Operational, Sysmon | Windows | implemented, not verified | probe reports disabled / not installed |
| `windows.process` snapshot + start/stop + parent enrichment | Windows | verified | live run (ping start/stop); tests incl. live child spawn |
| `windows.services` SCM inventory + changes | Windows | verified | live `service_stop`; enumeration and diff tests (install paths unit-tested only) |
| `windows.network` TCP/UDP v4+v6, diffing, noise controls | Windows | verified | live outbound 1.1.1.1:443; parser/diff tests; live listener test |
| `windows.filesystem` ReadDirectoryChangesW | Windows | verified | live run (create/modify/rename/delete); live test |
| `windows.registry` RegNotifyChangeKeyValue + value diff | Windows | verified | live HKCU add/modify/delete; live test |
| `windows.scheduled_tasks` COM inventory + diff | Windows | verified | live `schtasks /Create` / `/Delete` |
| `windows.accounts` NetApi users/groups diff | Windows | partial | live read test; diff unit-tested (changes need Administrator) |
| `windows.firewall` INetFwPolicy2 profiles + rules | Windows | partial | live read (3 profiles, 617 rules); diff unit-tested |
| `windows.defender` WMI MSFT_MpComputerStatus | Windows | partial | live `protection_status`; transitions unit-tested |
| `windows.powershell` logging posture | Windows | verified | live probe |
| `windows.software` Uninstall-key inventory + changes | Windows | partial | live `software_inventory` (61 packages); install/remove/upgrade unit-tested |
| `windows.etw` real-time ETW consumer | Windows | not implemented | probe reports `not_implemented` |

## PKI and identity (`crates/ilios-pki`)

Source: [pki](status/pki.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| `CertificateAuthority::generate` (P-256, CA:TRUE pathlen 0, KU, random serial) | both | verified | `ca::tests::ca_generate_properties` |
| `CertificateAuthority::from_pem` / `cert_pem` / `key_pem` / `fingerprint` / `not_after` | both | verified | `ca_pem_round_trip_and_validation` |
| `issue_server_cert` (IP/DNS SANs, EKU serverAuth) | both | verified | `server_cert_names_and_usage` + TLS round trips |
| `issue_agent_cert` from CSR (PoP, only public key used, CN=uuid, SAN URI, clientAuth) | both | verified | `agent_cert_from_csr_ignores_requested_subject_and_extensions` |
| CSR tampering / unsupported keys / malformed input | both | verified | `tampered_csr_is_rejected`, `unsupported_csr_keys_are_rejected`, `malformed_csr_never_panics` |
| `generate_key_and_csr`, `csr_for_key`, `cert_matches_key` | both | verified | `generated_csr_and_renewal_with_same_key` |
| `cert_info_from_der` / `cert_info_from_pem` | both | verified | unit tests + mTLS test |
| Garbage input never panics | both | verified | `garbage_never_panics`, `truncated_certificates_never_panic` |
| `fingerprint_der`, `normalize_fingerprint`, `sha256_hex`, `constant_time_eq`, `random_token` | both | verified | `util::tests::*` |
| `tls::pinned_ca_verifier` / `client_config_pinned` | both | verified | real TLS over 127.0.0.1, positive and negative pin cases |
| `tls::client_config_mtls` / `tls::server_config(…, client_auth_optional)` | both | verified | mTLS round trips, foreign/expired/missing client cert cases |
| `tls::server_config_no_client_auth` | both | verified | `https_config_offers_h2_and_http11` |
| TLS 1.3 / ALPN / explicit ring provider | both | verified | round trips negotiate `h2` without a process-default provider |
| `signing` (Ed25519, `tag ‖ 0x00 ‖ sha256`, keygen, key_id, streaming sha256) | both | verified | good/tampered/wrong-key cases; RFC 8032 test vector 1 |
| `EnrollmentBundle` encode/decode | both | verified | round trips; 21 malformed cases; `Debug` redacts token |
| `secure_fs` on Linux (0600 files, 0700 dirs, atomic temp+rename) | Linux | verified | `unix_modes`, `write_replace_and_check`, `private_dir` |
| `secure_fs` on Windows (protected DACL: user, SYSTEM, Administrators) | Windows | verified | `windows_acl_verified_with_icacls` (non-elevated session) |
| End-to-end enrollment → AgentLink (public API only) | both | verified | `tests/enrollment_flow.rs` |
| No aws-lc / openssl / native-tls | both | verified | `cargo tree -p ilios-pki -e normal --prefix none` |

## Server foundation (config, auth, RBAC, audit, ingestion, REST, WebSocket, UI hosting, service integration)

Integration tests use a real PostgreSQL 18 and ran on Windows and Linux. The manual run was on Windows only.

Source: [agent-core](status/agent-core.md), [server-foundation](status/server-foundation.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| A. `App::build(config)` / `app.run(shutdown)`, port 0, bound addresses | both | verified | every integration test starts the server on `127.0.0.1:0` |
| A. TOML config + `ILIOS_<SECTION>__<KEY>` env overrides + validation | both | verified | `config::tests::*`; `config check` on the dev config |
| A. `config/server.example.toml` | both | verified | `example_parses_and_validates`; `ilios-server config example` |
| A. CLI `run`, `migrate`, `config check`, `config example`, `admin create-user / reset-password / list-users`, `version` | both (manual run: Windows only) | partial | `run`, `config check`, `version` run manually; `migrate` and `admin *` built but not run (see D9) |
| A. Logging text/JSON, graceful shutdown | both | verified (text) | manual run log; tests stop via shutdown future (JSON format: implemented, not verified) |
| A. OTLP | both | not implemented | `validation_lists_all_problems` (non-empty `telemetry.otlp_endpoint` is rejected at start) |
| B. sqlx pool, embedded migrations on start, `migrate` command | both | verified | every test runs the migrations on a fresh database |
| B. Migration `0002_metric_event_ids.sql` | both | verified | `full_agent_path` (metric batch sent twice stored once) |
| B. Daily partitions, retention (event partitions, metric pruning) | both | partial | partition creation runs in every test; retention job not exercised |
| C. Master key (`ILIOS_MASTER_KEY` or `<data_dir>/master.key`, owner-only) | both | verified | tests in a temp data dir; manual run `source=GeneratedFile` |
| C. Secret box (XChaCha20-Poly1305, versioned, AAD `table.column:row_id`) | both | verified | unit tests; `health_setup_and_pki_endpoints` |
| D. Argon2id passwords, policy, lockout | both | verified | `setup_login_csrf_and_lockout` (423 `account_locked`) |
| D. Opaque sessions (hashed, HttpOnly/SameSite=Strict, `Secure` with TLS, idle + absolute expiry, revocation) | both | verified | `session_expiry_revocation_and_password_change`, `https_internal_tls_and_security_headers` |
| D. CSRF for cookie-authenticated mutations | both | verified | `setup_login_csrf_and_lockout` |
| D. API tokens (scopes ∩ role, expiry, revocation, hash only) | both | verified | `api_tokens_scopes_and_revocation` |
| D. TOTP MFA + recovery codes, pending sessions, `require_mfa_for_admins` | both | verified | `mfa_enrollment_login_and_recovery`, `require_mfa_for_admins_restricts_session` |
| D. Permission guard on every protected route (RBAC matrix) | both | verified | `permission_matrix_per_role` (4 roles × 20 routes) |
| Admin-only `updates:manage` and `ai:egress`, not obtainable through token scopes | both | verified (tests) | unit tests in `ilios-core/src/rbac.rs` and `auth/tokens.rs`; `agent_updates_need_admin_only_permission`, `provider_locality_is_checked_and_egress_is_admin_only` |
| D. Per-IP rate limiting (general + strict auth class) | both | verified | `rate_limits` |
| D. Hash-chained audit log, serialized appends, `/audit/verify` | both | verified | `audit_chain_verifies_and_detects_tampering` |
| D. Security headers, body limit, timeouts, no CORS, trusted proxies | both | verified | `https_internal_tls_and_security_headers`; `clientip` unit tests |
| E. Agent CA + Ed25519 update key (load or create, encrypted) | both | verified | tests; manual run |
| E. Server certificate for `server.hostnames`, re-issue on change/expiry | both | verified | `pki::tests::*`; manual run |
| E. HTTPS `tls = internal \| files \| off` | both | partial | `internal` and `off` verified in tests; `files` implemented, not verified |
| E. gRPC over tokio-rustls, peer certificate → agent | both | verified | `full_agent_path` |
| E. gRPC gzip request decompression (requested by agent-core; see D1) | both | no status given in any status file | — (code: `crates/ilios-server/src/grpc/mod.rs` lines 146–152 call `accept_compressed(CompressionEncoding::Gzip)`) |
| F. Enrollment (strict rate limit, atomic token use, audited, returns update public key) | both | verified | `full_agent_path` |
| F. AgentLink Hello / Heartbeat / SendEvents / GetConfig / RenewCertificate / CheckUpdate / DownloadUpdate | both | verified | `full_agent_path` |
| F2. AgentLink Retire: a computer that enrolls anew revokes its previous agent | both | verified | `re_enrollment_retires_the_previous_agent` (Windows + Linux): refused without a certificate, for itself, for an unknown agent, for an agent of another system and for an enrollment older than 15 minutes, with nothing changed; accepted for a fresh agent of the same system: the caller becomes `revoked`, the certificate reason names the successor, `agent.replace` is audited, the retired identity is refused afterwards |
| G. Ingestion (validation, idempotent bulk insert, counts, identity stamping, metrics, inventory, pipeline channel) | both | verified | `full_agent_path` (inventory upsert: implemented, not verified) |
| H. Effective config layering global→system→agent, version bump, JSON Schema validation | both | verified | `full_agent_path` |
| H. Liveness online/offline + bus events | both | verified | `liveness_goes_offline` |
| H. Signed agent updates (upload → SHA-256 → Ed25519 → `<data_dir>/updates`) | both | verified | `full_agent_path` |
| Agent update upload/delete need `updates:manage` (admin only); listing `agents:read` | both | verified (tests) | `agent_updates_need_admin_only_permission` |
| `ilios-server healthcheck [--timeout-secs N]` (trusts only the configured server certificate) | both | verified (tests) | `healthcheck_subcommand` (against a live test server) |
| I. REST sections (Health, Auth, Users, Dashboard, Systems, Agents/enrollment/updates, Module configuration, Events, Audit/settings) | both (manual curl run: Windows only) | verified | integration tests + manual curl run |
| J. Domain bus + WebSocket hub (ticket or cookie + same origin, permission-filtered frames, ping) | both | verified | `websocket_ticket_cookie_and_permission_filter` |
| K. UI hosting (SPA fallback, cache headers, "UI not built" page) | both | verified | `ui_hosting_and_spa_fallback`; manual run served `web/dist` |
| L. Reserved stubs for PIPELINE / AI-NOTIFY (see D2) | both | verified | compiled and mounted; the `/incidents` stub answers a bare 404 (superseded by PIPELINE) |
| M. Linux SIGTERM/SIGINT + `sd_notify` READY/STOPPING | Linux | implemented, not verified | not run under systemd |
| M. Windows SCM service + `service install / uninstall / start / stop` | Windows | install and start verified once (2026-12-19); stop and uninstall not run | `ilios-server` registered by `install-server.ps1` as LocalSystem with automatic start; after a restart through the service manager it answered `/health/ready` with 200. No recovery action (restart on failure) is configured by the script install |

## Detection engine and built-in rules (`crates/ilios-detect`)

Source: [detect](status/detect.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| YAML rule language, strict parser, `validate(yaml)` with line-accurate diagnostics | both | verified | `rule.rs` unit tests, `tests/robustness.rs::arbitrary_yaml_never_panics` |
| Rule keys (id, name, severity, category, os, mitre, templates, tests, …) | both | verified | `rule.rs` tests, `tests/builtin_rules.rs` |
| Conditions (equals/in, contains*, startswith, endswith, regex, glob, cidr, comparisons, exists; all/any/not; transforms; `cs`) | both | verified | `cond.rs` tests |
| Field access by dotted path | both | verified | `field.rs` tests |
| Detect kinds: match / threshold / sequence / absence | both | verified | `engine/tests.rs` |
| `Engine::new`, `set_rules` (hot reload), `process`, `process_batch`, `tick(now)` | both | verified | `engine/tests.rs` |
| Bounded memory, `EngineStats` | both | verified | `lru_eviction_bounds_groups`, `tests/robustness.rs` |
| Out-of-order tolerance | both | verified | `threshold_out_of_order_and_late_events`, absence watermark test |
| `Detection` output (serde) with `group_key` | both | verified | engine/TI/behaviour tests |
| Behaviour analytics (first-seen process, new login source, new port, new destination, unusual hours, EWMA spikes) | both | verified | `behavior.rs` tests |
| Threat-intel matcher (ip, cidr, domain, url, sha256, process_name, file_path glob) | both | verified | `ti.rs` tests, 7 000-indicator throughput test |
| Suppressions | both | verified | `suppress.rs` tests, `hostile_suppressions_never_panic` |
| Vulnerabilities: OSV parsing, CVSS v3.x/v2, version compare generic/Debian/RPM, `match_packages` | both | verified | `vuln/*` tests |
| Built-in rule pack: 60 rules (14 Windows, 17 Linux, 29 cross-platform) | both | verified | `tests/builtin_rules.rs` |
| Rule tests as data (`tests:` block), `test_rule`, `run_rule_tests` | both | verified | `every_rule_has_positive_and_negative_tests`, `every_rule_passes_its_tests` |
| `detection_modules()` manifests `detect.rules`, `detect.behavior`, `detect.threat_intel`, `detect.vuln` | both | verified | `modules.rs` test |
| No panics on arbitrary event JSON / rule YAML | both | verified | `tests/robustness.rs` (fixed-seed fuzzing) |
| Throughput (≈124 000 events/s Windows, ≈151 000 events/s Linux, release) | both | verified | `tests/throughput.rs` |
| Windows + Linux build and tests | both | verified | 80 tests pass on each OS; clippy clean on both |
| Built-in rule `windows-powershell-encoded` → real incident on Windows | Windows | verified (reported by MASTER) | MASTER real run (see [Verified by MASTER](#verified-by-master-on-real-systems)) |

## Server pipeline (incidents, rules API, TI, vulnerabilities, remediation)

Tests ran on Windows and Linux (WSL). The real run with a real `ilios-agent` was on Windows only.

Source: [server-pipeline](status/server-pipeline.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| Rule store: seed/refresh built-in pack, never overwrite admin `enabled`/override | both | verified | `rules_crud_validation_hot_reload_and_dry_run`; real run `inserted=56` |
| Hot reload on every rule/TI/suppression change | both | verified | custom rule fires without restart; disabled rule stops firing |
| `hit_count` / `last_hit_at` for rules, suppressions, indicators | both | verified | flow tests |
| Engine runner off async threads, `tick` every `pipeline.tick_secs` (30) | both | verified (processing), implemented (tick) | all flow tests |
| Behaviour state persisted/restored | both | implemented, not verified | — |
| Bounded queue, lag, overload behaviour, stats | both | verified (stats/lag), implemented (shedding) | `/pipeline/stats` in tests and real run; shedding not provoked |
| External detector hook `pipeline/hooks.rs` | both | verified | `threat_intel_and_external_detector_hits` |
| Detections → incidents: persist all, suppression, race-safe grouping | both | verified | `concurrent_detections_with_one_key_create_one_incident` |
| Attach: counters, time range, MITRE/tags union, escalation (never lower), event snapshots, timeline, bus | both | verified | `bruteforce_lifecycle_escalation_sequence_and_reopen` |
| Resolved/closed + new hit → new incident | both | verified | same test |
| Sequence rule → incident | both | verified | same test (`auth-success-after-failures`) |
| Suppressions (stored `suppressed=true`, no incident) | both | verified | `suppression_records_detection_without_incident` |
| Threat intel incl. bulk import with per-line results | both | verified | `threat_intel_and_external_detector_hits`, real run |
| OSV import, matching on import and on inventory change, findings | both | verified | `osv_import_matches_inventory` |
| Incident API (list/filters/sort, stats, create, detail, PATCH, events, detections, timeline, comments, decisions, merge) (see D2) | both | verified | `incident_api_filters_patch_comments_decisions_merge_rbac`, real run |
| Rules API (CRUD from YAML, diagnostics, enable/disable, validate, dry-run, reset) | both | verified | `rules_crud_validation_hot_reload_and_dry_run`, real run |
| Remediation catalog, policies, propose/approve/reject, server execution, manual tasks, AI rows, expiry | both | verified | `remediation_policy_approval_execution_and_manual_tasks`, real run (`disable_agent` refused the running agent) |
| Four-eyes rule `remediation.require_distinct_approver` (default true): 409 `self_approval_forbidden`, audited as denied; own rejection allowed; AI/rule proposals unaffected | both | verified (tests) | `remediation_self_approval_is_refused` |
| WebSocket frame for a new incident; bus events | both | verified | flow test (cookie WS `incident_created`) |
| `module_manifests()` | both | verified | used by `/modules` (AI-NOTIFY registry) |
| Module switches `detect.rules` / `detect.threat_intel` via `PATCH /modules/{id}` (no restart) (see D10) | both | verified | `detection_module_switches_apply_without_restart` |
| `core.incidents`, `core.remediation` switches | both | not supported (by design) | `PATCH /modules/core.incidents` → 409 `toggle_not_supported` |
| Module switches `detect.behavior` / `detect.vuln` (server-pipeline.md: implemented, not verified); now also surviving a full server restart | both | verified (tests) | `behavior_and_vuln_switches_apply_and_survive_restart` |

## AI layer (`crates/ilios-ai`)

No adapter has been run against a real hosted API or a real local LLM.

Source: [ai](status/ai.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| `LlmProvider` trait, `build_provider`, `ProviderConfig` | both | verified | unit tests (`config.rs`), provider tests |
| `provider_kinds()` catalog | both | verified | unit test |
| OpenAI adapter (Chat Completions, JSON mode, `max_completion_tokens`, `/models`) | both | implemented, verified against mocks only | `tests/providers.rs::openai_request_shape_and_parse` |
| OpenRouter adapter | both | implemented, verified against mocks only | `openrouter_headers_and_in_body_error` |
| Anthropic adapter (Messages API, `x-api-key`, `anthropic-version: 2026-10-21`) | both | implemented, verified against mocks only | `anthropic_request_shape_and_parse`, `anthropic_refusal_and_overloaded` |
| Gemini adapter (`generateContent`, key in header only) | both | implemented, verified against mocks only | `gemini_request_shape_key_in_header_not_url`, `gemini_blocked_prompt_and_rate_limit_hint` |
| Ollama adapter (native `/api/chat`, `/api/tags`) | both | verified against mocks and one real server | `ollama_native_protocol`, `ollama_model_not_found`, `ollama_is_told_the_context_window_the_prompt_was_sized_for`; real Ollama 0.40.25, see MASTER verification |
| LM Studio / vLLM / LocalAI / generic OpenAI-compatible | both | implemented, verified against mocks only | `local_openai_compatible_kinds` (LocalAI defaults not verified against docs) |
| Custom adapter (URL, headers, JSON template, JSON pointers) | both | verified (mock) | `custom_adapter_template_and_pointers`, `custom_adapter_config_validation` |
| No tools / function calling | both | verified | every shape test asserts no `tools`/`tool_choice`/`functions` |
| Error classification | both | verified | `classification_of_statuses`, `timeout_is_classified`, `connection_refused_is_classified` |
| Retries: backoff + jitter, `Retry-After` honoured | both | verified | `retries_server_errors_with_backoff`, `honours_retry_after`, … |
| API keys never in errors / logs / URLs | both | verified | `auth_error_never_contains_key`, `redirects_are_not_followed` |
| Router: primary + ordered fallbacks, per-task routes, concurrent tasks | both | verified | `tests/router.rs` |
| Circuit breaker | both | verified | `circuit_breaker_opens_and_recovers`, `breaker_ignores_request_specific_errors` |
| Local-only mode | both | verified | `local_only_never_contacts_external_providers` (external mock: 0 requests) |
| Token-budget hook (`TokenBudget::check/record`) | both | verified | `token_budget_blocks_before_contacting_provider` |
| Data policy, pseudonyms, reverse map | both | verified | `tests/privacy.rs` |
| Secret redaction (always) | both | verified | `secrets_redacted`, `secrets_always_redacted_even_when_everything_allowed` |
| Event selection (`max_events_per_prompt`) and token fitting | both | verified | `max_events_keeps_first_last_and_highest_severity`, `token_budget_truncates_and_drops` |
| Injection-hardened prompts | both | verified | `prompt.rs` unit tests, `prompt_injection_stays_in_data_block_and_validation_holds` |
| Injection heuristic → `meta.injection.suspected` | both | verified | `json_escaped_answer_detected`, `benign_evidence_not_flagged` |
| Strict JSON output (extraction, required fields, enums, ranges, MITRE ids, remediation allow-list) | both | verified | `tests/output.rs`, analysis tests |
| One repair retry, then `InvalidOutput` | both | verified | `repair_retry_fixes_invalid_answer`, `invalid_twice_is_invalid_output_never_a_guess` |
| Tasks: classification, investigation, correlation, risk_assessment, false_positive, explanation, recommendation | both | implemented; classification/investigation verified end-to-end (mock) | `tests/analysis.rs` |
| Verification task (different model) + `combine()` → Consensus | both | verified (mock) | `verification_uses_different_model_and_combines`, `verification_and_consensus` |
| Report task (Markdown) | both | verified (mock) | `report_task_produces_markdown` |
| `ai_modules()` manifests (`ai.<kind>` ×10 + `ai.analysis`) (see D8) | both | verified | `manifests_validate` (core `ModuleManifest::validate`) |
| `examples/llm_check.rs` | both | implemented, not verified against a real endpoint | compiles (`cargo test --all-targets`) |
| TLS: rustls + ring only | both | verified | `cargo tree -p ilios-ai -e normal --prefix none` |

## Server AI, notifications, modules and reports

The 18 integration tests ran on Windows and Linux against real PostgreSQL 18; LLMs and notification
receivers are in-process mocks. The manual run was on Windows only, with mocks.

Source: [server-ai-notify](status/server-ai-notify.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| AI providers CRUD, secrets sealed, write-only | both | verified | `provider_crud_secrets_test_and_models` |
| Provider kinds, test, refresh-models, manual models | both | verified | same test + manual run |
| Routes per task, policy (settings), status | both | verified | `routes_policy_and_status` |
| Hot-reloaded router | both | verified | every AI test changes config through the API |
| Bus worker: bounded queue (256), 2 concurrent jobs, per-incident de-duplication | both | verified (dedup/queue indirectly) | auto-analysis tests; `on_demand_analysis_rules` |
| Every attempt stored in `ai_analyses` | both | verified | `invalid_output_leaves_incident_untouched`, auto-analysis tests |
| Incident advisory update (ai_status, summary, bounded confidence ±0.15) | both | verified | `auto_analysis_verified_by_second_model` |
| Verification by a different model, verified/disputed | both | verified | `auto_analysis_verified_by_second_model`, `verification_disagreement_marks_disputed` |
| `invalid_output` handling | both | verified | `invalid_output_leaves_incident_untouched` |
| Local-only mode never contacts non-local providers | both | verified | `local_only_never_contacts_external_provider` |
| `is_local` checked against the address (private ranges only, never a hosted default endpoint) at save and before every request; filtering resolver, no proxy; `trusted_endpoint` and egress policy fields need `ai:egress` | both | verified (tests) | `provider_locality_is_checked_and_egress_is_admin_only`, `local_provider_with_public_address_is_blocked_at_send_time` |
| Prompt-injection resistance | both | verified | `prompt_injection_does_not_change_behaviour` |
| AI remediation proposals restricted to `remediation_policies` | both | verified | `remediation_proposals_follow_policy` |
| `POST /incidents/{id}/analyze`, `GET /incidents/{id}/analyses` | both | verified | `on_demand_analysis_rules` |
| Daily token budget | both | implemented, not verified | — |
| Notification channel kinds, CRUD with validate/merge/mask/encrypt | both | verified | `channel_crud_masks_and_preserves_secrets` |
| Channel test (`test` delivery row, last_test_*) | both | verified | same test |
| Policies CRUD and matching by trigger/severity/system/category | both | verified | `policies_match_by_severity_system_and_category` |
| Throttle with one digest, dedup | both | verified | `burst_is_throttled_with_one_digest_and_duplicates_are_suppressed` |
| Failures recorded with attempts, module health degraded | both | verified | `failures_are_recorded_with_attempts_and_degrade_health` |
| Every delivery persisted, timeline `notification`, `NotificationDelivery` published | both | verified | notify tests, manual run |
| Triggers incident_created/escalated/status_changed/ai_analyzed, agent_offline/online, remediation_pending | both | partial | incident_created and incident_ai_analyzed verified; others mapped but not tested |
| Deep links from `notifications.public_base_url` | both | verified | ntfy `X-Click` asserted in the policy test |
| Module registry seeding (core.server, ai.*, notify.*, PIPELINE manifests) | both | verified | `module_registry_is_seeded_and_switches_work` |
| Module health, enable/disable, settings | both | verified | same test |
| Plugin install (multipart), stored under `<data_dir>/plugins`, always disabled (see D3) | both | `not implemented` per [plugin](status/plugin.md) ("Server integration"); server-ai-notify.md: verified | `plugin_install_verify_enable_detect_and_revoke`, `unsigned_plugin_is_never_enabled` |
| Plugin enable requires verified signature and dependencies (see D3) | both | `not implemented` per [plugin](status/plugin.md); server-ai-notify.md: verified (dependency check: implemented, not verified) | same tests |
| Signers CRUD (`pki:manage`), revoke disables plugins | both | verified | same test + RBAC test |
| Plugin detection through PIPELINE's `ExternalDetector` hook (see D3) | both | `not implemented` per [plugin](status/plugin.md) ("routing events to plugins"); server-ai-notify.md: verified | same test: enrolled agent sends `process_start` `/tmp/evil.sh` |
| Plugin auto-disable on repeated failure | both | implemented, not verified | — |
| Plugin delete (plugins only) | both | verified | same test |
| Reports: incident, system_summary, security_overview, compliance_audit | both | verified | `reports_are_factual_with_optional_ai_narrative` |
| Optional AI narrative, labelled with model | both | verified | same test |
| Reports list/get/download/delete | both | verified | same test |
| RBAC on all routes, audit of every state change | both | verified (representative) | `rbac_on_ai_notify_routes`, audit asserts, manual run |

## Notifications library (`crates/ilios-notify`)

No provider has been verified against the real service.

Source: [notify](status/notify.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| `Notification` model, `Trigger`, `DeliveryReceipt` | both | verified | unit tests (`model.rs`), serde round trips |
| `Channel` trait, `build_channel(_with)` | both | verified | all provider tests |
| Telegram | both | verified (mock) | `tests/providers.rs` telegram_* |
| Discord (webhook) | both | verified (mock) | discord_* |
| Slack incoming webhook (Block Kit) | both | verified (mock) | slack_incoming_webhook_blocks, slack_webhook_invalid_token_* |
| Slack bot token + `chat.postMessage` | both | verified (mock) | slack_bot_*, slack_429_waits_for_retry_after_header |
| Matrix | both | verified (mock) | matrix_* |
| SMTP (own client: EHLO, STARTTLS, implicit TLS, AUTH PLAIN/LOGIN, …) | both | verified (mock) | `tests/smtp.rs` |
| Gotify | both | verified (mock) | gotify_* |
| ntfy | both | verified (mock) | ntfy_* |
| Webhook (HMAC-SHA256 `X-Ilios-Signature`, `X-Ilios-Timestamp`, body template) | both | verified (mock) | webhook_*, `hmac_known_vector` (RFC 4231) |
| `channel_kinds()` with JSON Schema | both | verified | `catalog_covers_all_kinds_with_schemas` |
| `validate_config`, `mask_secrets`, `merge_secrets`, `secret_fields`, `config_schema` | both | verified | `validation_accepts_valid_and_rejects_invalid`, `mask_and_merge_round_trip`, `merge_semantics` |
| URL rules (http/https only, no credentials, no fragment) | both | verified | `service_url_rules` |
| `AddressPolicy` (`allow_private_addresses`, default true) | both | verified | `private_ip_detection`, `address_policy`, `private_address_policy_blocks_before_any_request` |
| Throttle (sliding window, suppression counting, digest) | both | verified | `throttle.rs` unit tests, `dispatcher_throttles_and_emits_digest` |
| Deduper | both | verified | `dedup_window_and_escalation` |
| `Policy::matches`, `Dispatcher` | both | verified | `tests/config_policy.rs` |
| Retries / backoff / `Retry-After` / timeouts | both | verified (mock) | retries_*, retry_after_beyond_limit_fails_fast, request_timeout, … |
| Error classification | both | verified (mock) | provider tests |
| Secret redaction in all errors/receipts/logs | both | verified (mock) | `no_provider_error_contains_its_secret` + per-provider redaction tests |
| `notify_modules()` | both | verified | `manifests_are_valid` |
| `examples/notify_send.rs` | Windows | verified (error paths only) | ran on Windows: unreachable webhook → exit 1; invalid config → exit 2 |
| Real-service delivery for any provider | both | not implemented / not verified | — (needs credentials) |

## Plugins (`crates/ilios-plugin`)

Source: [plugin](status/plugin.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| Manifest validation for any module (`validate_module_manifest`) | both | verified | `manifest::tests::*` |
| Plugin manifest (`PluginManifest`) | both | verified | `manifest::tests::rejects_bad_manifests` (16 cases) |
| Settings validation (`validate_settings`, `CompiledSchema`) | both | verified | `schema::tests::*` |
| Dependency resolution (`resolve_enable_order`, `required_by`) | both | verified | `deps::tests::*` |
| Lifecycle state machine | both | verified | `lifecycle::tests::*`, sandbox tests |
| `.ilpkg` format (tar.gz) parse/build | both | verified | `package::tests::*` (limits, traversal, links, garbage inputs) |
| Ed25519 signing / verification | both | verified | `signature::tests::verify_matrix`, `tests/sandbox.rs::signature_policy_gates_instantiation`, e2e |
| Sandbox (`PluginHost`, `LoadedPlugin`) on wasmi 2.0 | both | verified | `tests/sandbox.rs` (14 tests) |
| Signature gate | both | verified | sandbox + e2e + CLI tests |
| ABI v1 output validation | both | verified | `abi::tests::*`, sandbox tests |
| Guest SDK + example plugin (`guest/`) | both (native guest tests: Windows only) | verified | `cargo test` in `guest/` (Windows); wasm fixture used by e2e/CLI tests on both OSes |
| End-to-end pack → sign → verify → load → init → on_event | both | verified | `tests/e2e.rs` (4 tests) |
| CLI `ilios-plugin` (keygen, pack, sign, verify, inspect, run) | both | verified | `tests/cli.rs::cli_end_to_end` |
| Docs (`docs/modules/PLUGIN_DEVELOPMENT.md`, `MODULE_CONTRACT.md`) | n/a | implemented, not verified | reviewed by the author |
| Server integration (install/enable API, persistence of health, routing events to plugins) (see D3) | both | not implemented | — |

## Frontend (`web/`)

The UI is browser code; the OS column gives the host where the team's checks ran. The table below is the
first frontend pass ([frontend](status/frontend.md)), in which no page was verified against a live backend
(see D5). The second pass, [frontend-integration](status/frontend-integration.md) (2026-12-18), aligned the
incidents, remediation, overview, rules, reports, agent-update, AI, providers, integrations and modules
pages with the real API: typecheck, lint and **114 vitest tests in 20 files** pass, with page tests built on
real response fixtures; request bodies were checked live through the API. **No page was rendered in a
browser against the live server** in that pass, live WebSocket refresh was not observed, and several
part B/C live checks were not re-run after an interruption (see that file's "Not verified").

Source: [frontend](status/frontend.md), [frontend-integration](status/frontend-integration.md).

| Feature | OS | Status | Evidence |
|---|---|---|---|
| Fetch wrapper, error envelope, CSRF, 401 | n/a (checks run on Windows) | verified (unit) | `client.test.ts` |
| Login + MFA step, first-run setup, must_change_password | n/a (Windows) | implemented, not verified | login page rendered with backend-down state |
| Theme (system/light/dark, persisted) | n/a (Windows) | verified (manual) | dev server, both schemes |
| App shell, collapsible/mobile nav, RBAC nav filtering | n/a (Windows) | partial verified | `permissions.test.tsx`; mobile layout not viewed |
| WebSocket client, invalidation, toasts | n/a (Windows) | verified (unit) for pure logic | `realtime.test.ts` |
| JSON-Schema form renderer | n/a (Windows) | verified (unit) | `SchemaForm.test.tsx` |
| Overview | n/a (Windows) | implemented, not verified | typecheck/lint |
| Systems list/detail/CRUD | n/a (Windows) | implemented, not verified | typecheck/lint |
| Agents list/detail, enrollment | n/a (Windows) | implemented, not verified | typecheck/lint |
| Incidents list + investigation view | n/a (Windows) | implemented, not verified | typecheck/lint |
| Network / Processes / Files / Databases / Applications / Logs explorers | n/a (Windows) | implemented, not verified | typecheck/lint, `eventFields.test.ts` |
| AI page (status, policy, routes, analyses) | n/a (Windows) | implemented, not verified | typecheck/lint |
| LLM Providers (CRUD, test, model discovery, manual models) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Notifications page (channels, test, policies, delivery log) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Modules (catalog, layered config, agent policies, server modules/plugins, upload, signers) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Detection Rules (list, YAML editor, validate, dry-run, suppressions, indicators, vulnerabilities) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Audit Logs (filters, detail, chain verify) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Settings (general, users, remediation policies, agent updates) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Profile (password, TOTP + recovery codes, sessions, API tokens, theme) | n/a (Windows) | implemented, not verified | typecheck/lint |
| Reports (generate, list, view md/html/json, download) | n/a (Windows) | implemented, not verified | typecheck/lint |

## Installation and packaging (DEVOPS)

Source: [devops](status/devops.md). Linux runs: WSL2 Ubuntu 26.04 with systemd; Windows runs: not elevated.

| Feature | OS | Status | Evidence |
|---|---|---|---|
| Release build `scripts/build/build-release.ps1` | Windows | verified | exit 0; zip + `.sha256`, `SHA256SUMS` |
| Release build `scripts/build/build-release.sh` | Linux | verified (WSL) | exit 0; tarball with owner 0/0 and exact modes |
| Release tree layout | both | verified | listings; `sha256sum -c SHA256SUMS` |
| Dependency policy `scripts/build/check-deps.sh` | both | verified | "dependency policy OK: 546 unique normal dependencies …" |
| Docker image `deploy/docker/Dockerfile` | Linux container | verified (2026-12-17, not re-run after a machine restart) | `smoke-test.sh`: image built, container `healthy`, uid 10001 |
| Compose `deploy/docker/docker-compose.yml` | Linux container | verified (same) | throw-away project: db + server healthy, setup status, UI, CA fingerprint matches the log; `down -v` clean. First-admin setup and agent enrollment against the container: not done |
| Ollama overlay `docker-compose.ollama.yml` | Linux container | built, not verified | `docker compose … config --quiet` |
| `.dockerignore` | — | verified | build context excludes target/, node_modules, dist/, .env*, keys |
| systemd unit `deploy/systemd/ilios-server.service` | Linux | verified (WSL) | `active (running)`, `systemd-analyze security` 1.1 |
| `install-server.sh` / `uninstall-server.sh` | Linux | verified (WSL) | install with `--create-local-db`; `--purge --drop-db` removes everything |
| `install-agent.sh` / `uninstall-agent.sh` | Linux | verified (WSL) | agent connected, main as `ilios-agent`, helper root, `agent.key` 0600; `--purge` clean |
| `.deb` packages | Linux | verified (WSL) | install, setup-db, enable, enroll, connected; re-install restarts services, keeps conffiles; purge clean |
| `.rpm` packages | AlmaLinux 9 container with systemd | verified by DEVOPS on the final code (2026-12-18) | `packaging/rpm/test-rpm-systemd.sh`: both rpms installed with PostgreSQL 16.16, `setup-db` reports the EL9 `ident` rejection with the line to add and passes after it, units enabled and started, healthcheck `ready`, 503 / exit 1 with PostgreSQL stopped and recovery, agent enrolled and online, `dnf remove` leaves nothing of the packages. Not repeated by MASTER |
| Windows install/uninstall scripts | Windows | install scripts run once (2026-12-19); uninstall scripts not run | see MASTER verification; the run found and fixed: `public_grpc_url` written as `https://t:<port>` when only one host name applied, and no hint when the service could not start |
| WiX MSIs (setup wizards) | Windows | verified without a window; the pages partially | CI, see [Windows installers in CI](#windows-installers-in-ci). Before that: ICE validation exit 0; unsigned. Every wizard page opened and looked at without installing (2026-12-20). The first 0.1.0 MSIs had no wizard: the server MSI was installed elevated on 2026-12-20, copied the files and registered the service, but showed no window and did not start the service. The wizard MSIs that replace it were installed elevated later that day (seen from outside: Windows Installer events, service state, `/readyz` 200): the server wizard over an existing configuration kept `server.toml` and started the service; the agent wizard failed once with error 1722 at `EnrollAgent` and rolled back, then installed and started both services but kept an identity the console had revoked, ignoring the pasted bundle. The build after that fix (pasted bundle replaces the identity, `REINSTALLMODE=amus`) was installed elevated the same day over the installed agent with a new bundle: Windows Installer reported success, the server logged a new `agent.enroll` at the moment the services started, the agent held a connection and events arrived, and neither `setup-error.txt` nor the answers file remained. Not run: a first installation through the pages of either wizard |
| Portable zip | Windows | verified (build) | contents listed |
| `backup.sh` / `restore.sh` | Linux | verified (WSL) | restore into empty DB: same CA fingerprint, login, enrollment, identical update signature; non-empty DB refused; wrong master key → server refuses to start |
| `backup.ps1` / `restore.ps1` | Windows | verified (2026-12-18, unelevated, server as a plain process, pg tools via WSL) | same checks as Linux; not tested with the Windows service |
| `upgrade-server.sh` / `.ps1` | both | built, not verified | syntax / `-WhatIf` only; only one version exists. A package-over-package upgrade with the audit re-seal was run on 2026-12-19 (see MASTER verification) |
| `publish-agent-update.sh` / `.ps1` | both | verified | server SHA-256 equals local on both OSes |
| CI `.github/workflows/ci.yml`, `release.yml` | GitHub-hosted runners | `ci.yml` verified (2026-12-19); `release.yml` ran for 0.1.0 and 0.1.1, each needed one correction | all six CI jobs passed on GitHub: Rust on Ubuntu (fmt, clippy, tests, dependency policy, licence texts), Rust on Windows GNU (fmt, clippy, every test), `cargo check` on Windows MSVC, web UI, Docker image with the Compose smoke test, packaging script syntax. The Windows runner is elevated and runs as the built-in Administrator, which found one wrong ACL check in the agent and three tests that assumed otherwise. `release.yml` built all ten 0.1.0 files and attested them: `gh attestation verify` succeeded for each. Its `SHA256SUMS` listed the packages under a folder name and contained an entry for itself, so `sha256sum -c` failed; the published list was rewritten by hand from the same hashes and matches the digests GitHub reports. The fixed step passed on GitHub for 0.1.1 (2026-12-22). That run built all files, but stopped before the draft release: GitHub refuses attestations for a private repository of a personal account. The draft was made by hand from the files of that run, without attestations. The workflow now skips the attestation in a private repository; the release step was run locally with a stub of `gh` for both cases, not yet on GitHub |

## Added after 0.1.3

Recorded on 2026-12-23. "Tests" are integration tests against PostgreSQL and in-process stand-ins; "live" is a
trial server with a copy of real data and one Windows agent, seen in Chromium.

All tests on the final code: 1041 on Windows, 1053 on Linux (WSL Ubuntu, for the first time with those of the
server), 1849 of the console; none failed. The upgrade of the copy (811,795 events) from migration 0061 to 0075
took less than 2 seconds and left the events unchanged. CI also installs the `.deb` of the agent, builds and starts
the Docker image, and installs the Windows MSIs:

### Windows installers in CI

`scripts/e2e/windows-msi.ps1` on a clean Windows Server 2025 with a local PostgreSQL, without a window, starting
with the MSIs of 0.1.2. All steps passed on 2026-12-23:

* The server MSI creates the database and the configuration and the service answers. The agent MSI enrolls a
  computer that never had an agent; both services run, the main one as `NT SERVICE\ilios-agent`.
* A server update while the database is down and an agent update with an unreadable configuration end with 1603 and
  the reason in `setup-error.txt`; the previous version is back and runs. The server update took 321 s to be refused,
  mostly Windows Installer starting the previous service again.
* Both updates work. The agent keeps its identity, its main service has no administrator rights, only SYSTEM and
  Administrators may enter `state-helper`, and all three services are restarted after an error.
* Uninstalling removes the services and keeps the configuration.

Not run: the pages of the wizards, a first installation of the new build, and a refused update from a version whose
service waits five minutes for the database (after 0.1.3), which may take longer.

### Features

| Feature | Status | Not verified |
|---|---|---|
| Durable detection queue and notification outbox; both survive a crash, a restart and a database outage | verified (tests, live) | a database on another computer |
| One server per database (advisory lock) | verified (tests, live) | PgBouncer; for about 45 s after a lost connection two servers can overlap |
| Parts of ILIOS on **System status**, silent agents, failing channels | verified (tests, live) | |
| Maintenance windows | verified (tests, live) | |
| Asking a mail server again for recipients it refused for now | verified (tests, live with a stand-in server) | a real mail server |
| Periodic summary | verified (tests), form live | sending it through a real mail server |
| Staged agent updates that stop by themselves | verified (tests with simulated agents) | real agents |
| Undoing a failed agent update (`binary` only) | verified (tests) | a real service on either OS; an update from 0.1.x cannot be undone |
| Collection profiles | verified (tests), preview live | how much load they save |
| Syslog receiver for devices without an agent | verified (tests, live with hand-made messages) | real devices |
| Threat lists by address | verified (tests, one public list live) | |
| OSV synchronisation | verified (tests against a local mirror) | the public OSV storage |
| Import of Sigma rules | verified with rules written for the tests | the SigmaHQ collection; matches on real Sysmon events |
| Login through OpenID Connect | verified against an in-process provider | every real provider |
| Passkeys | verified with a software authenticator | a real authenticator in a browser |
| Host actions by signed order: isolate, release, stop a process | Linux: isolation between two network namespaces; stopping a process on both OSes | **isolation on Windows (the filters have never run)**, orders through installed services |
| Polish interface | verified (tests: every text has a translation; live) | proofreading by a native speaker; reports and sent messages stay in English |
| Masking of secrets in events and command lines | verified (tests, live with a made-up password) | it goes by the form of the text and is no guarantee; secrets that older agents stored stay in the database |

## Code changes not yet covered by a status file

Present in the code on 2026-12-18 but not recorded in any server status file, so no status is given here:
root `/health` and `/health/ready` probes and 404 (not the UI) for unknown `/health*` and `/api*` paths
(`http/mod.rs`); `toggle_supported` derived from the PATCH check (`api/modules.rs`); `INC-…`/number ids on
the AI incident routes, merged incidents final (409 `incident_merged`), `GET /users/assignable` and 422 for
non-assignable assignees (`api/incidents.rs`, `api/users.rs`); `[logging] file` with size rotation
(`logfile.rs`); server-generated enrollment commands using `--bundle-stdin` (`api/enrollment.rs`);
`windows.process` / `windows.network` limitation texts naming Security 4688/5156 and Sysmon 1/3.

Rows marked `verified (tests)` in the tables above (admin-only `updates:manage` / `ai:egress`, the
four-eyes rule, provider locality, `ilios-server healthcheck`, the behaviour/vulnerability switches across a
restart) come from test names in the code, reported by MASTER on 2026-12-18; no status file records them yet.
Also new and not yet in a status file: `crates/ilios-winres` (Windows `VERSIONINFO` in both executables;
reported verified on `windows-gnu` only, MSVC link not run, no icon) and
`scripts/build/gen-third-party-licenses.mjs` (`THIRD-PARTY-LICENSES.txt` generated at release time; current
coverage in [legal/LICENSE_REVIEW.md](legal/LICENSE_REVIEW.md)).

## Disagreements between status files

Where files disagree, the tables keep the weaker claim. Code checks are noted but do not upgrade a status.

| # | Topic | What the files say | What the code shows |
|---|---|---|---|
| D1 | gzip on AgentLink | [agent-core](status/agent-core.md) asks the server to accept gzip | `crates/ilios-server/src/grpc/mod.rs` calls `accept_compressed(Gzip)` and `send_compressed(Gzip)`; no server status row covers it |
| D2 | `/incidents` route | [server-foundation](status/server-foundation.md) row L: stub answers 404; pipeline and ai-notify: the foundation RBAC test fails because of it | `tests/integration/rbac.rs` now expects 200 for `/incidents`; not re-run for this draft |
| D3 | Plugin server integration | [plugin](status/plugin.md): not implemented; [server-ai-notify](status/server-ai-notify.md): install, enable, signers, detection verified | `crates/ilios-server/src/plugins/` exists; plugin.md predates it |
| D4 | Emitters for kernel module load, container posture, health checks | [detect](status/detect.md): no emitter; [platform-linux](status/platform-linux.md), [collectors](status/collectors.md): emitted | `linux.kernel` emits `module_load`, `linux.containers` sets `fields.privileged`/`mounts` on `container_start`, `agent.healthcheck` sets `fields.check`/`app`. Field gaps remain, see [EVENT_VOCABULARY.md](architecture/EVENT_VOCABULARY.md) |
| D5 | UI against a live server | [frontend](status/frontend.md): no page verified live; [frontend-integration](status/frontend-integration.md): API calls checked live, no browser rendering | MASTER reports the first-wave pages verified live |
| D6 | Enrolled agent operation | [agent-core](status/agent-core.md): only against the mock server | [server-pipeline](status/server-pipeline.md) and MASTER report real server ↔ agent runs |
| D7 | Modules listed by the Windows agent | [agent-core](status/agent-core.md): 5 modules | `runtime.rs` registers the platform adapter's collectors plus 7 `agent.*`; the output came from an earlier build |
| D8 | `ai.<kind>` manifests | [ai](status/ai.md): valid (core validator); [server-ai-notify](status/server-ai-notify.md): fail the stricter plugin validator | two different validators; not a contradiction |
| D9 | CLI `admin create-user` | [server-foundation](status/server-foundation.md): built, not run | used by the pipeline and ai-notify manual runs |
| D10 | Detection module switches | [server-ai-notify](status/server-ai-notify.md) limitation: `detect.*` cannot be toggled (409) | [server-pipeline](status/server-pipeline.md) (newer): `detect.rules`/`detect.threat_intel` switches verified, `detect.behavior`/`detect.vuln` implemented, not verified; `core.incidents`/`core.remediation` still 409. `GET /modules` `toggle_supported` now uses the same check as `PATCH` |
| D11 | `panic = "abort"` in release builds | [agent-core](status/agent-core.md) limitation | root `Cargo.toml` no longer sets it (default unwind, with a comment); the runtime tests with a panicking collector pass in a release build on Windows (MASTER, 2026-12-18) |
| D12 | `linux.process` mechanism under WSL2 | [platform-linux](status/platform-linux.md): live run with the netlink proc connector in WSL2 | the module falls back to `/proc` polling (default 2 s) when the agent is not in the initial PID namespace (`netlink::in_initial_pid_namespace`); MASTER reports the fallback for containers and WSL2. Which mechanism the live run used is not recorded |

## Test counts

As stated in the status files ("Linux" = WSL Ubuntu). There is no status file for `ilios-core`.

| Crate | Windows | Linux |
|---|---|---|
| `ilios-agent` | 54 (49 unit + 5 integration, 2026-12-18) | 52 (47 + 5) |
| `ilios-collectors` | 60 | 62 |
| `ilios-platform-linux` | — | 90 unit + 4 gated live |
| `ilios-platform-windows` | 79 (incl. live, 2026-12-18) | — |
| `ilios-pki` | 44 | 43 |
| `ilios-detect` | 80 | 80 |
| `ilios-ai` | 81 | 81 |
| `ilios-notify` | 71 | 71 |
| `ilios-plugin` | 48 (+ 2 native guest tests) | 48 |
| `ilios-server` | 112 (reported by MASTER, 2026-12-18; the status files give older partial counts: 64 lib unit + 18 + 8 + 18 integration) | 112 (same source) |
| `web/` (vitest) | 114 in 20 files ([frontend-integration](status/frontend-integration.md)) | not run |

## Known limitations

Short form; details and evidence are in each status file.

**Agent** ([agent-core](status/agent-core.md)): package updates (deb/rpm/msi) and the Windows
running-exe swap not exercised; clock-skew warning and the 1/3-lifetime renewal trigger not provoked; helper
placement derived from free-text manifest permissions; modules whose source is missing restart with backoff
(1 s → 300 s); Windows services log to `agent.log` / `helper.log` only (no Event
Log), and `service install` itself does not create the `logs` folder (the script and MSI do); the elevated
enroll ACL hand-off is not run; the install scripts pass the bundle with `--bundle-file` / `--bundle-stdin` (changed on 2026-12-18).

**Collectors** ([collectors](status/collectors.md)): Windows FIM compares attributes only (no ACL/owner);
`notify` can lose events under load (rescans compensate); logfile/database tailers poll every 0.5–1 s and
copy-truncate rotation can lose lines; no SQL Server Audit (`.sqlaudit`), Oracle or event-log DB auditing;
SQL heuristics are regex-based; healthcheck `body_regex` sees the first 1 MiB; `agent.secrets` scans text
files ≤ 1 MiB by default.

**Linux** ([platform-linux](status/platform-linux.md)): auditd cannot run in WSL2/containers (parser-tested
only); container engines verified only against a mock socket; network monitoring diffs snapshots (short
connections can be missed); no fanotify/process attribution for file changes; security config, cron,
packages and unit files are polled; btmp/wtmp parsing and eBPF sensors not implemented; kernel module
load/taint not triggered live; `linux.process` uses `/proc` polling outside the initial PID namespace (D12).

**Windows** ([platform-windows](status/platform-windows.md)): `windows.etw` not implemented; process list
and network tables polled every 2 s by default (elevated or not; Security 4688/5156 or Sysmon 1/3 via
`windows.eventlog` are the alternatives); Security log, account, firewall and Defender change collection need Administrator and are
unverified (Security mapping checked only against documented samples); polling modules miss changes that
revert between polls; HKU expansion only at module start; Store/MSIX apps not inventoried.

**PKI** ([pki](status/pki.md)): no CRL/OCSP (revocation is the server's serial check); CA key accepted only
as unencrypted PKCS#8 (the server encrypts it); zeroization best effort; server DNS names ASCII only.

**Server** ([server-foundation](status/server-foundation.md), [server-pipeline](status/server-pipeline.md),
[server-ai-notify](status/server-ai-notify.md)): OTLP export not implemented (rejected at start); audit
chain cannot detect tail truncation; TOTP replay protection per process; retention job, `tls = files`,
inventory upsert, JSON logging, CLI `migrate`, systemd notify and the Windows service not verified;
behaviour baselines saved every 5 min only; merged incidents get no alias; manual remediation = operator task; host
actions of agents: isolation verified on Linux only (network namespace), never run on Windows; automatic remediation not supported; threshold extensions fire
at doubling milestones; only `detection` plugins run; `system_health` notification trigger not offered.
Residual risks of the closed authorization gaps: the four-eyes rule does not stop one person with two
accounts or an administrator who disables it (audited); agent updates are offered to every matching agent
at once, and the database plus the master key suffice to sign builds; the provider locality pre-check and
the connection resolve names separately, and `trusted_endpoint` is an administrator's assertion.

**Detection** ([detect](status/detect.md)): one active sequence run per key;
engine window state in memory only; OSV `GIT` ranges ignored, CVSS v4 not scored, non-dpkg/RPM ecosystems
use generic version comparison; behavioural detections are low-confidence hints after a learning period.

**AI** ([ai](status/ai.md)): every adapter verified only against mocks (MASTER: exercised against an
OpenAI-compatible stand-in and, on 2026-12-19, the Ollama adapter against one real small model); secret redaction and injection detection are pattern-based;
token counts estimated (chars/3); no streaming; circuit breaker state in memory; daily token budget
implemented, not verified.

**Notifications** ([notify](status/notify.md)): no real third-party service contacted; built-in SMTP client
without SMTPUTF8/PIPELINING/CRAM-MD5/XOAUTH2; DNS rebinding residual
risk for the private-address check; retries after a timeout may duplicate messages (except Matrix).

**Plugins** ([plugin](status/plugin.md)): wasmi interpreter (slower than JIT), fuel only, no wall-clock
timeout; plugin state lost after a trap; package `README.md` not covered by the signature.

**Frontend** ([frontend](status/frontend.md)): no end-to-end browser tests; AI analyses list shows the
newest 100; TOTP secret shown as text (no QR code).

**Packaging** ([devops](status/devops.md)): Windows installers and MSIs unverified and unsigned; RPM unit
start not exercised; no real upgrade performed; CI never run on GitHub. *(2026-12-19: the script installs ran once on
Windows, the rpm units were started under systemd, and CI passed on GitHub; see MASTER verification.)*

## MASTER verification

Checked by MASTER on 2026-12-17 and 2026-12-18 with real processes, not mocks, unless a row says otherwise.
"Windows server" = `ilios-server.exe` run as a plain process on Windows 10 with its database in PostgreSQL 18;
"Linux server" = `ilios-server` run natively in Ubuntu 26.04 (WSL2). The final builds (after the last code
change) were deployed to both before the last pass. The repeatable parts are scripts in `scripts/e2e/`:
`bootstrap.ps1`, `acceptance.ps1`, `security-check.ps1`, `ai-check.ps1`, `linux-scenarios.sh`, `mock-llm.mjs`, `webhook-receiver.mjs`.

| Feature | OS | Result | Evidence |
|---|---|---|---|
| Server starts, migrates its database, serves API + UI over TLS | Windows, Linux | verified | both servers up; `acceptance.ps1`: 0 failed checks on Windows, 0 on Linux after notifications were configured |
| Health probes | Windows, Linux | verified | `/health/ready` and `/api/v1/health/ready` return JSON 200; `/health/readyz` returns 404 (was the UI before the fix). The 503 case is covered by the integration test, not provoked live |
| First-admin setup, login, session + CSRF, audit log | Windows, Linux | verified | `bootstrap.ps1` against both servers; audit entries listed |
| Agent enrollment with pinned CA fingerprint, mTLS, 90-day certificate | Windows, Linux | verified | Windows agent → Windows server; Linux agent → Linux server; Windows agent → Linux server. Fingerprint in the API equals the one in the server log |
| Enrollment from a bundle file | Windows | verified | `enroll --bundle-file` with a UTF-8 BOM + CRLF file; agent online; `agent.key` ACL = SYSTEM, Administrators, current user |
| Linux agent → Windows server | — | not verified | WSL2 cannot reach the Windows loopback without a firewall rule (needs Administrator) |
| Native telemetry, Windows | Windows | verified | events from `windows.process`, `windows.network`, `windows.services`, `windows.eventlog`, `windows.defender`, `windows.software` plus `agent.*`; 20 modules, capabilities 70 supported / 29 limited / 24 unavailable / 3 not implemented (unelevated) |
| Native telemetry, Linux | Linux | verified | events from `linux.process`, `linux.kernel`, `linux.filesystem`, `linux.journald`, `agent.fim` and others; 21 modules, capabilities 48 supported / 21 limited / 19 unavailable / 8 not implemented (WSL2) |
| Capability honesty | Windows, Linux | verified | modules that cannot work here report `unavailable`/`limited` with a reason (auditd and the netlink connector under WSL2, Security log without Administrator); a permanently unavailable collector is reported once and re-checked every 15 min instead of restarting in a loop |
| Offline buffering | Windows | verified | server stopped ~90 s; the agent buffered 356 events, dropped none, and delivered 575 events from the outage window after reconnect |
| Reconnect with persisted identity after restart | Windows, Linux | verified | agents came back online after every server and agent restart, including a machine restart |
| Detection rules on real telemetry | Windows | verified | `windows-powershell-encoded` on a harmless `powershell -EncodedCommand` |
| Detection rules on real telemetry | Linux | verified | `linux-cron-modified`, `auth-password-spray` (8 accounts in one incident), `linux-base64-to-shell` from `linux-scenarios.sh` |
| Incident creation, grouping, new incident after resolution | Windows, Linux | verified | repeated hits raise `detection_count` on the open incident; after resolving, the next hit opens a new incident |
| Detection module switches (`PATCH /modules/detect.*`) | Windows | verified (API) | flag `toggle_supported` agrees with what PATCH accepts; behaviour and vulnerability switches are implemented but have no test |
| AI analysis on demand and automatic | Windows, Linux | verified (stand-in model) | `ai-check.ps1`: refused with `ai_disabled` when off; analysis stored, verified by a second model, shown on the timeline; a new incident was analysed automatically. The model was `mock-llm.mjs`, an OpenAI-compatible stand-in, **not a real LLM** |
| AI output validation | Windows, Linux | verified | an answer with a verdict outside the schema was rejected, repaired once, then stored as `invalid_output`; the incident was not changed |
| AI is advisory only | Windows, Linux | verified | incident status and severity unchanged by analyses; no remediation executed |
| Local-only mode | Linux | verified | a provider not marked local is refused and recorded as `blocked_by_policy` |
| Data-privacy policy for external providers | Linux | verified | the prompt recorded by the stand-in for an external-flagged provider contains pseudonyms instead of IP addresses, host names and user names; the local provider received the real values; each request uses a fresh random evidence boundary |
| Real local model through Ollama | Linux server (WSL2), Ollama 0.40.25, qwen2.5:1.5b on an 8 GB GPU | verified (2026-12-19), with a model too small to judge the answers | `ai-check.ps1 -Kind ollama`: 0 failed checks: refused while AI is off, provider test lists the model, an external-flagged provider is blocked in local-only mode, the analysis is stored with a validated result, the incident status and the rule severity are untouched, nothing is executed without approval. Answers that broke the schema twice were stored as `invalid_output`, never guessed (2 of 4 investigations). The model's verdicts were poor (a password spray was called a false positive), which is the model, not the pipeline |
| Prompt size against a real tokenizer | same run | verified after two fixes | the run found that Ollama was never told the context size and cut every prompt to about 2 000 tokens without an error, and that an incident with 50 detections of one rule produced a prompt of 11 570 tokens for an 8 000-token model. Now `num_ctx` is sent, detections are grouped per rule and counted against the budget: the same incidents gave 2 200 to 6 450 prompt tokens, no cut reported by Ollama. The estimate (characters / 3) was up to 17 % below the real count; an eighth of the window is kept free |
| LM Studio, vLLM, LocalAI, cloud providers | — | not verified | provider adapters are covered by tests against protocol mocks only |
| Notifications: webhook with HMAC signature | Windows, Linux | verified | channel created through the API (secret masked on read), test send, and real `incident_created`, `incident_ai_analyzed`, `incident_status_changed` deliveries received by a local receiver with signature and timestamp headers |
| Notifications: ntfy | Windows | verified (local receiver) | test message accepted by a local ntfy-protocol receiver (frontend team run) |
| Telegram, Discord, Slack, Matrix, SMTP, Gotify | — | not verified | no real services contacted; covered by tests against protocol mocks |
| Web UI on live data | Windows server | verified | Overview, Systems, Agents (detail, capabilities, modules, metrics, configuration), Enrollment, Incidents (list, detail, AI analysis, timeline), Network, Processes, Files, Databases, Applications, Logs, Detection Rules, AI Center, LLM Providers, Integrations, Modules, Reports, Audit, Settings: real data, honest empty states, no console errors; light and dark theme; 375 px width without horizontal overflow |
| Live updates in the UI | Windows server | verified | a new detection changed the incident list without reload; the UI recovered by itself after a server restart |
| Server file logging without colour codes | Windows | verified | `[logging] file` written while running; no ANSI sequences in redirected agent or server output (team run + my run of the server) |
| Four-eyes approval of remediation | Windows server | verified | `security-check.ps1`: approving one's own proposal returns 409 `self_approval_forbidden`, the row stays `proposed`, the refusal is in the audit log, withdrawing works, a second person can approve, an operator cannot approve. Only a manual action was used; nothing was executed on a host |
| Agent updates are administrator-only | Windows server | verified | `security-check.ps1`: an operator gets 403 on upload and delete and can still list; `updates:manage` appears only in the administrator's permissions. No real update was published or installed |
| AI egress is administrator-only; "local" is checked by address | Windows server | verified | `security-check.ps1`: an operator gets 403 changing `local_only` (value unchanged afterwards) and can still save the other policy fields; a provider on a public address cannot be marked local (422 with the reason); a loopback provider can; `trusted_endpoint` needs an administrator; an operator cannot repoint a trusted provider. The send-time block is covered by tests, not provoked live |
| `ilios-server healthcheck` | Windows | verified | prints `ready`, exit 0, against the running test server with its own certificate; the failure cases are covered by the integration test and by DEVOPS runs |
| Windows version resource | Windows (GNU target) | verified | file properties of both debug binaries show product, description, version 0.1.0 and licence; MSVC link not run |
| UI for the new controls | Windows server | verified | as administrator: Approve disabled on one's own proposal with the explanation and a Withdraw button; approval-rule switch in Settings → Remediation; agent-update page with the publish note; provider list with locality. As operator: no publish/remove on agent updates and the administrators-only note; approval rule shown read-only; in the AI Center the local-only switch and all twelve data-policy switches are disabled with the explanation, the other controls stay enabled. Overview shows "1 system monitored" and "none" for an OS without agents; the Modules OS filter stays on one row. On 2026-12-19, as administrator: the provider dialog shows the Local provider and Trusted endpoint switches with their explanations, and saving a public address as local shows the server's refusal under the switch; both remediation tables show the proposer's user name; the "Source code" link is in the sidebar and on the sign-in page. Not looked at in a browser: the provider dialog as an operator (the trusted switch should be absent) |
| Automated tests | Windows | verified | `cargo test --workspace` on the tree of 2026-12-19: 661 passed, 0 failed, 3 ignored (doc tests) |
| Automated tests | Linux | verified | `cargo test --workspace` on the tree of 2026-12-19: 676 passed, 0 failed, 3 ignored. The server team saw one timing failure in `ainotify_notify` (throttling test) on a first Linux run under memory pressure; it passed on the rerun and in this run |
| Web tests and build | Windows | verified | typecheck, lint, 134 tests and the production build, run by MASTER on 2026-12-19 |
| Keyed audit chain | Windows server, Linux server | verified | first start of the new build on the existing test databases: the log re-sealed 240 rows (Windows) and 85 rows (Linux), wrote one `audit.chain_rekeyed` entry (`legacy_chain_verified: true`) and the marker file; `/audit/verify` reports ok afterwards. Detection of an edited row and of a chain recomputed with plain SHA-256 is covered by the integration tests, not repeated by hand |
| Authorization controls on Linux | Linux server | verified | `scripts/e2e/security-check.ps1` against the Linux server on 2026-12-19: every check passed; `ilios-server healthcheck` there prints `ready` |
| `ilios-agent status` after a start | Windows | verified | the agent connected 3.6 s after its start (debug build); status said "not connected" before that and "connected" at the next look, 5.3 s. The test `status_follows_the_link_without_waiting_for_the_tick` covers the case with the periodic write disabled |
| Formatting and lints | Windows, Linux | verified | `cargo fmt --all --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean on both |
| Rules only match actions that collectors emit | both | verified | `scripts/dev/check-rule-vocabulary.ps1`; one alias (`kernel_module_load`) and one tag (`signed_module`) have no emitter |
| Dependency licences | both | verified | 389 Rust crate versions and 83 bundled npm packages, all permissive; see `docs/legal/LICENSE_REVIEW.md` and `THIRD-PARTY-NOTICES.md` |
| Native Linux install, `.deb`, systemd units | Linux (WSL2) | verified by DEVOPS on the final code (2026-12-18) | `install-server.sh` and the `.deb` on scratch ports with `ilios-server healthcheck` as the readiness proof: `ready`; exit 1 with HTTP 503 while the database role was locked (systemd still `active`); `ready` again after unlocking; agent enrolled with `--bundle-file` and came online; purge left nothing. Not repeated by MASTER |
| Docker Compose deployment | Docker Desktop on Windows | verified by DEVOPS on the final code (2026-12-18) | image built from the final tree (171 MiB, non-root, no curl), container `healthy` through `ilios-server healthcheck`; with the database container stopped: 503 from outside and healthcheck exit 1, then healthy again; first admin through `/api/v1/setup`; a native Windows release agent enrolled against the Compose server and showed online with events; licence texts inside the image; `down -v` afterwards. Not repeated by MASTER |
| `.rpm` packages | AlmaLinux 9 container | partial | installed, verified and removed on 2026-12-17 with the previous build, without systemd; not repeated with the final build |
| Backup and restore | Linux, Windows | verified by DEVOPS (2026-12-17 / 12-18) | restore into an empty database keeps the CA fingerprint and signing key; restore into a non-empty database is refused |
| Release artefacts | Windows, Linux | verified | rebuilt on 2026-12-19 from the tree with the keyed audit chain (zip 21,966,061 bytes; tar.gz 20,589,346; debs 8,970,500 / 5,626,520; rpms 8,914,304 / 5,637,640; MSIs 10,956,800 / 6,287,360). MASTER checked every checksum file against the artefacts, and in the zip: both exes, `LICENSE`, `THIRD-PARTY-NOTICES.md`, the 967 kB `THIRD-PARTY-LICENSES.txt` and the source link in the bundled UI. Package metadata, `wix msi validate` and package contents checked by DEVOPS |
| Installs repeated on the rebuilt packages | Linux (WSL), AlmaLinux 9 container, Docker Desktop | verified by DEVOPS (2026-12-19), not repeated by MASTER | native script install, deb cycle, rpm under systemd and the Compose smoke test: `healthcheck` ready and not ready, `/audit/verify` ok with the marker file present, agent enrolled from a bundle file and `connected`, removal clean. Script installs put the three licence files in `/usr/share/doc/ilios-server` and `/usr/share/doc/ilios-agent` and the uninstall removes them. Image 161.2 MiB with the `org.opencontainers.image.source` and `.url` labels |
| Upgrade over a running install (audit re-seal) | Linux (WSL), deb | verified by DEVOPS (2026-12-19) | debs built before the keyed chain were running; `dpkg -i` of the new debs restarted the server, which re-sealed 5 rows once and wrote the marker; `/audit/verify` ok, the agent stayed connected, a further restart did not re-seal again. Both package sets are version 0.1.0, so this is not an upgrade between two released versions |
| Windows MSI wizards | Windows | superseded by [Windows installers in CI](#windows-installers-in-ci) | At that time: `wix msi validate` passes; custom actions sequenced after `InstallServices`; password and bundle properties hidden from the installer log; a real install, its rollback and an upgrade need Administrator and were not run |
| MSIs of 0.1.1 on a real computer | Windows | server verified, agent failed | 2026-12-22, run elevated by the owner. Server: the first run failed because PostgreSQL was not running, the second installed, started and answered on 8443. Agent, upgrading 0.1.0: `ilios-agent` did not start (error 1053) and 0.1.0 was gone afterwards. Cause: the new check of the configuration folder took the service account for an administrator (Windows reports its token as elevated) and refused a folder that account may not inspect. Fixed in 0.1.2, together with the lost previous version and the missing reasons in `setup-error.txt`; the 0.1.2 MSIs were then installed the same day: the server as an upgrade of 0.1.1, the agent with no version left to upgrade. Both services run, the agent under `NT SERVICE\ilios-agent`, and it connected with its earlier identity. A failing upgrade that puts the previous version back was run later, in [CI](#windows-installers-in-ci) |
| `ilios-server setup` (database and `server.toml` for the installer) | Windows → PostgreSQL in WSL | verified | 2026-12-20: wrong administrator password, no server on the port and a missing role each exit 1 with a plain reason and write no configuration; create mode creates role and database, writes a valid `server.toml`, and the server started from it reports ready; existing mode with a wrong password or a missing database exits 1 with a plain reason, and with an empty database owned by the user it writes a configuration the server starts from; with `--keep-existing` (as the installer calls it) a later run leaves the file byte-identical, with or without a password; no password and no configuration is an error for the wizard and a no-op with `--optional`; answer files written by `WritePrivateProfileString`, as Windows Installer writes them, parse; the answers file is always deleted and no password appears in output or the error file |
| `ilios-agent enroll --installer-answers`, `installer-start` (for the installer) | Windows | partially verified | 2026-12-20: no bundle and a damaged bundle exit 1 with a plain reason in the error file and the answers file is deleted; `installer-start` on an agent that is not enrolled does nothing and exits 0. Against a scratch server, with answer files written by `WritePrivateProfileString`: a first enrollment from the answers file works, `--keep-existing` then keeps that identity, `--force` (the wizard with a pasted bundle) replaces it with a new agent that connects within seconds, and a damaged bundle with `--force` leaves the identity untouched. On a real elevated installation (2026-12-20) `install-agent.ps1 -Bundle … -Force` replaced the identity of an agent that had been revoked and deleted in the console: the server logged a new `agent.enroll`, the agent connected and about 20,000 buffered events arrived. The same commands run as LocalSystem by the MSI, and its service start, were not run in this form |
| Windows services through the install scripts | Windows 10 Home, elevated PowerShell 7, run by the repository owner | verified once (2026-12-19) | seen by MASTER from an unelevated session: `ilios-server` (LocalSystem), `ilios-agent-helper` (LocalSystem) and `ilios-agent` (`NT SERVICE\ilios-agent`) Running with automatic start; server listening on 8443/8444, `/health/ready` 200 with the database in WSL, UI served; firewall rule inbound TCP 8443,8444 for `ilios-server.exe`, profiles Domain and Private; an ordinary user is denied the server data folder, `agent.toml` and `agent.key`. Reported by the owner: `healthcheck` prints `ready`, `ilios-agent status` says connected |
| Uninstall scripts, elevated collectors | Windows | not verified | the uninstall scripts were not run; what the Security log, Defender and firewall collectors deliver under the service account has not been looked at yet |

Limits of this verification that are easy to miss:

* Both "machines" are one physical computer; the Linux side is WSL2, which is not an initial PID namespace.
  There `linux.process` falls back to `/proc` polling every 2 s and auditd is unavailable, so the kernel-event
  paths were never exercised end to end, and processes shorter than the polling interval can be missed. The
  same 2 s polling applies to `windows.process` and `windows.network` regardless of elevation.
* Up to 2026-12-19 all servers ran as plain processes or systemd units in WSL. The Windows service install was run once that day; backup/restore and upgrade were not repeated against the service.
* With the database down `/health/ready` can take longer than 3 s to answer 503, so a healthcheck with a shorter
  timeout reports "no answer" instead of the 503; both mean not ready.
* The keyed audit chain does not detect removal of the newest entries (that needs an anchor outside the
  database), and a re-seal of a large audit table was not timed.
* Load, long-running stability and upgrade between two released versions were not tested (only one version
  exists).
