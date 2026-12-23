# AGENT-CORE — `ilios-agent` status

Package: `crates/ilios-agent` (lib `ilios_agent` + bin `ilios-agent`).
Platforms: Windows 10 22H2 (x86_64-pc-windows-gnu, unelevated session) and
Linux (WSL Ubuntu, root, systemd).

## Feature table

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| CLI `run`, `helper`, `enroll`, `status [--json]`, `modules [--json]`, `collect`, `service …`, `version` | verified | Ran every command on Windows and WSL (outputs below) | clap; `--config` / `ILIOS_AGENT_CONFIG` |
| `agent.toml` + per-OS defaults + `ILIOS_AGENT_*` env overrides | verified | unit tests `config::*`; real runs with custom configs on both OSes | example: `crates/ilios-agent/dist/agent.toml.example` |
| One process per state directory (`run`: `state_dir`, `helper`: its own directory) | verified | `state_lock::tests::*`, `tests/state_lock.rs` (real executable refused, start not counted for the rollback, lock free after a killed process) | `flock` on the directory (Linux), `agent.lock` opened without sharing (Windows); 10 s wait for the predecessor. A file system without locks gives a warning, not a refusal (not tested) |
| Enrollment (bundle / server+token+fingerprint / `--ca-file`), P-256 key + CSR, CA pinning, identity files, `--force` | verified | `tests/transport.rs::enrollment_pinning_and_errors` on Windows + Linux | wrong fingerprint refused, nothing stored; key file owner-only (`secure_fs::is_private`) |
| `enroll --force` retires the previous identity (`AgentLink.Retire`, best effort, 10 s) | verified | `tests/transport.rs::enrollment_pinning_and_errors` on Windows + Linux; release build against a scratch server on Windows | skipped when the old identity belongs to another CA; a refusal is logged and does not fail the enrollment |
| Enrollment bundle off the command line: `--bundle-file <path>`, `--bundle-stdin` (one line), `--bundle` kept; the three are mutually exclusive | verified | unit tests `enroll::tests::bundle_text_is_trimmed_and_decoded`, `bundle_from_file_and_stdin` (CRLF, UTF-8 BOM, UTF-16LE/BE with BOM, empty, several words, oversize, missing file); built binary on Windows with a syntactically valid bogus bundle (`https://127.0.0.1:9`): all three forms reach the same `cannot connect to https://127.0.0.1:9` error; missing file → `cannot read the bundle file <path>: … (os error 2)`; two sources → clap `cannot be used with`, exit 2 | file content: surrounding whitespace/CR/LF/BOM ignored, max 64 KiB; errors never echo the bundle; `--help` recommends file/stdin |
| No ANSI colour codes in redirected logs | verified | unit test `logging::tests::ansi_only_for_text_on_a_unix_terminal`; Windows `run` with stdout/stderr redirected to files: 3747 bytes, 0 ESC bytes; WSL `run 2>file`: 3061 bytes, 0 ESC bytes; JSON format never coloured | one init path (`logging::init`) for run, helper, service modes, enroll, modules, collect. Colours only for text logs to an interactive terminal on Linux with `NO_COLOR` unset; never on Windows, never into a file |
| Windows key/state ACL hand-off to the service account after an elevated enroll | implemented, partially verified | unit tests `secure_state::tests::*` (SDDL construction, grant decision, restricted-DACL check, owner-only path with `icacls` output, the service ACL applied to a scratch dir + key with the real SID of `NT SERVICE\TrustedInstaller` as stand-in), `winsec::tests::service_accounts_resolve_unelevated` (SCM account lookup, `EventLog` → S-1-5-19) | the elevated enroll and `service install` themselves were **not run** (need Administrator); see "Windows state directory and key ACL" below |
| Actionable enroll/run errors (unknown CA, name mismatch, used/expired token, clock, revoked) | verified (CA, name, token, revoked), implemented, not verified (clock skew/expired cert) | integration tests assert the hint text | clock/expiry hints come from rustls `Expired`/`NotValidYet` mapping in `transport/conn.rs`; not provoked in a test |
| mTLS AgentLink via tokio-rustls custom connector (rustls + ring only) | verified | all transport tests; mock server = `ilios_pki::tls::server_config(..., true)` + tokio-rustls + tonic `serve_with_incoming_shutdown` | ALPN h2 |
| Hello after every (re)connect, on `resend_hello`, after config change / helper state change | verified | lifecycle test counts Hellos (initial, after config, after renewal) | |
| Heartbeat with `AgentHealth` (buffer stats, applied config version, module health) | verified | lifecycle test (`applied_config_version == 2` seen in heartbeat) | interval from server config |
| Batching (`batch_max_events`, `batch_max_delay_ms`, 16 MiB message cap) + gzip | verified | lifecycle test (gzip-encoded requests counted by mock) | gzip auto-disabled if server answers Unimplemented |
| At-least-once delivery; delete only acked (accepted + duplicates + rejected) | verified | outage test: every tick 1..N present exactly once in the mock store; `rejected_events_are_dropped_not_retried` | |
| Server outage → buffered → reconnect with exp. backoff + jitter → drained | verified | lifecycle test stops the mock (kills live connections), restarts on same port | |
| Live config (`GetConfig` on new version, restart only changed modules, privacy change applied) | verified | lifecycle test v1→v2: ticker restarted with new settings, cmdline dropped, usernames hashed | cached in `config.json` for offline start |
| Certificate renewal (server flag or < 1/3 lifetime), same-key-free renewal w/ new key, atomic swap, reconnect | verified (server flag), implemented, not verified (1/3-lifetime trigger) | lifecycle test: new serial seen in next Hello, `cert_matches_key` | 1/3 rule unit-tested via `identity::renewal_due` only |
| Clock-skew warning (> 30 s vs server time) | implemented, not verified | — | reported in `status` and logs |
| Not-enrolled start: buffer locally, pick up identity when it appears | verified | `not_enrolled_buffers_then_delivers_after_enrollment` + real runs | |
| Revoked identity: keep buffering, actionable error, resume when accepted again | verified | `revoked_agent_keeps_buffering_with_actionable_error` | |
| SQLite buffer (WAL, ordered, bounded, evict oldest lowest-severity, `dropped_events`, `buffer_overflow` event) | verified | unit tests `buffer::*` (5) on both OSes; status shows stats | blocking work on `spawn_blocking` |
| Module runtime: registry (adapter + `ilios_collectors`), dup/invalid manifests rejected, probe, enable from server config / `enabled_by_default`, supervision with backoff, panic isolation, hot reconfig, orderly shutdown with deadline | verified | unit tests `runtime::*` (fake collectors: fail, panic, return, stubborn); real runs with the real collectors | release build checked by MASTER, see limitations |
| Privacy stage (redaction regexes, cmdline/raw switches, length limit, salted username pseudonyms) | verified | unit tests `privacy::*`; lifecycle test checks redaction on delivered events | salt in `privacy.salt` (0600) |
| Agent self-events `agent_start`, `agent_stop`, `module_failed`, `config_applied`, `buffer_overflow` (+ `certificate_renewed`, `update_rejected`) | verified (start, stop, config_applied, module_failed, update_rejected), implemented, not verified (`buffer_overflow` event end-to-end) | lifecycle / helper tests | overflow counting itself is unit-tested |
| Privilege separation — Linux (helper root, main unprivileged, Unix socket 0600 + SO_PEERCRED) | verified | WSL real run with a temporary unprivileged user (see below); IPC unit tests | |
| Privilege separation — Windows (named pipe, DACL, client SID check) | verified (two console processes, same user), not verified (LocalSystem helper + `NT SERVICE\ilios-agent` main) | real run below | needs Administrator |
| IPC framing (length-delimited JSON, 16 MiB cap, cancel-safe reader) | verified | unit tests incl. 10 MiB frame, garbage, truncated, cancel-safety regression | a real desync bug was found in the Windows run and fixed (see Limitations) |
| Helper crash → main keeps running, modules Failed + `module_failed`, reconnect | verified | unit test + real runs on both OSes (kill helper, restart it) | |
| Linux service: sd_notify READY/WATCHDOG/STOPPING, SIGTERM/SIGINT, hardened units, install/start/stop/uninstall | verified | WSL real run (below) | units in `crates/ilios-agent/dist/` (embedded) |
| Windows service: SCM dispatcher, stop/shutdown, install (auto-start, failure actions, descriptions, accounts), uninstall/start/stop | implemented, not verified | `service install` unelevated → "cannot open the Service Control Manager (run as Administrator)" | needs Administrator |
| Secure update: CheckUpdate → resumable DownloadUpdate → SHA-256 + Ed25519 (`AgentUpdate`) vs key pinned at enrollment | verified | lifecycle test: tampered artifact rejected (SHA-256), wrong-key signature rejected, artifacts deleted, `update_rejected` event | not downloaded again for a day; other failures wait 5 min → 24 h per version and hash, across restarts (`update::tests::failed_updates_are_retried_with_growing_delays_across_restarts`) |
| Update apply `binary` (atomic replace + exit 75 for supervisor restart) | verified (in-process, temp target), not verified (live service restart) | lifecycle test replaces a temp "executable" and `run` returns 75 | Windows: running exe moved aside to `.exe.old` (code path only unit-tested) |
| New executable must print the announced version before it is installed | verified | `tests/update.rs::version_of_the_new_executable_is_checked`, `update::tests::unusable_executable_replaces_nothing` on Windows + Linux | |
| Undo of a binary update that does not work (three failed starts, silent main process, reachable server without a session), `update_rolled_back` | verified for failed starts (console processes; Linux also as a systemd unit that kept restarting, 2026-12-22), implemented, not verified (Windows service manager; the two time-outs only as logic) | `tests/update.rs::version_that_fails_at_every_start_undoes_itself` (real executable, `run` and `helper`), `rollback::tests::*` on Windows + Linux | an executable that the system cannot start at all is caught only by the version check |
| Event batches of the helper confirmed after the buffer commit, repeated to the next session, drained on shutdown | verified | `helper_link::tests::unconfirmed_events_reach_the_next_session_and_stop_drains`, `outbox::tests::*` | in the helper's memory: after a crash of the helper, collectors with a read position read again what was not confirmed; events of the others are lost |
| Read positions saved only for stored events; records read again after a crash | verified | `delivery::tests::*`, `tests/cursors.rs` (main process killed while the buffer is locked, helper killed with unconfirmed batches, orderly stop) | change detectors (file integrity, packages, accounts, …) still save their snapshot before the change event is stored |
| Damaged `buffer.db` set aside, failed writes repeated, losses counted and reported | verified | `agent::tests::*`, `buffer::tests::*` | |
| Update apply `deb`/`rpm`/`msi` via helper with `allow_package_updates = true`, installer outside the helper service | partial | `installer::tests::*`; Linux (WSL): a runner started with the same `systemd-run` command finished after its job had stopped the unit that started it (2026-12-22). No real package was installed, the detached start on Windows was not run | without the flag health says "update available — manual installation required" (code path, not exercised) |
| Host actions by signed order (`isolate_host`, `release_host`, `stop_process`), off by default | Linux: isolation verified between two network namespaces; stopping a process verified on both OSes. Not verified: the filters on Windows (never run), an isolation through the installed services | `response::tests::*`, `response::process::tests::*`, `response::firewall::tests::a_throw_away_network_namespace_is_isolated` (2026-12-23) | the namespace test needs root, `unshare -n` and `ILIOS_TEST_NETNS=1`; otherwise it prints SKIPPED |
| Footprint (bounded channels, back-pressure, no busy loops) | verified | measured below | |
| `--no-default-features` build | verified | `cargo check -p ilios-agent --no-default-features` on Windows and Linux | |
| No aws-lc / OpenSSL / native-tls | verified | `cargo tree -p ilios-agent -e normal --prefix none [--target all]` | only `openssl-probe` (pure-Rust CA path finder, no OpenSSL) via `ilios-collectors → reqwest → rustls-platform-verifier` on Linux |

## Tests

| OS | Command | Result |
|---|---|---|
| Windows | `cargo test -p ilios-agent` | 49 unit + 5 integration passed (2026-12-18) |
| Linux (WSL) | `pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-agent` | 47 unit + 5 integration passed (2026-12-18; Windows-only ACL tests excluded, one Unix-socket test is Linux-only) |
| both | `cargo clippy -p ilios-agent -p ilios-core --all-targets --locked -- -D warnings`, `cargo fmt --all --check` | clean (2026-12-18) |

Integration tests (`tests/transport.rs`, in-process mock server in `tests/mock/mod.rs`):
`enrollment_pinning_and_errors`, `full_lifecycle_outage_config_renewal_update`,
`revoked_agent_keeps_buffering_with_actionable_error`,
`not_enrolled_buffers_then_delivers_after_enrollment`,
`rejected_events_are_dropped_not_retried`.

## Reproduce

```
cargo test -p ilios-agent                                   # Windows
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-agent          # Linux
cargo check -p ilios-agent --no-default-features            # (and via wsl-cargo.ps1)
cargo tree -p ilios-agent -e normal --prefix none --target all | Select-String 'aws-lc|openssl|native-tls'
ilios-agent --config <toml> modules | collect --module agent.metrics --seconds 5 | run | status
# separated mode: `ilios-agent --config sep.toml helper` (root / elevated) + `ilios-agent --config sep.toml run`
#   (unprivileged user; on Linux e.g. `setpriv --reuid <user> --regid <gid> --clear-groups`)
# service (Linux, root): ilios-agent service install && systemctl start ilios-agent-helper ilios-agent
```

## Real runs

All on 2026-12-17. Binaries: `target/debug` / `target/release` on Windows,
`/root/ilios-target/release` in WSL (`scripts/dev/wsl-cargo.ps1 build -p ilios-agent --release`).
No ILIOS server was available, so the real runs are unenrolled. The agent then buffers
locally and says so. Enrolled operation was verified only against the in-process mock server.

**Windows (unelevated), single mode**
* `version` → `ilios-agent 0.1.0 (contract 1, windows x86_64)`.
* `modules` → 5 modules (agent.config_drift, fim, logfile, metrics, secrets) with live capability
  probes, e.g. `file.integrity limited … unreadable without elevated privileges: C:\Windows\System32\Tasks`.
* `collect --module agent.metrics --seconds 6` → capability lines on stderr, a `metrics_sample` JSON
  event on stdout, `health Healthy`.
* `run` (15 s), then `status` → `running (mode single)`, `not enrolled — run ilios-agent enroll`,
  per-module health (fim `degraded` with unreadable paths), buffer with 3 events.

**Windows, separated mode with two console processes** (`helper` + `run`, pipe `\\.\pipe\ilios-agent-helper-test`,
`helper_modules = ["agent.metrics"]`, same user)
* Helper pipe DACL allowed SYSTEM + own SID, and it logged `main process connected peer=sid=S-1-5-21-…-1001`.
  `status` showed `mode separated, helper connected` and `agent.metrics healthy`, delivered through the helper.
* `Stop-Process` on the helper → main kept running with `agent.metrics failed … privileged helper not reachable`.
  After the helper restarted it reconnected within the backoff and the module was healthy again.
* The first run exposed an IPC desync. It is fixed and was re-verified clean (see Limitations).
* `service install` (unelevated) → `cannot open the Service Control Manager (run as Administrator): … os error 5`, exit 1.
  Nothing was created.

**Linux (WSL Ubuntu 26.04, root), single mode**
* `version`, `modules` (16 modules incl. linux.*; `linux.auditd` unavailable because the WSL kernel refuses
  AUDIT_GET outside the initial namespace), `collect --module agent.metrics --seconds 4` (2 events, Healthy).
* `run` + `status`: all enabled modules healthy except linux.auditd (failed, restarts with backoff). SIGTERM → exit 0,
  orderly module shutdown, `agent stopped exit_code=0 buffered=77`.

**Linux, separated mode for real** (helper as root, main via `setpriv` as a temporary system user
`ilios-verify-<pid>`, created and removed by the script)
* Socket `/run/ilios-verify/helper.sock` is `srw------- <agent user>`. User `nobody` connecting → `Permission denied`.
  With the socket deliberately chmod 0666, `nobody` got in at the socket layer and was refused by the
  SO_PEERCRED check (`IPC connection from unauthorised uid refused uid=65534`).
* `ps`: helper `root`, main `ilios-verify-…`. `status`: `mode separated, helper connected`. Privileged modules
  (linux.auth, cron, journald, kernel, network, process, security_config, agent.fim, agent.config_drift) are healthy
  in the helper. Before the classifier fix they ran in main and were degraded by journal/permission errors.
* `kill -9` helper → main stays alive, helper modules `failed … privileged helper closed the session`.
  The restarted helper is picked up automatically and the modules are healthy again. SIGTERM → both exit 0.

**Linux service (systemd in WSL)**: `ilios-agent service install` → binary copied to `/usr/bin`, system user
`ilios-agent` created, `/etc/ilios/agent.toml` written, `/var/lib/ilios-agent` 0700 owned by the agent user, both
units enabled. `systemctl start` → both `active (running)` (Type=notify, so READY was received). The main unit's
`Status: "not connected; buffered 33 events; sent 0"` comes from sd_notify STATUS. Helper runs as root, main as
`ilios-agent`. `systemd-analyze security`: main **1.4 OK**, helper 7.0 MEDIUM (root, no ProtectSystem because it
must install packages / replace the binary). `service stop` → both inactive. `service uninstall` → units
removed and daemon reloaded. The test then removed the binary, config, state dir and user, and no ilios
units/users/paths remain.

## Footprint

Release builds, idle (no server, not enrolled), measured from OS counters.

| OS / mode | CPU (idle) | Memory |
|---|---|---|
| Windows, single, 5 modules, 60 s | < 0.03 % (0 ticks of `TotalProcessorTime` in 60 s) | working set 30.0 MiB, private 12.9 MiB, 8 threads |
| Linux, core only (all modules disabled via cached config), 20 s | 0 % | RSS 15.1 MiB |
| Linux, separated, all default modules, 30 s | main 0.06 %, helper 0.10 % | main RSS 17.8 MiB, helper 19.6 MiB |
| Linux, single as root, all default modules, 60 s (earlier platform-linux build) | 3.5 % | RSS 26.5 MiB |

Per-module idle CPU on Linux (each module alone, 20 s): every module ≤ 0.15 % except `linux.process` at
1.35 % (earlier platform-linux build). The agent core itself does not poll: event channels are bounded
(4096), the pipeline and helper use back-pressure, and the timers are heartbeat, status (5 s) and the watchdog.
Binary size (Windows release): 11.8 MiB.

## CLI reference

```
ilios-agent [--config <agent.toml>] <command>
  run [--service] [--privilege-mode single|separated]   foreground agent (Windows --service = SCM dispatcher)
  helper [--service]                                     privileged collector helper (separated mode)
  enroll (--bundle-file PATH | --bundle-stdin | --bundle ILIOS1…) [--name N] [--force]
                           file/stdin recommended: --bundle is visible in process listings and shell history
  enroll --server https://host:port --token T (--ca-fingerprint FP | --ca-file ca.pem) [--name N] [--force]
  status [--json]          identity, server, last contact, last error, buffer, per-module health
  modules [--json]         manifests + live capability probe, and where each module runs
  collect --module ID [--seconds N] [--settings file.json]   run one collector, print events as JSON lines
  service install|uninstall|start|stop
  version
```

Exit codes: 0 ok, 1 error, 2 `collect` collector failure, 75 restart requested
(after a binary update; the service manager restarts the agent).

Defaults: config `/etc/ilios/agent.toml` | `%ProgramData%\ILIOS\agent\agent.toml`;
state `/var/lib/ilios-agent` | `%ProgramData%\ILIOS\agent\state`; IPC
`/run/ilios-agent/helper.sock` | `\\.\pipe\ilios-agent-helper`. Env overrides:
`ILIOS_AGENT_{SERVER_URL,STATE_DIR,LOG_LEVEL,LOG_FORMAT,PRIVILEGE_MODE,IPC_ENDPOINT,AGENT_USER,SHUTDOWN_TIMEOUT_SECS,COMPRESSION,UPDATE_ENABLED,ALLOW_PACKAGE_UPDATES,PACKAGE}`;
log filter `ILIOS_AGENT_LOG`.

State directory: `agent.key` (0600 / owner-only), `agent.crt`, `ca.crt`,
`identity.json`, `buffer.db` (+WAL), `config.json` (last applied server config),
`privacy.salt`, `status.json`, `modules/<id>/`, `updates/`.

## Known limitations

* Release builds used to abort on a collector panic (`panic = "abort"` in the workspace
  release profile). MASTER removed that setting; the runtime tests, including the panicking
  collector, pass in a release build on Windows (2026-12-18).
* Windows: main checks the owner of the helper's pipe (SYSTEM, Administrators or its own
  account) and refuses anything else. Tested with a pipe of a system process and with both
  processes as the same user.
* Windows service logging: see "Where the Windows services log" below (file, no Event Log).
* The elevated Windows paths (enroll as Administrator handing the key to the service account,
  `service install` ACL, start-up of the service account on that directory) are implemented but
  were not run (needs Administrator). See "Windows state directory and key ACL".
* IPC desync bug found during the Windows real run (a `read_frame` future dropped by
  `select!` lost the length prefix → "frame of 2065855609 bytes"); fixed with a
  cancel-safe `FrameReader` on both sides and a regression test.
* Helper placement is derived from free-text manifest permissions (see Requests to MASTER #4).
  Because of that, `agent.fim`/`agent.config_drift` ("root/Administrator for system directories")
  also run in the helper in separated mode.
* Modules whose source is missing (e.g. `linux.auditd` on WSL) keep restarting with backoff
  (1 s → 300 s cap) and show `failed` with the collector's reason.
* Package updates (`deb`/`rpm`/`msi`) and the Windows running-exe swap are not exercised
  end-to-end; binary update was exercised against a temporary target file only.
* gzip requires the server to accept gzip; the agent falls back to identity encoding
  when the server answers `Unimplemented`.
* Clock-skew warning and the 1/3-lifetime renewal trigger are implemented but were not
  provoked in a test.

## Where the Windows services log

Checked in code (`src/main.rs::log_file_for`, `src/logging.rs`), 2026-12-18:

* `ilios-agent run --service` (service `ilios-agent`) logs to `<parent of state_dir>\logs\agent.log`,
  `ilios-agent helper --service` (service `ilios-agent-helper`) to `<helper_state_dir>\logs\helper.log`
  (administrators only; up to 0.1.3 next to `agent.log`).
  With the default `state_dir` that is `%ProgramData%\ILIOS\agent\logs\agent.log` and `…\agent\state-helper\logs\helper.log`
  (a custom `state_dir = D:\x\state` gives `D:\x\logs\…`). Plain text without colour codes (or JSON with
  `log_format = "json"`), level from `log_level` / `ILIOS_AGENT_LOG`.
* Rotation: at 10 MiB, also while running, the file is renamed to `agent.log.1` / `helper.log.1`
  (one old file kept, replaced at the next rotation).
* The directory is created by the service process if missing. `ilios-agent service install` itself does
  not create `logs\` or grant the service account write access there; the install script
  (`packaging/windows/install-agent.ps1`) and the MSI do. If the file cannot be opened, the agent falls back
  to stderr, which the service manager discards, so nothing is logged.
* No Windows Event Log integration. Foreground `run` / `helper` (without `--service`) and Linux always log
  to stderr (journald under systemd).
* Verified: `run --service` started from a console (not under the SCM) created
  `<scratch>\logs\agent.log` before the dispatcher refused with os error 1063. Logging under the real SCM
  was not exercised (needs Administrator).

There is no `log_file` config key; it was not added because service mode already logs to a file.

## Windows state directory and key ACL

DEVOPS found that an elevated `ilios-agent enroll` left `agent.key` readable only by SYSTEM,
Administrators and the enrolling user, so `NT SERVICE\ilios-agent` could not read it. Reading the code
showed two more problems: enrollment also replaced the state directory's DACL with the same owner-only
one (the service lost access to `buffer.db` and the rest), and `run` rewrote the directory DACL at every
start. Under the service account that rewrite needs `WRITE_DAC`, which Modify does not include and the
account (not the owner) does not otherwise have, so the service would most likely have failed at start on a
directory prepared by `service install` (deduced from the code; never run, no Administrator here).

Implemented in `src/secure_state.rs`, used by `Identity::store` / `store_renewed`, `agent::run` and
`service install`:

* **Unelevated process, or the `ilios-agent` service not installed, or the service runs as LocalSystem or
  as the current account:** unchanged. The directory and `agent.key` get a protected DACL with SYSTEM,
  Administrators and the current user only (`ilios_pki::secure_fs`). Verified on Windows (unelevated):
  `icacls agent.key` → `NT AUTHORITY\SYSTEM:(F)`, `BUILTIN\Administrators:(F)`, `<user>:(F)`, nothing
  inherited (test `ensure_state_dir_unelevated_is_owner_only`; also `icacls` of a state dir made by `run`:
  `(OI)(CI)(F)` for the same three).
* **Elevated process and the service is installed with its own account** (looked up from the SCM,
  `SERVICE_QUERY_CONFIG`, no elevation needed): directory
  `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;<service SID>)` (what `service install` sets),
  `agent.key` `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;<service SID>)`. Modify, because renewal replaces
  the key. The administrator keeps access through Administrators. No other users get access.
* **`service install`** now sets that directory DACL itself (`SetNamedSecurityInfoW`, replaces the
  `icacls … /inheritance:r /grant:r` call, so explicit entries from an earlier enroll are removed too) and
  hands an existing `agent.key` / `agent.key.new` to the service account (enroll before install).
* **Start-up (`run`):** a directory whose DACL is already protected and names only SYSTEM,
  Administrators, the current account and the installed service account is left as it is. Anything else
  is tightened to owner-only as before.
* Verified without elevation: the service DACL applied to a scratch directory and key, with the real SID of
  `NT SERVICE\TrustedInstaller` standing in for the service account. The key then excludes the current user
  (reading it fails), and an inheriting file in the directory gets the service account
  (`service_acl_applied_to_dir_and_key`).
* **Not verified (needs Administrator):** an elevated enroll with the service installed, `service install`
  on a real system, and the service starting as `NT SERVICE\ilios-agent` on that directory. Until that is
  run, the `icacls … /reset /T` step in the install script stays harmless and can remain.
* Limitation: an elevated enroll into a *custom* state directory while the service is installed also
  grants the service account (it cannot tell which directory the service uses). Elevated tokens without
  membership in Administrators lose access to the key after enroll; ownership remains.

## Requests to MASTER

1. *Done by MASTER:* the root release profile no longer sets `panic = "abort"`, so
   per-module panic isolation holds in release binaries.
2. Server team: `AgentLink` must accept gzip-compressed requests
   (`accept_compressed(Gzip)`) for bandwidth savings; the agent sends gzip by default.
3. Server team: the agent identifies itself only by the mTLS client certificate
   (agent id in the cert); `SendEvents` acks must count duplicates (`BatchAck.duplicates`)
   for at-least-once delivery to drain correctly.
4. **Structured elevation flag in `ModuleManifest`.** Permissions are free text, so the agent
   decides helper placement by word-matching (`root`, `Administrator`, `CAP_*`, `audit*`,
   `etw*`, `ebpf`, `eventlog:Security`; "no root needed" excluded). A field such as
   `requires_elevation: bool` (contract change in `ilios-core`) would make placement exact.
   Operators can add modules to the helper with `helper_modules`.
5. Install docs / scripts (DEVOPS): use `ilios-agent enroll --bundle-file <file>` (or `--bundle-stdin`)
   instead of `--bundle <value>`. `service install` now sets the state-directory ACL and hands an existing
   `agent.key` to the service account. The script's `icacls … /reset /T` step is still harmless, and can be
   removed after an elevated verification run.
6. `service install` does not create `<ProgramData>\ILIOS\agent\logs` or grant the service account write
   access there (the script and MSI do). If that is wanted in the binary, it is a small addition.
7. Platform-linux team (FYI): `linux.process` alone used about 1.35 % idle CPU in an earlier build
   (all other modules ≤ 0.15 %). In the latest build, separated mode measured 0.10 % for the whole helper.

## Installed in WSL

Nothing installed with apt-get (bc, python3, systemd-analyze were already present).
