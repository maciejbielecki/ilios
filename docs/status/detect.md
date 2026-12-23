# Work package DETECT — `crates/ilios-detect`

Status as of 2026-12-17.

Pure, deterministic detection library: no I/O, no wall clock (time comes from
event timestamps and from `Engine::tick(now)`), no `unsafe`, no TLS or network
dependencies (`cargo tree -p ilios-detect -e normal` contains no rustls / ring /
aws-lc / openssl / native-tls). The rule language is documented completely in
the crate-level rustdoc (`cargo doc -p ilios-detect --open`).

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| YAML rule language, strict parser, `validate(yaml) -> Result<Rule, Vec<Diagnostic{line,column,message}>>` | verified | `rule.rs` unit tests (line-accurate diagnostics, unknown keys, duplicate keys, aliases, bad regex/fields/durations), `tests/robustness.rs::arbitrary_yaml_never_panics` | yaml-rust2 event parser with own position-tracking tree; limits 1 MiB input, depth 64, 200k nodes; anchors/aliases, tags, multiple documents and duplicate keys are rejected |
| Rule keys (id, name, description, severity, category, os, mitre, tags, enabled, confidence, title/summary templates, potential_impact, recommended_response, false_positives, references, author, group_by, detect, tests) | verified | `rule.rs` tests, `tests/builtin_rules.rs` | `Rule` is serde-serializable (JSON for `detection_rules.definition`); `Rule::check()` validates a rule that came from JSON |
| Conditions: equals/in, contains, contains_any, contains_all, startswith, endswith, regex, glob, cidr, gt/gte/lt/lte, exists; `all`/`any`/`not`; transforms `len`, `entropy`, `basename`; `cs` modifier | verified | `cond.rs` tests | case-insensitive by default; lists match if any element matches; regex size limit 2 MiB, DFA 4 MiB, nest 64; large `in` sets use a hash set |
| Field access by dotted path (all `Event` sections + `fields.*`) | verified | `field.rs` tests | compiled accessors, no event serialization; `fields.a.b` prefers the literal key `a.b` (collectors emit dotted keys such as `db.engine`), then nested objects |
| Detect kinds: match / threshold (count, distinct, window, cooldown, across_hosts) / sequence (2..16 steps, per-step count and `by`) / absence | verified | `engine/tests.rs` | threshold fires once, then extensions at doubling milestones (10, 20, 40 …) with the same `group_key` |
| `Engine::new`, `set_rules` (hot reload keeps state of unchanged rules), `process`, `process_batch`, `tick(now)` | verified | `engine/tests.rs` (hot reload, errors, ordering) | rules pre-indexed by category/action/os; output order: rule id, then behaviour, then threat intel |
| Bounded memory, `EngineStats` | verified | `lru_eviction_bounds_groups`, `tests/robustness.rs` | per-rule group cap with LRU eviction (10 % batches), events per group cap, event-id cap per detection, periodic sweeps |
| Out-of-order tolerance | verified | `threshold_out_of_order_and_late_events`, absence watermark test | `out_of_order_tolerance_secs` (default 300); later events are counted in `late_events_dropped` |
| `Detection` output (serde) with `group_key` | verified | engine/TI/behaviour tests | deterministic ids (SHA-256 based UUIDs), `context` JSON with counts/window/steps |
| Behaviour analytics: first-seen process, new login source, new listening port, new outbound destination, unusual login hours, volume spikes (EWMA) | verified | `behavior.rs` tests | learning period (default 7 d), per-analyzer switches, low confidence, `export_state`/`import_state` (versioned JSON), entity caps with eviction |
| Threat-intel matcher (ip, cidr, domain incl. subdomains, url, sha256, process_name, file_path glob), hot-swappable | verified | `ti.rs` tests, throughput test with 7 000 indicators | expiry checked against the event timestamp; invalid indicators returned as `IndicatorError` |
| Suppressions `Suppression::matches(&Detection, &[Event], now)`, `SuppressionSet::first_match` | verified | `suppress.rs` tests, `hostile_suppressions_never_panic` | `detection.<path>` keys match detection JSON; other keys are event paths that must all hold on the same linked event; exact (case-insensitive) or glob |
| Vulnerabilities: OSV parsing, CVSS v3.x / v2 → score and 0..4 severity, version compare generic/Debian/RPM, `match_packages` | verified | `vuln/*` tests | `InstalledPackage::from_event` reads inventory events (`fields.packages`) |
| Built-in rule pack: 60 rules (`rules/builtin/{common,linux,windows}/*.yml`), `builtin_rules()`, `builtin_rule_sources()` | verified | `tests/builtin_rules.rs` | 14 Windows, 17 Linux, 29 cross-platform; every rule has description, MITRE, impact, response, false-positive notes |
| Rule tests as data (`tests:` block), `test_rule`, `run_rule_tests` | verified | `every_rule_has_positive_and_negative_tests`, `every_rule_passes_its_tests` | every built-in rule has ≥ 1 must-fire and ≥ 1 must-not-fire case with exact expected counts |
| `detection_modules()` → manifests `detect.rules`, `detect.behavior`, `detect.threat_intel`, `detect.vuln` with JSON Schemas | verified | `modules.rs` test | |
| No panics on arbitrary event JSON / rule YAML | verified | `tests/robustness.rs` (fixed-seed fuzzing: 4 000 random events incl. extreme timestamps, 3 000 random JSON documents, 3 000 mutated rule files, pathological YAML) | also asserts deterministic output across two runs and sanitised titles |
| Throughput | verified | `tests/throughput.rs` | release, full pack + TI (7 001 indicators) + behaviour: **≈124 000 events/s on Windows, ≈151 000 events/s on Linux (WSL)** — 300 000 mixed events, 30 984 detections (identical on both OSes) |
| Windows + Linux | verified | `cargo test -p ilios-detect` and `pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-detect`: 66 unit + 8 builtin + 4 robustness + 1 throughput + 1 doctest = 80 tests pass on each | clippy (`--all-targets`) warning-free on both |

### Built-in rules

Cross-platform: auth-bruteforce-source, auth-password-spray, auth-success-after-failures,
auth-account-lockout-burst, account-user-created, account-privileged-group-add,
log-cleared, audit-policy-changed, malware-detected, firewall-disabled,
network-port-scan, network-outbound-suspicious-port, dns-suspicious-query,
db-login-failure-burst, db-privilege-change, db-destructive-schema-change,
db-bulk-read, db-sql-injection, app-health-check-failing, app-restart-loop,
secret-exposed, config-drift-critical-file, container-privileged,
container-docker-socket-mount, agent-stopped-not-restarted, agent-tamper-command,
agent-module-failures, agent-buffer-overflow.

Linux: linux-ssh-root-login, linux-sudo-root-shell, linux-uid0-account,
linux-history-tampering, linux-cron-modified, linux-sudoers-modified,
linux-authorized-keys-modified, linux-ld-preload, linux-reverse-shell,
linux-download-pipe-shell, linux-base64-to-shell, linux-kernel-module-load,
linux-new-suid-binary, linux-exec-from-tmp.

Windows: windows-rdp-logon-public-ip, windows-defender-disabled,
windows-defender-exclusion, windows-powershell-encoded,
windows-powershell-download-cradle, windows-amsi-bypass, windows-lolbin-certutil,
windows-lolbin-proxy-execution (mshta/regsvr32/rundll32/bitsadmin),
windows-office-spawns-shell, windows-service-install-suspicious-path,
windows-run-key-persistence, windows-scheduled-task-suspicious,
windows-credential-dumping, windows-shadow-copy-deletion.

Rules use the normalized vocabulary actually emitted by the platform crates
(checked against `ilios-platform-windows/src/eventlog/normalize.rs`,
`ilios-platform-linux`, `ilios-collectors` fim/config_drift/secrets/database,
`ilios-agent`). `source.code` is not used by any built-in rule.

## Reproduce

```
cargo test -p ilios-detect
cargo clippy -p ilios-detect --all-targets
cargo test -p ilios-detect --release --test throughput -- --nocapture
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-detect
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-detect --release --test throughput -- --nocapture
cargo tree -p ilios-detect -e normal --prefix none
```

Nothing was installed in WSL for this package.

## Known limitations

* Sequence rules keep one active run per correlation key (a new first step
  while a run is in progress does not start a parallel run).
* An absence is judged by the events of its own host, or by `tick(now)` once
  nothing has arrived from the host for `out_of_order_tolerance_secs`. A host
  that pauses longer than that in the middle of a late backlog can still cause
  a false one.
* Engine state (threshold groups, sequence runs, pending absences) is in
  memory only; behaviour state is exportable, rule state is not (a server
  restart restarts counting windows).
* `test_rule(&Rule, &[Event])` returns `Result<Vec<Detection>, Vec<Diagnostic>>`
  (not a bare `Vec`) so that a rule that fails to compile is reported instead
  of silently producing no detections.
* Vulnerability matching: OSV `GIT` ranges are ignored; CVSS v4 vectors are not
  scored (the advisory's own severity is used when present); ecosystems other
  than Debian/Ubuntu (dpkg) and RPM distros use the generic semver-like
  comparison (Alpine `apk` versions are close but not exact); `Finding.ecosystem_match`
  says `assumed` when the package ecosystem had to be inferred. The server
  compares packages of Debian, Ubuntu, AlmaLinux and Rocky Linux only with
  advisories of the same release (`Debian:12`); for other distributions the
  release is not considered.
* No platform crate emits kernel-module-load (`kernel` / `module_load`) or
  container lifecycle (`container` / `container_start` with
  `fields.privileged`, `fields.mounts`) events yet. The corresponding rules
  also match the `insmod`/`modprobe`/`docker run` process command lines, which
  work today; the event-based branches are written against the documented
  vocabulary and wait for an emitter.
* `app-health-check-failing` and `app-restart-loop` group by `fields.check` /
  `fields.app` / `service.name`; no health-check collector exists yet, the
  field names are a proposal (see requests).
* Behavioural detections are hints (default confidence 0.25–0.4, configurable) and need a learning
  period before they fire.

## Requests to MASTER

1. `detections.system_id` is `NOT NULL` in `0001_init.sql`, while events (and
   therefore `Detection.system_id`) carry `Option<Uuid>`. The server must fill
   it from the authenticated agent before storing, or the column should become
   nullable for detections created from server-side sources.
2. Please add to the action vocabulary in `ilios-core::event` docs:
   `kernel` → `module_load` (fields: `module`, `path`, `signed`), and
   `container` → `container_start`/`container_create`/`container_stop` with
   `fields.image`, `fields.privileged` (bool), `fields.host_pid` (bool),
   `fields.cap_add` (list), `fields.mounts` (list of `src:dst`). The built-in
   rules already use these names.
3. Application health events: suggest `fields.check` (check name) for
   `health_ok`/`health_failed`/`api_unavailable` and `fields.app` for
   `app_restart`, so the built-in availability rules group correctly.
4. The server should call `Engine::tick(Utc::now())` periodically (e.g. every
   30 s) — absence rules (`agent-stopped-not-restarted`) only fire from `tick`.
