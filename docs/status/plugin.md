# Status: work package PLUGIN (`crates/ilios-plugin`)

Owner paths: `crates/ilios-plugin/**`, `docs/modules/**`, `docs/status/plugin.md`.

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| Manifest validation for any module (`validate_module_manifest`) | verified | unit tests `manifest::tests::*` (Windows + Linux) | core `validate()` + semver, bounded text/lists, dependency requirements, schema compiles, defaults validate |
| Plugin manifest (`PluginManifest`) | verified | `manifest::tests::rejects_bad_manifests` (16 cases) | unknown keys rejected; reserved prefixes, platforms, permissions, ABI version, entry name |
| Settings validation (`validate_settings`, `CompiledSchema`) | verified | `schema::tests::*` | boon 0.6 (draft 2020-12 default), external `$ref` never loaded (tested http + file URLs), format assertions on, JSON-Pointer violation paths |
| Dependency resolution (`resolve_enable_order`, `required_by`) | verified | `deps::tests::*` | semver requirements (Cargo syntax), missing/mismatch/cycle/duplicate/invalid errors, optional deps, deterministic topological order |
| Lifecycle state machine (`Lifecycle` → `ModuleHealth`) | verified | `lifecycle::tests::*`, sandbox tests | installed → enabled → running ↔ degraded → failed/disabled, auto-disable after N failures |
| `.ilpkg` format (tar.gz) parse/build | verified | `package::tests::*` | in-memory, limits (size, entries, decompressed, per entry), traversal/absolute/backslash names, symlink/hardlink/dir/PAX rejected, duplicates/unknown rejected, zip-bomb style inputs, 400 random garbage inputs without panic |
| Ed25519 signing / verification (`verify`) | verified | `signature::tests::verify_matrix`, `tests/sandbox.rs::signature_policy_gates_instantiation`, e2e | valid / tampered manifest / tampered wasm / wrong key (forged key_id) / untrusted / revoked / unsigned / malformed |
| Sandbox (`PluginHost`, `LoadedPlugin`) on wasmi 2.0 | verified | `tests/sandbox.rs` (14 tests) | fuel stops infinite loop, memory cap (grow denied, oversize initial memory refused), forbidden imports (WASI, env, wrong `ilios.log` signature, imported memory/table/global), missing/wrong exports, ABI version, trap isolation + fresh instance, malformed/oversize/out-of-bounds output, auto-disable, log rate limit/truncation/bounds check, guest health |
| Signature gate | verified | sandbox + e2e + CLI tests | `load` refuses everything but `Verified`; `SignaturePolicy::DangerAllowUnsigned` (opt-in) still refuses `Invalid` |
| ABI v1 output validation | verified | `abi::tests::*`, sandbox tests | strict serde (`deny_unknown_fields`), severity names, confidence range, sizes, kind separation (detection vs enrichment) |
| Guest SDK + example plugin (`guest/`) | verified | `cargo test` in `guest/` (native, 2 tests, Windows); built for `wasm32-unknown-unknown`; fixture used by e2e/CLI tests on both OSes | fixture: `tests/fixtures/exec_from_dir/` (140 KB wasm, imports only `ilios.log`) |
| End-to-end pack → sign → verify → load → init → on_event | verified | `tests/e2e.rs` (4 tests incl. 2000-event run, fixture drift check) | |
| CLI `ilios-plugin` (keygen, pack, sign, verify, inspect, run) | verified | `tests/cli.rs::cli_end_to_end` | `verify` exit 0 only when verified, 2 otherwise; `run` refuses unverified unless `--danger-allow-unsigned` |
| Docs | implemented, not verified | reviewed by the author | `docs/modules/PLUGIN_DEVELOPMENT.md`, `docs/modules/MODULE_CONTRACT.md` |
| Server integration (install/enable API, persistence of health, routing events to plugins) | not implemented | — | belongs to the SERVER package; API summary below |

Test counts (`cargo test -p ilios-plugin`): 29 unit + 14 sandbox + 4 e2e + 1 CLI = **48**, all passing on
Windows (x86_64-pc-windows-gnu) and Linux (WSL Ubuntu). `cargo clippy -p ilios-plugin --all-targets`: no warnings.
Dependency policy: `cargo tree -p ilios-plugin -e normal` lists no `aws-lc*`, `openssl*`, `native-tls`, no `ring`
and no C-compiled crates.

## Reproduce

```
cargo test -p ilios-plugin                                  # Windows
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-plugin         # Linux
cargo clippy -p ilios-plugin --all-targets
pwsh crates/ilios-plugin/guest/build.ps1                     # rebuild example wasm + refresh fixture (or guest/build.sh)
cd crates/ilios-plugin/guest && cargo test                   # native unit tests of the example plugin
```

## Public API used by the server

* `validate_module_manifest(&ModuleManifest)`, `validate_settings(&ModuleManifest, &Value) -> Result<(), SchemaError>`
  (`SchemaError::violations()` → `[{path, message}]`).
* `resolve_enable_order(&[ModuleManifest], &[&str]) -> Resolution {order, pulled_in, notes}`,
  `required_by(&all, &enabled, id)`.
* `Package::parse(&bytes)` → `manifest()`, `manifest_bytes()`, `sha256()` (for `modules.sha256`),
  `verify(&[TrustedSigner]) -> SignatureStatus` (`as_db_str()` → `modules.signature_status`;
  `Verified{signer.id}` → `modules.signer_id`). `TrustedSigner {id, name, public_key, revoked_at}` mirrors
  `trusted_signers`.
* `PluginHost::load(&bytes, &signers, Limits::default()) -> LoadedPlugin`; `plugin.init(&settings)`,
  `plugin.on_event(&Event) -> PluginOutput {detections, enrich}`, `plugin.health() -> ModuleHealth`,
  `plugin.lifecycle().auto_disabled()`, `plugin.take_logs()`, `plugin.disable(reason)` / `enable()`.
  Calls are synchronous and CPU-bound: run on a blocking thread.
* `signature::decode_public_key` to validate keys submitted to `POST /modules/signers`.

## Known limitations

* The sandbox is an interpreter (`wasmi`): CPU-heavy plugins are slower than with a JIT; the fuel budget
  (default 100 M per call) bounds latency per event. No wall-clock timeout exists in addition to fuel.
* Plugin state is in-memory only; after a trap the instance is re-created and re-initialised (state is lost).
* `README.md` inside a package is not covered by the signature (it is never executed; display it as untrusted text).
* Example plugin unit tests (`guest/`) were run natively on Windows only; the built wasm is exercised on both OSes.
* JSON Schema validation uses `boon`; schema keywords it does not implement are not enforced (it covers draft
  2020-12 fully per its documentation — not independently audited here).

## Requests to MASTER

* `ilios_core::ModuleKind` has no plugin/enrichment kind; plugins currently must declare `detection` or
  `integration`. If an `enrichment` kind is wanted in the UI, add it to the core enum (no change needed here
  beyond accepting it).
* Server package: when persisting plugin detections, namespace `rule_id` with the plugin id
  (e.g. `plugin:<module_id>:<rule_id>`) so plugin rules cannot collide with built-in rule ids.
* No dependency installed in WSL for this package.
