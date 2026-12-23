# Developing ILIOS

This page explains how to build and test ILIOS on Windows and Linux, how the
repository is organised and where to add new collectors, notification
providers, LLM providers and REST sections. Engineering rules are in
[CONTRIBUTING.md](../../CONTRIBUTING.md); read them first. Third-party
modules (signed WebAssembly plugins) are covered separately in
[../modules/PLUGIN_DEVELOPMENT.md](../modules/PLUGIN_DEVELOPMENT.md) and
[../modules/MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md).

## 1. Prerequisites

* Stable Rust toolchain, 1.88 or newer (workspace `rust-version`).
* A C compiler (bundled SQLite and `ring`). No `protoc`, OpenSSL, CMake or
  NASM are needed: protobuf is compiled with `protox`, TLS is rustls + ring.
* Node.js 20+ and npm for the UI (`web/`).
* PostgreSQL 14+ for the server's integration tests and manual runs.
* Windows: the reference setup uses the GNU toolchain
  (`x86_64-pc-windows-gnu`); the MSVC target is also supported by the build
  rules and `scripts/build/build-release.ps1 -Target x86_64-pc-windows-msvc`.
* Optional: WSL2 with an Ubuntu distro for Linux builds and tests from a
  Windows workstation.

## 2. Repository layout

| Path | Contents |
|---|---|
| `Cargo.toml` | workspace, shared dependency versions, profiles |
| `crates/ilios-core` | event model, module manifest/capability/health types, collector traits, agent payloads, RBAC (`rbac.rs`) |
| `crates/ilios-proto` | `proto/ilios/agent/v1/agent.proto` + generated code |
| `crates/ilios-pki` | CA, certificates, CSR, TLS configs, Ed25519 signing, enrollment bundle, `secure_fs` |
| `crates/ilios-server` | server binary; `src/api/*` REST sections, `src/grpc` agent services, `src/pipeline`, `src/ai_service`, `src/notify_service`, `src/plugins`, `migrations/`, `config/server.example.toml`, `tests/` |
| `crates/ilios-detect` | detection engine; `rules/builtin/{common,linux,windows}/*.yml` |
| `crates/ilios-ai` | LLM providers (`src/provider/*`), router, privacy, prompts, output validation, tasks |
| `crates/ilios-notify` | channels (`src/providers/*`), config schemas, policies, throttle/dedup |
| `crates/ilios-plugin` | `.ilpkg` format, signatures, wasmi sandbox, `ilios-plugin` CLI, `guest/` SDK + example |
| `crates/ilios-agent` | agent binary: runtime, buffer, transport, IPC, privacy, update, `service/` (Linux/Windows), `dist/` (units, example config) |
| `crates/ilios-collectors` | `agent.*` collectors (both OSes) |
| `crates/ilios-platform-linux` | `linux.*` collectors (`#![cfg(target_os = "linux")]`) |
| `crates/ilios-platform-windows` | `windows.*` collectors (`#![cfg(windows)]`) |
| `crates/ilios-winres` | build-time helper used by the `build.rs` of `ilios-server` and `ilios-agent` to embed a Windows `VERSIONINFO` resource |
| `web/` | React + TypeScript UI (Vite) |
| `deploy/` | Dockerfile, Compose files, server systemd unit |
| `packaging/` | deb, rpm, Windows MSI and install scripts |
| `scripts/build` | release builds, dependency-policy check, third-party licence texts |
| `scripts/install`, `scripts/ops` | Linux install scripts; backup, restore, upgrade, update publishing |
| `scripts/e2e` | end-to-end helpers |
| `scripts/test` | tests of `scripts/ops` and of the package scripts with stand-ins for the server, services and PostgreSQL (`ops-linux.sh` as an ordinary user, `ops-windows.ps1`) |
| `scripts/dev` | WSL helpers, rule vocabulary check |
| `docs/` | documentation; `docs/status/*` are the per-package as-built status files |

## 3. Building

Build per crate (`-p`), not the whole workspace at once; several crates are
OS-specific and compile to nothing on the other OS.

```sh
cargo build -p ilios-server
cargo build -p ilios-agent
cargo build -p ilios-plugin
cargo check -p ilios-agent --no-default-features     # agent without the agent.* collectors
```

The UI:

```sh
cd web
npm ci
npm run typecheck && npm run lint && npm test
npm run build        # -> web/dist, served by the server (http.static_dir)
```

Linux from a Windows workstation (WSL distro "Ubuntu", target dir
`/root/ilios-target`, so it never fights with the Windows `target/`):

```powershell
pwsh scripts/dev/wsl-cargo.ps1 build -p ilios-agent
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-platform-linux
pwsh scripts/dev/wsl-run.ps1 "systemctl status postgresql --no-pager"
```

Release builds (web UI built in a scratch copy, the checkout's `web/` is not
touched):

```sh
scripts/build/build-release.sh [--out DIR] [--target TRIPLE] [--web-dist DIR] [--no-archive] [--no-locked]
```

```powershell
pwsh scripts/build/build-release.ps1 [-Target x86_64-pc-windows-msvc] [-WebDist web\dist]
```

Packages: `packaging/deb/build-deb.sh`, `packaging/rpm/build-rpm.sh`,
`packaging/windows/build-msi.ps1` (WiX 5 .NET tool, installed into
`dist\.tools\wix` if missing). Dependency policy (no aws-lc, OpenSSL or
native-tls; `openssl-probe` allowed): `scripts/build/check-deps.sh`.

CI definitions exist in `.github/workflows/ci.yml` and `release.yml`
([../status/devops.md](../status/devops.md)).

**Code style.** `rustfmt.toml` sets `max_width = 140` and
`use_small_heuristics = "Max"`. The CI style steps

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

now pass locally on Windows. (CONTRIBUTING.md asks contributors to build and
test with `-p <crate>` during normal work; the workspace-wide commands are the
CI checks.) `.gitattributes` keeps LF line endings for shell scripts, Linux
packaging files, YAML, TOML and `.proto` files on Windows checkouts.

**Third-party notices.** `THIRD-PARTY-NOTICES.md` in the repository root is
generated by `pwsh scripts/dev/gen-third-party-notices.ps1` from `cargo tree`
and `docs/legal/npm-dependencies.tsv` (component, version, SPDX licence; no
full licence texts). Regenerate it after changing dependencies.

**Project address.** The repository URL is written in these places; a fork that
publishes its own builds changes all of them: `repository` in
the root `Cargo.toml` (inherited by every crate), `HOMEPAGE` in
`packaging/deb/build-deb.sh`, `URL:` in both `packaging/rpm/*.spec` files,
`ARPURLINFOABOUT` and `ARPHELPLINK` in both `packaging/windows/wix/*.wxs` files,
`Documentation=` in the three systemd units (`deploy/systemd/` and
`crates/ilios-agent/dist/`; the agent embeds its two), the image labels in
`deploy/docker/Dockerfile`, `web/package.json`, and `README.md`,
`CONTRIBUTING.md` and `docs/security/SECURITY.md`.

**Third-party licence texts.** `scripts/build/gen-third-party-licenses.mjs`
writes `THIRD-PARTY-LICENSES.txt` with the verbatim licence and notice files of
every third-party crate and bundled npm package:

```sh
node scripts/build/gen-third-party-licenses.mjs --out THIRD-PARTY-LICENSES.txt [--web <dir>] [--check]
```

`--web` is a directory with `package-lock.json` and an installed `node_modules`
(default `web/`; run `npm ci` there first). The release builds
(`build-release.ps1` / `.sh`) run it, so the file is generated at release time
and is not committed. Packages that ship no licence file are listed at the end
without invented text; the current numbers and the handling of those packages
are in [../legal/LICENSE_REVIEW.md](../legal/LICENSE_REVIEW.md).

**Windows version resource.** `crates/ilios-winres` (no external dependencies)
serializes a `VERSIONINFO` resource itself, because `windres` / `rc.exe` are
not reliably available: a COFF object for `*-windows-gnu` targets, a `.res`
file for MSVC targets, linked only into the executables. It sets
`FileDescription`, `ProductName` and `LegalCopyright` (no `CompanyName`, no
icon). Any failure is a build error. Verified on `x86_64-pc-windows-gnu` only;
the MSVC link has not been run.

## 4. Tests

```sh
cargo test -p <crate>
pwsh scripts/dev/wsl-cargo.ps1 test -p <crate>      # the same on Linux
cargo clippy -p <crate> --all-targets
```

**Test database.** Server integration tests need PostgreSQL. Each test creates
its own `ilios_test_<random>` database, runs the migrations and drops it. The
admin connection comes from `ILIOS_TEST_DATABASE_URL` (default
`postgres://ilios:ilios_dev_only@127.0.0.1:5432/postgres`); the role needs
`CREATEDB`. When no database is reachable, these tests print `SKIPPED` and
pass — check the output. Never point tests at a database you care about.

`TestServer::restart()` (`crates/ilios-server/tests/integration/common.rs`)
stops a test server and starts a new one on the same database and data
directory (new ports, in-memory state rebuilt), for tests of behaviour that
must survive a service restart, for example
`behavior_and_vuln_switches_apply_and_survive_restart`.

```sh
# Linux / WSL, once
sudo -u postgres psql -c "CREATE ROLE ilios LOGIN CREATEDB PASSWORD 'ilios_dev_only'"
sudo -u postgres createdb -O ilios ilios
```

Other test kinds:

* `crates/ilios-platform-linux/tests/live.rs`: gated live tests,
  `ILIOS_LIVE_TESTS=1`, as root.
* `crates/ilios-detect`: every built-in rule carries `tests:` cases that run
  in `cargo test -p ilios-detect`; throughput test:
  `cargo test -p ilios-detect --release --test throughput -- --nocapture`.
* `crates/ilios-plugin/guest`: the example plugin's native tests
  (`cd crates/ilios-plugin/guest && cargo test`); rebuild the wasm fixture with
  `guest/build.ps1` or `guest/build.sh`.
* `scripts/dev/check-rule-vocabulary.ps1`: lists `action`/`tags` values used
  by built-in rules that no emitting crate contains.

Diagnostic examples:

```sh
cargo run -p ilios-collectors --example collect -- agent.metrics metrics.json 5
cargo run -p ilios-platform-windows --example win_probe [-- --run 60]
pwsh scripts/dev/wsl-run.ps1 "/root/ilios-target/debug/examples/linux_probe --run linux.auth --secs 60"
cargo run -p ilios-ai --example llm_check -- --kind ollama --base-url http://127.0.0.1:11434 --model <model>
cargo run -p ilios-notify --example notify_send -- channel.json [--test]
```

## 5. Running locally

```powershell
cargo build -p ilios-server
.\target\debug\ilios-server.exe config example > dev-server.toml   # edit data_dir, database url, static_dir = "web/dist"
.\target\debug\ilios-server.exe --config dev-server.toml config check
.\target\debug\ilios-server.exe --config dev-server.toml run
```

Then `POST /api/v1/setup`, log in, create a system and an enrollment token
(see [../install/INSTALL.md §7](../install/INSTALL.md#7-first-start-and-first-run-setup)),
and run an agent with its own config and state directory:

```powershell
.\target\debug\ilios-agent.exe --config dev-agent.toml enroll --bundle-file .\bundle.txt
.\target\debug\ilios-agent.exe --config dev-agent.toml run
```

A minimal `dev-agent.toml` sets `state_dir` to a scratch directory and
`privilege_mode = "single"`. The agent CLI also has `status`, `modules` and
`collect --module <id>` for quick checks.

UI development: `cd web && npx vite` serves the UI with a proxy to the API
(see `web/vite.config.ts` for the target). Every text a person reads goes
through `t()` and gets a Polish entry: see [TRANSLATION.md](TRANSLATION.md).

## 6. End-to-end scripts (`scripts/e2e`)

| Script | Purpose |
|---|---|
| `windows-msi.ps1` | installs the MSIs for real: previous version, an update that fails (the old version must come back), update, uninstall. Needs Administrator and a throwaway computer; CI runs it against the latest release |
| `watch-runner.ps1` | runs beside `windows-msi.ps1` in CI: writes down memory, disk, processor and network, and stops ILIOS when the runner is about to be lost, so that the log survives |
| `bootstrap.ps1 -BaseUrl <url> -OutDir <dir> [-SystemName e2e] [-MaxUses 10]` | on a fresh server: first admin (random password stored in `<OutDir>/admin.json`), login, one system, one enrollment token; writes `ca.pem`, `cookies.txt`, `csrf.txt`, `bundle.txt` |
| `api.ps1 -BaseUrl <url> -Dir <dir> <METHOD> <path> [json]` | authenticated REST call with the session from `bootstrap.ps1` |
| `linux-server.sh <server-binary> <data-root> <database-url> [http-port] [grpc-port] [static-dir]` | runs a server natively on Linux in the foreground (defaults 10443 / 10444) |
| `linux-agent.sh <agent-binary> <state-root> <bundle-file> [name]` | enrolls (if needed) and runs a Linux agent in the foreground |
| `linux-scenarios.sh` | harmless activity on a Linux host (as root) that built-in rules should detect; cleans up after itself |
| `webhook-receiver.mjs [port] [file]` | local HTTP receiver that appends one JSON line per request (notification checks) |
| `mock-llm.mjs [port] [file]` | OpenAI-compatible stand-in model (default port 18090) that logs every request; proves the AI wiring (provider, routing, prompt, validation, verification, storage), not model quality |
| `ai-check.ps1 -BaseUrl <url> -Dir <dir> -LlmUrl <url> -Model <name> [-Verifier <name>] [-Kind openai_compatible] [-IncidentRef <ref>] [-ProviderName e2e-local] [-ExternalName e2e-external] [-Settings <json>] [-TimeoutSecs 120]` | end-to-end check of the AI layer against a running server and any OpenAI-compatible endpoint (a local model server or `mock-llm.mjs`); needs a client dir from `bootstrap.ps1` and at least one incident |

Typical run: start a server (`linux-server.sh` or the Windows binary), run
`bootstrap.ps1`, start an agent with `bundle.txt`, run `linux-scenarios.sh`,
then inspect incidents with `api.ps1 ... GET "/incidents"`.

## 7. Extending ILIOS

Keep the rules from CONTRIBUTING.md: no fake success, honest capability
reporting, both OSes verified, no new TLS backends, document what you add in
the relevant `docs/` page.

### 7.1 A new agent collector

1. Decide where it belongs: `crates/ilios-collectors` (works on both OSes,
   id `agent.<name>`), `crates/ilios-platform-linux` (`linux.<name>`) or
   `crates/ilios-platform-windows` (`windows.<name>`).
2. Implement `ilios_core::Collector`: `manifest()` (id, version,
   description, JSON Schema for settings, `default_settings`, capabilities,
   permissions, Markdown docs), `probe()` (one honest `Capability` per
   declared capability: `supported | limited | unavailable | not_implemented`,
   with mechanism and detail) and `run()` (honour cancellation in every loop,
   keep state under the provided state directory, parse settings strictly).
   Implement the matching domain interface if there is one
   (`ProcessMonitor`, `FileSystemMonitor`, ...).
3. Register it: `ilios_collectors::collectors()` in
   `crates/ilios-collectors/src/lib.rs`, or the platform adapter's
   `collectors()` list. The agent picks up both through
   `Registry::builtin()` in `crates/ilios-agent/src/runtime.rs`.
4. Emit events with the existing `category`/`action` vocabulary
   ([../architecture/EVENT_VOCABULARY.md](../architecture/EVENT_VOCABULARY.md));
   new actions must be added there and to the `event.rs` documentation.
   Apply the privacy policy to command lines and raw records, and never emit
   secrets.
5. Elevation: in separated mode the agent places a module in the helper when
   its manifest permissions mention root/Administrator, `CAP_*`, audit, ETW,
   eBPF or the Security event log (word matching, see
   [../status/agent-core.md](../status/agent-core.md)). Word the permissions
   accordingly.
6. Tests on both OSes where applicable; try it standalone with
   `ilios-agent collect --module <id>` and `ilios-agent modules`.
7. If detection rules should use the new events, add rules with `tests:` to
   `crates/ilios-detect/rules/builtin` and run
   `scripts/dev/check-rule-vocabulary.ps1`.

### 7.2 A new notification provider

1. Add `crates/ilios-notify/src/providers/<kind>.rs` implementing the
   `Channel` trait (`kind`, `send`, `test`), using the shared HTTP helper
   (`src/http.rs`) so retries, `Retry-After`, timeouts, the address policy
   and error redaction apply. Never put a secret in an error message.
2. Register the kind in `build_channel_with()` (`src/providers/mod.rs`) and
   describe its configuration in `channel_kinds()` (`src/config.rs`): JSON
   Schema with titles, defaults and secret markers (`x-secret`,
   `writeOnly`, `format: "password"`), so `validate_config`,
   `mask_secrets` and `merge_secrets` work and the UI renders the form.
3. The server stores the kind in `notification_channels.kind`, which has a
   `CHECK (kind IN (...))` constraint in
   `crates/ilios-server/migrations/0001_init.sql`: a new kind needs a new
   migration that relaxes the constraint.
4. `notify_modules()` creates the `notify.<kind>` manifest automatically from
   the catalog; check `manifests_are_valid`.
5. Test against an in-process mock (see `tests/providers.rs`), and with a
   real service through `examples/notify_send.rs` if you can.

### 7.3 A new LLM provider

1. If the service speaks the OpenAI Chat Completions protocol, no new adapter
   is needed: use kind `openai_compatible`. Otherwise add
   `crates/ilios-ai/src/provider/<name>.rs` implementing `LlmProvider` on top
   of `http::HttpCore` (retries, error classification, key redaction,
   redirects not followed). Do not add tools/function calling: the request
   type has no such field by design.
2. Add a `ProviderKind` variant (`src/config.rs`, serde name = stored kind),
   its catalog entry in `provider_kinds()` (label, default base URL,
   `needs_api_key`, `is_local_default`) and the match arm in
   `build_provider_with()` (`src/provider/mod.rs`).
3. `llm_providers.kind` also has a `CHECK` constraint in `0001_init.sql`: add
   a migration.
4. Test request shapes and error handling against a mock (see
   `tests/providers.rs`); verify against the real endpoint with
   `examples/llm_check.rs` and record the result in the status file.

### 7.4 A new REST section

1. Create `crates/ilios-server/src/api/<section>.rs` with
   `pub fn router() -> Router<AppState>`; write paths relative to `/api/v1`.
2. Merge it in `api::router()` (`src/api/mod.rs`); it then inherits the
   timeout, body limit, rate limit, generic audit and security headers.
   Long uploads or upgrades go in `untimed_router()`.
3. Guard every handler with `Authorized<perm::X>` (or `AuthContext` +
   `ctx.require(...)`); use `ctx.require_session()` for interactive-only
   operations. New permissions belong in `crates/ilios-core/src/rbac.rs`.
4. Use `crate::error::{Json, Query, Path}` extractors and `ApiResult` /
   `ApiError` constructors so errors use the envelope; validation errors are
   `422 validation_failed` with `details.fields`.
5. Audit every state change inside the transaction with
   `audit::append(&mut tx, &auth.audit("<thing>.<verb>").target(..))`.
6. Paginate with `api::common::PageParams` / `Paginated`; time windows with
   `time_window(...)`; bind every value (`sqlf!` only for SQL structure).
7. Publish bus events (`DomainEvent`) for anything the UI should refresh;
   each variant declares the permission the WebSocket hub requires.
8. Register runtime settings with `state.settings.register(...)`.
9. Add an integration test under `crates/ilios-server/tests/` and document
   the routes in [../api/REST.md](../api/REST.md).

### 7.5 Detection rules

Rule language: [../admin/ADMIN_GUIDE.md §5](../admin/ADMIN_GUIDE.md#5-detection)
and the `ilios-detect` crate documentation (`cargo doc -p ilios-detect --open`).
Built-in rules need a description, MITRE ids, impact, response,
false-positive notes and at least one must-fire and one must-not-fire test
case.

### 7.6 Plugins

See [../modules/PLUGIN_DEVELOPMENT.md](../modules/PLUGIN_DEVELOPMENT.md)
(guest SDK, `ilios-plugin keygen | pack | sign | verify | inspect | run`) and
[../modules/MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md).
