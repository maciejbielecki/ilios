# ILIOS plugin development guide

Third-party ILIOS modules are **plugins**: a WebAssembly module plus a
manifest, packaged as a signed `.ilpkg` file and executed by the server in a
sandbox. This guide covers everything needed to write, package, sign, test and
ship one.

Reference implementation: `crates/ilios-plugin/guest/` (the guest SDK in
`src/sdk.rs` and the example plugin *Execution from watched directories* in
`src/lib.rs`). Host implementation: `crates/ilios-plugin`.

---

## 1. What a plugin can and cannot do

| | |
|---|---|
| Runs | on the ILIOS **server**, once per installed plugin, inside a `wasmi` WebAssembly interpreter |
| Input | each event (the JSON form of `ilios_core::Event`) the server routes to it, plus its settings |
| Output | **detection plugins**: detections; **enrichment plugins**: tags and fields for the event |
| Host API | exactly one function: `ilios.log(level, ptr, len)` |
| No access to | files, network, clock, randomness, environment, processes, other plugins, the database |
| Limits | memory (64 MiB), CPU per call (fuel), input/output size, log volume — see §7 |

A plugin is a pure function of *(settings, events seen so far)*. If you need
data the event does not carry, it is not available in ABI v1 (see §10).

## 2. Manifest reference (`manifest.json`)

`manifest.json` is an `ilios_core::ModuleManifest` plus a `plugin` section.
Unknown top-level keys are rejected (`$schema` is tolerated for editor
support).

```json
{
  "id": "acme.exec_from_dir",
  "name": "Execution from watched directories",
  "version": "1.0.0",
  "description": "One or two sentences shown in the module list.",
  "kind": "detection",
  "dependencies": [],
  "config_schema": { "type": "object", "properties": { "directories": { "type": "array", "items": { "type": "string" } } },
                     "required": ["directories"], "additionalProperties": false },
  "default_settings": { "directories": ["/tmp/"] },
  "enabled_by_default": false,
  "capabilities": ["detection.process_execution"],
  "permissions": [],
  "docs": "Markdown: what it detects, settings, false-positive notes.",
  "plugin": { "abi_version": 1, "entry": "plugin.wasm", "plugin_kind": "detection" }
}
```

| field | rules |
|---|---|
| `id` | unique, lowercase `[a-z0-9._-]`, ≤ 96 chars, no leading/trailing dot. **Must not** start with a built-in prefix: `windows.` `linux.` `agent.` `core.` `detect.` `ai.` `notify.` `report.`. Use your organisation as prefix (`acme.`). |
| `name` | non-empty, ≤ 128 characters |
| `version` | semver `x.y.z[-pre][+build]` |
| `description` | ≤ 4 KiB |
| `kind` | `detection` or `integration` |
| `platforms` | must be empty (plugins run on the server) |
| `dependencies` | `[{id, version, optional}]`; `version` is a Cargo-style semver requirement (`1.2` = `^1.2`, `>=0.1, <2`, empty = any). Required dependencies are enabled first; optional ones only affect ordering when present. Cycles are rejected. |
| `config_schema` | JSON Schema (draft 2020-12 by default; `$schema` may select another draft), ≤ 256 KiB, self-contained (**external `$ref`s are never fetched**). `format` is asserted. The UI renders the configuration form from it. |
| `default_settings` | JSON object that must validate against `config_schema` |
| `enabled_by_default` | whether a fresh install is enabled (it still needs a verified signature) |
| `capabilities` | ≤ 64 ids `[a-z0-9._-]`; informational for plugins |
| `permissions` | **must be empty** — ABI v1 grants no permissions |
| `docs` | Markdown, ≤ 64 KiB |
| `plugin.abi_version` | `1` |
| `plugin.entry` | plain file name `[A-Za-z0-9._-]` ending in `.wasm`, ≤ 64 chars |
| `plugin.plugin_kind` | `detection` (may only return detections) or `enrichment` (may only return `enrich`) |

## 3. ABI v1

### Exports

| export | signature | |
|---|---|---|
| `memory` | 32-bit linear memory | required |
| `ilios_abi_version` | `() -> i32` | must return `1` |
| `ilios_alloc` | `(len: i32) -> i32` | allocate `len` bytes for host input; return 0 on failure |
| `ilios_dealloc` | `(ptr: i32, len: i32)` | free a block from `ilios_alloc` or an output block |
| `ilios_init` | `(ptr: i32, len: i32) -> i64` | settings JSON in → `{"ok": bool, "error"?: string}` |
| `ilios_on_event` | `(ptr: i32, len: i32) -> i64` | event JSON in → output JSON (below) |
| `ilios_health` | `() -> i64` | optional: `{"state": "healthy"\|"degraded", "detail"?: string}` |

Return values of type `i64` are packed as `(ptr << 32) | len` of a UTF-8 JSON
document in linear memory.

### Memory protocol

1. The host calls `ilios_alloc(len)` and writes the input (`len` bytes) there.
2. The host calls the entry point with `(ptr, len)`. The guest must **not**
   free the input.
3. After the call the host frees the input with `ilios_dealloc(ptr, len)`.
4. The guest returns an output block it allocated with the *same allocator*;
   the host copies it and frees it with `ilios_dealloc(out_ptr, out_len)`.

All four steps of one call share one fuel budget.

### Imports

Only `ilios.log(level: i32, ptr: i32, len: i32)` may be imported. Levels:
0 trace, 1 debug, 2 info, 3 warn, 4 error (others are treated as info).
Messages are UTF-8 (invalid bytes are replaced), control characters become
spaces, messages longer than 1 KiB are truncated, and at most 16 messages per
call are kept (the host records how many were dropped). Any other import —
WASI, `env.*`, imported memories/tables/globals — makes the plugin fail to
load. Do not log secrets or full events.

### `ilios_on_event` output

```json
{
  "detections": [
    {
      "rule_id": "exec_from_dir",
      "title": "Process executed from a watched directory",
      "severity": "high",
      "confidence": 0.6,
      "summary": "miner (pid 4242) was started from /tmp/.x/miner ...",
      "group_key": "exec_from_dir:web-01:/tmp/",
      "context": { "exe": "/tmp/.x/miner", "pid": 4242 }
    }
  ],
  "enrich": { "tags": ["geo.eu"], "fields": { "geo.country": "DE" } }
}
```

Validation is strict; any violation makes the call fail (and counts as a
plugin failure):

| item | rule |
|---|---|
| top level | only `detections` and `enrich`; both optional |
| `detections` | ≤ 32 per event; **only for `plugin_kind = detection`** |
| `rule_id` | `[A-Za-z0-9._:-]{1,128}` |
| `title` | 1..=256 characters, no control characters |
| `severity` | exactly one of `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | finite number in `0.0..=1.0` |
| `summary` | required, ≤ 4096 bytes, no control characters except `\n` `\t` |
| `group_key` | optional, 1..=256 bytes, no control characters; detections with the same key are grouped |
| `context` | optional JSON **object**, ≤ 16 KiB serialized |
| `enrich` | **only for `plugin_kind = enrichment`**; `tags` ≤ 32 × `[A-Za-z0-9._:-]{1,64}`; `fields` ≤ 32 keys `[A-Za-z0-9._-]{1,64}`, ≤ 32 KiB total |
| unknown keys | rejected everywhere |

## 4. SDK walkthrough (Rust)

The SDK is a single file you copy into your crate:
`crates/ilios-plugin/guest/src/sdk.rs`.

```toml
# Cargo.toml
[package]
name = "acme-plugin"
version = "1.0.0"
edition = "2024"

[workspace]            # standalone project

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[profile.release]
opt-level = "s"
lto = true
codegen-units = 1
panic = "abort"        # a panic becomes a wasm trap, which the host isolates
strip = true
```

```rust
// src/lib.rs
pub mod sdk;                       // the copied SDK file, must be named `sdk` at the crate root
use sdk::{Detection, Output, Plugin, Severity, log, lookup_str};
use serde_json::Value;

pub struct MyPlugin { needle: String }

impl Plugin for MyPlugin {
    fn init(settings: Value) -> Result<Self, String> {
        let needle = settings["needle"].as_str().ok_or("needle is required")?.to_lowercase();
        log::info("initialised");
        Ok(MyPlugin { needle })
    }

    fn on_event(&mut self, event: &Value) -> Output {
        let cmd = lookup_str(event, "process.cmdline").unwrap_or("").to_lowercase();
        if !cmd.contains(&self.needle) {
            return Output::default();
        }
        Output {
            detections: vec![Detection {
                rule_id: "needle".into(),
                title: "Suspicious command line".into(),
                severity: Severity::Medium,
                confidence: 0.5,
                summary: format!("command line contains {:?}", self.needle),
                group_key: None,
                context: None,
            }],
            ..Output::default()
        }
    }
}

export_plugin!(MyPlugin);
```

`export_plugin!` generates all ABI exports (only when compiling for
`wasm32`), so the same crate can be unit-tested natively with `cargo test` —
see the tests at the bottom of the example plugin. `init` is called again on
every configuration change (with a fresh instance), so keep all state in the
plugin struct.

The event is the JSON form of `ilios_core::Event`: `category`, `action`,
`severity`, `host`, `message`, and optional sections `process`, `file`,
`network`, `auth`, `service`, `registry`, `actor`, `source`, `fields`, `tags`.
Use `sdk::lookup(event, "process.exe")` with the same dotted paths detection
rules use. Fields may be missing or redacted by the agent's privacy policy —
always handle `None`.

Build:

```
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
# → target/wasm32-unknown-unknown/release/acme_plugin.wasm
```

Do **not** target `wasm32-wasip1`: WASI imports are refused. Other languages
work as long as the module implements the exports in §3 and imports nothing
but `ilios.log`.

## 5. Packaging

An `.ilpkg` is a gzip-compressed ustar archive with a flat layout:

| entry | |
|---|---|
| `manifest.json` | required |
| `<plugin.entry>` | required, the wasm module |
| `README.md` | optional, UTF-8, ≤ 256 KiB |
| `signature.json` | added by signing |

Nothing else is accepted: no directories, links, symlinks, devices, PAX/GNU
extension headers, paths with separators or `..`, hidden or duplicate files,
or unknown names. Limits: package ≤ 32 MiB, ≤ 4 entries, ≤ 40 MiB
decompressed (headers included), wasm ≤ 16 MiB, manifest ≤ 1 MiB.

```
ilios-plugin pack ./my-plugin-dir -o acme.ilpkg
```

`pack` reads `manifest.json`, the wasm file named in `plugin.entry` and the
optional `README.md` from the directory, validates the manifest and writes a
deterministic archive.

## 6. Signing and trust

```
ilios-plugin keygen -o acme.key        # writes acme.key (secret) and acme.key.pub
ilios-plugin sign acme.ilpkg --key acme.key
ilios-plugin verify acme.ilpkg --trusted acme.key.pub
```

* Algorithm: Ed25519. Public keys are base64 of the raw 32-byte key — the
  format stored in `trusted_signers.public_key` (add it via
  `POST /api/v1/modules/signers`).
* Signed message: `"ILIOS-PLUGIN-V1" || 0x00 || sha256(manifest.json) || sha256(wasm)`.
  `README.md` is not signed (it is never executed).
* `signature.json`: `{"algorithm": "ed25519", "key_id": "<hex sha256 of the raw public key>", "signature": "<base64>"}`.
* Verification result (`modules.signature_status`): `verified`, `unsigned`,
  `invalid` (malformed or does not match the content), `untrusted_signer`
  (unknown **or revoked** key).
* **Only `verified` plugins are ever instantiated.** Unsigned and untrusted
  packages can be installed but stay disabled and cannot be enabled
  (`PATCH /modules/{id}` refuses). Revoking a signer makes every plugin it
  signed untrusted.
* Protect the secret key file like any signing key (on Linux `keygen` creates
  it with mode 0600; on Windows restrict its ACL yourself). Rotate by adding
  the new public key as a signer, re-signing, then revoking the old key.

## 7. Limits and failure handling

| limit | default |
|---|---|
| linear memory | 64 MiB (`memory.grow` beyond it returns -1; a larger *initial* memory fails to load) |
| fuel per call | 100 000 000 (≈ instructions) for each `init`, `on_event` and `health` call |
| input JSON | 1 MiB (larger events are not sent; this does not count against the plugin) |
| output JSON | 256 KiB |
| tables / table elements | 1 / 10 000 |
| call depth | 1 000 |
| log | 16 messages per call, 1 KiB each |
| module structure | ≤ 10 000 functions, ≤ 1 000 globals/data/element segments, 1 memory |
| consecutive failures before auto-disable | 5 |

A **failure** is a trap (including Rust panics with `panic = "abort"`),
running out of fuel, an ABI violation (bad pointer, oversize output) or
invalid output. On failure the call returns an error, health becomes
`degraded`, and the instance is discarded; the next call gets a fresh
instance initialised with the last settings (counted as a restart). A
successful call resets the failure streak. After 5 consecutive failures the
plugin is **disabled automatically** and stays disabled until an operator
re-enables it. A failing `ilios_init` (`{"ok": false}`) puts the plugin in
`failed` state.

## 8. Security model

* **Trust boundary 1 — the package.** Parsing is in memory with hard limits;
  no file is ever extracted to disk. Nothing executes before the signature is
  verified against the operator's trusted signers.
* **Trust boundary 2 — the sandbox.** `wasmi` validates the module (and
  rejects 64-bit memories and multi-memory); no WASI and no ambient
  authority; the only host function bounds-checks its arguments. Memory and
  CPU are capped per plugin; the host never panics on guest behaviour.
* **Trust boundary 3 — the output.** Everything a plugin returns is strictly
  validated before the server uses it; plugin detections enter the normal
  incident pipeline and are attributed to the plugin.
* Settings are validated against the manifest schema before they reach the
  plugin. Do not put secrets into plugin settings — plugins cannot use the
  network anyway.
* Plugins see event data, which can contain personal data (user names,
  command lines) subject to the agent privacy policy. Do not log event content.
* The `--danger-allow-unsigned` CLI switch (`SignaturePolicy::DangerAllowUnsigned`
  in the library) exists only for local development; the server never uses it.
  Even with it, packages whose signature is *invalid* are refused.

## 9. Testing with the CLI

```
# 1. unit-test the logic natively
cargo test
# 2. build, pack, run in the real sandbox against sample events
cargo build --release --target wasm32-unknown-unknown
ilios-plugin pack ./pkgdir -o dev.ilpkg
ilios-plugin run dev.ilpkg --events events.jsonl --settings settings.json --danger-allow-unsigned
# 3. sign and run exactly as the server would
ilios-plugin sign dev.ilpkg --key acme.key
ilios-plugin run dev.ilpkg --events events.jsonl --trusted acme.key.pub
ilios-plugin inspect dev.ilpkg            # manifest, sha256, signer key id, imports/exports
```

`events.jsonl` holds one `ilios_core::Event` JSON object per line (export
events from the ILIOS UI/API or write them by hand; `id`, `ts`,
`observed_at`, `os`, `module`, `category` and `action` are required). `run`
prints one JSON line per event — `{"line", "event_id", "output"}` or
`{"line", "event_id", "error"}` — and writes plugin logs and the final health
to stderr. `--fuel` and `--memory-mib` override the limits. Set
`ILIOS_LOG=debug` for host diagnostics.

The ILIOS repository rebuilds its example with
`pwsh crates/ilios-plugin/guest/build.ps1` (or `sh .../build.sh`), which also
refreshes `crates/ilios-plugin/tests/fixtures/exec_from_dir/`.

## 10. Not available in ABI v1

No access to other events, incidents, assets or threat-intelligence data; no
persistence across server restarts; no outbound calls; no scheduling/timers;
one event per call (no batches). These are deliberate; requests for a v2 ABI
should describe the use case.
