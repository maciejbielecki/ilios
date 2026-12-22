# ILIOS module contract (built-in modules)

This document is binding for every built-in module: agent collectors
(`windows.*`, `linux.*`, `agent.*`) and server modules (`core.*`, `detect.*`,
`ai.*`, `notify.*`, `report.*`). Third-party plugins follow the same manifest
and health rules plus the sandbox rules in
[PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md).

The code form of this contract is `crates/ilios-core/src/module.rs`
(manifest, capabilities, health) and `crates/ilios-core/src/platform.rs`
(collector interfaces). Registry logic (validation, settings, dependencies,
lifecycle) lives in `crates/ilios-plugin` and is shared by server and tools.

## 1. Manifest

Every module returns a static `ModuleManifest` (cheap, side-effect free):

| field | meaning / rule |
|---|---|
| `id` | stable, dotted lowercase `[a-z0-9._-]`, ≤ 96 chars; prefix by where it runs (table below). Never rename an id: configuration, health and detections are keyed by it. |
| `name`, `description` | human-readable; name ≤ 128 chars, description ≤ 4 KiB |
| `version` | semver of the module (bump minor on new settings/capabilities, major on breaking settings changes) |
| `kind` | `core`, `agent`, `windows`, `linux`, `detection`, `integration`, `ai`, `reporting` |
| `platforms` | OS families the module can run on; empty = platform independent (server modules) |
| `dependencies` | `[{id, version, optional}]`, semver requirement in Cargo syntax (`1.2` = `^1.2`; empty = any) |
| `config_schema` | JSON Schema (draft 2020-12 default) of the `settings` object; self-contained; the UI renders the form from it — give every property a `title`/`description` and sensible bounds |
| `default_settings` | object that validates against `config_schema`; must be a safe, working configuration |
| `enabled_by_default` | whether the module runs without explicit configuration |
| `capabilities` | best-case capability ids `[a-z0-9._-]` (e.g. `process.creation`, `auth.ssh`, `file.integrity`) |
| `permissions` | privileges needed, e.g. `root`, `administrator`, `read:/var/log/audit`, `eventlog:Security`, `net:outbound` |
| `docs` | Markdown: what is collected, requirements, privacy impact, limitations |

| prefix | runs in | crate |
|---|---|---|
| `windows.*` | agent (Windows) | `ilios-platform-windows` |
| `linux.*` | agent (Linux) | `ilios-platform-linux` |
| `agent.*` | agent (both) | `ilios-collectors` |
| `core.*`, `detect.*`, `ai.*`, `notify.*`, `report.*` | server | built-in server modules |
| anything else | server sandbox | third-party plugin |

`ilios_plugin::validate_module_manifest(&manifest)` enforces all structural
rules (including that the schema compiles and the defaults validate). Every
module crate should have a unit test calling it for each manifest it ships.

## 2. Capabilities and the honesty rule

`manifest.capabilities` is the *best case*. What a module can do **on this
host, now** is reported by `probe()` as `Vec<Capability>`:

| status | use when |
|---|---|
| `supported` | implemented **and** working on this host with the current privileges |
| `limited` | working with reduced fidelity (polling instead of tracing, partial privileges); `detail` says what is missing and how to get full support |
| `unavailable` | implemented, but not usable here (missing privilege, kernel feature, service, data source); `detail` explains |
| `not_implemented` | part of the interface but not implemented in this version |

**Honesty rule:** never report `supported` for anything that is not
implemented and verified working on the host. No placeholder that reports
success, no invented data. `detail` is mandatory unless `supported`; set
`requires_privilege` (`Capability::privileged()`) when full support needs
root/Administrator/SYSTEM; set `mechanism` (`etw`, `eventlog`, `inotify`,
`auditd`, `procfs`, `polling`, ...). The UI shows these values verbatim.

## 3. Health

Modules report `ModuleHealth` (`state`, `detail`, `since`, counters, last
event/error timestamps). Agent collectors use the `HealthHandle` in their
`CollectorContext`:

| state | meaning |
|---|---|
| `stopped` | not started (installed or enabled but not running) |
| `starting` | starting up |
| `healthy` | running normally |
| `degraded` | running with reduced functionality or recurring errors — `detail` says why |
| `failed` | crashed or could not start; the runtime retries with backoff |
| `disabled` | disabled by configuration (or automatically after repeated failures) |
| `unavailable` | cannot run on this host at all |

Rules: call `health.healthy()` once collection really works (not before the
data source is open); `health.degraded(why)` when part of the data is missing;
`health.error(msg)` for non-fatal errors (it keeps the state and counts);
return `Err` from `run` for fatal errors. Never put secrets or full event
contents into `detail`.

## 4. Lifecycle

`ilios_plugin::Lifecycle` implements the shared state machine and renders it
as `ModuleHealth`:

```
installed --enable--> enabled --start--> running <--success-- degraded
                         ^                  |  ^                 |
                         +------stop--------+  +----failure------+
                      failed <--fail-- (enabled | running | degraded)
   failed --start--> running   (counted as a restart)
   any --disable--> disabled --enable--> enabled
   degraded --N consecutive failures--> disabled (auto_disabled = true)
```

| lifecycle state | `ModuleHealth.state` |
|---|---|
| installed, enabled | `stopped` |
| running | `healthy` |
| degraded | `degraded` |
| failed | `failed` |
| disabled | `disabled` |

Agent collectors are driven by the agent runtime: `manifest()` → `probe()`
→ `run(ctx)` until `ctx.cancel`; returning `Ok(())` after cancellation is a
clean stop; returning early or with `Err` marks the module `failed` and it is
restarted with backoff; a configuration change cancels the running instance
and calls `run` again with the new settings.

Server modules are enabled in dependency order:
`ilios_plugin::resolve_enable_order(&all_manifests, &ids_to_enable)` returns
the start order (dependencies first), the dependencies it pulled in and notes
about optional dependencies; it fails with a precise error for missing
modules, version mismatches and cycles. Before disabling or uninstalling a
module, `ilios_plugin::required_by(&all, &enabled, id)` lists the enabled
modules that require it.

## 5. Configuration

* Settings are a JSON object described by `config_schema`.
* Configuration is layered `global → system → agent` (`module_configs`); the
  most specific scope that configures a module takes precedence over broader
  ones, and the manifest's `default_settings` apply when no scope configures
  it (the exact merge semantics of settings objects are defined by the server
  work package; the effective result is always schema-validated). The
  server computes the effective `AgentRuntimeConfig` (module id →
  `ModuleSettings {enabled, settings}`) and bumps `agents.config_version`;
  agents apply it without restart.
* **Every** settings value is validated with
  `ilios_plugin::validate_settings(&manifest, &settings)` before it is stored
  or delivered (the server does this on every change; errors carry JSON
  Pointer paths for the UI).
* Collectors read settings with `ctx.parse_settings::<MyConfig>()` into a
  `#[serde(deny_unknown_fields)]` struct whose defaults match
  `default_settings`, and must still treat values defensively (bounds,
  existence of paths).
* Secrets (API tokens for notification channels, LLM keys) are never part of
  module settings returned to the UI; they belong in the server's secret
  storage.

## 6. Writing an agent collector

1. Pick the domain interface(s): `ProcessMonitor`, `FileSystemMonitor`,
   `NetworkMonitor`, `AuthenticationMonitor`, `ServiceMonitor` or
   `EventCollector` — all extend `ilios_core::Collector`.
2. Implement `manifest()`: id with the correct prefix, schema + defaults,
   best-case capabilities, permissions, docs.
3. Implement `probe(&ProbeEnv)`: inspect the host (`env.host`,
   `env.privilege`, `env.settings`) and return one `Capability` per
   capability id with an honest status. Probing must be fast and must not
   start collection.
4. Implement `run(CollectorContext)`:
   * parse settings with `ctx.parse_settings()` (return
     `CollectorError::Config` on error);
   * open the data source; on missing privileges return
     `CollectorError::PermissionDenied` / `Unavailable` (or degrade if partial
     data is still possible);
   * call `ctx.health.healthy()` once events flow;
   * build `Event::new(module_id, category, action)` with the normalized
     sections; apply the privacy policy (`ctx.cmdline(...)`,
     `ctx.privacy.collect_raw`, user names);
   * emit with `ctx.sink.emit(ev).await` (back-pressure) or `try_emit` /
     `blocking_emit` from OS callback threads;
   * persist cursors/baselines only under `ctx.state_dir`;
   * save a read position through `CursorKeeper` (never directly): it writes the
     position once the events before it are stored; give records with a permanent
     identity a repeatable event id (`record_event_id`);
   * stop promptly when `ctx.cancel` fires and return `Ok(())`.
5. Register the collector in the platform crate's `PlatformAdapter`
   (`collectors()` and the typed accessor) — `None` for an interface means the
   corresponding capabilities must not be reported.
6. Tests: manifest validation (`validate_module_manifest`), a probe test that
   asserts no `supported` capability without the mechanism, and an
   integration test that drives `run` with a real data source on that OS.
   Record what was verified in your package's status file.

Minimal skeleton:

```rust
use async_trait::async_trait;
use ilios_core::*;

pub struct HostsFileWatcher;

#[async_trait]
impl Collector for HostsFileWatcher {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new("agent.hosts_file", "Hosts file watcher", "0.1.0",
                                        ModuleKind::Agent, "Reports changes of the hosts file.");
        m.capabilities = vec!["file.integrity".into()];
        m
    }

    async fn probe(&self, _env: &ProbeEnv) -> Vec<Capability> {
        // Honest: polling only, no kernel notification in this example.
        vec![Capability::limited("file.integrity", "polling", "checked every 60 s; changes in between are merged")]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        ctx.health.healthy();
        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {
                    // compare hash, emit Event::new("", EventCategory::File, "file_modify") on change
                }
            }
        }
    }
}
```

## 7. Server modules

Built-in server modules follow the same manifest/settings/health rules. They
are stored in `modules` with `source = 'builtin'` and
`signature_status = 'builtin'`; plugins use `source = 'plugin'` and the
signature status from `ilios_plugin::verify`. A plugin may only be enabled
when its status is `verified` (enforced by `PATCH /modules/{id}` and by
`PluginHost::load`, which refuses anything else).
