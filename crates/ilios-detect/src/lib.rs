//! # ilios-detect — the ILIOS detection engine
//!
//! A deterministic, pure library (no I/O, no wall clock: time comes from event
//! timestamps or an explicitly passed `now`). It turns normalized
//! [`ilios_core::Event`]s into [`Detection`]s using
//!
//! * **rules** written in YAML (this page is the language reference),
//! * **behavioural analysis** ([`behavior`]) — per-entity baselines,
//! * **threat intelligence** ([`ti`]) — indicator matching,
//!
//! and provides **suppression** matching ([`suppress`]), **vulnerability**
//! matching of software inventory against OSV advisories ([`vuln`]), a
//! built-in rule pack ([`builtin_rules`]) and module manifests
//! ([`detection_modules`]).
//!
//! ```
//! use ilios_detect::{validate, Engine, EngineConfig};
//! use ilios_core::{AuthInfo, Event, EventCategory, Outcome};
//!
//! let rule = validate(r#"
//! id: ssh-bruteforce
//! name: SSH brute force
//! severity: high
//! category: credential_access
//! mitre: [T1110.001]
//! title: "{{count}} failed SSH logins from {{auth.src_ip}} on {{host}}"
//! detect:
//!   threshold:
//!     where: {category: authentication, action: login_failed, auth.service: sshd}
//!     group_by: [auth.src_ip]
//!     count: 5
//!     window: 5m
//! "#).expect("valid rule");
//!
//! let mut engine = Engine::new(EngineConfig { behavior: None, ..Default::default() });
//! assert!(engine.set_rules(vec![rule]).is_empty());
//! let mut hits = Vec::new();
//! for i in 0..8 {
//!     let mut ev = Event::new("linux.journald", EventCategory::Authentication, "login_failed")
//!         .outcome(Outcome::Failure)
//!         .auth(AuthInfo { service: Some("sshd".into()), src_ip: Some("203.0.113.5".into()), ..Default::default() });
//!     ev.host = "web1".into();
//!     ev.ts = chrono::DateTime::UNIX_EPOCH + chrono::Duration::seconds(i);
//!     hits.extend(engine.process(&ev));
//! }
//! assert_eq!(hits.len(), 1); // one burst, one detection
//! assert_eq!(hits[0].title, "5 failed SSH logins from 203.0.113.5 on web1");
//! ```
//!
//! # Rule language
//!
//! A rule is one YAML document. Unknown keys, wrong types, unknown field
//! paths, invalid regexes and bad templates are rejected by [`validate`] with
//! the 1-based source line of the problem ([`Diagnostic`]).
//!
//! ## Top-level keys
//!
//! | key | required | meaning |
//! |-----|----------|---------|
//! | `id` | yes | stable slug: `[a-z0-9][a-z0-9._-]*`, ≤ 96 chars |
//! | `name` | yes | human-readable name |
//! | `description` | no | what the rule detects and why it matters |
//! | `severity` | yes | `info`, `low`, `medium`, `high`, `critical` |
//! | `category` | yes | incident category, snake_case: `credential_access`, `persistence`, `execution`, `defense_evasion`, `privilege_escalation`, `discovery`, `lateral_movement`, `command_and_control`, `exfiltration`, `impact`, `availability`, `policy_violation`, … |
//! | `os` | no | `windows`, `linux` or `any` (default): events of other OS families are not evaluated |
//! | `mitre` | no | ATT&CK ids: `T1059`, `T1059.001`, `TA0002` |
//! | `tags` | no | free labels copied to detections |
//! | `enabled` | no | default `true` |
//! | `confidence` | no | 0..1, default `0.7` |
//! | `title` | yes | template, see *Templates* |
//! | `summary` | no | template; defaults to `description` |
//! | `potential_impact`, `recommended_response` | no | text copied to detections |
//! | `false_positives` | no | list of known benign causes |
//! | `references`, `author` | no | documentation |
//! | `group_by` | no | event fields that extend the incident grouping key |
//! | `detect` | yes | exactly one of `match`, `threshold`, `sequence`, `absence` |
//! | `tests` | no | embedded test cases, see *Tests* |
//!
//! ## Field paths
//!
//! Conditions, `group_by`, `by`, `distinct` and templates reference event data
//! by the dotted JSON path of [`ilios_core::Event`]: top-level `id`, `ts`,
//! `observed_at`, `agent_id`, `system_id`, `os`, `host`, `module`, `category`,
//! `action`, `outcome`, `severity`, `message`, `tags`, `raw`; sections
//! `actor.*`, `process.*`, `file.*`, `network.*`, `auth.*`, `service.*`,
//! `registry.*`, `source.*` (with exactly the field names of the core
//! structs, e.g. `process.cmdline`, `auth.src_ip`, `source.code`); and
//! `fields.<key>[.<nested>…]` for source-specific extras such as
//! `fields.EventID`. Keys of `fields` may contain dots themselves (collectors
//! emit e.g. `db.engine`, `secret.type`): `fields.db.engine` first looks up the
//! literal key `db.engine`, then shorter prefixes with nested objects.
//! Paths are checked when the rule is loaded, so a typo like
//! `process.commandline` is an error, not a silent non-match. A field that is
//! absent or `null` never matches (except with `exists: false` / under `not`).
//!
//! ## Conditions
//!
//! A condition is a mapping. Every entry must hold (implicit AND):
//!
//! ```yaml
//! category: process                       # equals (case-insensitive)
//! action: [process_start, script_execution] # a list means "in"
//! process.cmdline|contains: " -enc "      # field|operator: value
//! any:                                    # OR over a list of conditions
//!   - process.name: powershell.exe
//!   - process.exe|endswith: '\pwsh.exe'
//! not:                                    # negation of a condition
//!   process.user|in: [SYSTEM, root]
//! all:                                    # explicit AND (to repeat any/not)
//!   - any: [{process.cmdline|contains: x}, {process.cmdline|contains: y}]
//!   - any: [{process.parent_name: a}, {process.parent_name: b}]
//! ```
//!
//! A list of conditions in place of a mapping is an AND. A key has the form
//! `path[|transform][|operator][|cs]`:
//!
//! | operator | value | true when (for some element of the field) |
//! |----------|-------|-------------------------------------------|
//! | *(none)*, `equals`/`eq` | scalar or list | equal to one value (numbers compare numerically) |
//! | `in` | list | same as `equals` with a list |
//! | `contains`, `contains_any` | string or list | contains any of the strings |
//! | `contains_all` | list | contains all of the strings |
//! | `startswith`, `endswith` | string or list | starts/ends with any of them |
//! | `regex`/`re` | pattern or list | any pattern matches (unanchored; Rust `regex` syntax) |
//! | `glob` | glob or list | whole value matches a glob (`*` any sequence incl. separators, `?` one char) |
//! | `cidr` | CIDR or list | value is an IPv4/IPv6 address inside a network (`10.0.0.0/8`, `fe80::/10`, IPv4-mapped IPv6 handled) |
//! | `gt`, `gte`, `lt`, `lte` | number | numeric comparison (numeric strings are parsed) |
//! | `exists` | `true`/`false` | the field is present (and not null / an empty list) |
//!
//! * String comparison is **case-insensitive by default**; append `|cs` for
//!   case-sensitive matching (`process.cmdline|contains|cs: IEX`).
//! * **Arrays** (e.g. `tags`, `network.dns_answers`, list-valued `fields.*`)
//!   match if any element matches.
//! * **Transforms** change the value before the operator: `len` (length in
//!   characters), `entropy` (Shannon entropy, bits per character) — both
//!   produce numbers for `gt`/`gte`/`lt`/`lte`/`equals` — and `basename`
//!   (last `/` or `\` path component): `network.dns_query|len|gte: 60`,
//!   `process.exe|basename|in: [nc, ncat]`.
//! * To test for absence write `field|exists: false`; a `null` value is an
//!   error.
//!
//! Regexes are compiled once with size limits (catastrophic patterns are
//! rejected at load time; matching is linear-time), so user-supplied rules
//! cannot stall the engine.
//!
//! ## Detection kinds
//!
//! ### `match` — stateless
//!
//! ```yaml
//! detect:
//!   match:
//!     category: process
//!     action: process_start
//!     process.cmdline|regex: '(?:curl|wget)\b.*\|\s*(?:ba|z|da)?sh\b'
//! ```
//!
//! Every matching event produces a detection; repeated hits share a
//! `group_key` and therefore attach to the same incident.
//!
//! ### `threshold` — counting in a sliding window
//!
//! ```yaml
//! detect:
//!   threshold:
//!     where: {category: network, action: connection_open, network.direction: inbound}
//!     group_by: [network.src_ip]     # one counter per value combination
//!     distinct: network.dst_port     # optional: count distinct values instead of events
//!     count: 20                      # fire when count >= 20 …
//!     window: 1m                     # … within this window (s, m, h, d)
//!     cooldown: 10m                  # optional: quiet time that re-arms the group (default = window)
//!     across_hosts: false            # optional: count over all hosts (default: per system+host)
//! ```
//!
//! A group fires **once** when the threshold is reached. While the activity
//! continues it is *extended*, not re-fired: a follow-up detection with the
//! same `group_key` (context `extension: true`, cumulative `count`) is
//! emitted only when the cumulative count doubles (2×, 4×, 8× …), so a burst
//! of 10 000 failed logins yields about a dozen detections, not thousands.
//! After `cooldown` without matching events the group re-arms. Events older
//! than the group's window (relative to its newest event) are ignored
//! (`EngineStats::late_events_dropped`); moderately out-of-order events within
//! the window are counted.
//!
//! ### `sequence` — ordered steps
//!
//! ```yaml
//! detect:
//!   sequence:
//!     window: 10m                    # from the first step to the last
//!     by: [auth.user, auth.src_ip]   # correlation key (same values in every step)
//!     across_hosts: false            # default: same system and host
//!     cooldown: 30m                  # optional: suppress repeats per key (default = window)
//!     steps:
//!       - name: failures
//!         where: {category: authentication, action: login_failed}
//!         count: 5                   # optional, default 1
//!       - name: success
//!         where: {category: authentication, action: login_success}
//! ```
//!
//! Steps must occur in order (an event earlier than the completion of the
//! previous step does not advance the sequence). A step may correlate on
//! different fields with its own `by` list of the same length, e.g. a
//! service's `service.exe` in step 1 and `process.exe` in step 2. Events
//! missing a correlation field are ignored by that step. One partial run is
//! tracked per key.
//!
//! ### `absence` — something expected did not happen
//!
//! ```yaml
//! detect:
//!   absence:
//!     trigger: {category: application, action: app_restart}
//!     expected: {category: application, action: health_ok}
//!     within: 5m
//!     by: [fields.app]
//! ```
//!
//! Fires when a `trigger` event is not followed by an `expected` event with
//! the same key (and host) within `within`. Every host is looked at by itself:
//! the detection comes when the host's own events are past the deadline by the
//! out-of-order tolerance, or from [`Engine::tick`] when the deadline has
//! passed by that much and nothing has arrived from the host for that long.
//!
//! ## Templates
//!
//! `title` and `summary` interpolate `{{dotted.field}}` from the triggering
//! event (lists are joined with `,`; absent values render as `?`; control
//! characters are replaced and values truncated) and these context names:
//! `count`, `threshold`, `window`, `distinct_field`, `distinct_count`,
//! `distinct_sample` (up to 20 sorted distinct values, comma-separated),
//! `group` (`field=value, …` of the correlation key), `first_ts`, `last_ts`,
//! `steps`, `within`, plus `rule.id` and `rule.name`.
//!
//! ## Grouping (`group_key`)
//!
//! `group_key = rule:<id>:<hash(rule id, system, host, correlation values,
//! rule group_by values)>` (system/host omitted for `across_hosts`). Hits with
//! the same key belong to the same ongoing incident.
//!
//! ## Tests
//!
//! ```yaml
//! tests:
//!   - name: encoded command fires
//!     expect: 1                      # exact number of detections
//!     events:
//!       - category: process
//!         action: process_start
//!         process: {name: powershell.exe, cmdline: "powershell -enc SQBFAFgA..."}
//!   - name: port scan
//!     expect: 1
//!     events:
//!       - category: network
//!         action: connection_open
//!         network: {src_ip: 198.51.100.7, dst_port: 1}
//!         repeat: 25                 # expand into 25 events …
//!         every: 1s                  # … one second apart (default 1s)
//!         increment: [network.dst_port]  # numbers +i, strings get i appended
//! ```
//!
//! Test events are partial [`ilios_core::Event`] JSON (unknown keys are
//! errors). Defaults: `ts` = 2026-01-05T10:00:00Z (a Monday) for the first
//! event and +1 s for each following one (override with `at: 90s` offset or
//! an explicit RFC 3339 `ts`), `host: test-host`, `module: test`, `os` = the
//! rule's `os` (else `linux`), fixed `system_id`/`agent_id`, deterministic
//! `id`. [`run_rule_tests`] executes them; [`test_rule`] runs a rule against
//! arbitrary events (server dry-run).
//!
//! # Engine
//!
//! [`Engine::set_rules`] hot-reloads (state of rules whose logic is unchanged
//! is kept), rules are pre-indexed by the `category`/`action` values their
//! conditions require and filtered by `os`, state is bounded (see
//! [`EngineLimits`], counters in [`EngineStats`]) and output order is
//! deterministic: rule detections ordered by rule id, then threat-intel
//! matches, then behavioural detections. Detection ids are derived from the
//! rule, group key and triggering event, so reprocessing the same events
//! yields the same ids.

pub mod behavior;
mod cond;
pub mod detection;
mod diag;
mod engine;
mod field;
mod modules;
mod rule;
mod sigma;
pub mod suppress;
mod template;
mod testing;
pub mod ti;
mod util;
pub mod vuln;
mod yaml;

mod builtin;

pub use behavior::{BehaviorConfig, BehaviorEngine, BehaviorState};
pub use builtin::{builtin_rule_sources, builtin_rules};
pub use cond::{Condition, Op, Predicate, Transform};
pub use detection::{Detection, DetectionSource};
pub use diag::Diagnostic;
pub use engine::{Engine, EngineConfig, EngineLimits, EngineStats, RuleLoadError};
pub use field::{FieldPath, KNOWN_PATHS, Scalar};
pub use modules::detection_modules;
pub use rule::{Absence, Detect, MAX_WINDOW_SECS, Rule, RuleTest, Sequence, SequenceStep, Threshold, validate};
pub use sigma::{MAX_SIGMA_DOCUMENTS, SigmaBudget, SigmaDocument, convert_sigma, convert_sigma_within};
pub use suppress::{Suppression, SuppressionSet};
pub use template::{CONTEXT_NAMES, Template};
pub use testing::{TestFailure, run_rule_tests, test_rule};
pub use ti::{Indicator, IndicatorError, IndicatorKind, ThreatIntel};
pub use vuln::{Advisory, Finding, InstalledPackage, match_packages, parse_osv, parse_osv_many};
