# Event model and vocabulary

This document describes the normalized event that every ILIOS collector emits,
what the server does with it at ingestion, and the complete
`category` / `action` vocabulary that the shipped collectors actually emit. It
was compiled by reading the emitting code. Where a status file or the
`event.rs` doc table says something different, the code is documented and the
difference is listed in [section 10](#10-differences-between-code-and-other-documents).

Related documents:

* [ARCHITECTURE.md](ARCHITECTURE.md), section 3 (event model, design contract)
* [../modules/MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md) (how a module builds and emits events)
* [../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md) (detection rule language)
* As-built status per team: [../status/collectors.md](../status/collectors.md),
  [../status/platform-linux.md](../status/platform-linux.md),
  [../status/platform-windows.md](../status/platform-windows.md),
  [../status/agent-core.md](../status/agent-core.md),
  [../status/detect.md](../status/detect.md)

Verification state matters here. Some emitters exist in code but have not been
exercised on a real host (for example the Windows Security channel, Sysmon,
`linux.auditd`, `linux.containers`, kernel module load/taint). Those are marked
"not verified" below, following the status files. Nothing in this document
upgrades a status.

---

## 1. The `Event` struct

Source: `crates/ilios-core/src/event.rs`. The JSON serialization of
`ilios_core::Event` is the single format used in the agent's SQLite buffer, in
the gRPC `SendEvents` envelope, in `events.data` on the server, and by the
detection engine, the AI layer and the UI.

### 1.1 Top-level fields

| JSON key | Rust type | Required on the wire | Meaning |
|---|---|---|---|
| `id` | UUID | yes | UUIDv7 created by the producer (`Uuid::now_v7()`). Ingestion is idempotent on it. |
| `ts` | RFC 3339 UTC timestamp | yes | When the event happened on the host. |
| `observed_at` | RFC 3339 UTC timestamp | yes | When the agent collected it (may be later than `ts`). |
| `agent_id` | UUID, optional | no | Stamped by the server from the mTLS identity. Never trusted from the wire. |
| `system_id` | UUID, optional | no | Stamped by the server from the agent record. |
| `os` | `OsFamily` | yes | `windows` or `linux`. Overwritten by the server from the agent record. |
| `host` | string | no (default `""`) | Hostname. Filled by the agent's `EventSink` when a collector leaves it empty; overwritten by the server with the registered hostname when that is non-empty. |
| `module` | string | yes | Producing module id, e.g. `windows.eventlog`, `agent.fim`, `agent.core`. |
| `category` | `EventCategory` | yes | High-level category (section 1.3). |
| `action` | string | yes | Normalized verb, lowercase snake_case (sections 4 and 5). |
| `outcome` | `Outcome` | no (default `unknown`) | `success`, `failure`, `unknown`. |
| `severity` | `Severity` | no (default `info`) | Producer-suggested severity. Detections may raise the effective severity. |
| `message` | string | no (default `""`) | One-line human-readable summary. |
| `actor` | object, optional | no | Identity that performed the action (1.2). |
| `process` | object, optional | no | Process section (1.2). |
| `file` | object, optional | no | File section (1.2). |
| `network` | object, optional | no | Network section (1.2). |
| `auth` | object, optional | no | Authentication section (1.2). |
| `service` | object, optional | no | Service / unit section (1.2). |
| `registry` | object, optional | no | Windows registry section (1.2). |
| `metrics` | array of `MetricSample` | no | Numeric samples. Only meaningful for `category = metric`. |
| `source` | object, optional | no | Where the record came from inside the host (1.2). |
| `fields` | object (string → any JSON) | no | Source-specific extra fields without a normalized home (section 7). |
| `tags` | array of strings | no | Free-form labels such as `persistence`, `lolbin` (section 7.4). |
| `raw` | string, optional | no | Original raw record. Only present when the privacy policy has `collect_raw = true`. |

### 1.2 Sections

All section fields are optional (`Option<…>`) unless marked "required". Absent
values are omitted from the JSON.

**`actor`** (`Actor`)

| Field | Meaning |
|---|---|
| `user` | User name. |
| `domain` | Windows domain / Linux realm. |
| `id` | Linux uid or Windows SID, as a string. |
| `effective_id` | Effective uid / elevated token, when different from `id`. |
| `session` | Logon / session id (Windows LogonId, Linux audit session id, logind session). |

**`process`** (`ProcessInfo`)

| Field | Type | Meaning |
|---|---|---|
| `pid`, `ppid` | u32 | Process and parent id. |
| `name` | string | Image / comm name, e.g. `powershell.exe`, `sshd`. |
| `exe` | string | Full executable path. |
| `cmdline` | string | Full command line. Removed or redacted by the privacy policy. |
| `cwd` | string | Working directory. |
| `user` | string | Account the process runs as. |
| `parent_name`, `parent_exe`, `parent_cmdline` | string | Parent process details. |
| `sha256` | string | Lowercase hex SHA-256 of the executable, when computed. |
| `integrity` | string | Windows integrity level / Linux capability summary. |
| `elevated` | bool | Admin token / euid 0. |
| `start_time` | timestamp | Process start time. |
| `exit_code` | i64 | Exit code (Linux: `128 + signal` when killed by a signal). |
| `container_id` | string | Container the process belongs to. |

**`file`** (`FileInfo`)

| Field | Type | Meaning |
|---|---|---|
| `path` | string, **required** | File path. |
| `old_path` | string | Previous path for renames. |
| `size` | u64 | Size in bytes. |
| `sha256`, `old_sha256` | string | Current hash and hash before the change. |
| `owner` | string | Owner (Linux user name or uid; `agent.fim` uses `uid:gid` form on Linux). |
| `mode`, `old_mode` | string | Linux octal mode (`0644`) or a Windows attribute summary (`ARCHIVE`, `READONLY\|HIDDEN`, ...). |
| `executable` | bool | File is, or looks like, an executable or script. |
| `mtime` | timestamp | Modification time. |

**`network`** (`NetworkInfo`)

| Field | Type | Meaning |
|---|---|---|
| `direction` | string | `inbound`, `outbound`, `listen` (Linux netfilter logs also use `forward`). |
| `protocol` | string | `tcp`, `udp`, `icmp`, `dns`, `http`, ... |
| `src_ip`, `src_port`, `dst_ip`, `dst_port` | string / u16 | Endpoints. See the listener note in section 10. |
| `dst_host` | string | Destination host name. |
| `bytes_sent`, `bytes_received` | u64 | Traffic counters. |
| `dns_query` | string | Queried name. |
| `dns_answers` | array of strings | Answers. |
| `state` | string | TCP state (`ESTABLISHED`, `LISTEN`, ...). |
| `interface` | string | Network interface. |

**`auth`** (`AuthInfo`)

| Field | Meaning |
|---|---|
| `user` | Account that was authenticated (the target), as opposed to `actor`. |
| `domain` | Domain of that account. |
| `method` | `password`, `publickey`, `kerberos`, `ntlm`, `sudo`, `polkit`, ... |
| `service` | Authenticating service: `sshd`, `sudo`, `su`, `login`, `pkexec`, `polkit`, `systemd-logind`, a PAM service name, a database engine id, ... |
| `logon_type` | Windows logon type as a string (`2`, `3`, `10`, ...). |
| `src_ip`, `src_port`, `src_host` | Origin of the attempt. |
| `reason` | Failure reason / status text. |
| `target_user` | For sudo / su / runas / pkexec: the account switched to. |
| `command` | For sudo / pkexec: the command that was run (subject to `collect_cmdline`). |

**`service`** (`ServiceInfo`)

| Field | Meaning |
|---|---|
| `name` | **Required.** Service or unit name (`sshd.service`, `WinDefend`). |
| `display_name` | Display name / unit description. |
| `state`, `previous_state` | `running`, `stopped`, `failed`, `starting`, `stopping`, `paused`, ... |
| `start_type` | `auto`, `manual`, `disabled` / `enabled`, `static`, `masked`. |
| `exe` | Binary path / first `ExecStart`. |
| `account` | Account the service runs as. |
| `pid` | Service process id. |

**`registry`** (`RegistryInfo`)

| Field | Meaning |
|---|---|
| `key` | **Required.** Full key path, e.g. `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`. |
| `value_name`, `value_type` | Value name and type (`REG_SZ`, ...). |
| `value_data`, `old_value_data` | New and previous data (capped). |

**`metrics[]`** (`MetricSample`)

| Field | Meaning |
|---|---|
| `name` | **Required.** Dotted metric name, e.g. `cpu.usage_pct`. |
| `value` | **Required.** `f64`. |
| `unit` | Unit, omitted when empty (`percent`, `bytes`, `bytes/s`, `count`, `ms`, ...). |
| `labels` | String map, e.g. `{"mount": "/"}`, `{"iface": "eth0"}`, `{"core": "3"}`. |

**`source`** (`EventSource`)

| Field | Meaning |
|---|---|
| `kind` | **Required.** Collection mechanism. Values actually used: section 6.2. |
| `name` | Channel / unit / file / watched root / socket, e.g. `Security`, `sshd.service`, `/var/log/auth.log`. |
| `provider` | Windows provider name, syslog identifier, or the database engine / log source name. |
| `code` | Native event code: Windows Event ID, audit record types, Docker action, journald `MESSAGE_ID`. |
| `record_id` | Native record id or cursor for traceability. |

### 1.3 Enumerations and their JSON names

`OsFamily` (`rename_all = "lowercase"`): `windows`, `linux`.

`Severity` (`rename_all = "lowercase"`, ordered; stored as `smallint` 0–4 in the
`events.severity` column):

| JSON | Numeric | Also parsed from |
|---|---|---|
| `info` | 0 | `informational` |
| `low` | 1 | |
| `medium` | 2 | `moderate` |
| `high` | 3 | |
| `critical` | 4 | |

`Outcome` (`rename_all = "lowercase"`): `success`, `failure`, `unknown` (default).

`EventCategory` (`rename_all = "snake_case"`), 19 values:

| JSON | Purpose (from the rustdoc) |
|---|---|
| `process` | Process start/stop, privilege change, script/shell execution. |
| `file` | File create/modify/delete/rename/permission change, integrity violations. |
| `network` | Connections, listeners, DNS, traffic metadata, firewall decisions. |
| `authentication` | Logon/logoff, SSH, sudo, Kerberos, failed authentication. |
| `account` | User/group creation, deletion, membership or privilege changes. |
| `service` | Windows services / systemd units: state and configuration changes. |
| `scheduled_task` | Windows Scheduled Tasks, cron, systemd timers. |
| `registry` | Windows registry changes. |
| `database` | Database audit events. |
| `application` | Availability, health checks, restarts, application errors. |
| `log` | Generic log records without a more specific category. |
| `metric` | Numeric samples; stored as metric samples, not as searchable events. |
| `container` | Container lifecycle and container security events. |
| `kernel` | Kernel messages, module loads, driver loads. |
| `configuration` | Security-relevant configuration changes and drift. |
| `malware` | Anti-malware findings. |
| `vulnerability` | Vulnerability findings. **No agent module emits this category.** |
| `inventory` | Software / asset inventory records. |
| `agent` | Events about the ILIOS agent itself. |

Parsing of category, severity and OS strings is case-insensitive.

### 1.4 JSON form

* Field names are the Rust field names (snake_case); there are no per-field renames.
* `None` sections, an empty `metrics` array, an empty `fields` map, empty
  `tags` and a missing `raw` are omitted from the output.
* On input, everything except `id`, `ts`, `observed_at`, `os`, `module`,
  `category` and `action` has a default, so this is a valid minimal event:

```json
{"id":"01939a6e-0000-7000-8000-000000000000","ts":"2026-01-01T00:00:00Z",
 "observed_at":"2026-01-01T00:00:01Z","os":"windows","module":"windows.eventlog",
 "category":"authentication","action":"login_failed"}
```

A typical full event (shape taken from the Linux live run in
`docs/status/platform-linux.md`, values sanitized):

```json
{
  "id": "01a2845e-508b-71b7-95bc-63818a05e335",
  "ts": "2026-12-17T14:20:11.120Z",
  "observed_at": "2026-12-17T14:20:11.180Z",
  "os": "linux",
  "host": "web01",
  "module": "linux.auth",
  "category": "authentication",
  "action": "login_failed",
  "outcome": "failure",
  "severity": "low",
  "message": "Failed password for alice from 192.0.2.10 port 60710 ssh2",
  "actor": {"user": "alice"},
  "process": {"pid": 47202, "name": "sshd-session", "exe": "/usr/lib/openssh/sshd-session"},
  "auth": {"user": "alice", "method": "password", "service": "sshd",
           "src_ip": "192.0.2.10", "src_port": 60710, "reason": "password rejected"},
  "source": {"kind": "journald", "name": "ssh.service", "provider": "sshd-session", "record_id": "s=4283..."},
  "fields": {"invalid_user": false, "priority": 6, "facility": 10, "transport": "syslog", "uid": 0}
}
```

`Event::lookup(path)` / `lookup_path` in `event.rs` resolve a dotted path
against this JSON form (no array indices). The detection engine uses its own
compiled accessors with the same paths (section 8).

---

## 2. Agent-side processing before an event leaves the host

### 2.1 Privacy stage

Source: `crates/ilios-agent/src/privacy.rs`, policy type
`PrivacyPolicy` in `crates/ilios-core/src/agent.rs`. The policy is managed on
the server and delivered with the agent configuration. The agent applies it to
every event between the collectors and the SQLite buffer, regardless of
whether the collector already honoured it.

| Policy key | Default | Effect in the agent's privacy stage |
|---|---|---|
| `collect_cmdline` | `true` | When `false`: removes `process.cmdline`, `process.parent_cmdline` and `auth.command`. |
| `collect_raw` | `false` | When `false`: removes `raw`. |
| `collect_usernames` | `true` | When `false`: replaces `actor.user`, `process.user`, `auth.user`, `auth.target_user`, `file.owner` and `service.account` by `anon:<16 hex>` (SHA-256 over a random per-agent salt and the lower-cased name; the salt is stored in `privacy.salt` in the state directory). Values already starting with `anon:` are left alone. |
| `redact_patterns` | the three patterns of 0.1.3 | Added to the built-in ones (below), which always apply. Case-insensitive regexes; every match is replaced by `[REDACTED]` in `message`, `process.cmdline`, `process.parent_cmdline`, `auth.command`, `raw` and every string inside `fields` (recursively). Invalid patterns are skipped and reported. |
| `max_field_len` | `8192` | Truncates the same strings to this many characters (a `…` is appended). |

Replaced in any case (`crates/ilios-core/src/redact.rs`), whatever the policy says:

1. Values with a telling name: `password`, `passwd`, `pwd`, `passphrase`, `secret`, `token`, `api_key`, `access_key`, `private_key`, `subscription-key`, `account_key`, `auth_key`, `master_key`, `authorization` and names that end in them (`client_secret`, `PGPASSWORD`, `X-Api-Key`), as `name=value`, `name: value`, `--name value`, in JSON (also numbers, objects, lists and JSON inside a string), XML and lists of arguments, and the `value` beside `"name": "password"`. `pass` counts in JSON, as `x_pass` and in `&pass=`.
2. `Authorization` headers with their scheme (`Bearer`, `Basic`, `Digest`, …), `Bearer` tokens elsewhere, `Cookie` and `Set-Cookie`.
3. Credentials in URLs (`://user:pass@`) and signatures of signed URLs (`sig=`, `X-Amz-Signature=`).
4. Passwords in the arguments of `curl -u`, `mysql -p`, `sshpass`, `plink`, `psexec`, `schtasks`, `net user`, `net use`, `sqlcmd -P`, `redis-cli -a`, `docker login -p`, `ConvertTo-SecureString`, and in SQL (`IDENTIFIED BY '…'`). The command stays readable.
5. Private keys in PEM form, JSON Web Tokens, and tokens of GitHub, GitLab, Slack and similar services by their form.

A word after `password` or `token` without `=`, `:` or an option is replaced only
when it is quoted or contains a digit, so `password changed for user bob` and `Accepted password for ann`
stay as they are, and so do `/etc/passwd` and `PWD=/home/bob`. A value in `fields` whose name says that it is a secret is replaced
as a whole; `true`, `false` and a plain number under a plural (`total_tokens`) stay.

What is replaced ends where another command begins, so that detection still sees that command:
after a quote or bracket that is not closed only the next word is replaced, and a quoted value ends
at `&`, `|` or `;` when a command with arguments follows. The rest of a passphrase like
`"one & two three"` therefore stays readable.

Collectors also call `PrivacyPolicy::apply_cmdline` themselves for command
lines they put in other places (for example `fields.command` in `linux.cron`
and `linux.containers`, `fields.exec_start` in `linux.systemd`, `argv` in
`linux.auditd`, `task_arguments` in `windows.eventlog`). The agent privacy
stage does not know these keys: with `collect_cmdline = false` it only removes
the three normalized command-line fields; `fields` strings are only redacted
and truncated. Not passed through `apply_cmdline` by their collector:
`fields.actions` of `windows.scheduled_tasks` and `service.exe` of
`windows.services` (the service image path, which can include arguments).

Collector-specific privacy behaviour worth knowing:

* `windows.eventlog` never copies the EventData values `CommandLine`,
  `ParentCommandLine`, `ScriptBlockText`, `Payload`, `ContextInfo`,
  `TaskContent`, `TaskContentNew` into `fields`; PowerShell script text is
  capped (`max_script_len`, default 16 384) and turned into indicator tags.
* `agent.database` masks SQL literals by default (`mask_literals`), always
  redacts password clauses, and includes `raw` only when `collect_raw` is on
  **and** masking is off. MongoDB command values are always reduced to their shape.
* `agent.secrets` never puts a secret into an event: only type, line and a
  salted fingerprint.
* `agent.config_drift` passes diffs through secret redaction.
* `linux.security_config` never stores or emits shadow hashes, and only adds
  SSH key comments when `collect_usernames` is on.

### 2.2 Size limits on the agent

* The agent buffer refuses events whose JSON exceeds 1 MiB
  (`MAX_EVENT_BYTES` in `crates/ilios-agent/src/buffer.rs`); the privileged
  helper applies the same limit on the IPC channel.
* The server's default `ingest.max_event_bytes` is 256 KiB, so an event between
  256 KiB and 1 MiB is buffered by the agent and then rejected by the server.

---

## 3. Server-side ingestion

Source: `crates/ilios-server/src/ingest/mod.rs`, settings in
`crates/ilios-server/src/settings.rs`, batch limit in
`crates/ilios-server/src/grpc/link.rs`.

### 3.1 Validation (per event; failure = permanently `rejected`)

| Check | Rule |
|---|---|
| Batch size | A `SendEvents` batch with more than `ingest.max_batch_events` events (default 5000, range 1–100 000) is refused as a whole (`INVALID_ARGUMENT`). |
| Size | JSON longer than `ingest.max_event_bytes` (default 262 144, range 1024–4 MiB) is rejected. |
| Envelope id | Must be a UUID and equal the event `id`; `id` must not be nil. |
| JSON | Must parse; NUL characters in strings and object keys are replaced by U+FFFD before deserializing; must deserialize as `ilios_core::Event`. |
| `module` | 1–96 characters from `[a-z0-9._-]`. |
| `action` | 1–64 characters from `[a-z0-9._-]` (error text: "lowercase snake_case, at most 64 characters"). |
| Metric events | `category = metric` needs 1–1000 `metrics`; every value finite; names 1–128 characters. |
| Too old | `ts` older than `retention.events_days` (default 30) is rejected. |

### 3.2 Timestamp clamping

If `ts` is later than receive time + `ingest.max_future_skew_secs` (default
300, range 0–86 400):

* the original value is stored in `fields.ilios_original_ts` (RFC 3339 string),
* the tag `ilios:ts_clamped` is added (once),
* `ts` is set to the receive time.

Retries of a clamped event are detected by an id lookup across the retention
window, because the rewritten `ts` would otherwise defeat the `(id, ts)`
duplicate check.

### 3.3 Identity stamping

From the verified agent record, never from the wire: `agent_id`, `system_id`,
`os`, and `host` (when the registered hostname is non-empty).

### 3.4 Storage by kind

| Kind | Where it goes |
|---|---|
| `category = metric` | Only into `metric_samples (ts, agent_id, system_id, name, labels, value)`, one row per sample. Deduplicated by event id through `metric_event_ids`. Not stored in `events`, and not passed to the rule engine (the pipeline filters `metric` out). |
| `category = inventory`, `action = software_inventory` | `fields.packages[]` is upserted into `software_inventory (agent_id, name, version, vendor, source, arch)`, keyed by `(agent_id, name, version, source)`; `last_seen` is refreshed. The stored event has `packages` removed and `fields.package_count` set instead. Entries without `name` are skipped; at most 50 000 per event; strings are trimmed and capped (name 256, version 128, vendor 256, source 64, arch 32). |
| Everything else | `events` table (bulk insert, `ON CONFLICT DO NOTHING`). |

Package entry keys read by the server: `name`, `version`, `vendor`, `source`,
`arch`. Producers add more (`linux.packages`: `inventory_id`, `chunk`,
`chunks`, `total_packages` at event level; `windows.software`:
`package_count`, and `source` is always `registry`). `ecosystem` is not filled
by any producer (platform-linux request #3).

Projection columns on `events` used for search: `actor_user` (from
`actor.user`, else `auth.user`, else `process.user`), `process_name`,
`process_pid`, `process_cmdline` (`process.cmdline`, first 8192 characters;
NULL for events stored before migration 0012), `file_path`, `src_ip`
(`network.src_ip`, else `auth.src_ip`), `dst_ip`, `dst_port`; plus `message`
capped at 2048 characters. The full event is in `data`.

After commit, the server publishes `EventsIngested` on the domain bus and
hands the batch to the detection pipeline. `software_inventory` events also
trigger vulnerability matching when `detect.vuln` is on.

Events originate on agents, with one exception: the syslog intake of the
server (`crates/ilios-server/src/intake/syslog/`) turns messages of registered
devices into events. Their module is `device.syslog`, they carry the tag
`device`, `source.kind` `syslog`, and the parsed header in `fields.syslog`:
`{sender, transport (udp|tcp|tls), facility, severity, hostname, app, procid,
msgid, time, data, truncated}`. Recognised logins and firewall lines use the
actions of 5.3 and 5.4 (`login_failed`, `login_success`, `firewall_*`),
everything else is `log` / `log_record`.

---

## 4. Vocabulary overview

Legend for the "Core" column: **Y** = listed in the well-known action table
in the `Event` rustdoc (`event.rs`); **-** = emitted but not in that table.

Every action in the core table is emitted by at least one module. Some only
on paths that are not verified (marked in the notes).

OS column: agent.* modules run on both OSes; `linux.*` only on Linux;
`windows.*` only on Windows.

## 5. Category → action vocabulary (as emitted)

### 5.1 `process`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `process_start` | Y | `linux.process`, `linux.auditd` (EXECVE), `windows.process`, `windows.eventlog` (Security 4688, Sysmon 1) | both | `linux.process`: tags `shell_execution_candidate` + `shell` or `interpreter` for shells/interpreters; `container` tag + `fields.container_id`. Windows 4688: `fields.cmdline_audited=false` when the command line is not audited. Security 4688 and Sysmon: not verified. |
| `process_stop` | Y | `linux.process`, `windows.process`, `windows.eventlog` (4689, Sysmon 5) | both | Linux: `fields.signal`, `fields.runtime_secs`, `process.exit_code`. |
| `privilege_change` | Y | `linux.process` | Linux | euid change. `fields.old_euid`, `new_euid`, `via`. `low` + tag `setuid_expected` for sudo/su/passwd/... ; otherwise `medium`. |
| `script_execution` | Y | `windows.eventlog` (PowerShell/Operational 4104, 4103) | Windows | Tag `powershell` plus indicator tags (section 7.4); severity from indicators; 4104 at warning level gets `powershell_flagged_suspicious`. |
| `shell_execution` | Y | `windows.eventlog` (Windows PowerShell 400) | Windows | PowerShell engine started. Linux uses the tag `shell_execution_candidate` on `process_start` instead of this action. |
| `shell_stop` | - | `windows.eventlog` (Windows PowerShell 403) | Windows | Engine stopped. |
| `shell_provider_start` | - | `windows.eventlog` (Windows PowerShell 600) | Windows | Provider started. |
| `process_crash` | - | `linux.auditd` (ANOM_ABEND) | Linux | `medium`, `fields.signal`. Not verified (auditd cannot run in WSL2). |

### 5.2 `file`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `file_create` | Y | `agent.fim`, `linux.filesystem`, `windows.filesystem`, `linux.auditd`, `windows.eventlog` (Sysmon 11) | both | `agent.fim` suspicious roots: only executables, `high`, tags `suspicious_executable`, `temp_dir`; download roots: `download` (+ `suspicious_download` for executables). |
| `file_modify` | Y | `agent.fim`, `linux.filesystem`, `windows.filesystem`, `linux.auditd` | both | `agent.fim`: metadata-only change of an unhashed file or symlink retarget (tag `symlink`, `fields.fim.old_target` / `fim.target`). |
| `file_delete` | Y | `agent.fim`, `linux.filesystem`, `windows.filesystem`, `linux.auditd`, `windows.eventlog` (Sysmon 23, 26) | both | `linux.filesystem`: deletion of a watched root itself is `high`. |
| `file_rename` | Y | `agent.fim`, `linux.filesystem`, `windows.filesystem`, `linux.auditd` | both | `file.old_path` set. |
| `file_permission_change` | Y | `agent.fim`, `linux.filesystem`, `windows.filesystem`, `linux.auditd` | both | `linux.filesystem`: `file.old_mode`, `fields.old_owner`, `old_group`/`new_group`; setuid/setgid added → `high` + tag `setuid_setgid_added`; world-writable added → `medium` + `world_writable`. `windows.filesystem`: `fields.change` = `attributes` or `security`. `agent.fim`: tag `exec_bit_added` (Linux). |
| `integrity_violation` | Y | `agent.fim` | both | Content hash differs from the baseline. `medium` for non-executables in integrity roots, otherwise `high`. |
| `file_access` | - | `linux.auditd` | Linux | Watched path accessed by a syscall that is not a write/create/delete/rename/chmod. Not verified. |
| `object_access` | - | `windows.eventlog` (Security 4663) | Windows | Category becomes `registry` when `ObjectType` is `Key`. `fields.accesses`. Not verified. |
| `object_delete` | - | `windows.eventlog` (Security 4660) | Windows | As above. Not verified. |
| `watch_limit_reached` | - | `linux.filesystem` | Linux | inotify ENOSPC; `medium`, `fields.max_user_watches`, `watches`. |
| `file_rescan` | - | `linux.filesystem` | Linux | Summary after an overflow rescan; `fields.reason`. |

### 5.3 `network`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `connection_open` | Y | `linux.network`, `windows.network`, `windows.eventlog` (Sysmon 3) | both | Aggregation: `fields.aggregated`, `count` (Linux) / `repeat_count` (Windows). Windows rate cap: `fields.suppressed_count`, tag `rate_limited`. |
| `connection_close` | Y | `linux.network`, `windows.network` | both | |
| `listen_start` | Y | `linux.network`, `windows.network` | both | Linux: `low` + `fields.all_interfaces=true` for wildcard binds. |
| `listen_stop` | Y | `linux.network`, `windows.network` | both | |
| `dns_query` | Y | `linux.network` (systemd-resolved), `windows.eventlog` (DNS-Client 3008, Sysmon 22) | both | Linux: `fields.query_types`, `dns_state`; outcome `failure` when the state is not `success`. Windows DNS-Client and Sysmon: not verified. |
| `firewall_allow` | Y | `linux.kernel` / `linux.journald` (netfilter LOG lines), `windows.eventlog` (Security 5156) | both | Linux: chosen from the log prefix (`ALLOW`/`ACCEPT`); `fields.log_prefix`. |
| `firewall_block` | Y | as above (prefix `BLOCK`/`DROP`/`REJECT`/`DENY`; Security 5157) | both | `low`, outcome `failure`. |
| `firewall_rule_change` | Y | `windows.firewall`, `windows.eventlog` (Firewall 2004–2006/2097/2099/2052/2033, Security 4946–4950), `linux.auditd` (NETFILTER_CFG) | both | `fields.change` = `added`, `deleted`, `modified` (`windows.firewall`); tag `firewall`. |
| `firewall_log` | - | `linux.kernel` / `linux.journald` | Linux | Netfilter LOG line whose prefix names no verdict. |
| `connection_burst` | - | `linux.network` | Linux | More than `max_events_per_interval` events in one poll; `fields.suppressed`. |
| `promiscuous_mode` | - | `linux.auditd` (ANOM_PROMISCUOUS) | Linux | `high`. Not verified. |
| `share_access` | - | `windows.eventlog` (Security 5140, 5145) | Windows | Not verified. |

### 5.4 `authentication`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `login_success` | Y | `linux.auth` (sshd, su, login), `linux.auditd` (USER_AUTH), `windows.eventlog` (Security 4624, 4768, 4776) | both | sshd root login is `low`. `auth.method`, `src_ip`/`src_port`; sshd publickey: `fields.key_type`, `key_fingerprint`. Windows: `fields.logon_type_name`, tag `rdp` for remote interactive. |
| `login_failed` | Y | `linux.auth`, `linux.auditd`, `windows.eventlog` (4625, 4771, failed 4768/4776) | both | `fields.invalid_user`; tag `too_many_failures` (`medium`). |
| `logout` | Y | `linux.auth` (sshd), `linux.journald` (logind), `linux.auditd`, `windows.eventlog` (4634, 4647) | both | |
| `sudo` | Y | `linux.auth`, `linux.auditd` (USER_CMD) | Linux | `auth.target_user` (default `root`), `auth.command`; `low` when the target is root. Failure reasons: "NOT in sudoers" → `high` + tag `not_in_sudoers`; incorrect password / command not allowed → `medium`. |
| `privilege_escalation` | Y | `linux.auth` (`su` to root), `linux.journald` (pkexec, polkit), `linux.auditd` (USER_ROLE_CHANGE) | Linux | `su` to a non-root user is `login_success` / `login_failed` instead. |
| `session_open` | Y | `linux.auth` / `linux.journald` (PAM), `linux.journald` (logind), `linux.auditd`, `windows.eventlog` (4778, LSM 21/25) | both | logind: `fields.session_id`, `session_type`. |
| `session_close` | Y | as above (4779, LSM 23/24) | both | |
| `account_locked` | Y | `linux.auth` / `linux.journald` (PAM lock messages), `linux.auditd` (ANOM_LOGIN_FAILURES), `windows.eventlog` (4740) | both | |
| `auth_failure` | - | `linux.auth` / `linux.journald` (PAM `authentication failure`, `user unknown`) | Linux | PAM-level failure; `fields.layer = pam`, `pam_module`, `pam_service`. |
| `disconnect` | - | `linux.auth` (sshd) | Linux | Pre-auth disconnects: `fields.preauth`; tag `too_many_failures` → `medium`. |
| `account_check` | - | `linux.auditd` (USER_ACCT success) | Linux | Not verified. |
| `credential_acquire`, `credential_refresh`, `credential_dispose` | - | `linux.auditd` (CRED_ACQ/REFR/DISP) | Linux | Not verified. |
| `login_uid_set` | - | `linux.auditd` (LOGIN) | Linux | `fields.old-auid`, `auid`, `ses`, `tty`. Not verified. |
| `explicit_credentials` | - | `windows.eventlog` (4648) | Windows | Not verified. |
| `special_privileges_logon` | - | `windows.eventlog` (4672) | Windows | `fields.privileges`. Not verified. |
| `service_ticket` | - | `windows.eventlog` (4769) | Windows | Tags `kerberos`, `kerberos_rc4` for RC4 tickets. Not verified. |

Note: `linux.auth` emits records of the auth identifiers (`sshd`,
`sshd-session`, `sshd-auth`, `sudo`, `su`, `login`, `unix_chkpwd`). pkexec,
polkit, logind and the account tools are parsed in records that
`linux.journald` emits (and `linux.syslog` when it reads files).

### 5.5 `account`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `user_create` | Y | `linux.security_config`, `linux.journald` (useradd), `linux.auditd` (ADD_USER), `windows.accounts`, `windows.eventlog` (4720) | both | UID 0 → `critical` + tag `uid0_account`. |
| `user_delete` | Y | same set (userdel, DEL_USER, 4726) | both | |
| `user_modify` | Y | same set (usermod/chsh/chage/lock, USER_MGMT, 4722/4725/4738/4767) | both | `fields.attribute` / `change` / `changed`; empty password → `high` (`linux.security_config`). |
| `group_create` | Y | `linux.security_config`, `linux.journald`, `linux.auditd`, `windows.accounts`, `windows.eventlog` (4727/4731/4754) | both | |
| `group_delete` | Y | same set (4730/4734/4758) | both | |
| `group_member_add` | Y | same set (4728/4732/4756) | both | Privileged group (Linux: `root sudo wheel admin adm docker lxd disk shadow libvirt kvm systemd-journal`; Windows: Administrators and other builtin admin SIDs) → `high`; Windows adds tag `privileged_group`. |
| `group_member_remove` | Y | same set (4729/4733/4757) | both | |
| `password_change` | Y | `linux.security_config` (shadow), `linux.journald` (passwd, PAM), `linux.auditd` (USER_CHAUTHTOK), `windows.accounts`, `windows.eventlog` (4723, 4724) | both | |
| `group_modify` | - | `linux.security_config` (gid change), `linux.auditd` (GRP_MGMT), `windows.eventlog` (4735/4737/4755) | both | |

Common fields: `fields.target_user`, `fields.group`; `linux.security_config`
adds `fields.detected_by = file_diff`; the tool-log path adds `fields.tool`.

### 5.6 `service`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `service_start` | Y | `linux.systemd` (state diff), `linux.journald` ("Started ..."), `linux.auditd` (SERVICE_START), `windows.services`, `windows.eventlog` (System 7036 when not suppressed) | both | |
| `service_stop` | Y | as above ("Stopped/Finished ...", SERVICE_STOP) | both | `windows.services`: stop of a security-relevant service → `high`. |
| `service_failed` | Y | `linux.systemd`, `linux.journald`, `linux.auditd`, `windows.eventlog` (System 7031, 7034) | both | Linux journal: `fields.result`. Deliberately reported by both the journal and the state diff on Linux. |
| `service_install` | Y | `linux.systemd` (unit files), `windows.services`, `windows.eventlog` (System 7045, Security 4697) | both | Tag `persistence`; suspicious path → `high` (+ tag `suspicious_service_path` on Windows). `windows.services` reports installs only at start-up or when System is unreadable (`defer_to_eventlog`), with `fields.detected_at_startup`. |
| `service_delete` | Y | `linux.systemd`, `windows.services` | both | |
| `service_config_change` | Y | `linux.systemd`, `windows.services`, `windows.eventlog` (System 7040 when not suppressed) | both | Linux `fields.change` = `enabled`, `disabled`, `masked`, `modified`, `dropin_added`, `dropin_removed`. Windows `fields.changed` list + `old_exe`, `old_account`, `old_start_type`. |
| `service_state_change` | - | `windows.services`, `windows.eventlog` (7036) | Windows | Any state other than running/stopped. |

`System:7036` and `System:7040` are in the default `suppress` list of
`windows.eventlog`, because `windows.services` is authoritative for state and
start type.

### 5.7 `scheduled_task`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `task_create` | Y | `linux.cron`, `windows.scheduled_tasks`, `windows.eventlog` (Security 4698, TaskScheduler 106) | both | Tag `persistence`; suspicious command → `high`. Windows tags `suspicious_command`, `hidden_task`; 4698 adds `task_command`, `task_arguments` and tag `suspicious_task_action`. |
| `task_modify` | Y | `linux.cron`, `windows.scheduled_tasks`, `windows.eventlog` (4700–4702, TaskScheduler 140) | both | Linux: `fields.old_schedule`, `old_command`, `old_run_as`. |
| `task_delete` | Y | `linux.cron`, `windows.scheduled_tasks`, `windows.eventlog` (4699, TaskScheduler 141) | both | |
| `task_run` | Y | `linux.cron` (cron/anacron/atd log records), `windows.eventlog` (TaskScheduler 200) | both | Linux: `fields.task_type` (`cron`, `anacron`, `at_job`), `run_as`, `command`. TaskScheduler/Operational: not verified. |
| `task_complete` | - | `windows.eventlog` (TaskScheduler 201) | Windows | Not verified. |

`windows.scheduled_tasks` defers create/modify/delete to the TaskScheduler
channel when it is enabled and readable; enable/disable is always reported.

### 5.8 `registry` (Windows only)

| Action | Core | Module(s) | Notes |
|---|---|---|---|
| `registry_set` | Y | `windows.registry`, `windows.eventlog` (Security 4657, Sysmon 12/13/14) | `fields.change` = `added` or `modified` (`windows.registry`). |
| `registry_delete` | Y | same | Value or key deleted. |
| `registry_key_create` | Y | `windows.registry`, `windows.eventlog` (Sysmon CreateKey) | |
| `object_access`, `object_delete` | - | `windows.eventlog` (4663/4660 on `Key` objects) | See 5.2. |

`windows.registry` tags: `persistence`, `run_key`, `ifeo`, `winlogon`,
`service`, `credential_access`, `lsa`, `defense_evasion`, `defender`,
`firewall`, `powershell_logging`, `uac_bypass` (by key).

### 5.9 `database` (`agent.database`, both OSes)

| Action | Core | Notes |
|---|---|---|
| `db_login_failed` | Y | `medium`, outcome `failure`, `auth` section filled. |
| `db_user_create` | Y | `medium`. |
| `db_user_delete` | Y | `medium`. |
| `db_permission_change` | Y | `high` for high-privilege grants (`ALL PRIVILEGES`, `SUPERUSER`, ...), else `medium`. |
| `db_schema_change` | Y | DDL; destructive statements raise severity. |
| `db_admin_operation` | Y | `high` for dangerous admin commands (for example SQL Server `sp_configure` with dangerous options, MongoDB `shutdown`), else `low`. |
| `db_bulk_read` | Y | `medium`; dump tools (`pg_dump`, `mysqldump`) or sensitive tables. |
| `db_query` | Y | Ordinary statements are **sampled** (`query_sample_rate`) unless they carry a tag; permission-denied records are `db_query` + tag `permission_denied`. |

Statements tagged `sqli_suspected` are raised to at least `high`.

### 5.10 `application`

| Action | Core | Module(s) | Notes |
|---|---|---|---|
| `health_ok` | Y | `agent.healthcheck` | After `success_threshold` successes; `fields.recovered`. |
| `health_failed` | Y | `agent.healthcheck` | After `failure_threshold` failures; `medium`; `fields.consecutive_failures`. |
| `api_unavailable` | Y | `agent.healthcheck` | Extra event for HTTP checks with `api: true`; `high`. |
| `app_restart` | Y | `agent.healthcheck` (process checks) | `low`; `fields.app`, `old_pids`, `new_pids`. |
| `performance_anomaly` | Y | `agent.healthcheck` (latency), `agent.metrics` (thresholds) | `fields.state` = `raised` / `cleared`. See 7.1 and 7.2 for keys. |
| `app_error` | Y | `agent.logfile`, `windows.eventlog` (Application 1000, 1001, 1002) | `agent.logfile`: records at an error level. |
| `log_record` | - | `agent.logfile` | With `category: application` in the source config, non-error records are `application` / `log_record`. |

### 5.11 `configuration`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `config_change` | Y | `agent.config_drift`, `linux.security_config`, `linux.journald`/`linux.kernel` (AppArmor STATUS), `linux.auditd` (USYS_CONFIG), `windows.defender`, `windows.firewall` (profile), `windows.powershell`, `windows.eventlog` (Defender 5004/5007/5013, Firewall 2003) | both | `agent.config_drift` also emits it once with `fields.config.baseline_accepted=true` when a new baseline revision is accepted. |
| `config_drift` | Y | `agent.config_drift` | both | `medium`; difference from the accepted baseline. |
| `secret_detected` | Y | `agent.secrets` | both | Tags `secret` + the secret type. |
| `audit_policy_change` | Y | `linux.auditd` (CONFIG_CHANGE), `windows.eventlog` (4719) | both | Linux: rule removal or `audit_enabled=0` → `high`. Both not verified. |
| `log_cleared` | Y | `windows.eventlog` (Security 1102, System 104) | Windows | `high`, tag `defense_evasion`, `fields.cleared_channel`. |
| `protection_disabled` | - (core lists it under `malware`) | `windows.defender`, `windows.firewall` | Windows | Polling modules use category `configuration`; `high`, tags `defender`/`firewall` + `defense_evasion`. See section 10. |
| `protection_status` | - | `windows.defender` | Windows | Periodic status record with all `MSFT_MpComputerStatus` properties copied into `fields`, `fields.disabled_components`; tag `signatures_outdated` when the signature age exceeds the limit. |
| `audit_daemon_<type>` | - | `linux.auditd` (DAEMON_* records) | Linux | `<type>` is the lower-cased suffix of the record type, e.g. `audit_daemon_start`, `audit_daemon_end`, `audit_daemon_abort`; `end`/`abort` are `medium`. Not verified. |

### 5.12 `malware` (Windows only)

| Action | Core | Module(s) | Notes |
|---|---|---|---|
| `malware_detected` | Y | `windows.eventlog` (Defender 1116, 1006, 1015) | `high`, tag `defender`. |
| `malware_action` | Y | `windows.eventlog` (Defender 1117, 1007: success; 1008, 1118, 1119: failure, `high`) | |
| `protection_disabled` | Y | `windows.eventlog` (Defender 5001, 5010, 5012) | `high`, tags `defender`, `defense_evasion`. |
| `update_failed` | - | `windows.eventlog` (Defender 2001, 2003, 2006) | `medium`. |

### 5.13 `log`

| Action | Core | Module(s) | Notes |
|---|---|---|---|
| `log_record` | Y | `linux.journald`, `linux.syslog`, `linux.kernel`, `agent.logfile`, `windows.eventlog` | Fallback for records no parser maps. Linux severity from syslog priority (0 → critical, 1–2 → high, 3 → medium, 4 → low, else info). `windows.eventlog`: unmapped records, severity from the event level, outcome `unknown`. |
| `log_rate_limited` | Y | `agent.logfile` | Token-bucket summary: `fields.log.rate_limit_state` = `started` / `summary`. |
| `audit_record` | - | `linux.auditd` | Audit records without a specific mapping. Not verified. |

### 5.14 `metric`

| Action | Core | Module(s) | Notes |
|---|---|---|---|
| `metrics_sample` | Y | `agent.metrics`, `agent.healthcheck` (when `emit_metrics` is on) | Carries `metrics[]`; stored only in `metric_samples`. Metric names in 7.3. |

### 5.15 `kernel`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `module_load` | Y | `linux.kernel` (`/proc/modules` diff, default every 10 s) | Linux | `fields.module`, `size`, `used_by`, `module_taint`; `high` when the module taints the kernel, else `medium`. Not triggered live. |
| `module_unload` | Y | `linux.kernel` | Linux | `low`. Not triggered live. |
| `kernel_taint` | Y | `linux.kernel` (`/proc/sys/kernel/tainted`) | Linux | `fields.old_taint`, `new_taint`, `taint_flags`, `added_flags`. Not triggered live. |
| `oom_kill` | Y | `linux.kernel`, `linux.journald` (kernel records when not excluded) | Linux | `high`; `fields.cgroup_oom`. |
| `segfault` | Y | same | Linux | `medium`; `fields.fault`, `address`, `in`. Verified live. |
| `kernel_message` | - | same; `linux.kernel` only up to `generic_max_priority` (default 3) | Linux | Generic kernel record. Tags `taint`, `kernel_fault`, `lockdown` for recognised lines. |
| `mac_denial` | - | same, and `linux.auditd` (AVC/APPARMOR) | Linux | AppArmor `DENIED` or SELinux `avc: denied`; `fields.mac` = `apparmor`/`selinux`. |
| `mac_complain` | - | same | Linux | AppArmor `ALLOWED` (complain mode). |
| `mac_event` | - | `linux.auditd` | Linux | MAC record that matched no specific pattern. Not verified. |
| `anomaly` | - | `linux.auditd` (other ANOM_* records) | Linux | `high`, `fields.anomaly`. Not verified. |
| `shutdown_initiated` | - | `windows.eventlog` (System 1074) | Windows | |
| `system_start` | - | `windows.eventlog` (System 6005) | Windows | |
| `system_shutdown` | - | `windows.eventlog` (System 6006) | Windows | |
| `unexpected_shutdown` | - | `windows.eventlog` (System 6008) | Windows | `medium`. |

### 5.16 `container` (`linux.containers`, Linux only, not verified on a real engine)

| Action | Core | Notes |
|---|---|---|
| `container_create` | Y | Docker/Podman `create`. No posture fields. |
| `container_start` | Y | Posture from the inspect document: `fields.privileged`, `host_pid`, `host_network` (bool), `cap_add` (array of capability names without `CAP_`), `mounts` (array of host source paths), `posture` (flag list), `command`. Severity from posture (`high` for privileged, host PID, engine socket mount, `SYS_ADMIN`/`ALL`, writable sensitive mount). |
| `container_stop` | Y | Engine `die`; `fields.exit_code`, non-zero → `low` + outcome `failure`. |
| `container_destroy` | Y | Engine `destroy` / `remove`. |
| `container_exec` | Y | `medium`; `process.cmdline`, `process.container_id`; privileged exec → `high` + `fields.exec_privileged`. |
| `container_oom` | - | `medium`. |
| `container_pause`, `container_unpause` | - | |
| `container_posture` | - | Containers already running when the module starts, reported once each, with the same posture fields as `container_start`. |
| `image_pull` | - | `fields.image`. |

### 5.17 `inventory`

| Action | Core | Module(s) | OS | Notes |
|---|---|---|---|---|
| `software_inventory` | Y | `linux.packages` (dpkg/rpm, chunked), `windows.software` (Uninstall keys) | both | `fields.packages[]`; see 3.4. rpm and Windows inventory changes: not verified live. |
| `package_install` | Y | `linux.packages`, `linux.journald` (dnf/yum/zypper/PackageKit logs), `windows.software` | both | Linux: `fields.package`, `version`, `arch`, `package_source`. Windows: one-element `fields.packages`, `scope`. |
| `package_upgrade` | Y | same | both | `fields.old_version`. Downgrades use this action with `fields.downgrade = true` and `medium`. |
| `package_remove` | Y | same | both | |
| `package_transaction` | - | `linux.packages` (more than `max_change_events` changes; counts in `fields.changes`, `installed`, `upgraded`, `removed`), `linux.journald` (PackageKit transaction; `fields.role`) | Linux | |

### 5.18 `agent`

| Action | Core | Module | Notes |
|---|---|---|---|
| `agent_start` | Y | `agent.core` | `info`; `fields.version`, `privilege_mode`, `pid`. |
| `agent_stop` | Y | `agent.core` | `info`; `fields.exit_code`. |
| `config_applied` | Y | `agent.core` | `info`; only for configurations received from the server. `fields.config_version`, `started`, `restarted`, `stopped`. |
| `module_failed` | Y | `agent.core` | Supervisor: `medium`, `fields.module_id`, `error`, `restart_in_ms`. Privileged helper unreachable: `high`, `fields.modules` (array), `error` (no `module_id`). |
| `buffer_overflow` | Y | `agent.core`, `windows.filesystem` | `agent.core`: `medium`, at most once per 60 s, `fields.dropped_events`, `buffer_max_mb` (end-to-end not verified). `windows.filesystem`: `low`, ReadDirectoryChangesW buffer overflow, `fields.rescan_required`, `directory`, `watch`. |
| `module_unavailable` | - | `agent.core` | `low`; a module returned "unavailable"; reported once until it recovers. `fields.module_id`, `reason`. |
| `certificate_renewed` | - | `agent.core` | `info`; `fields.not_after`. |
| `update_rejected` | - | `agent.core` | `high`; `fields.version`, `artifact_id`. |
| `update_rolled_back` | - | `agent.core` | `high`; the previous executable was restored. `fields.version`, `restored_version`, `reason`, `rolled_back_at`. |
| `update_installed` | - | `agent.core` | `info`; a package installer (deb/rpm/msi) succeeded. `fields.version`, `package`. |
| `update_failed` | - | `agent.core` | `high`; a package installer failed. `fields.version`, `package`, `error`. |
| `update_delayed` | - | `agent.core` | `medium`; an update could not be downloaded or started and will be tried again; sent for attempts 1, 3, 5 and every 24th. `fields.version`, `package`, `step` (`download`, `start`), `attempts`, `error`. |
| `buffer_corrupt` | - | `agent.core` | `high`; the damaged buffer file was set aside, unsent events are lost. `fields.moved_to`, `error`. |
| `events_lost` | - | `agent.core` | `high`; events could not be stored or handed over. `fields.lost_events`, `error`. |
| `response_isolated` | - | `agent.core` | `medium`; the computer is isolated by an order and the server has answered since. This and the next four: `fields.order_id`, `action`, `state`, `detail`. |
| `response_process_stopped` | - | `agent.core` | `medium`; also `fields.pid`, `exe`. |
| `response_executed` | - | `agent.core` | `medium`; an order to end the isolation was carried out. |
| `response_refused` | - | `agent.core` | `medium`; an order was refused, nothing was done. `high` when it is not signed by the server of the agent; at most one per minute for orders without a valid signature. |
| `response_failed` | - | `agent.core` | `high`; an order was tried without success and undone. |
| `response_released` | - | `agent.core` | `medium`; an isolation has ended. `fields.isolation_order_id`, `since`, `reason`. |

No module emits `category = vulnerability`; vulnerability findings are created
on the server from inventory data.

---

## 6. Modules

### 6.1 Per-module summary

Mechanism values are the `mechanism` strings the modules report in `probe()`.

| Module | OS | Categories → actions | Mechanism | `source.kind` |
|---|---|---|---|---|
| `agent.core` | both | agent → `agent_start`, `agent_stop`, `config_applied`, `module_failed`, `module_unavailable`, `buffer_overflow`, `certificate_renewed`, `update_rejected`, `update_rolled_back`, `update_installed`, `update_failed`, `update_delayed`, `buffer_corrupt`, `events_lost`, `response_isolated`, `response_process_stopped`, `response_executed`, `response_refused`, `response_failed`, `response_released` | agent runtime | none |
| `agent.metrics` | both | metric → `metrics_sample`; application → `performance_anomaly` | `sysinfo`; thresholds `edge-triggered` | none |
| `agent.fim` | both | file → `file_create`, `file_modify`, `file_delete`, `file_rename`, `file_permission_change`, `integrity_violation` | `sha256-baseline`, realtime via notify (`ReadDirectoryChangesW` / `inotify`), `rescan` / `polling` | `fim` |
| `agent.healthcheck` | both | application → `health_ok`, `health_failed`, `api_unavailable`, `app_restart`, `performance_anomaly`; metric → `metrics_sample` | `http` / `tcp` / `process` checks, `rolling-baseline` | none |
| `agent.logfile` | both | log → `log_record`, `log_rate_limited`; application → `app_error`, `log_record` | `polling` tail, `presets+json+regex`, `token-bucket` | `file` |
| `agent.database` | both | database → all eight `db_*` actions | `log-file`, `sql-heuristics` | `file` (`provider` = engine id) |
| `agent.secrets` | both | configuration → `secret_detected` | `regex+entropy`, `stat` | `file` |
| `agent.config_drift` | both | configuration → `config_change`, `config_drift` | `sha256+diff`, `unified-diff+redaction` | `file` |
| `linux.journald` | Linux | service, account, authentication (logind, pkexec, polkit, PAM), inventory (dnf/yum/zypper/PackageKit), log; kernel, network (netfilter), configuration (AppArmor) and scheduled_task only if the `kernel` / `cron` domains are removed from `exclude_domains` (default excludes `auth`, `cron`, `kernel`, which belong to `linux.auth`, `linux.cron`, `linux.kernel`) | `journalctl` | `journald` |
| `linux.auth` | Linux | authentication (and account from PAM `password changed`) | `journald`, files fallback | `journald` or `syslog` |
| `linux.syslog` | Linux | same parsers as `linux.journald` | `syslog-file` (standby while a journal exists) | `syslog` |
| `linux.auditd` | Linux | process, authentication, account, service, configuration, network, kernel, file, log (sections 5.1–5.15) | audit log file | `auditd` |
| `linux.process` | Linux | process → `process_start`, `process_stop`, `privilege_change` | `netlink` (proc connector), auditd fallback, `procfs` polling | `netlink`, `auditd` or `procfs` |
| `linux.ebpf` | Linux | none (assessment only) | `sysfs` | none |
| `linux.filesystem` | Linux | file → `file_create`, `file_modify`, `file_delete`, `file_rename`, `file_permission_change`, `watch_limit_reached`, `file_rescan` | `inotify` | `inotify` |
| `linux.network` | Linux | network → `connection_open`, `connection_close`, `listen_start`, `listen_stop`, `connection_burst`, `dns_query` | `procfs` snapshot diff, `systemd-resolved` | `procfs`, `resolved` |
| `linux.systemd` | Linux | service → `service_start`, `service_stop`, `service_failed`, `service_install`, `service_config_change`, `service_delete` | `systemctl`, `unit_files` | `systemctl`, `unit_files` |
| `linux.cron` | Linux | scheduled_task → `task_create`, `task_modify`, `task_delete`, `task_run` | `polling`, `unit_files`, `journald` | `file` (definitions), `journald` or `syslog` (`task_run`) |
| `linux.kernel` | Linux | kernel (5.15), network (`firewall_*`), configuration (AppArmor STATUS), log | `kmsg`, `procfs` | `kmsg` (or `journald` with `log_source: journal`), `procfs` |
| `linux.containers` | Linux | container (5.16) | Docker / Podman API over the unix socket | `docker` or `podman` |
| `linux.security_config` | Linux | account (5.5), configuration → `config_change` | `polling` | `file` |
| `linux.packages` | Linux | inventory → `software_inventory`, `package_install`, `package_upgrade`, `package_remove`, `package_transaction` | `dpkg` / `rpm` | `dpkg`, `rpm` (inventory: comma-joined list of sources) |
| `windows.eventlog` | Windows | all categories in the table in 6.3 | `eventlog` | `eventlog` |
| `windows.process` | Windows | process → `process_start`, `process_stop` | `toolhelp`, `polling`, `NtQueryInformationProcess` | `polling` (`name: toolhelp`) |
| `windows.services` | Windows | service → `service_start`, `service_stop`, `service_state_change`, `service_install`, `service_config_change`, `service_delete` | `scm`, `polling` | `polling` (`name: scm`) |
| `windows.network` | Windows | network → `connection_open`, `connection_close`, `listen_start`, `listen_stop` | `iphelper`, `polling` | `polling` (`name: iphelper`) |
| `windows.filesystem` | Windows | file → `file_create`, `file_modify`, `file_delete`, `file_rename`, `file_permission_change`; agent → `buffer_overflow` | `ReadDirectoryChangesW` | `ReadDirectoryChangesW` |
| `windows.registry` | Windows | registry → `registry_set`, `registry_delete`, `registry_key_create` | `RegNotifyChangeKeyValue` | `RegNotifyChangeKeyValue` |
| `windows.scheduled_tasks` | Windows | scheduled_task → `task_create`, `task_modify`, `task_delete` | `taskscheduler-com` | `polling` (`name: taskscheduler`) |
| `windows.accounts` | Windows | account → `user_create`, `user_delete`, `user_modify`, `password_change`, `group_create`, `group_delete`, `group_member_add`, `group_member_remove` | `netapi`, `polling` | `polling` (`name: netapi`) |
| `windows.firewall` | Windows | network → `firewall_rule_change`; configuration → `protection_disabled`, `config_change` | `INetFwPolicy2`, `polling` | `polling` (`name: INetFwPolicy2`) |
| `windows.defender` | Windows | configuration → `protection_status`, `protection_disabled`, `config_change` | `wmi` | `polling` (`name: MSFT_MpComputerStatus`) |
| `windows.powershell` | Windows | configuration → `config_change` (logging posture, execution policy) | `registry`, `eventlog` | `polling` (`name: registry`) |
| `windows.software` | Windows | inventory → `software_inventory`, `package_install`, `package_upgrade`, `package_remove` | `registry`, `polling` | `polling` (`name: uninstall-registry`) |
| `windows.etw` | Windows | none (`not_implemented`) | none | none |

Mechanism caveats for process events:

- `linux.process` uses the netlink proc connector only in the initial PID namespace. Inside a
  container, LXC, systemd-nspawn or a WSL2 distribution the probe reports the connector as unusable
  (`crates/ilios-platform-linux/src/netlink.rs`), and the module falls back to auditd if available,
  otherwise to `/proc` snapshot diffing every `poll_interval_secs` (default 2). In polling mode very
  short-lived processes can be missed, and the module health reports `degraded`.
- `windows.process` always takes a Toolhelp32 snapshot every `interval_ms` (default 2000), elevated
  or not, so very short-lived processes can be missed; without Administrator the details of other
  users' and protected processes are also unreadable. `windows.etw` is not implemented; full-fidelity
  process creation needs Security 4688 or Sysmon event 1 through `windows.eventlog` (not verified).
- `windows.network` likewise polls the TCP/UDP tables every `interval_ms` (default 2000), elevated
  or not; short connections can be missed. The alternatives are Security 5156 (`firewall_allow`,
  needs the Filtering Platform Connection audit policy and an Administrator/LocalSystem agent) or
  Sysmon event 3 through `windows.eventlog` (neither verified).
- `windows.eventlog` Security channel, `windows.accounts` change detection, `windows.firewall` and
  `windows.defender` change collection need Administrator and have not been verified.

### 6.2 `source.kind` values actually used

| Value | Used by |
|---|---|
| `eventlog` | `windows.eventlog` (`name` = channel, `provider`, `code` = Event ID, `record_id`) |
| `polling` | Windows polling modules (`name` = `toolhelp`, `scm`, `iphelper`, `netapi`, `taskscheduler`, `INetFwPolicy2`, `MSFT_MpComputerStatus`, `registry`, `uninstall-registry`) |
| `ReadDirectoryChangesW` | `windows.filesystem` (`name` = watched directory) |
| `RegNotifyChangeKeyValue` | `windows.registry` (`name` = key) |
| `journald` | `linux.journald`, `linux.auth`, `linux.cron` (`task_run`), `linux.kernel` with `log_source: journal` |
| `syslog` | `linux.syslog`, file fallbacks of `linux.auth` / `linux.cron` |
| `kmsg` | `linux.kernel` (`name` = `/dev/kmsg`, `record_id` = `<boot_id>:<seq>`) |
| `auditd` | `linux.auditd`, `linux.process` (auditd fallback) (`code` = record types, `record_id` = `<ts>:<serial>`) |
| `netlink` | `linux.process` (proc connector) |
| `procfs` | `linux.process` (polling), `linux.network`, `linux.kernel` (`/proc/modules`, taint) |
| `inotify` | `linux.filesystem` |
| `resolved` | `linux.network` (DNS) |
| `unit_files` | `linux.systemd` |
| `systemctl` | `linux.systemd` |
| `docker`, `podman` | `linux.containers` |
| `dpkg`, `rpm` | `linux.packages` |
| `file` | `agent.logfile`, `agent.database`, `agent.secrets`, `agent.config_drift`, `linux.cron`, `linux.security_config` |
| `fim` | `agent.fim` (`name` = watched root) |
| (none) | `agent.metrics`, `agent.healthcheck`, `agent.core` events |

`etw` is mentioned in the `EventSource` rustdoc but is not used, because
`windows.etw` is not implemented.

### 6.3 `windows.eventlog` normalization table

Source: `RULES` in `crates/ilios-platform-windows/src/eventlog/normalize.rs`
(first match wins on channel + provider + Event ID). Default channels:
Security, System, Application, PowerShell/Operational, Windows PowerShell,
Defender/Operational, Firewall, TerminalServices-LocalSessionManager, plus
optional TaskScheduler/Operational, Sysmon/Operational and DNS-Client/Operational.

| Channel | Event IDs → category / action |
|---|---|
| Security (Microsoft-Windows-Security-Auditing) | 4624 → authentication/`login_success`; 4625 → `login_failed`; 4634, 4647 → `logout`; 4648 → `explicit_credentials`; 4672 → `special_privileges_logon`; 4768 → `login_success` (Kerberos TGT; `login_failed` on non-zero status); 4769 → `service_ticket`; 4771 → `login_failed`; 4776 → `login_success` (NTLM; `login_failed` on non-zero status); 4778 → `session_open`; 4779 → `session_close`; 4740 → `account_locked`; 4688 → process/`process_start`; 4689 → `process_stop`; 4720 → account/`user_create`; 4726 → `user_delete`; 4722, 4725, 4738, 4767 → `user_modify`; 4723, 4724 → `password_change`; 4727, 4731, 4754 → `group_create`; 4730, 4734, 4758 → `group_delete`; 4735, 4737, 4755 → `group_modify`; 4728, 4732, 4756 → `group_member_add`; 4729, 4733, 4757 → `group_member_remove`; 4697 → service/`service_install`; 4698 → scheduled_task/`task_create`; 4699 → `task_delete`; 4700–4702 → `task_modify`; 4719 → configuration/`audit_policy_change`; 4657 → registry/`registry_set` (`registry_delete` for delete operations); 4663 → file/`object_access`; 4660 → file/`object_delete`; 5140, 5145 → network/`share_access`; 5156 → `firewall_allow`; 5157 → `firewall_block`; 4946–4950 → `firewall_rule_change` |
| Security (Microsoft-Windows-Eventlog) | 1102 → configuration/`log_cleared` |
| System (Service Control Manager) | 7045 → service/`service_install`; 7036 → `service_start` / `service_stop` / `service_state_change`; 7040 → `service_config_change`; 7031, 7034 → `service_failed` |
| System (other providers) | Eventlog 104 → configuration/`log_cleared`; User32 1074 → kernel/`shutdown_initiated`; EventLog 6005 → `system_start`, 6006 → `system_shutdown`, 6008 → `unexpected_shutdown` |
| PowerShell/Operational | 4104, 4103 → process/`script_execution` |
| Windows PowerShell | 400 → process/`shell_execution`; 403 → `shell_stop`; 600 → `shell_provider_start` |
| Defender/Operational | 1116, 1006, 1015 → malware/`malware_detected`; 1117, 1007, 1008, 1118, 1119 → `malware_action`; 5001, 5010, 5012 → malware/`protection_disabled`; 5004, 5007, 5013 → configuration/`config_change`; 2001, 2003, 2006 → malware/`update_failed` |
| TaskScheduler/Operational | 106 → `task_create`; 140 → `task_modify`; 141 → `task_delete`; 200 → `task_run`; 201 → `task_complete` |
| Firewall | 2004, 2097, 2005, 2099, 2006, 2052, 2033 → network/`firewall_rule_change`; 2003 → configuration/`config_change` |
| Application | Application Error 1000, Windows Error Reporting 1001, Application Hang 1002 → application/`app_error` |
| TerminalServices-LocalSessionManager | 21, 25 → authentication/`session_open`; 23, 24 → `session_close` |
| DNS-Client/Operational | 3008 → network/`dns_query` |
| Sysmon/Operational | 1 → `process_start`; 5 → `process_stop`; 3 → `connection_open`; 11 → `file_create`; 23, 26 → `file_delete`; 12, 13, 14 → registry (`registry_set` / `registry_key_create` / `registry_delete` by event type); 22 → `dns_query` |
| anything else | log/`log_record` |

Verified live on the development host (unelevated): Application 1001,
Windows PowerShell 400/403/600, PowerShell 4104. The Security mapping is tested
only against documented samples (the Security log needs Administrator);
TaskScheduler, DNS-Client and Sysmon are not verified.

---

## 7. Well-known `fields` keys, tags and metric names

Key style: `agent.healthcheck`, the platform crates and `agent.core` use flat
keys (`check`, `target_user`). `agent.database`, `agent.fim`,
`agent.config_drift`, `agent.secrets` and `agent.logfile` use dotted literal
keys (`db.engine`, `fim.root`, `config.drift`, `secret.type`, `log.source`).
A dotted key is one map entry, not a nested object (see section 8).

### 7.1 `agent.*` modules

| Module | Keys |
|---|---|
| `agent.healthcheck` | `check` (check name), `check_type` (`http`/`tcp`/`process`), `target`, `latency_ms`, `status_code`, `error`, `consecutive_failures` (`health_failed`), `recovered` (`health_ok`), `app`, `old_pids`, `new_pids` (`app_restart`), `state`, `baseline_mean_ms`, `baseline_stddev_ms` (`performance_anomaly`) |
| `agent.metrics` (`performance_anomaly`) | `metric`, `value`, `limit`, `samples`, `labels` (object), `state` (`raised`/`cleared`); tag `infrastructure`; `high` when the value is 99 or more |
| `agent.database` | `db.engine` (`postgresql`, `mysql`, `mssql`, `mongodb`), `db.statement_class` (`auth`, `dcl`, `ddl`, `admin`, `read`, `write`, `other`), `db.user`, `db.database`, `db.client`, `db.application`, `db.command`, `db.object`, `db.session`, `db.error`, `db.statement` (masked), `db.literals_masked`, `db.rows`, `db.duration_ms` |
| `agent.fim` | `fim.root`, `fim.root_kind` (`integrity`, `suspicious`, `download`), `fim.trigger` (`realtime`, `rescan`, `startup`), `fim.magic`, `fim.old_target`, `fim.target` |
| `agent.config_drift` | `config.change_type` (`created`, `deleted`, `modified`), `config.drift`, `config.drift_resolved`, `config.baseline_revision`, `config.added_lines`, `config.removed_lines`, `config.diff`, `config.diff_truncated`, `config.secret_values_changed`, `config.binary_or_large`, `config.content_withheld` (the file holds credentials: change reported without content), `config.baseline_accepted`, `config.files` |
| `agent.secrets` | `secret.type`, `secret.fingerprint`, `secret.line` |
| `agent.logfile` | `log.source`, `log.path`, `log.level`, `log.suppressed`, `log.rate_limit_per_sec`, `log.rate_limit_state`, plus the named groups of the parser (for example `client_ip`, `method`, `path`, `status`, `bytes`, `referrer`, `user_agent`, `program`, `pid`; the exact set depends on the preset); `parse_error` |
| `agent.core` | see 5.18 |

`agent.secrets` types (`secret.type`, also added as a tag): `private_key`,
`aws_access_key_id`, `aws_secret_access_key`, `azure_storage_key`,
`gcp_api_key`, `github_token`, `gitlab_token`, `slack_token`,
`slack_webhook`, `stripe_key`, `openai_key`, `anthropic_key`, `npm_token`,
`telegram_bot_token`, `jwt`, `url_credentials`, `password_assignment`,
`world_readable_env_file` (Unix only).

### 7.2 Platform modules

| Module | Keys |
|---|---|
| `linux.journald` / `linux.syslog` / `linux.auth` (all records) | `priority`, `facility`, `unit`, `transport`, `uid` (journal `_UID` of the logging process) |
| sshd | `invalid_user`, `sshd_event`, `method_detail`, `key_type`, `key_fingerprint`, `failure_count`, `preauth` |
| sudo / su / login / pkexec | `tty`, `cwd`, `target_group`, `env` |
| PAM | `pam_module`, `pam_service`, `layer` |
| logind | `session_id`, `session_type` |
| polkit | `polkit_action` |
| systemd journal lines | `subject_unit`, `exit`, `result`, `lifecycle` |
| account tools | `tool`, `target_user`, `group`, `uid`, `gid`, `home`, `shell`, `from`, `attribute`, `old_value`, `new_value`, `new_name` |
| cron log | `task_type`, `run_as`, `task_name`, `command` |
| package manager log | `package`, `downgrade`, `role` |
| kernel | `fault`, `address`, `in`, `cgroup_oom`, `mac`, `operation`, `profile`, `name`, `comm`, `requested_mask`, `denied_mask`, `class`, `info`, `scontext`, `tcontext`, `tclass`, `permissive`, `permissions`, `module`, `log_prefix` |
| `linux.auditd` | `audit_serial`, `audit_key`, `syscall`, `argv`, `terminal`, `op`, `cwd`, `target_user`, `id`, `group`, `signal`, `anomaly`, CONFIG_CHANGE / NETFILTER_CFG / ANOM keys copied as-is |
| `linux.process` | `old_euid`, `new_euid`, `via`, `signal`, `runtime_secs`, `container_id` |
| `linux.filesystem` | `is_dir`, `detected_by` (`directory_scan`, `rescan`), `moved_in`, `moved_out`, `old_owner`, `old_group`, `new_group`, `max_user_watches`, `watches`, `reason` |
| `linux.network` | `all_interfaces`, `aggregated`, `count`, `suppressed`, `query_types`, `dns_state` |
| `linux.systemd` | `unit_path`, `exec_start`, `old_exec_start`, `old_user`, `dropin`, `scope` (`user`), `change`, `wanted_by`, `link_target`, `old_link_target`, `sub_state` |
| `linux.cron` | `task_type` (`cron.d`, `anacron`, `periodic_script`, `at_job`, `systemd_timer`, ...), `task_name`, `task_file`, `schedule`, `run_as`, `command`, `old_schedule`, `old_command`, `old_run_as` |
| `linux.kernel` | `module`, `size`, `used_by`, `module_taint`, `old_taint`, `new_taint`, `taint_flags`, `added_flags` |
| `linux.containers` | `container_id`, `name`, `container_name`, `image`, `privileged`, `host_pid`, `host_network`, `cap_add`, `mounts`, `posture`, `command`, `exit_code`, `exec_id`, `exec_privileged` |
| `linux.security_config` | `detected_by` (`file_diff`), `target_user`, `group`, `change`, `last_change_days`, `config_file`, `setting` (`sudoers`, `pam`, `ld.so.preload`, `hosts`, `authorized_keys`, `sshd.<key>`, `sysctl.<key>`, `selinux.enforcing`, `apparmor.enabled`), `added`, `removed`, `old_value`, `new_value`, `fingerprint`, `key_type`, `key_options`, `key_comment` |
| `linux.packages` | `package`, `version`, `arch`, `package_source`, `old_version`, `downgrade`, `packages`, `inventory_id`, `chunk`, `chunks`, `total_packages`, `changes`, `installed`, `upgraded`, `removed` |
| `windows.eventlog` | `EventID`, `Level`, `Computer`, every named EventData value under its own name (for example `TargetUserName`, `IpAddress`, `LogonType`), unnamed values as `data_<i>`, UserData values; never the sensitive names listed in 2.1. Mapper keys: `logon_type_name`, `target_logon_id`, `target_sid`, `elevated_token`, `privileges`, `kerberos_op`, `service_name`, `ticket_encryption_type`, `ntlm_op`, `target_user`, `target_domain`, `sam_account_name`, `user_account_control`, `change`, `service_type`, `state_text`, `old_start_type`, `new_start_type`, `cleared_channel`, `accesses`, `rule_name`, `rule_id`, `feature_name`, `old_value`, `new_value`, `task_name`, `task_command`, `task_arguments`, `result_code`, `task_instance_id`, `script_block_id`, `script_path`, `cmdline_audited` |
| `windows.process` | `session_id`, `details_unreadable` |
| `windows.network` | `aggregated`, `suppressed_count`, `repeat_count` |
| `windows.filesystem` | `change`, `is_dir`; overflow: `rescan_required`, `directory`, `watch` |
| `windows.registry` | `change` (`added`, `modified`) |
| `windows.services` | `changed`, `old_exe`, `old_account`, `old_start_type`, `detected_at_startup` |
| `windows.scheduled_tasks` | `task_name`, `enabled`, `actions`, `triggers`, `run_as`, `run_level`, `author`, `hidden`, `changed` |
| `windows.accounts` | `target_user`, `rid`, `disabled`, `password_never_expires`, `password_not_required`, `privilege`, `changed`, `old_name`, `group`, `group_sid`, `member`, `member_sid` |
| `windows.firewall` | `change`, `rule_name`, `rule_direction`, `rule_action`, `rule_enabled`, `protocol`, `local_ports`, `remote_addresses`, `application`, `service`, `profiles`, `edge_traversal`; profile events: `profile`, `changed`, `enabled`, `default_inbound`, `default_outbound` |
| `windows.defender` | `setting`, `old_value`, `new_value`, `disabled_components`, all `MSFT_MpComputerStatus` properties (`AMRunningMode`, `RealTimeProtectionEnabled`, `IsTamperProtected`, `AntivirusSignatureAge`, ...) |
| `windows.powershell` | `setting` (`script_block_logging`, `module_logging`, `transcription`, `v2_engine`, `execution_policy`), `old_value`, `new_value` |
| `windows.software` | `packages`, `package_count`, `scope`, `old_version` |

### 7.3 Metric names

`agent.metrics` (`category = metric`, action `metrics_sample`):

| Name | Unit | Labels | Notes |
|---|---|---|---|
| `cpu.usage_pct` | `percent` | | |
| `cpu.count` | `count` | | |
| `cpu.core.usage_pct` | `percent` | `core` | per core |
| `cpu.load1`, `cpu.load5`, `cpu.load15` | (none) | | Linux only; Windows has no load average |
| `mem.total_bytes`, `mem.used_bytes`, `mem.available_bytes` | `bytes` | | |
| `mem.used_pct` | `percent` | | |
| `swap.total_bytes`, `swap.used_bytes` | `bytes` | | |
| `swap.used_pct` | `percent` | | |
| `disk.total_bytes`, `disk.used_bytes` | `bytes` | `mount`, `fs` | per mount |
| `disk.used_pct` | `percent` | `mount`, `fs`, `read_only` | read-only mounts never raise threshold alerts |
| `disk.read_bytes_per_sec`, `disk.write_bytes_per_sec` | `bytes/s` | `mount`, `fs` | only where the OS reports I/O counters |
| `net.rx_bytes_per_sec`, `net.tx_bytes_per_sec` | `bytes/s` | `iface` | |
| `net.rx_packets_per_sec`, `net.tx_packets_per_sec` | `packets/s` | `iface` | |
| `net.rx_errors`, `net.tx_errors` | `count` | `iface` | |
| `process.count` | `count` | | |
| `system.uptime_secs` | `seconds` | | |

Threshold alerts (`performance_anomaly`) are evaluated for `cpu.usage_pct`,
`mem.used_pct`, `swap.used_pct` and `disk.used_pct`.

`agent.healthcheck` (when `emit_metrics` is on), label `check`:
`app.check.up` (1 or 0), `app.check.latency_ms` (`ms`, HTTP/TCP checks),
`app.process.count` (`count`, process checks).

### 7.4 Well-known tags

| Tag | Set by |
|---|---|
| `persistence` | `linux.cron`, `linux.systemd`, `linux.security_config` (authorized_keys), `windows.eventlog` (4697, 7045, 4698, TaskScheduler 106), `windows.scheduled_tasks`, `windows.services`, `windows.registry`, `windows.filesystem` (startup folders, tasks, PowerShell profiles) |
| `suspicious_command`, `hidden_task` | `windows.scheduled_tasks` |
| `suspicious_task_action` | `windows.eventlog` (4698) |
| `suspicious_service_path` | `windows.eventlog` (7045/4697), `windows.services` |
| `driver`, `security_service` | `windows.services` (`driver` also `windows.filesystem` for `.sys` files) |
| `executable`, `hosts_file` | `windows.filesystem` |
| `suspicious_executable`, `temp_dir`, `download`, `suspicious_download`, `exec_bit_added`, `symlink`, `world_writable_dir` | `agent.fim` |
| `setuid_setgid_added`, `world_writable` | `linux.filesystem` |
| `shell_execution_candidate`, `shell`, `interpreter`, `container`, `setuid_expected` | `linux.process` (`shell_execution_candidate`/`shell`/`interpreter` also `linux.auditd`) |
| `uid0_account` | `linux.journald` (useradd/usermod), `linux.auditd`, `linux.security_config` |
| `too_many_failures`, `not_in_sudoers` | `linux.auth` |
| `taint`, `kernel_fault`, `lockdown` | kernel log parser (`linux.kernel`, `linux.journald`) |
| `privilege`, `defense_evasion` | `linux.security_config` (sudoers / ld.so.preload; MAC weakened) |
| `audit_key:<key>` | `linux.auditd` |
| `privileged_group` | `windows.accounts`, `windows.eventlog` |
| `rdp`, `kerberos`, `kerberos_rc4`, `ntlm` | `windows.eventlog` |
| `powershell`, `powershell_flagged_suspicious`, `powershell_v2_downgrade`, and indicator tags `encoded_command`, `base64_decode`, `download_cradle`, `invoke_expression`, `amsi_bypass`, `reflection_load`, `credential_access`, `hidden_window`, `execution_policy_bypass`, `defender_tamper`, `obfuscation` | `windows.eventlog` (PowerShell channels) |
| `defender`, `defender_exclusion`, `protection_tamper`, `tamper_protection_blocked`, `signatures_outdated` | `windows.eventlog` (Defender), `windows.defender` |
| `firewall` | `windows.eventlog`, `windows.firewall`, `windows.registry` |
| `defense_evasion` | `windows.eventlog` (4719, 1102, 104, Defender 5001/5010/5012), `windows.defender`, `windows.firewall`, `windows.powershell`, `windows.registry` |
| `hardening` | `windows.powershell` |
| `rate_limited` | `windows.network` |
| `sysmon` | `windows.eventlog` (Sysmon channel) |
| `sqli_suspected`, `stacked_query`, `schema_probe`, `privilege_probe`, `command_execution`, `file_access`, `dump_tool`, `sensitive_table`, `permission_denied`, `pgaudit`, `dangerous_configuration`, `audit_tampering`, `unfiltered_read`, `js_execution` | `agent.database` |
| `secret`, `<secret type>`, `world_readable` | `agent.secrets` |
| `infrastructure` | `agent.metrics` |
| `ilios:ts_clamped` | server ingestion (3.2) |

---

## 8. How detection rules address event fields

The rule language is documented in [../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md)
and in the `ilios-detect` crate rustdoc. Field access, from
`crates/ilios-detect/src/field.rs`:

* Paths are dotted: top-level keys (`id`, `ts`, `observed_at`, `agent_id`,
  `system_id`, `os`, `host`, `module`, `category`, `action`, `outcome`,
  `severity`, `message`, `tags`, `raw`) and `section.field` for `actor`,
  `process`, `file`, `network`, `auth`, `service`, `registry` and `source`,
  with exactly the field names of section 1.2. Unknown names are rejected
  when the rule is validated, with a list of the known fields.
* `metrics[]` is not addressable from rules.
* `fields.<key>` looks up the free-form map. Because collectors emit dotted
  literal keys, `fields.a.b` first tries the literal key `a.b`; otherwise the
  longest literal key prefix wins and the remainder walks nested objects. So
  `fields.db.engine` reads the key `db.engine`, and
  `fields.packages` reads the array.
* Number and boolean values compare as their string form (`fields.uid: "0"`
  matches the number `0`).
* Matching is case-insensitive by default (`|cs` makes it case-sensitive);
  list values match when any element matches (used for `tags` and array fields
  such as `fields.cap_add`).

Module authors: build events with `Event::new(module_id, category, action)`
and the vocabulary above; see [../modules/MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md).

---

## 9. Built-in rules against the emitted vocabulary

`scripts/dev/check-rule-vocabulary.ps1` only reads files and prints a report.
It checks every `action` and `tags` value in the `detect:` blocks of
`crates/ilios-detect/rules/builtin/**/*.yml` against the string literals of the
four emitting crates. Result of `pwsh -File scripts/dev/check-rule-vocabulary.ps1`
on 2026-12-17:

```text
rules scanned: 52; distinct (rule,key,value) references: 110
--- references no collector crate contains as a literal ---
rule                     key    value              emitted_by
linux-kernel-module-load action kernel_module_load
linux-kernel-module-load tags   signed_module
```

(56 rule files exist; the four without `action`/`tags` references in
`detect:` are not counted. The check is heuristic: a literal hit is necessary,
not sufficient.)

Manual cross-check of the rules that depend on collector-specific names:

| Rule | References | Status in code |
|---|---|---|
| `linux-kernel-module-load` | kernel / `module_load` or `kernel_module_load`, `not tags: signed_module` | `linux.kernel` emits `module_load` (not triggered live). `kernel_module_load` is an alias nobody emits. No collector sets `signed_module`, so the `not` clause never excludes anything: every module load matches. The fields detect.md requested (`path`, `signed`) are not emitted; `fields.module` is. |
| `container-privileged` | container / `container_start` or `container_create`, `fields.privileged`, `fields.host_pid`, `fields.cap_add` | `linux.containers` sets these on `container_start` and `container_posture` (not verified on a real engine). `container_create` carries no posture fields, and `container_posture` (containers already running at agent start) is matched by no rule. |
| `container-docker-socket-mount` | `fields.mounts` regex on socket paths | `fields.mounts` holds host source paths (for example `/var/run/docker.sock`), which the regex matches. |
| `app-health-check-failing` | application / `health_failed`, `api_unavailable`, group by `fields.check` | Emitted by `agent.healthcheck` with `fields.check` (verified). |
| `disk-almost-full`, `disk-full` | application / `performance_anomaly` with `fields.metric` = `disk.used_pct` and `fields.state` = `raised`, group by `fields.labels.mount` | Emitted by `agent.metrics`; agents up to 0.2.0 do not raise a second time at 99 %. |
| `app-restart-loop` | application / `app_restart` or service / `service_failed`, group by `service.name`, `fields.app` | Emitted (`fields.app` on `app_restart`). |
| `agent-module-failures` | agent / `module_failed`, group by `fields.module_id` | Supervisor events have `module_id`; the helper-unreachable variant has `fields.modules` (array) and no `module_id`. |
| `agent-buffer-overflow` | agent / `buffer_overflow` | Also matches the `windows.filesystem` ReadDirectoryChangesW overflow event (category `agent`, `low`), which is a notification loss, not an agent buffer eviction. |
| `agent-stopped-not-restarted` | `agent_stop` without `agent_start` within 15 min | Both emitted. Fires only from `Engine::tick`. |
| `windows-defender-disabled` | malware / `protection_disabled`; configuration + tag `protection_tamper` | Matches `windows.eventlog` (Defender 5001/5010/5012, 5007 with tamper values). `windows.defender` and `windows.firewall` emit `protection_disabled` with category `configuration` and without `protection_tamper`, so their events do not match this rule, and `firewall-disabled` matches only `process_start` command lines. |
| `windows-scheduled-task-suspicious` | scheduled_task / `task_create` + tag `suspicious_task_action` or `fields.task_command` / `task_arguments` | Only Security 4698 (`windows.eventlog`, not verified) sets these. `windows.scheduled_tasks` (the verified path) sets tag `suspicious_command` and `fields.actions`, which this rule does not reference; the `schtasks.exe` command-line branch still applies. |
| `linux-uid0-account` | account / `user_create`, `user_modify` with `fields.uid: "0"` or tag `uid0_account` | `uid0_account` is emitted. Plausible false positive (reasoned from code, not run): every journald record carries `fields.uid` = `_UID` of the logging process, so a `user_modify` from `usermod`/`chsh`/`chage` run as root has `fields.uid = 0`. The `useradd` path overwrites `uid` with the new account's UID. |
| `windows-defender-exclusion` | configuration + tag `defender_exclusion` or `fields.new_value` containing `\exclusions\` | Emitted by `windows.eventlog` (Defender 5007). |
| `account-privileged-group-add` | `tags: privileged_group` or `fields.group` list | Windows sets the tag; Linux sets `fields.group`. |

---

## 10. Differences between code and other documents

1. **Core vocabulary table (`event.rs`) is incomplete.** Every action it lists
   is emitted, but these emitted actions are missing from it:
   * Linux: `auth_failure`, `disconnect`, `account_check`,
     `credential_acquire`, `credential_refresh`, `credential_dispose`,
     `login_uid_set`, `group_modify`, `audit_record`, `kernel_message`,
     `mac_denial`, `mac_complain`, `mac_event`, `anomaly`, `firewall_log`,
     `promiscuous_mode`, `connection_burst`, `process_crash`,
     `audit_daemon_*`, `watch_limit_reached`, `file_rescan`, `file_access`,
     `container_oom`, `container_pause`, `container_unpause`,
     `container_posture`, `image_pull`, `package_transaction`.
   * Windows: `explicit_credentials`, `special_privileges_logon`,
     `service_ticket`, `group_modify`, `object_access`, `object_delete`,
     `share_access`, `service_state_change`, `shutdown_initiated`,
     `system_start`, `system_shutdown`, `unexpected_shutdown`, `shell_stop`,
     `shell_provider_start`, `update_failed`, `task_complete`,
     `protection_status`.
   * Agent: `module_unavailable`, `certificate_renewed`, `update_rejected`
     (the last two are listed in `docs/status/agent-core.md`;
     `module_unavailable` is not mentioned in any status file).
   `docs/status/collectors.md` request #2 (`metrics_sample`, `log_record`,
   `log_rate_limited`) and detect.md requests #2/#3 (container/kernel
   vocabulary, health-check field names) are now reflected in `event.rs`;
   the lists in platform-linux.md request #1 and platform-windows.md request #1
   are not.
2. **`protection_disabled` has two categories.** `event.rs` lists it under
   `malware` (used by `windows.eventlog`); `windows.defender` and
   `windows.firewall` emit it under `configuration`.
3. **`category = agent` is not only `agent.core`.** `windows.filesystem`
   emits `agent` / `buffer_overflow` for its own notification overflow, which
   the `agent-buffer-overflow` rule treats as an agent buffer eviction.
4. **detect.md is out of date.** It says no platform crate emits
   `kernel`/`module_load` or `container`/`container_start` with posture fields,
   and that no health-check collector exists. `linux.kernel`,
   `linux.containers` and `agent.healthcheck` now emit them (kernel module load
   and containers not verified live). detect.md request #2 asked for
   `fields.mounts` as `src:dst` strings and `fields.path`/`signed` on module
   loads; the code emits host source paths and only `module`, `size`,
   `used_by`, `module_taint`.
5. **ARCHITECTURE.md section 3** says only `agent_id`/`system_id` are stamped
   by the server; the server also overwrites `os` and `host`. It also does not
   mention the future-timestamp clamping (`ilios:ts_clamped`,
   `fields.ilios_original_ts`).
6. **Listener addresses differ by OS.** For `listen_start`/`listen_stop`,
   `linux.network` puts the local address in `network.dst_ip`/`dst_port`,
   `windows.network` in `network.src_ip`/`src_port`. The behaviour analytics
   handle both (`dst_port`, else `src_port`); rules must do the same.
7. **`EventSource.kind` rustdoc** names `etw`, which is not used. Used values
   not mentioned there: `kmsg`, `netlink`, `resolved`, `unit_files`,
   `systemctl`, `docker`, `podman`, `dpkg`, `rpm`, `fim`, `ReadDirectoryChangesW`,
   `RegNotifyChangeKeyValue` (platform-linux request #2 lists the Linux ones).
8. **Size limits do not line up.** Agent buffer limit 1 MiB per event, server
   default 256 KiB (2.2).
9. **`fields.packages[].ecosystem`** is not filled by any producer
   (platform-linux request #3 still open).
