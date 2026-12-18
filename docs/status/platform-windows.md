# PLATFORM-WINDOWS — status

Crate: `crates/ilios-platform-windows` (`#![cfg(windows)]`, compiles to nothing
elsewhere). Entry point `ilios_platform_windows::adapter()`. Uses the
`windows` crate 0.101 (raw Win32/COM/WMI), `roxmltree` for event XML. No TLS.

Dev host for this report: Windows 10 Home 22H2 (19045), Polish locale,
GNU toolchain, **not elevated** (administrator account with a filtered
token; not in Event Log Readers / Performance Log Users). Host names,
user names and SIDs below are sanitized (`WIN-TEST01`, `alice`,
`S-1-5-21-1111111111-2222222222-3333333333-1001`).

## Capability matrix

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| Adapter: host_info, privilege, typed accessors | verified | `win_probe`, unit test `adapter_lists_all_modules_with_valid_manifests` (13 manifests validate) | privilege detects elevated / LocalSystem / admin-not-elevated / Event Log Readers / Performance Log Users |
| `windows.eventlog` System, Application, PowerShell/Operational, Windows PowerShell, Defender/Operational, Firewall, LSM channels | verified | live run: Application 1001, Windows PowerShell 400/403/600, PowerShell 4104 delivered; test `live_subscription_delivers_application_event`; bookmarks persisted and resumed (test) | per-channel threads, bookmarks in `state_dir` |
| `windows.eventlog` normalization table | verified (offline) | 28 real captured+sanitized fixtures and 13 documented Security samples, 25 unit tests | Security samples are **documented samples from Microsoft docs, not captured** (Security log unreadable here) |
| `windows.eventlog` Security channel (4624/4625/4688/4720…/1102 …) | implemented, not verified (needs Administrator) | probe reports `unavailable` with `ERROR_ACCESS_DENIED` + remedy (verified) | verify: elevated shell, `cargo run -p ilios-platform-windows --example win_probe -- --run 60 --modules windows.eventlog`, then `runas`/failed logon, `net user t1 P@ss1! /add` & `net user t1 /delete` |
| TaskScheduler/Operational, DNS-Client/Operational, Sysmon | implemented, not verified | probe reports disabled / not installed (verified) | enable: `wevtutil sl "Microsoft-Windows-TaskScheduler/Operational" /e:true` (Admin); install Sysmon |
| `windows.process` snapshot + start/stop + parent enrichment | verified | live run (ping start/stop with cmdline, user, integrity, parent cmdline); tests incl. live child spawn | `process.creation` = `limited`: Toolhelp snapshot every `interval_ms` (default 2 s) with or without elevation (verified in code: `run` sleeps `max(interval_ms, 250)` unconditionally; elevation only changes what is readable); unelevated: 151/303 cmdlines readable |
| `windows.services` SCM inventory + changes | verified | live run (`service_stop` of a real service), live enumeration test, diff tests | install/config change paths unit-tested only (creating services needs Admin) |
| `windows.network` TCP/UDP v4+v6, diffing, noise controls | verified | live run (outbound 1.1.1.1:443 open/close with pwsh.exe), parser + diff + rate-cap + aggregation tests, live listener test | tables read every `interval_ms` with or without elevation; short connections between polls missed (`limited`) |
| `windows.filesystem` ReadDirectoryChangesW | verified | live run (create/modify/rename/delete; `.exe` flagged), live test | `System32\Tasks` unwatchable unelevated (reported) |
| `windows.registry` RegNotifyChangeKeyValue + value diff | verified | live run (HKCU value add/modify/delete with old/new data), live test | HKLM persistence keys readable; other users' hives need Admin |
| `windows.scheduled_tasks` COM inventory + diff | verified | live run (`schtasks /Create` → `task_create`, `/Delete` → `task_delete`) | deferral to TaskScheduler/Operational when enabled |
| `windows.accounts` NetApi users/groups diff | partial | live read test (users, Administrators by SID S-1-5-32-544); diff logic unit-tested | live user/group change needs Admin: `net user t1 P@ss1! /add; net localgroup Administrators t1 /add` then delete |
| `windows.firewall` INetFwPolicy2 profiles + rules | partial | live read (3 profiles, 617 rules); diff unit-tested | rule/profile changes need Admin: `New-NetFirewallRule -DisplayName t -Direction Inbound -LocalPort 4444 -Protocol TCP -Action Allow` |
| `windows.defender` WMI MSFT_MpComputerStatus | partial | live `protection_status` event; transitions unit-tested | `protection_disabled` needs Admin + tamper protection off: `Set-MpPreference -DisableRealtimeMonitoring $true` |
| `windows.powershell` logging posture | verified | live probe (script block logging off, module logging off, v2 engine present → remediation text) | |
| `windows.software` Uninstall-key inventory + changes | partial | live `software_inventory` (61 packages); `package_install/remove/upgrade` unit-tested | no install performed on the dev host |
| `windows.etw` real-time ETW consumer | not implemented | probe reports `not_implemented` (verified) | could not create a trace session unelevated, so no untested consumer is shipped |

## Duplicate avoidance / authority

| Fact | Authoritative module | Other module |
|---|---|---|
| Service state / start type | `windows.services` | eventlog suppresses `System:7036`, `System:7040` by default |
| Service install | System 7045 (`windows.eventlog`) | `windows.services` reports installs only at start-up or when System is unreadable (`defer_to_eventlog`) |
| Task create/modify/delete | TaskScheduler/Operational when enabled+readable | `windows.scheduled_tasks` otherwise; enable/disable always |
| Firewall rule changes | Firewall channel 2004-2006/2097/2099 when readable | `windows.firewall` otherwise; profile state always (`protection_disabled`). Firewall 2003 may overlap as a generic `config_change` |
| Account changes | Security 4720-4767 when readable | `windows.accounts` otherwise |
| Defender RTP off | Defender 5001 when readable | `windows.defender` for other switches |
| PowerShell logging policy keys | `windows.powershell` | removed from `windows.registry` defaults |
| Service ImagePath/ObjectName | `windows.services` | `windows.registry` watches only ServiceDll / FailureCommand |

If `windows.eventlog` is disabled, set `defer_to_eventlog: false` in the polling
modules. Security 4688/4697/4698/4946 overlap with polling modules only when
an admin enables those audit policies.

## Action vocabulary used beyond the core table

eventlog: `explicit_credentials`, `special_privileges_logon`, `service_ticket`,
`group_modify`, `object_access`, `object_delete`, `share_access`,
`service_state_change`, `shutdown_initiated`, `system_start`,
`system_shutdown`, `unexpected_shutdown`, `shell_execution`, `shell_stop`,
`shell_provider_start`, `update_failed`, `task_complete`, `app_error`;
unmapped records → category `log`, action `log_record`. Polling modules:
`listen_start/stop`, `service_config_change`, `password_change`,
`group_create/delete`, `firewall_rule_change` (`fields.change`),
`protection_status`, `package_install/remove/upgrade`, `software_inventory`.

## Privacy

Command lines go through `PrivacyPolicy::apply_cmdline`; raw XML only with
`collect_raw`; secret-bearing EventData keys are never copied to fields;
PowerShell script text is capped (16 KiB) and indicators become tags.

## Real sample output (sanitized, `win_probe --run 60`, unelevated)

```
{"module":"windows.process","action":"process_start","process":{"pid":5976,"ppid":17036,"name":"PING.EXE","exe":"C:\\Windows\\System32\\PING.EXE","cmdline":"ping  -n 5 127.0.0.1 ","user":"WIN-TEST01\\alice","parent_name":"cmd.exe","parent_cmdline":"\"C:\\Windows\\system32\\cmd.exe\" /c \"ping -n 5 127.0.0.1 >NUL\"","integrity":"medium","elevated":false},"source":{"kind":"polling","name":"toolhelp"}}
{"module":"windows.filesystem","action":"file_rename","file":{"path":"C:\\Users\\alice\\AppData\\Local\\Temp\\ilios-probe\\fswatch\\note2.txt","old_path":"C:\\Users\\alice\\AppData\\Local\\Temp\\ilios-probe\\fswatch\\note.txt","size":7,"mode":"ARCHIVE"},"source":{"kind":"ReadDirectoryChangesW"}}
{"module":"windows.registry","action":"registry_delete","severity":"low","registry":{"key":"HKCU\\Software\\ILIOS-ProbeTest","value_name":"Updater","value_type":"REG_SZ","old_value_data":"C:\\Users\\Public\\upd2.exe"}}
{"module":"windows.network","action":"connection_open","message":"Connection outbound 10.0.0.12:56074 -> 1.1.1.1:443 (pwsh.exe)","network":{"direction":"outbound","protocol":"tcp","dst_ip":"1.1.1.1","dst_port":443,"state":"ESTABLISHED"}}
{"module":"windows.scheduled_tasks","action":"task_create","severity":"high","fields":{"task_name":"\\ILIOS-ProbeTest","actions":["cmd.exe /c echo ilios"],"triggers":["TimeTrigger"]},"tags":["suspicious_command","persistence"]}
{"module":"windows.eventlog","category":"process","action":"shell_execution","message":"PowerShell engine started (host ConsoleHost)","source":{"kind":"eventlog","name":"Windows PowerShell","code":"400"}}
{"module":"windows.eventlog","category":"application","action":"app_error","source":{"kind":"eventlog","name":"Application","provider":"Windows Error Reporting","code":"1001"},"fields":{"bucket":"ILIOS probe test event"}}
{"module":"windows.eventlog","category":"process","action":"script_execution","severity":"medium","source":{"name":"Microsoft-Windows-PowerShell/Operational","code":"4104"}}
{"module":"windows.services","action":"service_stop","service":{"name":"NetSetupSvc","state":"stopped","previous_state":"running","start_type":"manual","account":"LocalSystem"}}
{"module":"windows.defender","category":"configuration","action":"protection_status","fields":{"AMRunningMode":"Normal","RealTimeProtectionEnabled":true,"IsTamperProtected":true,"AntivirusSignatureAge":0}}
```
Run totals: 63 events from 12 modules; all modules stopped cleanly; health
`Healthy` except eventlog (Security denied), powershell (logging gaps),
as expected.

## Bug found by live testing

`EvtNext` on an idle pull subscription returns `ERROR_INVALID_OPERATION`
(4317); the worker treated it as fatal and silently stopped all channels
after the first 5 s idle timeout. Fixed (EvtNext only after the signal; 4317 =
empty) with regression test `live_subscription_delivers_application_event`.

## Reproduce

```
cargo test -p ilios-platform-windows            # 79 tests, incl. live ones (2026-12-18)
cargo clippy -p ilios-platform-windows --all-targets
pwsh scripts/dev/wsl-cargo.ps1 check -p ilios-platform-windows --all-targets
cargo run -p ilios-platform-windows --example win_probe                  # capability table
cargo run -p ilios-platform-windows --example win_probe -- --run 60 \
  --set windows.filesystem=@fs.json --set windows.registry=@reg.json     # JSON lines on stdout
```

## Limitations

- Polling modules miss changes that revert between polls (documented as `limited`).
- `windows.etw` not implemented; no kernel-level process/network tracing. No module text recommends it:
  the `windows.process` / `windows.network` docs and capability details (2026-12-18) name the real
  alternatives instead: Security 4688 / 5156 through `windows.eventlog` (audit policy + an
  Administrator/LocalSystem agent) and Sysmon events 1 / 3 through `windows.eventlog` when Sysmon is
  installed, and say that kernel ETW tracing is not implemented. Tests
  `process::tests::poll_detail_names_real_alternatives_only` and
  `network::tests::poll_detail_names_real_alternatives_only` guard that wording.
- HKU expansion happens at module start (later logons need a restart).
- Store/MSIX apps not in software inventory.
- Security-log mapping verified only against documented samples.

## Requests to MASTER

1. Add the action names listed under "Action vocabulary" to the core vocabulary table (or tell me which to rename).
2. Consider an `ilios_core` helper to render `CapabilityStatus` as its wire name (I needed it in the example).
3. Elevated verification run on a Windows machine (commands in the matrix) to promote `partial` / `implemented, not verified` rows.
