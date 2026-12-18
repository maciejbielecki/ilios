# Status: PLATFORM-LINUX (`crates/ilios-platform-linux`)

Last updated 2026-12-17. Verified in WSL2 "Ubuntu" 26.04.1 LTS, kernel
6.18.58.1-microsoft-standard-WSL2, systemd 259 as PID 1, running as root.

The crate has `#![cfg(target_os = "linux")]` and compiles to nothing on
Windows (`cargo check -p ilios-platform-linux` on Windows passes). It links no
system library: it uses procfs/sysfs, netlink (proc connector, NETLINK_AUDIT
status query), inotify and `/dev/kmsg` through `libc`, plus the standard
tools `journalctl`, `systemctl`, `resolvectl`, `dpkg-query`/`rpm` and
`auditctl`. The Docker/Podman API is spoken directly over the unix socket by a
small built-in HTTP/1.1 client. Each `unsafe` block is a single FFI call or
struct init with a `// SAFETY:` comment.

* Unit tests: **90 passed** (`pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-platform-linux`).
* Gated live tests (`tests/live.rs`, `ILIOS_LIVE_TESTS=1`, root): **4 passed**.
* Warnings: none from rustc or clippy (`clippy --all-targets`) for this crate.

## Feature table

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| Adapter: host_info (hostname, os-release, kernel, arch, IPs, machine-id, virtualization) | verified | `linux_probe` output below | virtualization: wsl / container (docker, podman, lxc, k8s) / DMI (kvm, hyper-v, vmware, …) / cpuinfo hypervisor flag → `vm` |
| Adapter: privilege (euid 0 → Full; capabilities or adm/systemd-journal/wheel → Partial) | verified | probe reports `Full` as root; classifier unit-tested | |
| Adapter: collectors + typed accessors (process, fs, network, auth, service, event collectors) | verified | unit test validates all 14 manifests and that every probe reports each declared capability with a detail | |
| `linux.journald` follow with persisted cursor, restart/backoff, unit/identifier/priority filters | verified | live run: 138 events (service_start/stop/failed, user_create/delete, group_*, password_change, session_*, log_record) | Leaves the auth, cron and kernel domains to the dedicated modules by default (no duplicates) |
| Shared parsers (systemd lifecycle, kernel, cron, package managers, polkit/pkexec, logind, useradd/usermod/userdel/groupadd/passwd/chage/gpasswd) | verified | unit tests with real-format samples, live events | |
| `linux.auth` (sshd, sudo, su, login, PAM) from journal; files fallback (`/var/log/auth.log`, `secure`) | verified (journal) / implemented, not verified (file fallback live; parser unit-tested) | live: failed password, invalid user, password and publickey logins, logout, su, `sudo -u`, sudo NOPASSWD | IPv6 / odd usernames in unit tests. btmp/wtmp parsing: not implemented (capability says so) |
| `linux.syslog` RFC3164 / RFC3339 / RFC5424 files, rotation-aware persisted offsets, cross-file dedupe | partial | parsers, rotation and truncation unit-tested with real files; live it reports `standby` because a journal exists | Set `when_journal_present=read` to tail anyway. Authority: journal > files |
| `linux.auditd` (log parse, serial reassembly, hex argv, USER_*/CRED_*, account, CONFIG_CHANGE, AVC/APPARMOR, ANOM_*, SERVICE_*, NETFILTER_CFG, PATH watches) | implemented, not verified | extensive parser tests, including real WSL audit.log lines | **auditd cannot run in WSL2**: the kernel refuses audit control outside the initial PID namespace (EPERM even for root). Installed auditd 4.1.2 for the test, it failed to start, then it was purged. The probe reports this reason precisely |
| `linux.process` netlink proc connector (fork/exec/exit/uid) + /proc enrichment, parent info, shell/interpreter tags | verified | live: 743 process_start / 675 process_stop / 17 privilege_change; live test confirms the agent's own children are suppressed | Fallback chain connector → auditd → /proc polling (polling diff unit-tested) |
| `linux.ebpf` assessment (kernel, BTF, CAP_BPF/PERFMON, unprivileged_bpf_disabled, lockdown) | verified | probe detail below | eBPF sensors are `not_implemented` (no BPF programs ship) |
| `linux.filesystem` inotify recursive, create/modify/delete, move pairing → file_rename (old_path), attrib → permission change with old/new mode, overflow rescan, ENOSPC watch limit | verified | live: create/write/chmod 4755 (high)/rename/delete in `/etc/ilios-fs-test`; also caught `/etc/passwd+ → /etc/passwd` from useradd; live test | fanotify and process attribution: not implemented |
| `linux.network` /proc/net tcp/tcp6/udp/udp6 + fd → pid attribution, open/close, listen start/stop, loopback ignore, aggregation, event cap | verified | live: listener 0.0.0.0:8765, inbound and outbound (1.1.1.1:443) connections with pid/exe/cmdline, close events, sshd listener stop | Snapshot diff (default 5 s): short connections can be missed (`limited`) |
| DNS queries via `resolvectl monitor` (systemd-resolved) | verified | live: two dns_query events with answers / failure state | Reported `limited` here: resolv.conf points at the WSL host resolver, so only lookups made through resolved are seen |
| `linux.systemd` state diff (service_start/stop/failed) + unit-file baseline (service_install/config_change/delete, ExecStart, User, drop-ins, enable/disable/mask, user units) | verified | live: ilios-test.service install/start/stop, ilios-fail.service failed, unit removal, ssh start/stop | |
| `linux.cron` crontab, cron.d, periodic dirs, user crontabs, anacron, at jobs, systemd timers → task_create/modify/delete; task_run from cron log | verified (cron) / implemented, not verified (at, anacron, timers live) | live: cron.d create → modify → delete, user crontab create/delete, 3 task_run events | at is not installed in the test distro (capability `unavailable`) |
| `linux.kernel` /dev/kmsg with persisted (boot_id, seq), OOM, segfault, netfilter LOG → firewall_block, AppArmor/SELinux denials; /proc/modules diff → module_load/unload; taint → kernel_taint | verified (kmsg, segfault) / implemented, not verified (module load, taint live) | live: python segfault → `segfault` event; message written to /dev/kmsg | No module was loaded on purpose (WSL kernel; nothing risky loaded). Diff logic unit-tested |
| `linux.containers` Docker/Podman API events + inspect, posture flags | implemented, not verified | unit tests incl. a mock engine on a real unix socket (chunked HTTP) | No engine socket in this distro (docker is the Windows Docker Desktop CLI). docker.io was **not** installed to avoid breaking Docker Desktop's WSL integration. Probe: `unavailable` with reason |
| `linux.security_config` passwd/group/shadow metadata/sudoers/sshd_config (+Include/Match)/pam.d/ld.so.preload/authorized_keys/hosts/sysctls/SELinux+AppArmor | verified | live: user_create, group_member_add adm (high), group_create, sudoers.d NOPASSWD (high), SSH key added/removed (fingerprint), /etc/hosts, and all removals | shadow hashes are never stored or emitted (unit-tested) |
| `linux.packages` dpkg/rpm inventory (chunked `software_inventory`), install/upgrade/remove | verified (dpkg) / implemented, not verified (rpm) | live: inventory sent 3×; sshpass install and remove detected | Downgrade = `package_upgrade` + `fields.downgrade=true` |

## Capability matrix (real `linux_probe` output, root in WSL2)

```
module                   capability                     status           mechanism      detail
linux.journald           log.journald                   Supported        journalctl
linux.journald           log.normalization              Supported        journalctl
linux.journald           service.lifecycle_log          Supported        journalctl
linux.auth               auth.ssh / sudo / su / login / pam_session   Supported   journald
linux.auth               auth.btmp_wtmp                 NotImplemented                  binary /var/log/btmp and /var/log/wtmp records are not parsed; ...
linux.syslog             log.syslog_files               Limited          syslog-file    standby: a systemd journal is present and linux.journald is authoritative ...
linux.syslog             log.normalization              Limited          syslog-file    standby: ...
linux.auditd             audit.log/exec/auth/account/config/mac/file_watch  Unavailable   AUDIT_GET denied although running as root: the kernel only allows audit control from the initial PID/user namespace (WSL2 distributions and containers run in their own namespace), so auditd cannot run here
linux.auditd             audit.netlink_multicast        NotImplemented                  records are read from the auditd log file; ...
linux.process            process.creation               Supported        netlink
linux.process            process.termination            Supported        netlink
linux.process            process.privilege_change       Supported        netlink
linux.process            process.tree                   Supported        netlink
linux.process            process.snapshot               Supported        procfs
linux.ebpf               ebpf.assessment                Supported        sysfs          kernel 6.18.58.1-microsoft-standard-WSL2, BTF yes, CAP_BPF true, CAP_PERFMON true, CAP_SYS_ADMIN true, unprivileged_bpf_disabled 2, lockdown n/a — host would support CO-RE eBPF sensors
linux.ebpf               ebpf.process / network / file  NotImplemented                  no eBPF programs ship with this agent version ...
linux.filesystem         file.changes                   Supported        inotify
linux.filesystem         file.permissions               Supported        inotify
linux.filesystem         file.rename                    Supported        inotify
linux.filesystem         file.fanotify                  NotImplemented                  filesystem-wide fanotify monitoring is not implemented; ...
linux.filesystem         file.process_attribution       NotImplemented                  inotify does not report which process changed a file ...
linux.network            network.connections            Limited          procfs         snapshot diffing every 5s: connections shorter than the interval can be missed
linux.network            network.listeners              Supported        procfs
linux.network            network.process_attribution    Supported        procfs
linux.network            network.dns                    Limited          systemd-resolved /etc/resolv.conf points to 172.20.0.1 (not the systemd-resolved stub) ...
linux.network            network.realtime               NotImplemented                  netlink sock_diag / eBPF connect tracing is not implemented; ...
linux.systemd            service.state                  Limited          systemctl      state polled every 10s: very short-lived runs are only seen by linux.journald
linux.systemd            service.unit_files             Supported        unit_files
linux.systemd            service.user_units             Supported        unit_files
linux.systemd            service.inventory              Supported        systemctl
linux.cron               task.cron                      Supported        polling        definitions polled every 30s
linux.cron               task.at                        Unavailable                     no at spool directory (at/atd not installed)
linux.cron               task.systemd_timer             Supported        unit_files
linux.cron               task.run                       Supported        journald
linux.kernel             kernel.log                     Supported        kmsg
linux.kernel             kernel.modules                 Limited          procfs         /proc/modules polled every 10s: ...
linux.kernel             kernel.taint                   Supported        procfs
linux.kernel             kernel.mac_denials             Supported        kmsg
linux.kernel             kernel.firewall_log            Supported        kmsg
linux.containers         container.lifecycle/exec/posture  Unavailable                  no Docker/Podman API socket found (checked /var/run/docker.sock, /run/docker.sock, /run/podman/podman.sock, /run/user/0/podman/podman.sock)
linux.security_config    config.* (10 capabilities)     Limited          polling        polled every 60s; the change is reported, not the process that made it
linux.security_config    config.ld_preload              Limited          polling        /etc/ld.so.preload does not exist (changes are reported if it is created)
linux.packages           inventory.packages             Supported        dpkg
linux.packages           inventory.changes              Limited          dpkg           inventory diff when the package database changes (checked every 60s); ...
```

Host info (`linux_probe`; host name, addresses and machine id replaced):

```json
{"hostname": "ilios-dev", "os_family": "linux", "os_name": "Ubuntu 26.04.1 LTS", "os_version": "26.04",
 "kernel": "6.18.58.1-microsoft-standard-WSL2", "arch": "x86_64",
 "ip_addresses": ["172.20.0.2", "fe80::215:5dff:fe00:1"],
 "machine_id": "0123456789abcdef0123456789abcdef", "virtualization": "wsl"}
```

## Live verification run (2026-12-17)

Seven `linux_probe` instances ran at the same time for 215 s while a script
did the following. The collector event counts are in brackets:

* Created user `iliostest` with a random password (never printed), added it to `adm`, then removed it.
  * `linux.security_config`: user_create, group_member_add adm (high), group_create, then user_delete, group_member_remove and group_delete.
  * `linux.journald`: the same actions from the useradd/usermod/userdel log records, plus password_change.
* Started ssh.service, then made a wrong-password login, an invalid-user login, a password login and a public-key login against 127.0.0.1.
  * `linux.auth` [34]: 3× login_failed, 4× login_success, auth_failure (PAM), session_open/close, logout and disconnect. The su and sudo sessions also appear.
* Ran `su - iliostest`, `sudo -u iliostest id` and, over SSH, `sudo -n /bin/true` (allowed by a NOPASSWD rule in sudoers.d). This gave sudo events root → iliostest and iliostest → root.
* Added a sudoers.d rule, an authorized_keys key and a /etc/hosts line, then removed each one. `linux.security_config` emitted config_change for each: sudoers was high, and the key was reported by its SHA256 fingerprint.
* Installed throwaway units `ilios-test.service` (start, then stop) and `ilios-fail.service` (fails). `linux.systemd` [11] emitted service_install with ExecStart and User, service_start, service_failed, service_stop and service_delete.
* Added `/etc/cron.d/ilios-test`, modified it, added and removed a user crontab, then deleted the file. `linux.cron` [8] emitted task_create, task_modify, task_delete and 3× task_run.
* Did file operations in `/etc/ilios-fs-test`. `linux.filesystem` [163 in total, most from apt and useradd under /etc] emitted file_create, file_permission_change (0644 → 4755, high), file_rename with old_path, and file_delete.
* Opened a listener on 0.0.0.0:8765 with an inbound connection from 172.20.0.2 and an outbound connection to 1.1.1.1:443, then ran two `resolvectl query` lookups. `linux.network` [12] emitted listen_start/stop and connection_open/close, attributed to python3 with pid, exe and cmdline, plus dns_query ×2.
* Segfaulted a throwaway python process and wrote a message to /dev/kmsg. `linux.kernel` emitted segfault (pid, name, faulting library) and a log_record.
* Installed and purged `sshpass`. `linux.packages` emitted package_install and package_remove, and software_inventory three times (start, after install, after remove).
* `linux.process` [1435] emitted process_start/stop for all of the above and 17 privilege_change events (sudo, su, sshd).
* All collectors stayed `healthy`, with 0 dropped events and 0 errors.

Sample events, shortened. These are real output:

```json
{"module":"linux.auth","category":"authentication","action":"login_failed","outcome":"failure","severity":"low","message":"Failed password for iliostest from 127.0.0.1 port 60710 ssh2","process":{"pid":47202,"name":"sshd-session","exe":"/usr/lib/openssh/sshd-session"},"auth":{"user":"iliostest","method":"password","service":"sshd","src_ip":"127.0.0.1","src_port":60710,"reason":"password rejected"},"source":{"kind":"journald","name":"ssh.service","provider":"sshd-session","record_id":"s=4283…"}}
{"module":"linux.security_config","category":"account","action":"group_member_add","severity":"high","message":"iliostest added to group adm","source":{"kind":"file","name":"/etc/group"},"fields":{"detected_by":"file_diff","group":"adm","target_user":"iliostest"}}
{"module":"linux.systemd","category":"service","action":"service_install","severity":"medium","message":"unit installed: ilios-fail.service (ExecStart=/bin/false, User=root)","service":{"name":"ilios-fail.service","exe":"/bin/false"},"fields":{"exec_start":["/bin/false"],"unit_path":"/etc/systemd/system/ilios-fail.service"},"tags":["persistence"]}
{"module":"linux.cron","category":"scheduled_task","action":"task_run","message":"cron job run as root: cd / && run-parts --report /etc/cron.hourly","actor":{"user":"root"},"source":{"kind":"journald","name":"cron.service","provider":"CRON"}}
{"module":"linux.kernel","category":"kernel","action":"segfault","severity":"medium","message":"python3[15450]: segfault at 0 ip 000071bac959a95d … in libc.so.6[19a95d,71bac9428000+198000] …","process":{"pid":15450,"name":"python3"},"source":{"kind":"kmsg","name":"/dev/kmsg","provider":"kernel","record_id":"00000000-0000-4000-8000-000000000000:481"}}
{"module":"linux.filesystem","category":"file","action":"file_rename","message":"file_rename /etc/passwd+ → /etc/passwd","file":{"path":"/etc/passwd","old_path":"/etc/passwd+","size":1515,"owner":"root","mode":"0644"},"source":{"kind":"inotify","name":"/etc"}}
{"module":"linux.network","category":"network","action":"connection_open","message":"connection_open python3 172.20.0.2:51482 → 172.20.0.2:8765","process":{"pid":47566,"name":"python3","exe":"/usr/bin/python3.14","cmdline":"python3 -c …"}}
{"module":"linux.packages","category":"inventory","action":"package_install","message":"package_install sshpass 1.10-0.1build1 (dpkg)","fields":{"arch":"amd64","package":"sshpass","package_source":"dpkg","version":"1.10-0.1build1"}}
```

## Reproduce

```powershell
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-platform-linux             # unit tests
pwsh scripts/dev/wsl-cargo.ps1 clippy -p ilios-platform-linux --all-targets
cargo check -p ilios-platform-linux                                      # Windows: compiles to nothing
pwsh scripts/dev/wsl-cargo.ps1 build -p ilios-platform-linux --example linux_probe
pwsh scripts/dev/wsl-run.ps1 "/root/ilios-target/debug/examples/linux_probe"                       # host, privilege, capability table
pwsh scripts/dev/wsl-run.ps1 "/root/ilios-target/debug/examples/linux_probe --run linux.auth,linux.process --secs 60"
pwsh scripts/dev/wsl-run.ps1 "/root/ilios-target/debug/examples/linux_probe --run linux.filesystem --settings '{\"paths\":[\"/tmp/w\"]}'"
pwsh scripts/dev/wsl-run.ps1 "cd /mnt/f/projects/ilios && ILIOS_LIVE_TESTS=1 CARGO_TARGET_DIR=/root/ilios-target cargo test -p ilios-platform-linux --test live"
```

`linux_probe` options: `--run all|id,id`, `--secs N`, `--state DIR`,
`--settings JSON` (applied to every selected collector) and `--quiet`.

## Record authority and de-duplication

Log records are split into domains: auth (sshd, sudo, su, login, unix_chkpwd),
cron (CRON, crond, anacron, atd), kernel (kernel transport) and general.
`linux.auth`, `linux.cron` and `linux.kernel` own their domains.
`linux.journald` skips them by default. `linux.syslog` stands by while a
journal exists, and when it does read files it removes duplicates that appear
in several files.

Some overlap between sources remains on purpose, because each source tells
something different:

* `service_failed` comes from both the journal and the systemctl state diff.
* Account changes come from both the tool log records (real time, actor) and
  the passwd/group file diff (tamper-proof).

## Known limitations

* auditd does not work in WSL2 (kernel EPERM outside the initial PID namespace). The auditd path was verified only by parser tests.
* No container engine socket in the test distro, so containers were only verified against a mock engine on a unix socket.
* Network monitoring diffs snapshots (default 2–5 s). There is no sock_diag or eBPF real-time tracing, and short connections can be missed.
* inotify gives no process attribution. fanotify is not implemented.
* `security_config`, `cron`, `packages` and `systemd` unit files are polled (60 / 30 / 60 / 10 s). They report the change, not who made it.
* btmp/wtmp binary parsing and eBPF sensors are not implemented. The capabilities report this.
* Kernel module load/unload and taint changes were not triggered live. Nothing was loaded into the kernel on purpose.

## WSL changes made (recorded)

* Ran `apt-get install auditd` (4.1.2). It could not start under WSL2 and was purged again (`auditd`, `libauparse0t64`).
* Installed `sshpass` for the scripted password logins and purged it at the end.
* Ran `rustup component add clippy` in the WSL toolchain.
* Removed afterwards: user iliostest and its home, units `ilios-test`/`ilios-fail`, `/etc/cron.d/ilios-test`, `/etc/sudoers.d/ilios-test`, the `/etc/hosts` line, `/etc/ilios-fs-test` and the temp dirs.
* openssh-server is still installed. ssh.service/ssh.socket are stopped again, as they were before.

## Requests to MASTER

1. **Event vocabulary.** These actions are emitted and are not in the `event.rs` table. Please add them, or tell me the names to use instead:
   * `log_record`, `kernel_message`, `auth_failure` (PAM-level failure), `disconnect`, `package_transaction`
   * `oom_kill`, `segfault`, `mac_denial`, `mac_complain`, `mac_event`, `firewall_log`, `audit_record`
   * `account_check`, `credential_acquire` / `credential_refresh` / `credential_dispose`, `process_crash`, `promiscuous_mode`, `anomaly`, `group_modify`, `login_uid_set`, `audit_daemon_*`
   * `watch_limit_reached`, `file_rescan`, `file_access`, `connection_burst`
   * `container_oom`, `container_pause`, `container_unpause`, `container_posture`, `image_pull`
   * The MASTER list (`module_load`/`module_unload`, `kernel_taint`, `container_*` incl. `container_destroy`, `software_inventory`, `package_install`/`upgrade`/`remove`) is emitted exactly as given. Downgrades use `package_upgrade` with `fields.downgrade=true`.
2. **`EventSource.kind` values.** Besides journald/syslog/auditd/procfs/netlink/inotify, these are used: `kmsg`, `file` (config diffs), `unit_files`, `systemctl`, `resolved`, `docker` / `podman`, `dpkg` / `rpm`.
3. **Inventory `ecosystem`.** `fields.packages[].ecosystem` (OSV, e.g. `Debian:12`) is not filled. Vulnerability matching currently relies on `source`. Tell me if the agent should fill it.
