# Uninstalling ILIOS

Before removing a server, decide whether you may need its data again. The
server data directory holds the **master key**, the **agent CA** and the
**update-signing key**. Once it is deleted, every enrolled agent must be
re-enrolled against a new server identity, and the secrets stored in the
database (MFA secrets, provider keys, channel credentials) can no longer be
decrypted. Take a backup first ([BACKUP_RESTORE.md](BACKUP_RESTORE.md)).

Verification state (from [../status/devops.md](../status/devops.md)):
Linux scripts and `.deb` removal verified (WSL2 Ubuntu); `.rpm` removal
verified in a container without systemd; MSI removal verified in CI
(2026-12-23: the services are gone, the configuration is kept); Windows
scripts built, not verified.

## Agents

Revoke the agent on the server as well (UI: Agents → Revoke, or
`POST /api/v1/agents/{id}/revoke`; only revoked agents can be deleted, with
`DELETE /api/v1/agents/{id}`). Revocation makes the server refuse the agent's
certificate even if the host keeps a copy of its identity.

### Linux

| Installed with | Remove, keep config and identity | Remove everything |
|---|---|---|
| `.deb` | `sudo apt remove ilios-agent` | `sudo apt purge ilios-agent` (removes `/var/lib/ilios-agent`, `/var/lib/ilios-agent-helper`, the `ilios-agent` user and group) |
| `.rpm` | `sudo dnf remove ilios-agent` | the RPM scripts do not delete data: remove `/var/lib/ilios-agent`, `/var/lib/ilios-agent-helper`, a leftover `/etc/ilios/agent.toml*` and the `ilios-agent` user by hand |
| `install-agent.sh` | `sudo ./install/uninstall-agent.sh` | `sudo ./install/uninstall-agent.sh --purge` (also `/etc/ilios/agent.toml`, `/var/lib/ilios-agent`, `/var/lib/ilios-agent-helper`, user `ilios-agent`) |
| by hand | `sudo ilios-agent service uninstall` then `sudo rm /usr/bin/ilios-agent` | additionally remove `/etc/ilios/agent.toml`, `/var/lib/ilios-agent`, `/var/lib/ilios-agent-helper`, user `ilios-agent` |

`uninstall-agent.sh` refuses to run on package-managed installs.

If the computer is isolated by a host action (ADMIN_GUIDE.md section 7.5), run
`sudo ilios-agent response release` first: the kernel would keep the
isolation until its end or the next restart. The `.deb`, the `.rpm` and
`uninstall-agent.sh` do this themselves.

### Windows (not verified)

| Installed with | Remove, keep data | Remove everything |
|---|---|---|
| MSI | `msiexec /x ilios-agent-<v>-x64.msi /qn` (or Apps & features). `agent.toml` is kept. | then `pwsh .\install\uninstall-agent.ps1 -RemoveData` or delete `%ProgramData%\ILIOS\agent` |
| `install-agent.ps1` | `pwsh .\install\uninstall-agent.ps1` | `pwsh .\install\uninstall-agent.ps1 -RemoveData` |
| by hand | `ilios-agent.exe service uninstall`, delete `ilios-agent.exe` | additionally delete `%ProgramData%\ILIOS\agent` |

`uninstall-agent.ps1` (elevated; `-WhatIf` prints the plan) stops and
deletes `ilios-agent` and `ilios-agent-helper` and removes
`ilios-agent.exe`; it keeps `%ProgramData%\ILIOS\agent` (configuration,
identity, buffered events, logs) unless `-RemoveData` is given. Parameter
`-InstallDir` defaults to `%ProgramFiles%\ILIOS`.

Buffered events that were not delivered yet are lost when the state
directory is deleted.

## Server

### Linux

| Installed with | Remove program, keep config/data/database | Remove more |
|---|---|---|
| `.deb` | `sudo apt remove ilios-server` | `sudo apt purge ilios-server` removes the conffile but **keeps** `/var/lib/ilios` and the user `ilios`; `sudo ILIOS_PURGE_DATA=yes apt purge ilios-server` removes them too. The database is never touched. |
| `.rpm` | `sudo dnf remove ilios-server` | remove `/var/lib/ilios`, `/etc/ilios/server.toml` and the database by hand |
| `install-server.sh` | `sudo ./install/uninstall-server.sh` | `--purge` also removes `/etc/ilios/server.toml`, `server.env` and `/var/lib/ilios`; `--purge --drop-db` also drops the **local** database and role named in `server.toml` (`--drop-db` refuses non-local hosts; a role that still owns other objects is kept with a warning) |

### Windows (not verified)

| Installed with | Remove program, keep data | Remove data |
|---|---|---|
| `install-server.ps1` | `pwsh .\install\uninstall-server.ps1` (stops and deletes the service, removes the firewall rule and the program files) | `pwsh .\install\uninstall-server.ps1 -RemoveData` also deletes `%ProgramData%\ILIOS\server` |
| MSI | `msiexec /x ilios-server-<v>-x64.msi /qn` | delete `%ProgramData%\ILIOS\server` |
| by hand | `ilios-server.exe service stop`, `ilios-server.exe service uninstall`, delete the files | delete the data directory |

The PostgreSQL database is never removed by the Windows scripts. Drop it
yourself if it is no longer needed:

```sql
DROP DATABASE ilios;
DROP ROLE ilios;
```

### Docker Compose

```sh
cd deploy/docker
docker compose down          # stops and removes containers, keeps volumes db-data and server-data
docker compose down -v       # ALSO DELETES the volumes: database, master key, CA, update key
```
