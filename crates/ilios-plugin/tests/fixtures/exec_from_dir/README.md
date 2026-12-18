# Execution from watched directories (example ILIOS plugin)

Raises a detection (`rule_id` `exec_from_dir`) when a `process_start` event's
`process.exe` lies inside one of the configured directories. Matching is
case-insensitive and treats `\` and `/` alike.

Settings:

| key | type | default |
|-----|------|---------|
| `directories` | array of strings (1..64) | `/tmp/`, `/var/tmp/`, `/dev/shm/`, `C:\Windows\Temp\`, `C:\Users\Public\` |
| `severity` | `info` / `low` / `medium` / `high` / `critical` | `high` |

The plugin only sees the event it is given; it has no network, file system,
clock or environment access.

Source: `crates/ilios-plugin/guest/` in the ILIOS repository. It doubles as
the reference for the guest SDK (`src/sdk.rs`); see
`docs/modules/PLUGIN_DEVELOPMENT.md`.
