#!/usr/bin/env bash
# ILIOS server backup (Linux): PostgreSQL dump (custom format) + the server
# data directory + the configuration, in one timestamped archive with a
# manifest and SHA-256 checksums.
#
#   !!! The archive contains KEY MATERIAL: the master key (decrypts every
#   !!! secret in the database), the agent CA private key (encrypted under the
#   !!! master key), the update-signing key and the database password. Store it
#   !!! like a private key: encrypted, access-restricted, off the host.
#
# Usage:
#   sudo ops/backup.sh [--config /etc/ilios/server.toml] [--out /var/backups/ilios]
#                      [--db-url URL] [--data-dir DIR] [--pg-dump "CMD"]
#                      [--no-event-data] [--skip-space-check] [--check]
#
#   --pg-dump  command used instead of `pg_dump`, e.g. a newer client
#              ("/usr/lib/postgresql/18/bin/pg_dump") or a container
#              ("docker exec -i ilios-db-1 pg_dump" — the URL is then resolved inside it).
#   --no-event-data     leave out the collected events (usually most of the database). Incidents,
#              detections, configuration and the copies of events attached to incidents stay in.
#   --skip-space-check  start although the output directory looks too small
#   --check    only check that a backup can be made (settings, database, free space)
#
# Resolution order: database URL = --db-url, $ILIOS_DATABASE__URL, /etc/ilios/server.env,
# [database] url in the config. Data dir = --data-dir, $ILIOS_SERVER__DATA_DIR,
# [server] data_dir in the config, /var/lib/ilios.
#
# Consistency: the dump is a consistent snapshot; the data directory changes
# rarely (certificate renewal, update uploads, plugin installs). For a fully
# consistent pair stop the server first (systemctl stop ilios-server).
#
# The archive is prepared inside the output directory, not in /tmp (often small or in memory).
#
# Output: <out>/ilios-backup-<host>-<UTC timestamp>.tar.gz (mode 0600) containing
#   manifest.json, SHA256SUMS, database.dump, config/server.toml[, config/server.env], data/...
set -euo pipefail
umask 077
die() { echo "error: $*" >&2; exit 1; }

CONFIG="/etc/ilios/server.toml"; OUT="$PWD"; DB_URL=""; DATA_DIR=""; PG_DUMP="pg_dump"
EVENT_DATA=1; SPACE_CHECK=1; CHECK_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --db-url) DB_URL="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --pg-dump) PG_DUMP="$2"; shift 2 ;;
    --no-event-data) EVENT_DATA=0; shift ;;
    --skip-space-check) SPACE_CHECK=0; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) sed -n '2,38p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# toml_get SECTION KEY FILE — minimal reader for the flat `key = "value"` lines ILIOS configs use.
toml_get() {
  awk -v s="[$1]" -v k="$2" '
    /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); next }
    sec == s && $0 ~ "^[[:space:]]*" k "[[:space:]]*=" {
      v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]+#.*$/, "", v)
      if (v ~ /^".*"$/) { v = substr(v, 2, length(v) - 2) } else if (v ~ /^'"'"'.*'"'"'$/) { v = substr(v, 2, length(v) - 2) }
      print v; exit
    }' "$3"
}
# Command lines are readable by every local user, so the password goes to the PostgreSQL tools in
# PGPASSWORD: split_db_url sets PG_URL (without the password) and exports PGPASSWORD if there is one.
url_decode() { local s="${1//\\/\\\\}"; printf '%b' "${s//%/\\x}"; }
split_db_url() {
  local url="$1" rest authority tail user pw=""
  PG_URL="$url"
  case "$url" in *://*) ;; *) return 0 ;; esac
  rest="${url#*://}"; authority="${rest%%[/?]*}"; tail="${rest#"$authority"}"
  if [[ "$authority" == *@* ]]; then
    user="${authority%@*}"
    if [[ "$user" == *:* ]]; then pw="${user#*:}"; authority="${user%%:*}@${authority##*@}"; fi
  fi
  if [[ "$tail" =~ ([?\&])password=([^\&]*)(\&?) ]]; then
    pw="${BASH_REMATCH[2]}"
    if [ -n "${BASH_REMATCH[3]}" ]; then tail="${tail/"${BASH_REMATCH[0]}"/"${BASH_REMATCH[1]}"}"; else tail="${tail/"${BASH_REMATCH[0]}"/}"; fi
  fi
  PG_URL="${url%%://*}://$authority$tail"
  if [ -n "$pw" ]; then PGPASSWORD="$(url_decode "$pw")"; export PGPASSWORD; fi
}
# A container does not inherit the environment: `-e PGPASSWORD` hands the variable over by name.
pg_cmd() {
  case "$1" in
    "docker exec "*|"podman exec "*) printf '%s exec -e PGPASSWORD %s' "${1%% *}" "${1#* exec }" ;;
    *) printf '%s' "$1" ;;
  esac
}
ENV_FILE="$(dirname "$CONFIG")/server.env"
env_get() { [ -f "$ENV_FILE" ] && sed -n "s/^$1=//p" "$ENV_FILE" | tail -1 | sed 's/^"\(.*\)"$/\1/'; }

[ -n "$DB_URL" ] || DB_URL="${ILIOS_DATABASE__URL:-}"
[ -n "$DB_URL" ] || DB_URL="$(env_get ILIOS_DATABASE__URL || true)"
[ -n "$DB_URL" ] || { [ -f "$CONFIG" ] && DB_URL="$(toml_get database url "$CONFIG")"; } || true
[ -n "$DB_URL" ] || die "no database URL (--db-url, ILIOS_DATABASE__URL or [database] url in $CONFIG)"
[ -n "$DATA_DIR" ] || DATA_DIR="${ILIOS_SERVER__DATA_DIR:-}"
[ -n "$DATA_DIR" ] || { [ -f "$CONFIG" ] && DATA_DIR="$(toml_get server data_dir "$CONFIG")"; } || true
[ -n "$DATA_DIR" ] || DATA_DIR="/var/lib/ilios"
[ -d "$DATA_DIR" ] || die "data directory $DATA_DIR does not exist"

MASTER_FROM_ENV=0
if [ -n "${ILIOS_MASTER_KEY:-}" ] || [ -n "$(env_get ILIOS_MASTER_KEY || true)" ]; then MASTER_FROM_ENV=1; fi
if [ ! -f "$DATA_DIR/master.key" ]; then
  if [ "$MASTER_FROM_ENV" = 1 ]; then
    echo "WARNING: the master key comes from ILIOS_MASTER_KEY and is NOT in this backup; keep it separately." >&2
  else
    die "$DATA_DIR/master.key not found — is $DATA_DIR the server's data_dir?"
  fi
fi

split_db_url "$DB_URL"
PG_DUMP="$(pg_cmd "$PG_DUMP")"

mkdir -p "$OUT"

# Rough need: the dump (compressed; at most a third of the tables it covers) and the data directory,
# both twice, because the archive is written next to the prepared files. psql is used when it is where
# pg_dump is; without it the database counts as nothing and only the data directory is checked.
if [ "$SPACE_CHECK" = 1 ]; then
  SKIPPED="false"; [ "$EVENT_DATA" = 1 ] || SKIPPED="c.relname ~ '^events(_[0-9]{8}|_default)?\$'"
  DB_KB=0
  case "$PG_DUMP" in
    *pg_dump)
      # shellcheck disable=SC2086
      DB_KB="$(${PG_DUMP%pg_dump}psql -X -At --no-password --dbname="$PG_URL" -c "SELECT (COALESCE(sum(pg_table_size(c.oid)), 0) / 1024)::bigint
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND n.nspname = 'public' AND NOT ($SKIPPED)" </dev/null 2>/dev/null || echo 0)" ;;
  esac
  case "$DB_KB" in ''|*[!0-9]*) DB_KB=0 ;; esac
  [ "$DB_KB" != 0 ] || echo "note: the size of the database is unknown (no psql next to pg_dump?); only the data directory is checked for space" >&2
  DATA_KB="$(du -sk "$DATA_DIR" | cut -f1)"
  NEED_KB=$(( (DB_KB / 3 + DATA_KB) * 2 + 51200 ))
  FREE_KB="$(df -Pk "$OUT" | awk 'NR == 2 { print $4 }')"
  [ "$FREE_KB" -ge "$NEED_KB" ] || die "not enough free space in $OUT: about $((NEED_KB / 1024)) MB needed, $((FREE_KB / 1024)) MB free (other --out directory, --no-event-data, or --skip-space-check)"
fi
if [ "$CHECK_ONLY" = 1 ]; then
  # shellcheck disable=SC2086 # as below
  $PG_DUMP --schema-only --table=agents --no-password --dbname="$PG_URL" >/dev/null || die "pg_dump cannot read the database (try --pg-dump)"
  echo "==> a backup can be made in $OUT"
  exit 0
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
HOST="$(hostname -s 2>/dev/null || hostname)"
NAME="ilios-backup-$HOST-$TS"
WORK="$(mktemp -d "$OUT/.ilios-backup.XXXXXXXX")"; trap 'rm -rf "$WORK"' EXIT
B="$WORK/$NAME"; mkdir -p "$B/config"

EXCLUDE=()
# detection_queue refers to events that would be missing
[ "$EVENT_DATA" = 1 ] || EXCLUDE=(--exclude-table-data=events --exclude-table-data='events_*' --exclude-table-data=detection_queue)
echo "==> pg_dump (custom format)$([ "$EVENT_DATA" = 1 ] || echo ", without event data")"
# shellcheck disable=SC2086 # PG_DUMP may be a multi-word command by design
$PG_DUMP --format=custom --compress=6 --no-password ${EXCLUDE[@]+"${EXCLUDE[@]}"} --dbname="$PG_URL" > "$B/database.dump" \
  || die "pg_dump failed (is the client at least as new as the server? try --pg-dump; a wrapper such as sudo must keep PGPASSWORD)"
[ -s "$B/database.dump" ] || die "pg_dump produced an empty file"
PGDUMP_VERSION="$($PG_DUMP --version 2>/dev/null | head -1 || echo unknown)"

echo "==> data directory $DATA_DIR"
tar -C "$DATA_DIR" --numeric-owner -cf - . | (mkdir -p "$B/data" && tar -C "$B/data" -xpf -)
if [ -f "$CONFIG" ]; then cp -p "$CONFIG" "$B/config/server.toml"; fi
if [ -f "$ENV_FILE" ]; then cp -p "$ENV_FILE" "$B/config/server.env"; fi

SERVER_VERSION="unknown"
for b in /usr/bin/ilios-server "$(command -v ilios-server 2>/dev/null || true)"; do
  if [ -n "$b" ] && [ -x "$b" ]; then SERVER_VERSION="$("$b" version 2>/dev/null || echo unknown)"; break; fi
done
DB_NAME="${PG_URL##*/}"; DB_NAME="${DB_NAME%%\?*}"

(cd "$B" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > "$WORK/sums")
mv "$WORK/sums" "$B/SHA256SUMS"
json_str() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
cat > "$B/manifest.json" <<EOF
{
  "format": "ilios-backup/1",
  "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "host": "$(json_str "$HOST")",
  "os": "linux",
  "server_version": "$(json_str "$SERVER_VERSION")",
  "pg_dump_version": "$(json_str "$PGDUMP_VERSION")",
  "database_name": "$(json_str "$DB_NAME")",
  "data_dir": "$(json_str "$DATA_DIR")",
  "master_key_included": $([ -f "$DATA_DIR/master.key" ] && echo true || echo false),
  "contains_key_material": true,
  "event_data_included": $([ "$EVENT_DATA" = 1 ] && echo true || echo false),
  "files": "see SHA256SUMS"
}
EOF
# A name of an archive in the output directory always means a complete one.
ARCHIVE="$OUT/$NAME.tar.gz"
tar -C "$WORK" --numeric-owner -czf "$WORK/$NAME.tar.gz" "$NAME"
(cd "$WORK" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
chmod 0600 "$WORK/$NAME.tar.gz" "$WORK/$NAME.tar.gz.sha256"
mv "$WORK/$NAME.tar.gz.sha256" "$ARCHIVE.sha256"
mv "$WORK/$NAME.tar.gz" "$ARCHIVE"
echo "==> $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1))"
echo "WARNING: this archive contains the master key and the database password. Encrypt it and store it off-host."
