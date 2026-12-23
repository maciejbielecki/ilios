#!/usr/bin/env bash
# ILIOS server restore (Linux) from an archive made by backup.sh / backup.ps1.
#
#   sudo ops/restore.sh ilios-backup-<host>-<ts>.tar.gz [--config /etc/ilios/server.toml]
#        [--db-url URL] [--data-dir DIR] [--owner ilios] [--pg-restore "CMD"] [--psql "CMD"]
#        [--restore-config] [--database-only] [--work-dir DIR] [--check]
#
#   --work-dir DIR   where the archive is unpacked (default: a folder next to the archive,
#                    not /tmp, which is often small or in memory; it needs the unpacked size)
#   --check          only check that the target database can be reached and is empty
#
# Preconditions (checked):
#   * the server is stopped (systemctl stop ilios-server)
#   * the target database exists and is EMPTY (no tables in schema public).
#     Create it first, e.g.:  sudo -u postgres createdb -O ilios ilios
#   * the target data directory is empty or does not exist
#
# Steps: verify SHA256SUMS -> pg_restore --no-owner --single-transaction into the
# target database -> copy data/ into the data directory (owner --owner, 0700/0600)
# -> optionally restore config/server.toml (--restore-config; the existing file is
# kept as server.toml.pre-restore).
# Then start the server: it runs pending migrations and must be able to decrypt
# its CA/update keys with the restored master key (it refuses to start otherwise).
set -euo pipefail
umask 077
die() { echo "error: $*" >&2; exit 1; }
[ $# -ge 1 ] || { sed -n '2,24p' "$0"; exit 2; }
ARCHIVE="$1"; shift
CONFIG="/etc/ilios/server.toml"; DB_URL=""; DATA_DIR=""; OWNER="ilios"
PG_RESTORE="pg_restore"; PSQL="psql"; RESTORE_CONFIG=0; DB_ONLY=0; WORK_DIR=""; CHECK_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; shift 2 ;;
    --db-url) DB_URL="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --owner) OWNER="$2"; shift 2 ;;
    --pg-restore) PG_RESTORE="$2"; shift 2 ;;
    --psql) PSQL="$2"; shift 2 ;;
    --restore-config) RESTORE_CONFIG=1; shift ;;
    --database-only) DB_ONLY=1; shift ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -f "$ARCHIVE" ] || die "$ARCHIVE not found"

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

# The server keeps a mark of the newest audit entry outside the database. A restored database may end
# before it, which looks like deleted entries until somebody confirms the restore.
accept_tail_hint() {
  echo "    BEFORE the first start confirm that the audit log ends earlier now (recorded in the audit log):"
  echo "    sudo -u $OWNER ilios-server --config $CONFIG admin accept-audit-tail"
}

if [ "$CHECK_ONLY" = 0 ]; then
if command -v systemctl >/dev/null && systemctl is-active --quiet ilios-server 2>/dev/null; then
  die "ilios-server is running: systemctl stop ilios-server"
fi

[ -n "$WORK_DIR" ] || WORK_DIR="$(dirname "$ARCHIVE")"
WORK="$(mktemp -d "$WORK_DIR/.ilios-restore.XXXXXXXX")" || die "cannot write to $WORK_DIR (choose another folder with --work-dir)"
trap 'rm -rf "$WORK"' EXIT
echo "==> unpacking and verifying $ARCHIVE"
tar -C "$WORK" -xzf "$ARCHIVE"
B="$(find "$WORK" -mindepth 1 -maxdepth 1 -type d | head -1)"
[ -f "$B/manifest.json" ] && [ -f "$B/SHA256SUMS" ] && [ -f "$B/database.dump" ] || die "not an ILIOS backup archive"
grep -q '"format": "ilios-backup/1"' "$B/manifest.json" || die "unsupported backup format"
(cd "$B" && sha256sum --quiet --strict -c SHA256SUMS) || die "checksum mismatch — archive is corrupt or was modified"
echo "    checksums OK ($(wc -l < "$B/SHA256SUMS") files)"

if [ "$RESTORE_CONFIG" = 1 ] && [ -f "$B/config/server.toml" ]; then
  if [ -f "$CONFIG" ]; then cp -p "$CONFIG" "$CONFIG.pre-restore"; fi
  install -D -m 0640 "$B/config/server.toml" "$CONFIG"
  getent group "$OWNER" >/dev/null && chown "root:$OWNER" "$CONFIG"
  if [ -f "$B/config/server.env" ]; then install -m 0640 "$B/config/server.env" "$ENV_FILE"; getent group "$OWNER" >/dev/null && chown "root:$OWNER" "$ENV_FILE"; fi
  echo "==> restored $CONFIG (previous file kept as $CONFIG.pre-restore)"
fi
fi # not --check

[ -n "$DB_URL" ] || DB_URL="${ILIOS_DATABASE__URL:-}"
[ -n "$DB_URL" ] || DB_URL="$(env_get ILIOS_DATABASE__URL || true)"
[ -n "$DB_URL" ] || { [ -f "$CONFIG" ] && DB_URL="$(toml_get database url "$CONFIG")"; } || true
[ -n "$DB_URL" ] || die "no database URL (--db-url, ILIOS_DATABASE__URL or $CONFIG)"
[ -n "$DATA_DIR" ] || DATA_DIR="${ILIOS_SERVER__DATA_DIR:-}"
[ -n "$DATA_DIR" ] || { [ -f "$CONFIG" ] && DATA_DIR="$(toml_get server data_dir "$CONFIG")"; } || true
[ -n "$DATA_DIR" ] || DATA_DIR="/var/lib/ilios"

split_db_url "$DB_URL"
PSQL="$(pg_cmd "$PSQL")"; PG_RESTORE="$(pg_cmd "$PG_RESTORE")"

# Target checks
# shellcheck disable=SC2086
n="$($PSQL -X -At --no-password --dbname="$PG_URL" -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")" \
  || die "cannot connect to the target database (create it first; it must be empty)"
[ "$n" = 0 ] || die "target database is not empty ($n tables in schema public); restore needs an empty database"
if [ "$DB_ONLY" = 0 ] && [ -d "$DATA_DIR" ] && [ -n "$(ls -A "$DATA_DIR")" ]; then
  die "data directory $DATA_DIR is not empty; move it away first (or --database-only)"
fi

if [ "$CHECK_ONLY" = 1 ]; then echo "==> the database ${PG_URL##*/} is empty and can be restored"; exit 0; fi

echo "==> pg_restore into ${PG_URL##*/}"
# shellcheck disable=SC2086
$PG_RESTORE --no-owner --no-acl --exit-on-error --single-transaction --no-password --dbname="$PG_URL" < "$B/database.dump"

if [ "$DB_ONLY" = 1 ]; then
  echo "==> database restored; data directory left unchanged (--database-only)"
  accept_tail_hint
  exit 0
fi
echo "==> data directory $DATA_DIR"
mkdir -p "$DATA_DIR"
tar -C "$B/data" -cf - . | tar -C "$DATA_DIR" --no-same-owner -xf -
if [ "$(id -u)" = 0 ] && getent passwd "$OWNER" >/dev/null; then
  chown -R "$OWNER:$(id -gn "$OWNER")" "$DATA_DIR"
fi
chmod 0700 "$DATA_DIR"
find "$DATA_DIR" -type d -exec chmod 0700 {} +
find "$DATA_DIR" -type f -exec chmod 0600 {} +
echo "==> restore complete."
accept_tail_hint
echo "    Then start the server (systemctl start ilios-server) and check:"
echo "    sudo -u ilios ilios-server --config $CONFIG healthcheck --timeout-secs 30  (prints ready); the CA fingerprint in the log must match the old one."
