#!/usr/bin/env bash
# Upgrade (and roll back) a native ILIOS server installed by install-server.sh.
#
#   sudo ops/upgrade-server.sh --from /path/to/ilios-<new>-linux-x86_64 [--backup-dir /var/backups/ilios]
#                          [--no-event-data] [--skip-space-check] [--pg-dump "CMD"]
#   sudo ops/upgrade-server.sh --rollback [--restore-db ARCHIVE] [--pg-restore "CMD"] [--psql "CMD"]
#
# Upgrade: preflight (new binary runs, config validates with it, a backup is
#   possible and has enough space) -> stop ->
#   backup (ops/backup.sh, server stopped = consistent) -> keep the current
#   binary, UI and unit as *.prev -> install the new ones -> start (migrations run at
#   start, Type=notify waits for READY) -> /health/ready. If the new version
#   does not become ready, the previous version is put back automatically.
#   A failure at any step before that starts the old version again.
#   The options in the second line are passed to ops/backup.sh.
#
# Rollback (--rollback): put back the previous binary, UI and unit. The *.prev files
#   stay, so it can be repeated.
#   Migrations are forward-only: if the new version already migrated the
#   database, the old binary refuses the newer schema. Then restore the
#   pre-upgrade backup into an empty database as well:
#     --restore-db ARCHIVE  restores only the database (restore.sh --database-only);
#     it drops nothing: rename the database and create an empty one first. A failed
#     upgrade prints the commands (see also docs/install/UPGRADE.md).
#   --pg-restore and --psql are passed to ops/restore.sh.
#
# Packaged installs (.deb/.rpm): run ops/backup.sh, then `apt install ./ilios-server_<v>.deb`
# or `dnf upgrade ./ilios-server-<v>.rpm`; the package restarts a running server.
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
BIN="/usr/bin/ilios-server"; WEB="/usr/share/ilios/web"; UNIT="/usr/lib/systemd/system/ilios-server.service"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FROM=""; BACKUP_DIR="/var/backups/ilios"; ROLLBACK=0; RESTORE_DB=""; CONFIG="/etc/ilios/server.toml"
BACKUP_ARGS=(); RESTORE_ARGS=(); PG_DUMP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="$(cd "$2" && pwd)"; shift 2 ;;
    --backup-dir) BACKUP_DIR="$2"; shift 2 ;;
    --rollback) ROLLBACK=1; shift ;;
    --restore-db) RESTORE_DB="$2"; shift 2 ;;
    --config) CONFIG="$2"; shift 2 ;;
    --no-event-data|--skip-space-check) BACKUP_ARGS+=("$1"); shift ;;
    --pg-dump) PG_DUMP="$2"; BACKUP_ARGS+=("$1" "$2"); shift 2 ;;
    --pg-restore|--psql) RESTORE_ARGS+=("$1" "$2"); shift 2 ;;
    -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run as root"
if command -v dpkg >/dev/null && dpkg -S "$BIN" >/dev/null 2>&1; then die "package-managed install: use apt (see --help)"; fi
if command -v rpm >/dev/null && rpm -qf "$BIN" >/dev/null 2>&1; then die "package-managed install: use dnf (see --help)"; fi
step() { echo "==> $*"; }

# Readiness = `ilios-server healthcheck` of the binary now in place (GET /health/ready on the
# configured bind address, trusting exactly the server's own certificate): exit 0 only on
# 200 {"status":"ok"}, i.e. the database is reachable and every migration of that binary is applied.
wait_ready() {
  local why=""
  for _ in $(seq 1 60); do
    why="$(runuser -u ilios -- "$BIN" --config "$CONFIG" healthcheck --timeout-secs 3 2>&1)" && return 0
    sleep 1
  done
  echo "not ready within 60 s: ${why##*$'\n'}" >&2
  return 1
}

# Put the kept version back; 1 when the binary could not be put back. The *.prev files stay.
# Hard links, because a full disk may be the reason for being here. Callers test the result, which
# turns `set -e` off in here: every step is checked by hand.
put_back() {
  systemctl stop ilios-server || true
  if [ ! -x "$BIN.prev" ]; then echo "there is no $BIN.prev to go back to" >&2; return 1; fi
  if ! [ "$BIN.prev" -ef "$BIN" ]; then
    rm -f "$BIN.new"
    ln "$BIN.prev" "$BIN.new" || cp -p "$BIN.prev" "$BIN.new" || return 1
    mv -f "$BIN.new" "$BIN" || return 1
  fi
  if [ -d "$WEB.prev" ]; then
    rm -rf "$WEB.new"
    if cp -al "$WEB.prev" "$WEB.new" || { rm -rf "$WEB.new"; cp -a "$WEB.prev" "$WEB.new"; }; then
      { rm -rf "$WEB" && mv "$WEB.new" "$WEB"; } || echo "warning: the previous UI could not be put back" >&2
    else
      echo "warning: the previous UI could not be put back" >&2
    fi
  fi
  if [ -f "$UNIT.prev" ]; then
    { cp -p "$UNIT.prev" "$UNIT.new" && mv -f "$UNIT.new" "$UNIT"; } || echo "warning: the previous $UNIT could not be put back" >&2
    systemctl daemon-reload || true
  fi
  step "previous version in place: $("$BIN" version || echo "it does not run")"
}

# The commands that bring back the database of before the upgrade. $1: the archive
recovery() {
  local url name user q args=""
  url="$(sed -n 's/^[[:space:]]*url[[:space:]]*=[[:space:]]*"\(postgres[^"]*\)".*/\1/p' "$CONFIG" 2>/dev/null | head -1)" || true
  name="${url##*/}"; name="${name%%\?*}"
  user="${url#*://}"; user="${user%%[:@/]*}"
  [[ "$name" =~ ^[A-Za-z0-9_-]+$ ]] || name="ilios"
  [[ "$user" =~ ^[A-Za-z0-9_-]+$ ]] || user="ilios"
  q="$1"; if [ -f "$1" ]; then printf -v q '%q' "$1"; fi
  [ "$CONFIG" = /etc/ilios/server.toml ] || printf -v args ' --config %q' "$CONFIG"
  if [ -n "$PG_DUMP" ] && [ "${PG_DUMP%pg_dump}" != "$PG_DUMP" ]; then
    printf -v args '%s --pg-restore %q --psql %q' "$args" "${PG_DUMP%pg_dump}pg_restore" "${PG_DUMP%pg_dump}psql"
  fi
  cat <<MSG
Bring back the database of before the upgrade. The present one is kept under another name; the
first two commands are for a PostgreSQL on this computer, on another one do the same there:
  sudo systemctl stop ilios-server
  sudo -u postgres psql -c 'ALTER DATABASE "$name" RENAME TO "${name}_failed_$(date -u +%Y%m%d%H%M%S)"'
  sudo -u postgres createdb -O '$user' '$name'
  sudo $(printf '%q' "$HERE/upgrade-server.sh") --rollback --restore-db $q$args
The last command can be repeated until it succeeds.
MSG
}

if [ "$ROLLBACK" = 1 ]; then
  [ -x "$BIN.prev" ] || die "there is no $BIN.prev to go back to; nothing was changed (restore.sh --database-only restores just a database)"
  if [ -n "$RESTORE_DB" ]; then
    restore() { "$HERE/restore.sh" "$RESTORE_DB" --config "$CONFIG" --database-only ${RESTORE_ARGS[@]+"${RESTORE_ARGS[@]}"} "$@"; }
    restore --check || { echo "nothing was changed" >&2; recovery "$RESTORE_DB" >&2; exit 1; }
  fi
  put_back || die "the previous version could not be put back; the server is stopped. Repeat the command when the cause is gone"
  if [ -n "$RESTORE_DB" ]; then
    restore || die "the database was not restored; the server is stopped. Repeat the command when the cause is gone"
    # The restored audit log ends earlier than the mark in the data directory. Versions without that mark
    # do not have the command.
    if runuser -u ilios -- "$BIN" admin accept-audit-tail --help >/dev/null 2>&1; then
      runuser -u ilios -- "$BIN" --config "$CONFIG" admin accept-audit-tail \
        || echo "warning: the earlier end of the audit log was not accepted; run: sudo -u ilios $BIN --config $CONFIG admin accept-audit-tail" >&2
    fi
  fi
  if systemctl start ilios-server && wait_ready; then step "ready after rollback"; exit 0; fi
  echo "error: not ready after rollback (journalctl -u ilios-server for the cause)" >&2
  [ -n "$RESTORE_DB" ] || recovery "<archive from before the upgrade>" >&2
  exit 1
fi

[ -n "$FROM" ] || die "--from <release dir> is required"
NEW="$FROM/bin/ilios-server"
[ -x "$NEW" ] || die "$NEW not found"
[ -f "$FROM/web/index.html" ] || die "$FROM/web/index.html not found"
OLD_V="$("$BIN" version)"; NEW_V="$("$NEW" version)"
step "current: $OLD_V"; step "new:     $NEW_V"
runuser -u ilios -- "$NEW" --config "$CONFIG" config check >/dev/null || die "the new version rejects $CONFIG (run: $NEW --config $CONFIG config check)"

backup() { "$HERE/backup.sh" --config "$CONFIG" --out "$BACKUP_DIR" ${BACKUP_ARGS[@]+"${BACKUP_ARGS[@]}"} "$@"; }
backup --check || die "no backup is possible; nothing was changed and the server was not stopped"

was_active=0; if systemctl is-active --quiet ilios-server; then was_active=1; fi

# Whatever fails between the stop and the start of the new version must not leave the server down.
PHASE="none"
resume_old() {
  local code=$?
  [ "$PHASE" != none ] || exit "$code"
  trap - EXIT
  set +e
  echo "upgrade FAILED before the new version was started" >&2
  if [ "$PHASE" = replace ]; then put_back || echo "the previous version could not be put back" >&2; fi
  rm -rf "$BIN.new" "$BIN.prev.new" "$WEB.new" "$WEB.prev.new" "$UNIT.new"
  if [ "$was_active" = 1 ]; then
    if systemctl start ilios-server && wait_ready; then echo "$("$BIN" version) is running again" >&2
    else echo "$OLD_V does not start: journalctl -u ilios-server" >&2; fi
  fi
  [ "$code" != 0 ] || code=1
  exit "$code"
}
trap resume_old EXIT

PHASE="prepare"
systemctl stop ilios-server
step "stopped; taking a backup"
backup
ARCHIVE=""
for f in "$BACKUP_DIR"/ilios-backup-*.tar.gz; do
  if [ -f "$f" ] && { [ -z "$ARCHIVE" ] || [ "$f" -nt "$ARCHIVE" ]; }; then ARCHIVE="$f"; fi
done

# Everything that needs space comes first, next to the files in use. One command a line:
# `a && b` does not end the script when a fails.
rm -rf "$BIN.new" "$BIN.prev.new" "$WEB.new" "$WEB.prev.new" "$UNIT.new"
cp -p "$BIN" "$BIN.prev.new"
cp -a "$WEB" "$WEB.prev.new"
install -m 0755 "$NEW" "$BIN.new"
cp -r "$FROM/web" "$WEB.new"
chown -R root:root "$WEB.new"
find "$WEB.new" -type d -exec chmod 0755 {} +
find "$WEB.new" -type f -exec chmod 0644 {} +
if [ -f "$FROM/systemd/ilios-server.service" ]; then install -m 0644 "$FROM/systemd/ilios-server.service" "$UNIT.new"; fi
# the version to go back to
rm -rf "$WEB.prev"
mv "$WEB.prev.new" "$WEB.prev"
rm -f "$UNIT.prev"
if [ -f "$UNIT" ]; then cp -p "$UNIT" "$UNIT.prev"; fi
mv -f "$BIN.prev.new" "$BIN.prev"
PHASE="replace"
mv -f "$BIN.new" "$BIN"
rm -rf "$WEB"
mv "$WEB.new" "$WEB"
if [ -f "$UNIT.new" ]; then mv -f "$UNIT.new" "$UNIT"; fi
systemctl daemon-reload
IN_PLACE="$("$BIN" version)"
[ "$IN_PLACE" = "$NEW_V" ] || die "$BIN is $IN_PLACE, not $NEW_V"
PHASE="none"

step "installed $NEW_V; starting (database migrations run now)"
if systemctl start ilios-server && wait_ready; then
  step "upgrade complete: $NEW_V is ready. Previous binary kept as $BIN.prev"
  [ "$was_active" = 1 ] || { systemctl stop ilios-server; step "stopped again (it was not running before)"; }
else
  echo "upgrade FAILED — going back to $OLD_V (journalctl -u ilios-server for the cause)" >&2
  put_back || die "the previous version could not be put back; the server is stopped. Repeat when the cause is gone: sudo $HERE/upgrade-server.sh --rollback"
  if systemctl start ilios-server && wait_ready; then
    die "rolled back to $OLD_V, which is running. The pre-upgrade backup is ${ARCHIVE:-in $BACKUP_DIR}"
  fi
  systemctl stop ilios-server || true
  echo "error: $OLD_V does not start either: the new version has probably migrated the database" >&2
  recovery "${ARCHIVE:-<archive from $BACKUP_DIR>}" >&2
  exit 1
fi
