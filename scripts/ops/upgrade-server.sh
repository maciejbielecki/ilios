#!/usr/bin/env bash
# Upgrade (and roll back) a native ILIOS server installed by install-server.sh.
#
#   sudo ops/upgrade-server.sh --from /path/to/ilios-<new>-linux-x86_64 [--backup-dir /var/backups/ilios]
#                          [--no-event-data] [--skip-space-check] [--pg-dump "CMD"]
#   sudo ops/upgrade-server.sh --rollback [--restore-db ARCHIVE]
#
# Upgrade: preflight (new binary runs, config validates with it, a backup is
#   possible and has enough space) -> stop ->
#   backup (ops/backup.sh, server stopped = consistent) -> keep the current
#   binary/UI as *.prev -> install new binary/UI -> start (migrations run at
#   start, Type=notify waits for READY) -> /health/ready. If the new version
#   does not become ready, the previous binary/UI are put back automatically.
#   A failure at any step before that starts the old version again.
#   The options in the second line are passed to ops/backup.sh.
#
# Rollback (--rollback): put back /usr/bin/ilios-server.prev and the previous UI.
#   Migrations are forward-only: if the new version already migrated the
#   database, the old binary may refuse the newer schema. Then restore the
#   pre-upgrade backup into an empty database as well:
#     --restore-db ARCHIVE  restores only the database (restore.sh --database-only);
#     it drops nothing: rename or drop the database and recreate it empty first
#     (see docs/status/devops.md).
#
# Packaged installs (.deb/.rpm): run ops/backup.sh, then `apt install ./ilios-server_<v>.deb`
# or `dnf upgrade ./ilios-server-<v>.rpm`; the package restarts a running server.
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FROM=""; BACKUP_DIR="/var/backups/ilios"; ROLLBACK=0; RESTORE_DB=""; CONFIG="/etc/ilios/server.toml"; BACKUP_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="$(cd "$2" && pwd)"; shift 2 ;;
    --backup-dir) BACKUP_DIR="$2"; shift 2 ;;
    --rollback) ROLLBACK=1; shift ;;
    --restore-db) RESTORE_DB="$2"; shift 2 ;;
    --config) CONFIG="$2"; shift 2 ;;
    --no-event-data|--skip-space-check) BACKUP_ARGS+=("$1"); shift ;;
    --pg-dump) BACKUP_ARGS+=("$1" "$2"); shift 2 ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
if command -v dpkg >/dev/null && dpkg -S /usr/bin/ilios-server >/dev/null 2>&1; then die "package-managed install: use apt (see --help)"; fi
if command -v rpm >/dev/null && rpm -qf /usr/bin/ilios-server >/dev/null 2>&1; then die "package-managed install: use dnf (see --help)"; fi
step() { echo "==> $*"; }


# Readiness = `ilios-server healthcheck` of the binary now in place (GET /health/ready on the
# configured bind address, trusting exactly the server's own certificate): exit 0 only on
# 200 {"status":"ok"}, i.e. the database is reachable and every migration of that binary is applied.
wait_ready() {
  local why=""
  for _ in $(seq 1 60); do
    why="$(runuser -u ilios -- /usr/bin/ilios-server --config "$CONFIG" healthcheck --timeout-secs 3 2>&1)" && return 0
    sleep 1
  done
  echo "not ready within 60 s: ${why##*$'\n'}" >&2
  return 1
}

swap_back() {
  [ -x /usr/bin/ilios-server.prev ] || die "no /usr/bin/ilios-server.prev to roll back to"
  systemctl stop ilios-server || true
  mv -f /usr/bin/ilios-server.prev /usr/bin/ilios-server
  if [ -d /usr/share/ilios/web.prev ]; then rm -rf /usr/share/ilios/web; mv /usr/share/ilios/web.prev /usr/share/ilios/web; fi
  step "previous binary and UI restored: $(/usr/bin/ilios-server version)"
}

if [ "$ROLLBACK" = 1 ]; then
  swap_back
  if [ -n "$RESTORE_DB" ]; then "$HERE/restore.sh" "$RESTORE_DB" --config "$CONFIG" --database-only; fi
  systemctl start ilios-server
  wait_ready && step "ready after rollback" || die "not ready after rollback: journalctl -u ilios-server; restore the pre-upgrade backup with --restore-db"
  exit 0
fi

[ -n "$FROM" ] || die "--from <release dir> is required"
NEW="$FROM/bin/ilios-server"
[ -x "$NEW" ] || die "$NEW not found"
OLD_V="$(/usr/bin/ilios-server version)"; NEW_V="$("$NEW" version)"
step "current: $OLD_V"; step "new:     $NEW_V"
runuser -u ilios -- "$NEW" --config "$CONFIG" config check >/dev/null || die "the new version rejects $CONFIG (run: $NEW --config $CONFIG config check)"

backup() { "$HERE/backup.sh" --config "$CONFIG" --out "$BACKUP_DIR" ${BACKUP_ARGS[@]+"${BACKUP_ARGS[@]}"} "$@"; }
backup --check || die "no backup is possible; nothing was changed and the server was not stopped"

was_active=0; systemctl is-active --quiet ilios-server && was_active=1

# Whatever fails between the stop and the start of the new version must not leave the server down.
PHASE="none"
resume_old() {
  local code=$?
  [ "$PHASE" != none ] || exit "$code"
  echo "upgrade FAILED before the new version was started" >&2
  if [ "$PHASE" = install ]; then swap_back || true; fi
  if [ "$was_active" = 1 ]; then
    if systemctl start ilios-server && wait_ready; then echo "$OLD_V is running again" >&2
    else echo "$OLD_V does not start: journalctl -u ilios-server" >&2; fi
  fi
  [ "$code" != 0 ] || code=1
  exit "$code"
}
trap resume_old EXIT

PHASE="backup"
systemctl stop ilios-server
step "stopped; taking a backup"
backup

rm -rf /usr/share/ilios/web.prev; cp -a /usr/share/ilios/web /usr/share/ilios/web.prev
cp -p /usr/bin/ilios-server /usr/bin/ilios-server.prev.new && mv -f /usr/bin/ilios-server.prev.new /usr/bin/ilios-server.prev
PHASE="install"
install -m 0755 "$NEW" /usr/bin/ilios-server.new && mv -f /usr/bin/ilios-server.new /usr/bin/ilios-server
rm -rf /usr/share/ilios/web.new; cp -r "$FROM/web" /usr/share/ilios/web.new
chown -R root:root /usr/share/ilios/web.new; find /usr/share/ilios/web.new -type d -exec chmod 0755 {} +; find /usr/share/ilios/web.new -type f -exec chmod 0644 {} +
rm -rf /usr/share/ilios/web; mv /usr/share/ilios/web.new /usr/share/ilios/web
if [ -f "$FROM/systemd/ilios-server.service" ]; then install -m 0644 "$FROM/systemd/ilios-server.service" /usr/lib/systemd/system/ilios-server.service; fi
systemctl daemon-reload
PHASE="none"
step "installed $NEW_V; starting (database migrations run now)"
if systemctl start ilios-server && wait_ready; then
  step "upgrade complete: $NEW_V is ready. Previous binary kept as /usr/bin/ilios-server.prev"
  [ "$was_active" = 1 ] || { systemctl stop ilios-server; step "stopped again (it was not running before)"; }
else
  echo "upgrade FAILED — rolling back the binary (journalctl -u ilios-server for the cause)" >&2
  swap_back
  if systemctl start ilios-server && wait_ready; then
    die "rolled back to $OLD_V, which is running. The pre-upgrade backup is in $BACKUP_DIR"
  fi
  die "the previous version does not start either (probably migrated schema): restore the backup from $BACKUP_DIR with: $0 --rollback --restore-db <archive> (after recreating an empty database)"
fi
