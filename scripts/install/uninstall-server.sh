#!/usr/bin/env bash
# Removes an ILIOS server installed by install-server.sh.
#
#   sudo ./uninstall-server.sh                      # remove program + unit; keep config, data, database
#   sudo ./uninstall-server.sh --purge              # also remove /etc/ilios/server.toml, server.env and /var/lib/ilios
#   sudo ./uninstall-server.sh --purge --drop-db    # also drop the local database + role named in server.toml
#
# /var/lib/ilios holds the master key, the agent CA and the update-signing key:
# once removed, enrolled agents must be re-enrolled and encrypted secrets in the
# database are unreadable. Take a backup first (ops/backup.sh).
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
PURGE=0; DROP_DB=0
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    --drop-db) DROP_DB=1; shift ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
if command -v dpkg >/dev/null && dpkg -S /usr/bin/ilios-server >/dev/null 2>&1; then
  die "ilios-server was installed from a package: use apt/dpkg to remove it"
fi
if command -v rpm >/dev/null && rpm -qf /usr/bin/ilios-server >/dev/null 2>&1; then
  die "ilios-server was installed from a package: use dnf/rpm to remove it"
fi
step() { echo "==> $*"; }

if [ -f /usr/lib/systemd/system/ilios-server.service ]; then
  systemctl disable --now --quiet ilios-server 2>/dev/null || true
  rm -f /usr/lib/systemd/system/ilios-server.service
  rm -rf /etc/systemd/system/ilios-server.service.d
  systemctl daemon-reload
  systemctl reset-failed ilios-server 2>/dev/null || true
  step "stopped and removed ilios-server.service"
fi
rm -f /usr/bin/ilios-server
rm -rf /usr/share/ilios /usr/share/doc/ilios-server
step "removed /usr/bin/ilios-server, /usr/share/ilios and /usr/share/doc/ilios-server"

if [ "$DROP_DB" = 1 ]; then
  [ -f /etc/ilios/server.toml ] || die "--drop-db needs /etc/ilios/server.toml to find the database"
  url="$(sed -n 's/^url = "\(.*\)"/\1/p' /etc/ilios/server.toml | head -1)"
  # postgres://user:pass@host:port/name
  rest="${url#*://}"; cred="${rest%%@*}"; user="${cred%%:*}"; dbname="${rest##*/}"; dbname="${dbname%%\?*}"
  host="${rest#*@}"; host="${host%%/*}"; host="${host%%:*}"
  case "$host" in 127.0.0.1|localhost|::1) ;; *) die "--drop-db only handles a local database (found host $host)";; esac
  [[ "$dbname" =~ ^[a-z_][a-z0-9_]*$ && "$user" =~ ^[a-z_][a-z0-9_]*$ ]] || die "unexpected database/role name in server.toml"
  runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"$dbname\" WITH (FORCE)"
  step "dropped database $dbname"
  if runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -c "DROP ROLE IF EXISTS \"$user\"" 2>/dev/null; then
    step "dropped role $user"
  else
    echo "warning: role $user was kept (it still owns other objects, e.g. another database)" >&2
  fi
fi

if [ "$PURGE" = 1 ]; then
  rm -f /etc/ilios/server.toml /etc/ilios/server.env
  rmdir /etc/ilios 2>/dev/null || true   # kept if agent.toml is still there
  rm -rf /var/lib/ilios
  if getent passwd ilios >/dev/null; then userdel ilios; fi
  if getent group ilios >/dev/null; then groupdel ilios 2>/dev/null || true; fi
  step "purged configuration, /var/lib/ilios and the ilios account"
else
  echo "kept: /etc/ilios/server.toml, /var/lib/ilios (key material!), user ilios, the database"
fi
