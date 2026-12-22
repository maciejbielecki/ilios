#!/usr/bin/env bash
# Installs the ILIOS server natively on a systemd Linux host from a release
# tree (dist/linux-<arch>/ or an extracted ilios-<version>-linux-<arch>.tar.gz).
#
#   sudo ./install/install-server.sh --create-local-db --hostname ilios.example.org
#   sudo ./install/install-server.sh --db-url 'postgres://ilios:SECRET@db.example.org:5432/ilios'
#
# What it does (idempotent; an existing /etc/ilios/server.toml is never overwritten):
#   * system user/group `ilios` (no login, home /var/lib/ilios)
#   * /usr/bin/ilios-server, UI in /usr/share/ilios/web
#   * /etc/ilios (0755 root:root), /etc/ilios/server.toml (0640 root:ilios)
#   * /var/lib/ilios (0700 ilios:ilios) — master key, TLS, update key, plugins
#   * /usr/lib/systemd/system/ilios-server.service (hardened, Type=notify)
#   * optional: a PostgreSQL role + database on the local PostgreSQL server
#     (random password, stored only in server.toml)
#   * enable + start, then wait for /health/ready
#
# Options:
#   --from DIR             release tree (default: the directory above this script)
#   --db-url URL           database URL to write into server.toml (or set ILIOS_DATABASE__URL,
#                          which other local users cannot read, unlike a command line)
#   --create-local-db      create role + database in the local PostgreSQL (needs `runuser -u postgres psql`)
#   --db-name NAME         database name for --create-local-db (default: ilios)
#   --db-user NAME         role name for --create-local-db (default: ilios)
#   --hostname NAME        DNS name / IP for the server certificate (repeatable; localhost is always included)
#   --http-port N          HTTPS port (default 8443)
#   --grpc-port N          agent gRPC port (default 8444)
#   --no-start             install and enable, but do not start
#   --no-enable            do not enable or start
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo $0 ...)"
command -v systemctl >/dev/null || die "systemd is required"

FROM="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_URL=""; CREATE_DB=0; DB_NAME="ilios"; DB_USER="ilios"
HOSTNAMES=("localhost"); HTTP_PORT=8443; GRPC_PORT=8444; START=1; ENABLE=1
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="$(cd "$2" && pwd)"; shift 2 ;;
    --db-url) DB_URL="$2"; shift 2 ;;
    --create-local-db) CREATE_DB=1; shift ;;
    --db-name) DB_NAME="$2"; shift 2 ;;
    --db-user) DB_USER="$2"; shift 2 ;;
    --hostname) HOSTNAMES+=("$2"); shift 2 ;;
    --http-port) HTTP_PORT="$2"; shift 2 ;;
    --grpc-port) GRPC_PORT="$2"; shift 2 ;;
    --no-start) START=0; shift ;;
    --no-enable) ENABLE=0; START=0; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "--db-name must match [a-z_][a-z0-9_]*"
[[ "$DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "--db-user must match [a-z_][a-z0-9_]*"
[[ "$HTTP_PORT" =~ ^[0-9]+$ && "$GRPC_PORT" =~ ^[0-9]+$ ]] || die "ports must be numbers"

# Release tree layout: bin/, web/, systemd/ (tarball) — fall back to the source checkout layout.
BIN="$FROM/bin/ilios-server"; WEB="$FROM/web"; UNIT="$FROM/systemd/ilios-server.service"
[ -x "$BIN" ] || die "$BIN not found (use --from <release dir>)"
[ -f "$WEB/index.html" ] || die "$WEB/index.html not found"
[ -f "$UNIT" ] || die "$UNIT not found"
if command -v dpkg >/dev/null && dpkg -S /usr/bin/ilios-server >/dev/null 2>&1; then
  die "/usr/bin/ilios-server belongs to an installed package; use the package manager instead"
fi
if command -v rpm >/dev/null && rpm -qf /usr/bin/ilios-server >/dev/null 2>&1; then
  die "/usr/bin/ilios-server belongs to an installed package; use the package manager instead"
fi

step() { echo "==> $*"; }

# 1. service account
if ! getent group ilios >/dev/null; then groupadd --system ilios; step "created group ilios"; fi
if ! getent passwd ilios >/dev/null; then
  NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
  useradd --system --gid ilios --home-dir /var/lib/ilios --no-create-home --shell "$NOLOGIN" \
    --comment "ILIOS server" ilios
  step "created system user ilios"
fi

# 2. files
was_active=0
if systemctl is-active --quiet ilios-server 2>/dev/null; then was_active=1; systemctl stop ilios-server; fi
install -D -m 0755 -o root -g root "$BIN" /usr/bin/ilios-server.new && mv -f /usr/bin/ilios-server.new /usr/bin/ilios-server
rm -rf /usr/share/ilios/web.new
install -d -m 0755 /usr/share/ilios
cp -r "$WEB" /usr/share/ilios/web.new
find /usr/share/ilios/web.new -type d -exec chmod 0755 {} + ; find /usr/share/ilios/web.new -type f -exec chmod 0644 {} +
chown -R root:root /usr/share/ilios/web.new
rm -rf /usr/share/ilios/web && mv /usr/share/ilios/web.new /usr/share/ilios/web
install -D -m 0644 "$UNIT" /usr/lib/systemd/system/ilios-server.service
install -d -m 0755 -o root -g root /etc/ilios
install -d -m 0700 -o ilios -g ilios /var/lib/ilios
# Licence texts travel with the binary (the packages put them in the same place).
for f in LICENSE THIRD-PARTY-NOTICES.md THIRD-PARTY-LICENSES.txt; do
  if [ -f "$FROM/$f" ]; then install -D -m 0644 -o root -g root "$FROM/$f" "/usr/share/doc/ilios-server/$f"; fi
done
step "installed /usr/bin/ilios-server, /usr/share/ilios/web, ilios-server.service, licence texts in /usr/share/doc/ilios-server"

# 3. database
if [ "$CREATE_DB" = 1 ]; then
  [ -z "$DB_URL" ] || die "--create-local-db and --db-url are mutually exclusive"
  command -v psql >/dev/null || die "psql not found (install the PostgreSQL server first)"
  PSQL=(runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -q)
  # through stdin: a command line is readable by every local user
  set_password() { printf '%s ROLE "%s" WITH LOGIN PASSWORD '"'%s'"';\n' "$1" "$DB_USER" "$DB_PW" | "${PSQL[@]}" -f -; }
  DB_PW="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  if [ "$("${PSQL[@]}" -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$DB_USER'")" = 1 ]; then
    if [ -f /etc/ilios/server.toml ]; then
      step "role $DB_USER exists and server.toml exists: keeping both"
      DB_PW=""
    else
      set_password ALTER
      step "role $DB_USER existed: password reset"
    fi
  else
    set_password CREATE
    step "created PostgreSQL role $DB_USER"
  fi
  if [ "$("${PSQL[@]}" -tAc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" != 1 ]; then
    "${PSQL[@]}" -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_USER\" ENCODING 'UTF8' TEMPLATE template0"
    step "created database $DB_NAME"
  fi
  [ -n "$DB_PW" ] && DB_URL="postgres://$DB_USER:$DB_PW@127.0.0.1:5432/$DB_NAME"
fi

# 4. configuration (never overwritten)
if [ ! -f /etc/ilios/server.toml ]; then
  [ -n "$DB_URL" ] || DB_URL="${ILIOS_DATABASE__URL:-}"
  [ -n "$DB_URL" ] || die "no /etc/ilios/server.toml yet: pass --db-url URL or --create-local-db"
  hn=""; for h in "${HOSTNAMES[@]}"; do hn="$hn\"$h\", "; done; hn="[${hn%, }]"
  primary="${HOSTNAMES[${#HOSTNAMES[@]}-1]}"
  umask 027
  cat > /etc/ilios/server.toml.new <<EOF
# ILIOS server configuration — written by install-server.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ).
# Full reference: ilios-server config example. Validate: ilios-server --config /etc/ilios/server.toml config check
# Contains the database password: keep it root:ilios 0640.

[server]
data_dir = "/var/lib/ilios"
# Names/IPs agents and browsers use; they become the certificate SANs.
hostnames = $hn
# Embedded in enrollment bundles: the address agents connect to.
public_grpc_url = "https://$primary:$GRPC_PORT"

[database]
url = "$DB_URL"
max_connections = 20

[http]
bind = "0.0.0.0:$HTTP_PORT"
tls = "internal"
static_dir = "/usr/share/ilios/web"

[grpc]
bind = "0.0.0.0:$GRPC_PORT"

[logging]
level = "info"
format = "text"
EOF
  chown root:ilios /etc/ilios/server.toml.new; chmod 0640 /etc/ilios/server.toml.new
  mv /etc/ilios/server.toml.new /etc/ilios/server.toml
  step "wrote /etc/ilios/server.toml (0640 root:ilios)"
else
  step "keeping existing /etc/ilios/server.toml"
fi
runuser -u ilios -- /usr/bin/ilios-server --config /etc/ilios/server.toml config check >/dev/null \
  || die "configuration check failed: ilios-server --config /etc/ilios/server.toml config check"

# 5. systemd
systemctl daemon-reload
if [ "$ENABLE" = 1 ]; then systemctl enable --quiet ilios-server; step "enabled ilios-server.service"; fi
if [ "$START" = 1 ] || [ "$was_active" = 1 ]; then
  systemctl start ilios-server   # Type=notify: returns once the server reported READY
  port="$(sed -n 's/^bind = "[^"]*:\([0-9]*\)"/\1/p' /etc/ilios/server.toml | head -1)"
  # Readiness: `ilios-server healthcheck` (GET /health/ready on the configured bind address,
  # trusting exactly the server's own certificate); exit 0 only on 200 {"status":"ok"},
  # i.e. the database is reachable and migrated. Runs as the service user, like the server.
  ready=0; why=""
  for _ in $(seq 1 30); do
    if why="$(runuser -u ilios -- /usr/bin/ilios-server --config /etc/ilios/server.toml healthcheck --timeout-secs 3 2>&1)"; then ready=1; break; fi
    sleep 1
  done
  [ "$ready" = 1 ] || die "server did not become ready within 30 s: ${why##*$'\n'} (journalctl -u ilios-server)"
  step "ilios-server is running and ready on port ${port:-$HTTP_PORT}"
  echo
  echo "Next: compare the CA fingerprint in 'journalctl -u ilios-server' with GET /api/v1/pki/ca,"
  echo "then open https://<hostname>:${port:-$HTTP_PORT}/ and create the first administrator."
  echo "BACK UP /var/lib/ilios (master key, CA, update key): scripts ops/backup.sh."
fi
