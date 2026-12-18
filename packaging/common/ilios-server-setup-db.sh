#!/bin/sh
# ilios-server-setup-db — create a PostgreSQL role + database for ILIOS on the
# local PostgreSQL server and write the connection URL into /etc/ilios/server.toml.
#
#   sudo ilios-server-setup-db [--db-name ilios] [--db-user ilios] [--port 5432]
#
# The password is random (48 hex chars) and is stored only in server.toml
# (0640 root:ilios). An existing role gets a new password; an existing database
# is reused (it must belong to that role).
set -eu
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
DB_NAME=ilios; DB_USER=ilios; PORT=5432; CONFIG=/etc/ilios/server.toml
while [ $# -gt 0 ]; do
  case "$1" in
    --db-name) DB_NAME="$2"; shift 2 ;;
    --db-user) DB_USER="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --config) CONFIG="$2"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
echo "$DB_NAME" | grep -Eq '^[a-z_][a-z0-9_]{0,62}$' || die "invalid --db-name"
echo "$DB_USER" | grep -Eq '^[a-z_][a-z0-9_]{0,62}$' || die "invalid --db-user"
echo "$PORT" | grep -Eq '^[0-9]+$' || die "invalid --port"
[ -f "$CONFIG" ] || die "$CONFIG not found"
command -v psql >/dev/null || die "psql not found: install the PostgreSQL server (e.g. apt install postgresql)"
getent passwd postgres >/dev/null || die "no local 'postgres' account: is the PostgreSQL server installed here?"

psql_admin() { runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -p "$PORT" "$@"; }
PW="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
if [ "$(psql_admin -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$DB_USER'")" = 1 ]; then
  psql_admin -c "ALTER ROLE \"$DB_USER\" WITH LOGIN PASSWORD '$PW'"
  echo "==> role $DB_USER existed: new password set"
else
  psql_admin -c "CREATE ROLE \"$DB_USER\" WITH LOGIN PASSWORD '$PW'"
  echo "==> created role $DB_USER"
fi
if [ "$(psql_admin -tAc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" = 1 ]; then
  echo "==> database $DB_NAME exists: reusing it"
else
  psql_admin -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_USER\" ENCODING 'UTF8' TEMPLATE template0"
  echo "==> created database $DB_NAME"
fi
URL="postgres://$DB_USER:$PW@127.0.0.1:$PORT/$DB_NAME"
tmp="$(mktemp "$CONFIG.XXXXXX")"
awk -v url="$URL" '
  /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec) }
  sec == "[database]" && /^[[:space:]]*url[[:space:]]*=/ && !done { print "url = \"" url "\""; done = 1; next }
  { print }
  END { if (!done) exit 3 }' "$CONFIG" > "$tmp" || { rm -f "$tmp"; die "no [database] url line in $CONFIG"; }
chown root:ilios "$tmp" 2>/dev/null || true
chmod 0640 "$tmp"
mv "$tmp" "$CONFIG"
echo "==> wrote the database URL into $CONFIG"
echo "Next: set hostnames/public_grpc_url in $CONFIG, then: systemctl enable --now ilios-server"
