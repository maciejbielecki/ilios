#!/bin/sh
# ilios-server-setup-db — create a PostgreSQL role + database for ILIOS on the
# local PostgreSQL server and write the connection URL into /etc/ilios/server.toml.
#
#   sudo ilios-server-setup-db [--db-name ilios] [--db-user ilios] [--port 5432]
#
# The password is random (48 hex chars) and is stored only in server.toml
# (0640 root:ilios). An existing role gets a new password; an existing database
# is reused (it must belong to that role). The pgcrypto extension (needed by the
# first migration) is created in the database. Finally the script connects the
# way the server will (password over 127.0.0.1) and reports the reason if that fails.
#
# EL9 family (RHEL, AlmaLinux, Rocky): the default pg_hba.conf uses `ident` for
# 127.0.0.1, which rejects the server's password login. Allow password
# (scram-sha-256) authentication for the ILIOS role on 127.0.0.1 in pg_hba.conf
# and reload PostgreSQL; this script does not edit pg_hba.conf. pgcrypto is in the
# postgresql-contrib package there.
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
# The statement goes through stdin: a command line is readable by every local user.
set_password() { printf '%s ROLE "%s" WITH LOGIN PASSWORD '"'%s'"';\n' "$1" "$DB_USER" "$PW" | psql_admin -f -; }
PW="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
if [ "$(psql_admin -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$DB_USER'")" = 1 ]; then
  set_password ALTER
  echo "==> role $DB_USER existed: new password set"
else
  set_password CREATE
  echo "==> created role $DB_USER"
fi
if [ "$(psql_admin -tAc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" = 1 ]; then
  echo "==> database $DB_NAME exists: reusing it"
else
  psql_admin -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_USER\" ENCODING 'UTF8' TEMPLATE template0"
  echo "==> created database $DB_NAME"
fi
if ! reason="$(psql_admin -d "$DB_NAME" -c "CREATE EXTENSION IF NOT EXISTS pgcrypto" 2>&1)"; then
  die "cannot create the pgcrypto extension in $DB_NAME: $reason
  (EL9 family: dnf install postgresql-contrib; Debian/Ubuntu: it is part of the postgresql package)"
fi
echo "==> pgcrypto extension present in $DB_NAME"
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

# Connect exactly as the server will: password authentication over TCP 127.0.0.1.
# The password goes through the environment of this one psql process, not its command line.
if err="$(PGPASSWORD="$PW" PGCONNECT_TIMEOUT=5 psql -X -q -w -h 127.0.0.1 -p "$PORT" -U "$DB_USER" -d "$DB_NAME" -tAc 'SELECT 1' 2>&1)"; then
  echo "==> test connection as $DB_USER to 127.0.0.1:$PORT/$DB_NAME: ok"
else
  echo "error: the server will not be able to connect: $err" >&2
  case "$err" in
    *[Ii]dent*|*no\ pg_hba.conf\ entry*)
      hba="$(psql_admin -tAc 'SHOW hba_file' 2>/dev/null || true)"
      echo "PostgreSQL does not allow password login for $DB_USER on 127.0.0.1. On the EL9 family the" >&2
      echo "default ${hba:-pg_hba.conf} uses 'ident' for 127.0.0.1. Add, above the existing host lines:" >&2
      echo "  host  $DB_NAME  $DB_USER  127.0.0.1/32  scram-sha-256" >&2
      echo "then: systemctl reload postgresql (this script does not edit pg_hba.conf)." >&2 ;;
  esac
  echo "The role, the database and the URL in $CONFIG are in place; fix the above and start the server." >&2
  exit 1
fi
echo "Next: set hostnames/public_grpc_url in $CONFIG, then: systemctl enable --now ilios-server"
