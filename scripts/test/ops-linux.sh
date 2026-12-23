#!/usr/bin/env bash
# Tests of scripts/ops/{upgrade-server,backup,restore}.sh and of the package scripts, without root and
# without a server: every case has its own folder with copies of the scripts (paths changed to that
# folder) and stand-ins for ilios-server, systemctl, runuser and the PostgreSQL tools.
#
#   bash scripts/test/ops-linux.sh [folder with the ops scripts to test]
set -euo pipefail
shopt -s lastpipe
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OPS="$(cd "${1:-$REPO/scripts/ops}" && pwd)"
[ "$(id -u)" != 0 ] || { echo "run as an ordinary user: a mistake in a script must not reach an installation" >&2; exit 2; }
TOP="$(mktemp -d)"; trap 'rm -rf "$TOP"' EXIT
FAILED=0; COUNT=0

# A server of version $1 at $2. The state of the stand-ins is in $S:
#   running  version of the running server       db  "empty" or the schema version of the database
make_server() {
  mkdir -p "$(dirname "$2")"
  sed "s/@V@/$1/" > "$2" <<'SRV'
#!/bin/bash
V=@V@
case "$*" in
  version) echo "ilios-server $V" ;;
  *"config check") ;;
  *healthcheck*) [ "$(cat "$S/running" 2>/dev/null)" = "$V" ] && echo ready ;;
  *"accept-audit-tail --help") [ ! -f "$S/no-tail" ] ;;
  *accept-audit-tail) echo x >> "$S/tail-accepted" ;;
  start-service)
    [ "$V" = 2 ] && [ -f "$S/new-breaks-early" ] && exit 1
    db="$(cat "$S/db")"
    if [ "$db" != empty ] && [ "$db" -gt "$V" ]; then exit 1; fi   # migrations are forward-only
    echo "$V" > "$S/db"
    [ "$V" = 2 ] && [ -f "$S/new-breaks-late" ] && exit 1
    echo "$V" > "$S/running" ;;
  *) exit 2 ;;
esac
SRV
  chmod 755 "$2"
}

make_stubs() {
  local b="$1" c real
  mkdir -p "$b"
  cat > "$b/systemctl" <<'EOS'
#!/bin/bash
case "$1" in
  is-active) [ -f "$S/running" ] ;;
  stop) rm -f "$S/running" ;;
  start) [ -f "$S/running" ] || "$ROOT/usr/bin/ilios-server" start-service ;;
  try-restart) [ -f "$S/running" ] || exit 0; rm -f "$S/running"; "$ROOT/usr/bin/ilios-server" start-service ;;
esac
EOS
  printf '#!/bin/bash\n[ "$1" = -u ] && [ "$3" = -- ] || exit 9\nshift 3; exec "$@"\n' > "$b/runuser"
  printf '#!/bin/bash\necho 0\n' > "$b/id"
  for c in dpkg rpm; do printf '#!/bin/bash\nexit 1\n' > "$b/$c"; done
  for c in chown sleep getent; do printf '#!/bin/bash\nexit 0\n' > "$b/$c"; done
  cat > "$b/install" <<'EOS'
#!/bin/bash
a=()
while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
EOS
  cat > "$b/pg_dump" <<'EOS'
#!/bin/bash
case "$*" in --version) echo "pg_dump 18" ;; *--schema-only*) ;; *) echo "schema $(cat "$S/db")" ;; esac
EOS
  cat > "$b/psql" <<'EOS'
#!/bin/bash
case "$*" in *"'postgres:"*) echo "psql: invalid connection URL" >&2; exit 2 ;; esac
case "$*" in *pg_tables*) [ "$(cat "$S/db")" = empty ] && echo 0 || echo 5 ;; *) echo 100 ;; esac
EOS
  cat > "$b/pg_restore" <<'EOS'
#!/bin/bash
read -r _ v
[ ! -f "$S/pg_restore-breaks" ] || { echo "pg_restore: connection lost" >&2; exit 1; }
echo "$v" > "$S/db"
EOS
  # FAIL_NTH: that call of a command which changes files or the service fails
  for c in cp mv rm ln tar mkdir find install chown systemctl; do
    real="$(command -v "$c")"
    if [ -e "$b/$c" ]; then mv "$b/$c" "$b/real-$c"; real="$b/real-$c"; fi
    cat > "$b/$c" <<EOS
#!/bin/bash
if [ -n "\${FAIL_NTH:-}" ] && [ "\${1:-}" != is-active ]; then
  echo "$c \$*" >> "\$S/calls"
  if [ "\$(wc -l < "\$S/calls")" = "\$FAIL_NTH" ]; then echo "$c: No space left on device" >&2; exit 1; fi
fi
exec "$real" "\$@"
EOS
  done
  chmod 755 "$b"/*
}

# a new installation of version 1, running, and a release of version 2
fixture() {
  COUNT=$((COUNT + 1))
  export ROOT="$TOP/$COUNT" S="$TOP/$COUNT/state"
  mkdir -p "$S" "$ROOT/ops" "$ROOT/etc/ilios" "$ROOT/var/lib/ilios" "$ROOT/usr/share/ilios/web" "$ROOT/backups" \
    "$ROOT/usr/lib/systemd/system" "$ROOT/new/web" "$ROOT/new/systemd" "$ROOT/run/systemd/system"
  local f
  for f in upgrade-server.sh backup.sh restore.sh; do
    sed -E "s#(^|[^A-Za-z0-9_/.])/(usr/bin/ilios|usr/share/ilios|usr/lib/systemd|etc/ilios|var/lib/ilios|var/backups/ilios)#\1$ROOT/\2#g" "$OPS/$f" > "$ROOT/ops/$f"
    chmod 755 "$ROOT/ops/$f"
  done
  make_server 1 "$ROOT/usr/bin/ilios-server"
  make_server 2 "$ROOT/new/bin/ilios-server"
  echo ui1 > "$ROOT/usr/share/ilios/web/index.html"; echo ui2 > "$ROOT/new/web/index.html"
  echo unit1 > "$ROOT/usr/lib/systemd/system/ilios-server.service"; echo unit2 > "$ROOT/new/systemd/ilios-server.service"
  printf '[server]\ndata_dir = "%s"\n[database]\nurl = "postgres://ilios:pw@127.0.0.1:5432/ilios"\n' "$ROOT/var/lib/ilios" > "$ROOT/etc/ilios/server.toml"
  echo key > "$ROOT/var/lib/ilios/master.key"
  echo 1 > "$S/running"; echo 1 > "$S/db"
  make_stubs "$ROOT/stubs"
}
run() { RC=0; PATH="$ROOT/stubs:$PATH" "$@" > "$S/out" 2>&1 < /dev/null || RC=$?; }
upgrade() { run "$ROOT/ops/upgrade-server.sh" --from "$ROOT/new" --backup-dir "$ROOT/backups" "$@"; }
rollback() { run "$ROOT/ops/upgrade-server.sh" --rollback "$@"; }
archive() { ls "$ROOT"/backups/ilios-backup-*.tar.gz; }

# state EXPECTED: "<exit 0|1> <running> <binary> <ui> <unit> <schema>"
state() {
  echo "$([ "$RC" = 0 ] && echo 0 || echo 1) $(cat "$S/running" 2>/dev/null || echo down) $("$ROOT/usr/bin/ilios-server" version 2>/dev/null | sed 's/.* //')" \
    "$(cat "$ROOT/usr/share/ilios/web/index.html" 2>/dev/null || echo none) $(cat "$ROOT/usr/lib/systemd/system/ilios-server.service" 2>/dev/null || echo none) $(cat "$S/db")"
}
fail() { FAILED=$((FAILED + 1)); echo "FAIL $*"; sed 's/^/     | /' "$S/out" | tail -25; }
expect() { local got; got="$(state)"; if [ "$got" = "$2" ]; then echo "ok   $1"; else fail "$1: '$got' instead of '$2'"; fi; }
says() { if grep -qF -- "$2" "$S/out"; then echo "ok   $1"; else fail "$1: no '$2' in the output"; fi; }
check() { local what="$1"; shift; if "$@"; then echo "ok   $what"; else fail "$what"; fi; }
OLD="1 1 ui1 unit1 1"; NEW="2 2 ui2 unit2 2"

fixture
upgrade; expect "upgrade" "0 $NEW"
rollback; expect "rollback onto a migrated database fails, and says how to go on" "1 down 1 ui1 unit1 2"
says "the command to go on" "--rollback --restore-db"

fixture; touch "$S/new-breaks-early"
upgrade; expect "the new version does not start: the old one runs again" "1 $OLD"
rollback; expect "a rollback after that changes nothing" "0 $OLD"

fixture; touch "$S/new-breaks-late"
upgrade; expect "the new version fails after the migration: the old one cannot run" "1 down 1 ui1 unit1 2"
# exactly the command that was printed
CMD="$(sed -n 's/^  sudo \(.*--restore-db .*\)$/\1/p' "$S/out")"
check "the archive is named" test -f "${CMD##* }"
run bash -c "$CMD"; expect "printed command, database not emptied yet: refused, nothing changed" "1 down 1 ui1 unit1 2"
says "the reason" "not empty"
echo empty > "$S/db"; touch "$S/pg_restore-breaks"
run bash -c "$CMD"; expect "printed command, the restore fails" "1 down 1 ui1 unit1 empty"
rm "$S/pg_restore-breaks"
run bash -c "$CMD"; expect "printed command, second try" "0 $OLD"
check "the end of the audit log was accepted" test "$(cat "$S/tail-accepted" 2>/dev/null)" = x
run bash -c "$CMD"; expect "printed command once more: refused, the server keeps running" "1 $OLD"
check "nothing left next to the archive" test -z "$(find "$ROOT/backups" -mindepth 1 ! -name 'ilios-backup-*.tar.gz*')"
rm "$S/new-breaks-late"
upgrade; expect "the next upgrade works" "0 $NEW"

fixture; touch "$S/no-tail"
upgrade; echo empty > "$S/db"
rollback --restore-db "$(archive)"; expect "back to a version without accept-audit-tail" "0 $OLD"

fixture; sed -i "s/^url = \"\(.*\)\"$/url = '\1'/" "$ROOT/etc/ilios/server.toml"
check "the address is in single quotes" grep -q "^url = 'postgres:.*'$" "$ROOT/etc/ilios/server.toml"
upgrade; echo empty > "$S/db"
rollback --restore-db "$(archive)"; expect "rollback with an address in single quotes" "0 $OLD"

fixture; rm "$S/running"
upgrade; expect "a server that was stopped stays stopped" "0 down 2 ui2 unit2 2"

fixture
run "$ROOT/ops/upgrade-server.sh" --rollback; expect "rollback without a previous version changes nothing" "1 $OLD"

# Every single command that changes something fails once.
fixture; FAIL_NTH=100000 upgrade; N="$(wc -l < "$S/calls")"
check "commands are counted ($N)" test "$N" -gt 20
bad=0
for i in $(seq 1 "$N"); do
  fixture; echo older > "$ROOT/usr/share/ilios/older"
  make_server 0 "$ROOT/usr/bin/ilios-server.prev"   # of the upgrade before; must never come back
  FAIL_NTH=$i upgrade; got="$(state)"
  case "$got" in "0 $NEW"|"1 $OLD") ;; *) bad=$((bad + 1)); fail "command $i of $N fails ($(sed -n "${i}p" "$S/calls" | sed "s#$ROOT##g")): '$got'" ;; esac
  if [ "$RC" = 0 ] && ! grep -q "upgrade complete: ilios-server 2" "$S/out"; then bad=$((bad + 1)); fail "command $i: exit 0 without success"; fi
done
check "upgrade with each of $N commands failing: the new version, or the old one running" test "$bad" = 0

# The same for the way back: whatever fails, a repetition of the rollback succeeds.
fixture; touch "$S/new-breaks-early"; FAIL_NTH=100000 upgrade; M="$(wc -l < "$S/calls")"
bad=0
for i in $(seq "$N" "$M"); do
  fixture; touch "$S/new-breaks-early"; FAIL_NTH=$i upgrade
  if [ "$RC" = 0 ]; then bad=$((bad + 1)); fail "way back, command $i of $M: success reported"; fi
  rollback; [ "$(state)" = "0 $OLD" ] || { bad=$((bad + 1)); fail "way back, command $i of $M: '$(state)' after a repeated rollback"; }
done
check "way back with each of $((M - N + 1)) commands failing: a repeated rollback works" test "$bad" = 0

# backup.sh and restore.sh
fixture; echo '#!/bin/bash
case "$*" in *-czf*) for a; do case "$a" in *.tar.gz) echo part > "$a" ;; esac; done; exit 1 ;; esac
exec '"$(command -v tar)"' "$@"' > "$ROOT/stubs/tar"
run "$ROOT/ops/backup.sh" --out "$ROOT/backups"
check "a full disk leaves no archive" test "$RC" != 0 -a -z "$(ls -A "$ROOT/backups")"

fixture; run "$ROOT/ops/backup.sh" --out "$ROOT/backups"
check "backup" test "$RC" = 0
check "its checksum" bash -c "cd '$ROOT/backups' && sha256sum --quiet -c ./*.sha256"
check "archive and checksum are private" test -z "$(find "$ROOT/backups" -type f ! -perm 600)"
rm "$S/running"; echo empty > "$S/db"; mkdir "$ROOT/work"
TMPDIR=/nonexistent run "$ROOT/ops/restore.sh" "$(archive)" --data-dir "$ROOT/restored"
check "restore does not need the temporary folder" test "$RC" = 0 -a -f "$ROOT/restored/master.key" -a "$(cat "$S/db")" = 1
run "$ROOT/ops/restore.sh" "$(archive)" --work-dir "$ROOT/nowhere" --database-only
says "a folder that does not exist" "--work-dir"
echo empty > "$S/db"
run "$ROOT/ops/restore.sh" "$(archive)" --work-dir "$ROOT/work" --database-only
check "restore with --work-dir" test "$RC" = 0 -a -z "$(ls -A "$ROOT/work")"

# package scripts: what they say when the server does not run after an upgrade
section() { awk -v s="%$2" '$1 == s { on = 1; next } on && /^%(pre|post|preun|postun|posttrans|files)( |$)/ { exit } on' "$REPO/packaging/rpm/$1.spec"; }
deb_postinst() { awk -v n="$1" '/DEBIAN\/postinst" <<.EOF.$/ { c++; if (c == n) { on = 1; next } } on && $0 == "EOF" { exit } on' "$REPO/packaging/deb/build-deb.sh"; }
script() { sed -E "s#(^|[^A-Za-z0-9_/.])/(run|etc/ilios|var/lib/ilios)#\1$ROOT/\2#g" > "$S/script"; run sh -e "$S/script" "$@"; }
for kind in works breaks; do
  fixture; [ "$kind" = works ] || touch "$S/new-breaks-late"
  section ilios-server pre | script 2
  make_server 2 "$ROOT/usr/bin/ilios-server"
  section ilios-server postun | script 1
  section ilios-server posttrans | script 2
  if [ "$kind" = works ]; then check "rpm: no warning when the server runs" test "$RC" = 0 -a ! -s "$S/out"
  else says "rpm: warning when the server does not run" "WARNING: ilios-server ran before"; fi
  check "rpm: no file left in /run" test -z "$(find "$ROOT/run" -type f)"
  for n in 1 2; do
    fixture; [ "$kind" = works ] || touch "$S/new-breaks-late"
    make_server 2 "$ROOT/usr/bin/ilios-server"; touch "$ROOT/etc/ilios/agent.toml"
    deb_postinst "$n" | script configure 0.1.0
    if [ "$kind" = works ]; then check "deb $n: no warning when the service runs" bash -c "[ $RC = 0 ] && ! grep -q WARNING '$S/out'"
    else says "deb $n: warning when the service does not run" "WARNING: ilios-"; check "deb $n: the package is configured all the same" test "$RC" = 0; fi
  done
done
fixture; rm "$S/running"; section ilios-server pre | script 2; section ilios-server posttrans | script 2
check "rpm: no warning for a server that was stopped" test ! -s "$S/out"

echo
[ "$FAILED" = 0 ] || { echo "$FAILED check(s) failed"; exit 1; }
echo "all checks passed"
