#!/usr/bin/env bash
# End-to-end test of the .rpm packages under a real systemd: an AlmaLinux 9 container with
# systemd as PID 1 (almalinux/9-init), PostgreSQL 16 from AppStream inside the same container.
#
#   packaging/rpm/test-rpm-systemd.sh [--rpms DIR] [--image almalinux/9-init] [--keep] [--remove-image]
#
# Steps (inside the container):
#   1. PostgreSQL 16 (dnf module), initdb, password (scram) auth on 127.0.0.1, start
#   2. dnf install both rpms; units installed but not enabled; users from %pre / sysusers.d
#   3. ilios-server-setup-db, config check, systemctl enable --now ilios-server
#   4. `ilios-server healthcheck` (as user ilios) prints "ready"; JSON probes from outside the
#      binary: /health/ready 200 application/json {"status":"ok"}, /health 200, /health/nope 404;
#      PostgreSQL stopped -> healthcheck exit 1 and /health/ready 503 "unavailable"; started -> ready
#   5. first administrator, GET /api/v1/audit/verify ok, system, enrollment token (API over TLS, CA pinned after an
#      out-of-band fingerprint check against the journal)
#   6. dnf install agent done in 2; enroll with --bundle-file as ilios-agent, enable --now the
#      helper and the agent, wait until the server lists the agent online
#   7. dnf remove both; nothing of the packages is left; the data and accounts that the packages
#      keep on purpose (/var/lib/ilios*, users, *.rpmsave) are listed, then removed by hand as an
#      administrator would, and the container is checked again
#
# The container runs --privileged with a private cgroup namespace: systemd as PID 1 needs a
# writable cgroup tree. It is a throw-away test container with no published ports. Everything
# this script creates carries the label ilios.devops.test=rpm-systemd and a unique name, and is
# removed on exit (also on failure or Ctrl-C) unless --keep is given. Other containers are never
# touched. The base image is left in place unless --remove-image is given.
#
# Works from Linux/WSL and from Git Bash on Windows (Docker Desktop).
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
RPMS="$REPO/dist/packages"; IMAGE="almalinux/9-init"; KEEP=0; RM_IMAGE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --rpms) RPMS="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --remove-image) RM_IMAGE=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
command -v docker >/dev/null || { echo "docker not found" >&2; exit 1; }
shopt -s nullglob
SRV=("$RPMS"/ilios-server-*.x86_64.rpm); AGT=("$RPMS"/ilios-agent-*.x86_64.rpm)
[ ${#SRV[@]} = 1 ] && [ ${#AGT[@]} = 1 ] || { echo "need exactly one ilios-server and one ilios-agent x86_64 rpm in $RPMS (packaging/rpm/build-rpm.sh)" >&2; exit 1; }
# docker.exe on Windows needs a Windows path for `docker cp`.
hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

NAME="ilios-rpmtest-$(date +%s)-$$"
LABEL="ilios.devops.test=rpm-systemd"
had_image=0; docker image inspect "$IMAGE" >/dev/null 2>&1 && had_image=1
cleanup() {
  rc=$?
  if [ "$KEEP" = 1 ]; then
    echo "==> --keep: container $NAME left running; remove with: docker rm -f -v $NAME"
  else
    docker rm -f -v "$NAME" >/dev/null 2>&1 || true
    left="$(docker ps -aq --filter "name=^${NAME}$")"
    [ -z "$left" ] && echo "==> removed container $NAME (and its anonymous volumes)" || echo "WARNING: container $NAME still present" >&2
    if [ "$RM_IMAGE" = 1 ] && [ "$had_image" = 0 ]; then docker image rm "$IMAGE" >/dev/null 2>&1 && echo "==> removed image $IMAGE"; fi
  fi
  [ "$rc" = 0 ] && echo "RPM SYSTEMD TEST PASSED" || echo "RPM SYSTEMD TEST FAILED (exit $rc)" >&2
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "==> starting $IMAGE as $NAME (systemd as PID 1)"
docker run -d --name "$NAME" --label "$LABEL" --hostname ilios-rpmtest \
  --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
  "$IMAGE" /usr/sbin/init >/dev/null
state="$(docker exec "$NAME" systemctl is-system-running --wait 2>/dev/null || true)"
echo "==> systemd: $state"
case "$state" in running|degraded) ;; *) docker logs "$NAME" 2>&1 | tail -20; echo "systemd did not boot" >&2; exit 1 ;; esac
[ "$(docker exec "$NAME" cat /proc/1/comm)" = systemd ] || { echo "PID 1 is not systemd" >&2; exit 1; }

docker exec "$NAME" mkdir -p /root/rpms
docker cp "$(hostpath "${SRV[0]}")" "$NAME:/root/rpms/"
docker cp "$(hostpath "${AGT[0]}")" "$NAME:/root/rpms/"

docker exec -i "$NAME" bash -s <<'INNER'
set -euo pipefail
step() { echo; echo "########## $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

step "1. PostgreSQL 16 (AppStream module), password auth on 127.0.0.1"
dnf -y -q module enable postgresql:16 >/dev/null
dnf -y -q install postgresql-server postgresql-contrib jq iproute >/dev/null
command -v curl >/dev/null || dnf -y -q install curl-minimal >/dev/null
postgresql-setup --initdb >/dev/null
# pg_hba.conf stays at the EL9 default (ident on 127.0.0.1) for now: step 3 checks that
# ilios-server-setup-db detects and explains it.
systemctl enable --now --quiet postgresql
echo "PostgreSQL used: $(runuser -u postgres -- psql -X -At -c 'show server_version') (AppStream module postgresql:16; the project's other runs use PostgreSQL 18; the documented minimum is 14)"
grep -E '^host\s+all\s+all\s+127' /var/lib/pgsql/data/pg_hba.conf

step "2. dnf install both packages"
dnf -y -q install /root/rpms/ilios-server-*.rpm /root/rpms/ilios-agent-*.rpm
rpm -q ilios-server ilios-agent
for u in ilios-server ilios-agent ilios-agent-helper; do echo "$u: enabled=$(systemctl is-enabled $u 2>&1) active=$(systemctl is-active $u 2>&1)"; done
[ "$(systemctl is-enabled ilios-server 2>&1)" = disabled ] || fail "ilios-server must not be enabled by the package"
getent passwd ilios ilios-agent
stat -c '%A %U:%G %n' /etc/ilios /etc/ilios/server.toml /etc/ilios/agent.toml /var/lib/ilios /var/lib/ilios-agent
ls /usr/share/doc/ilios-server /usr/share/doc/ilios-agent
rpm -V ilios-server ilios-agent && echo "rpm -V: clean" || fail "rpm -V reported differences"

step "3. ilios-server-setup-db (first against the EL9 default pg_hba.conf), config check, enable --now"
set +e; out="$(ilios-server-setup-db 2>&1)"; rc=$?; set -e
echo "$out"; echo "setup-db exit $rc"
[ "$rc" = 1 ] || fail "setup-db must fail while pg_hba.conf uses ident for 127.0.0.1"
case "$out" in *"host  ilios  ilios  127.0.0.1/32  scram-sha-256"*) ;; *) fail "setup-db did not print the pg_hba.conf line" ;; esac
# What the hint tells the administrator to do (the packages never edit pg_hba.conf):
sed -i '0,/^host/s//host  ilios  ilios  127.0.0.1\/32  scram-sha-256\nhost/' /var/lib/pgsql/data/pg_hba.conf
systemctl reload postgresql
ilios-server-setup-db
runuser -u ilios -- ilios-server --config /etc/ilios/server.toml config check >/dev/null && echo "config check: ok"
systemctl enable --now ilios-server
hc() { runuser -u ilios -- ilios-server --config /etc/ilios/server.toml healthcheck --timeout-secs 3; }
wait_hc() { local why=""; for _ in $(seq 1 60); do if why="$(hc 2>&1)"; then echo "healthcheck: $why"; return 0; fi; sleep 1; done; echo "healthcheck: $why"; return 1; }
wait_hc || { journalctl -u ilios-server --no-pager | tail -30; fail "server not ready"; }
[ "$(hc 2>/dev/null)" = ready ] || fail "healthcheck did not print ready"
systemctl show ilios-server -p Type -p ActiveState -p SubState -p MainPID
systemd-analyze security ilios-server --no-pager | tail -1

step "4. JSON probes over TLS (CA pinned after an out-of-band fingerprint check)"
W="$(mktemp -d)"; chmod 700 "$W"
# The only unverified request: fetch the CA, then require its fingerprint in the server's journal.
curl -sk https://127.0.0.1:8443/api/v1/pki/ca > "$W/ca.json"
FP="$(jq -r '(.data // .).fingerprint_sha256' "$W/ca.json")"; jq -r '(.data // .).ca_pem' "$W/ca.json" > "$W/ca.pem"
journalctl -u ilios-server --no-pager -o cat | sed 's/\x1b\[[0-9;]*m//g' | grep -q "fingerprint=$FP" || fail "CA fingerprint $FP not in the journal"
echo "CA fingerprint $FP matches the journal"
B=https://localhost:8443
probe() { curl -s --cacert "$W/ca.pem" -o "$W/body" -w '%{http_code} %{content_type}' "$B$1"; printf ' %s' "$(head -c 200 "$W/body")"; }
r="$(probe /health/ready)"; echo "GET /health/ready -> $r"
case "$r" in "200 application/json"*'"status":"ok"'*) ;; *) fail "readiness probe" ;; esac
r="$(probe /health)"; echo "GET /health -> $r"
case "$r" in "200 application/json"*'"status":"ok"'*) ;; *) fail "liveness probe" ;; esac
r="$(probe /health/nope)"; echo "GET /health/nope -> ${r%% *}"; [ "${r%% *}" = 404 ] || fail "unknown /health path must be 404"
systemctl stop postgresql
for _ in $(seq 1 30); do r="$(probe /health/ready)"; [ "${r%% *}" = 503 ] && break; sleep 1; done
echo "PostgreSQL stopped: GET /health/ready -> $r"
case "$r" in "503 application/json"*'"status":"unavailable"'*) ;; *) fail "expected 503 unavailable" ;; esac
set +e; why="$(hc 2>&1)"; rc=$?; set -e
echo "PostgreSQL stopped: healthcheck exit $rc: $why"; [ "$rc" = 1 ] || fail "healthcheck must exit 1 while the database is down"
systemctl start postgresql
wait_hc || fail "not ready again after PostgreSQL restart"

step "5. first administrator, system, enrollment token"
PW="Aa1!$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
curl -s --cacert "$W/ca.pem" -o /dev/null -w 'setup %{http_code}\n' -H 'Content-Type: application/json' \
  -d "{\"username\":\"rpmtest-admin\",\"password\":\"$PW\"}" "$B/api/v1/setup"
CSRF="$(curl -s --cacert "$W/ca.pem" -c "$W/jar" -H 'Content-Type: application/json' \
  -d "{\"username\":\"rpmtest-admin\",\"password\":\"$PW\"}" "$B/api/v1/auth/login" | jq -r '(.data // .).csrf_token')"
[ -n "$CSRF" ] && [ "$CSRF" != null ] || fail "login"
api() { local m=$1 p=$2; shift 2; curl -s --cacert "$W/ca.pem" -b "$W/jar" -X "$m" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' "$@" "$B/api/v1$p"; }
av="$(api GET /audit/verify)"; echo "GET /api/v1/audit/verify -> $av"
[ "$(echo "$av" | jq -r '(.data // .).ok')" = true ] || fail "audit chain does not verify"
echo "audit marker: $(stat -c '%A %U:%G %s %n' /var/lib/ilios/audit-chain.keyed 2>&1)"
SYS="$(api POST /systems -d '{"name":"rpm-systemd","description":"rpm test","environment":"test","criticality":2}' | jq -r '(.data // .).id')"
BD=/run/ilios-rpmtest; install -d -m 0700 -o ilios-agent -g ilios-agent "$BD"
api POST /enrollment-tokens -d "{\"system_id\":\"$SYS\",\"name\":\"rpm\",\"max_uses\":1,\"expires_in_hours\":1}" \
  | jq -r '(.data // .).bundle' > "$BD/bundle.txt"
chown ilios-agent:ilios-agent "$BD/bundle.txt"; chmod 0600 "$BD/bundle.txt"
[ -s "$BD/bundle.txt" ] || fail "no enrollment bundle"

step "6. enroll (--bundle-file, as ilios-agent), enable --now helper + agent"
runuser -u ilios-agent -- ilios-agent enroll --bundle-file "$BD/bundle.txt" --name rpm-systemd
rm -rf "$BD"
systemctl enable --now ilios-agent-helper ilios-agent
online=""
for _ in $(seq 1 60); do
  online="$(api GET /agents | jq -r '(.data // .).items[] | select(.name == "rpm-systemd") | "\(.status) online=\(.online)"')"
  case "$online" in *online=true*) break ;; esac; sleep 2
done
echo "agent rpm-systemd: $online"; case "$online" in *online=true*) ;; *) journalctl -u ilios-agent --no-pager | tail -20; fail "agent not online" ;; esac
systemctl is-active ilios-agent-helper ilios-agent
systemd-analyze security ilios-agent --no-pager | tail -1
st="$(ilios-agent status 2>&1 | grep -E '^connection:')"; echo "ilios-agent status: $st"
echo "$st" | grep -Eq '^connection:[[:space:]]+connected$' || fail "ilios-agent status does not report connected"
av="$(api GET /audit/verify)"; echo "GET /api/v1/audit/verify (end) -> $av"
[ "$(echo "$av" | jq -r '(.data // .).ok')" = true ] || fail "audit chain does not verify at the end"
rm -rf "$W"

step "7. dnf remove; what is left"
dnf -y -q remove ilios-agent ilios-server
rpm -q ilios-server ilios-agent 2>&1 | sed 's/^/rpm -q: /' || true
for f in /usr/bin/ilios-server /usr/bin/ilios-agent /usr/sbin/ilios-server-setup-db /usr/share/ilios \
         /usr/lib/systemd/system/ilios-server.service /usr/lib/systemd/system/ilios-agent.service \
         /usr/lib/systemd/system/ilios-agent-helper.service /usr/lib/sysusers.d/ilios-server.conf /usr/lib/sysusers.d/ilios-agent.conf \
         /usr/share/doc/ilios-server /usr/share/doc/ilios-agent /usr/share/licenses/ilios-server /usr/share/licenses/ilios-agent; do
  [ -e "$f" ] && fail "package file left behind: $f"
done
ls /etc/systemd/system/multi-user.target.wants/ | grep ilios && fail "enable symlinks left behind" || true
systemctl list-units --all --no-legend 'ilios*' | grep . && fail "ilios units still loaded" || echo "no ilios units"
ss -ltn | grep -E ':(8443|8444) ' && fail "ports still open" || echo "ports 8443/8444 free"
echo "kept on purpose by the packages (data, keys, accounts, modified config):"
ls -d /var/lib/ilios /var/lib/ilios-agent /etc/ilios /etc/ilios/*.rpmsave 2>/dev/null | sed 's/^/  /' || true
getent passwd ilios ilios-agent | sed 's/^/  user /' || true
echo "removing them as an administrator would after a backup:"
rm -rf /var/lib/ilios /var/lib/ilios-agent /var/lib/ilios-agent-helper /etc/ilios
userdel ilios 2>/dev/null || true; userdel ilios-agent 2>/dev/null || true
groupdel ilios 2>/dev/null || true; groupdel ilios-agent 2>/dev/null || true
runuser -u postgres -- psql -X -q -c 'DROP DATABASE IF EXISTS ilios WITH (FORCE)' -c 'DROP ROLE IF EXISTS ilios'
left="$( { ls -d /var/lib/ilios* /etc/ilios /run/ilios* 2>/dev/null; getent passwd ilios ilios-agent; getent group ilios ilios-agent;
  runuser -u postgres -- psql -X -At -c "select 'db '||datname from pg_database where datname='ilios' union all select 'role '||rolname from pg_roles where rolname='ilios'"; } || true)"
[ -z "$left" ] || fail "left behind: $left"
echo "nothing of ILIOS is left in the container"
INNER
