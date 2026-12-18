#!/usr/bin/env bash
# End-to-end smoke test of the Compose deployment: build, start, wait for the
# image health check (`ilios-server healthcheck`, also run by hand inside the container),
# database container is stopped), /api/v1/setup/status, the UI, report the image
# size, then tear everything down INCLUDING the volumes of this throw-away
# project (a separate Compose project name, so a real `ilios` deployment on the
# same Docker host is never touched).
#
#   deploy/docker/smoke-test.sh [--https-port 11443] [--grpc-port 11444] [--keep]
#
# --keep  leave the stack running (and the volumes) for inspection; remove later with
#         docker compose -p ilios-smoke -f deploy/docker/docker-compose.yml down -v
set -euo pipefail
# Git Bash on Windows: container paths given to docker exec must not be rewritten (but host paths,
# such as curl's -o file, must be), so the path conversion is switched off per docker exec only.
dexec() { MSYS_NO_PATHCONV=1 docker exec "$@"; }
cd "$(dirname "${BASH_SOURCE[0]}")"
HTTPS_PORT=11443; GRPC_PORT=11444; KEEP=0; PROJECT=ilios-smoke
while [ $# -gt 0 ]; do
  case "$1" in
    --https-port) HTTPS_PORT="$2"; shift 2 ;;
    --grpc-port) GRPC_PORT="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
export POSTGRES_PASSWORD="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export ILIOS_HTTPS_PORT="$HTTPS_PORT" ILIOS_GRPC_PORT="$GRPC_PORT"
export ILIOS_HOSTNAMES="localhost,127.0.0.1" ILIOS_PUBLIC_GRPC_URL="https://localhost:$GRPC_PORT"
export ILIOS_IMAGE="ilios-server:smoke"
DC=(docker compose -p "$PROJECT" -f docker-compose.yml)
cleanup() {
  rm -f "${TMPB:-}"
  if [ "$KEEP" = 0 ]; then "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

echo "==> docker compose up --build (project $PROJECT, ports $HTTPS_PORT/$GRPC_PORT)"
"${DC[@]}" up -d --build --wait --wait-timeout 300
"${DC[@]}" ps
cid="$("${DC[@]}" ps -q server)"
echo "==> server health: $(docker inspect -f '{{.State.Health.Status}}' "$cid")"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$cid")" = healthy ] || { echo "container is not healthy" >&2; exit 1; }
echo "==> image health check: $(docker inspect -f '{{json .Config.Healthcheck.Test}}' "$cid")"
echo "==> container user: $(dexec "$cid" id)"
# The image ships no curl; readiness inside the container is the server's own probe.
hc="$(dexec "$cid" /usr/bin/ilios-server healthcheck 2>&1)"; echo "==> in-container ilios-server healthcheck -> $hc"
[ "$hc" = ready ] || { echo "in-container healthcheck did not report ready" >&2; exit 1; }
if dexec "$cid" sh -c 'command -v curl' >/dev/null 2>&1; then echo "curl is present in the runtime image" >&2; exit 1; fi
B="https://127.0.0.1:$HTTPS_PORT"
# probe URL -> "<http code> <content type> <body>"
probe() { curl -sk -o "$TMPB" -w '%{http_code} %{content_type}' "$B$1"; printf ' %s' "$(head -c 300 "$TMPB")"; }
TMPB="$(mktemp)"
r="$(probe /health/ready)"; echo "==> GET /health/ready -> $r"
case "$r" in "200 application/json"*'"status":"ok"'*) ;; *) echo "readiness probe is not a JSON 200 ok" >&2; exit 1 ;; esac
r="$(probe /health)"; echo "==> GET /health -> $r"
case "$r" in "200 application/json"*'"status":"ok"'*) ;; *) echo "liveness probe is not a JSON 200 ok" >&2; exit 1 ;; esac
r="$(probe /health/nope)"; echo "==> GET /health/nope -> ${r%% *} (must be 404, not the UI)"
[ "${r%% *}" = 404 ]
echo "==> stop the database container: readiness must turn 503"
"${DC[@]}" stop db >/dev/null
for _ in $(seq 1 30); do r="$(probe /health/ready)"; [ "${r%% *}" = 503 ] && break; sleep 1; done
echo "==> GET /health/ready (db stopped) -> $r"
case "$r" in "503 application/json"*'"status":"unavailable"'*) ;; *) echo "expected 503 unavailable" >&2; exit 1 ;; esac
set +e; hc="$(dexec "$cid" /usr/bin/ilios-server healthcheck 2>&1)"; rc=$?; set -e
echo "==> in-container healthcheck (db stopped) -> exit $rc: $hc"
[ "$rc" = 1 ] || { echo "healthcheck must exit 1 while the database is down" >&2; exit 1; }
"${DC[@]}" start db >/dev/null
for _ in $(seq 1 60); do r="$(probe /health/ready)"; [ "${r%% *}" = 200 ] && break; sleep 1; done
echo "==> GET /health/ready (db started again) -> $r"
[ "${r%% *}" = 200 ]
for _ in $(seq 1 40); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$cid")" = healthy ] && break; sleep 2; done
echo "==> container health after the database came back: $(docker inspect -f '{{.State.Health.Status}}' "$cid")"
st="$(curl -sk "https://127.0.0.1:$HTTPS_PORT/api/v1/setup/status")"
echo "==> GET /api/v1/setup/status -> $st"
echo "$st" | grep -q '"needs_setup":true'
ui="$(curl -sk -o /dev/null -w '%{http_code} %{content_type}' "$B/")"
echo "==> GET / (UI) -> $ui"
case "$ui" in "200 text/html"*) ;; *) exit 1 ;; esac
fp="$(curl -sk "https://127.0.0.1:$HTTPS_PORT/api/v1/pki/ca" | grep -o '"fingerprint_sha256":"[0-9a-f]*"' | cut -d'"' -f4)"
echo "==> CA fingerprint (API): $fp"
[ -n "$fp" ]
"${DC[@]}" logs --no-color --no-log-prefix server 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -q "pki.*fingerprint=$fp"
echo "==> the same fingerprint is in the server log (out-of-band check for operators)"
# MSYS_NO_PATHCONV: keep Git Bash on Windows from rewriting the container path.
echo "==> data volume: $(dexec "$cid" ls -ln /var/lib/ilios | tail -n +2 | awk '{print $1, $3":"$4, $NF}' | tr '\n' ';')"
echo "==> image size: $(docker image inspect -f '{{.Size}}' "$ILIOS_IMAGE" | awk '{printf "%.1f MiB", $1/1048576}')"
if [ "$KEEP" = 0 ]; then echo "==> docker compose down -v (throw-away volumes removed)"; fi
echo "SMOKE TEST PASSED"
