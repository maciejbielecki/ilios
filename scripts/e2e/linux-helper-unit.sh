#!/usr/bin/env bash
# Runs collectors under the exact directives of the shipped ilios-agent-helper.service, in a
# transient unit, and checks that they see this host:
#   * linux.network reports a listener that this script opens, and its probe says "supported"
#   * linux.process learns of new processes the same way as without the unit (the kernel's process
#     events, where the host has them; WSL and containers do not)
#   * a process of the unit cannot create an internet socket
# Needs root, systemd and python3; no server and no enrollment. Nothing is installed or left behind.
#
# Usage: linux-helper-unit.sh <ilios-agent binary> [unit file] [extra directive ...]
#   linux-helper-unit.sh /usr/bin/ilios-agent
#   linux-helper-unit.sh ./ilios-agent ./ilios-agent-helper.service PrivateNetwork=yes   # must fail
set -euo pipefail
BIN="$(readlink -f "$1")"; UNIT="${2:-/usr/lib/systemd/system/ilios-agent-helper.service}"; shift; shift || true
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -f "$UNIT" ] || { echo "$UNIT not found" >&2; exit 2; }
NAME="ilios-unit-test-$$"
W="$(mktemp -d)"; LISTENER=""
cleanup() {
  [ -z "$LISTENER" ] || kill "$LISTENER" 2>/dev/null || true
  systemctl stop "$NAME-*.service" 2>/dev/null || true
  rm -rf "$W" "/var/lib/$NAME" "/var/lib/$NAME.json"
}
trap cleanup EXIT

# Everything of [Service] except what starts, restarts and names the real service.
PROPS=()
while IFS= read -r line; do PROPS+=(-p "$line"); done < <(
  sed -n '/^\[Service\]/,/^\[Install\]/p' "$UNIT" | grep -E '^[A-Za-z]+=' |
    grep -vE '^(Type|NotifyAccess|ExecStart|Restart|RestartSec|RuntimeDirectory|RuntimeDirectoryMode|StateDirectory)=')
for extra in "$@"; do PROPS+=(-p "$extra"); done
echo "==> directives: ${PROPS[*]}"
in_unit() {  # in_unit <suffix> <command...>
  local n="$NAME-$1"; shift
  # Everything collect writes goes to the unit's own state directory, not to that of an installed agent.
  systemd-run --quiet --collect --wait --pipe --unit "$n" "${PROPS[@]}" \
    -p StateDirectory="$NAME" -E TMPDIR="/var/lib/$NAME" -E ILIOS_AGENT_STATE_DIR="/var/lib/$NAME/agent" "$@" </dev/null
}
bad=0
check() { if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; bad=1; fi; }

# Not in /tmp: a unit with PrivateTmp=yes would not see it.
echo '{"interval_secs": 1, "ignore_loopback": false, "dns": "off"}' > "/var/lib/$NAME.json"
in_unit net "$BIN" collect --module linux.network --seconds 15 --settings "/var/lib/$NAME.json" \
  > "$W/events" 2> "$W/log" & RUN=$!
sleep 6   # sockets of the first snapshot are the baseline and are not reported
python3 -c 'import socket, sys, time
s = socket.create_server(("127.0.0.1", 0)); print(s.getsockname()[1], flush=True); time.sleep(120)' > "$W/port" & LISTENER=$!
rc=0; wait "$RUN" || rc=$?
PORT="$(cat "$W/port")"
sed 's/^/  | /' "$W/log"
check "$rc" "ilios-agent collect --module linux.network ran (exit $rc)"
r=0; grep -Eq '^capability network\.listeners +Supported' "$W/log" || r=1
check $r "the probe of linux.network says that listeners are supported"
r=0; python3 - "$W/events" "$PORT" <<'PY' || r=1
import json, sys
events = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
port = int(sys.argv[2])
hit = [e for e in events if e.get("action") == "listen_start" and (e.get("network") or {}).get("dst_port") == port]
print(f"  | {len(events)} events, listen_start for port {port}: {len(hit)}")
sys.exit(0 if hit else 1)
PY
check $r "linux.network reports the listener on port $PORT"

creation() { grep '^capability process.creation ' "$W/log" | awk '{print $3, $4}' || true; }
in_unit proc "$BIN" collect --module linux.process --seconds 3 > "$W/events" 2> "$W/log" || true
inside="$(creation)"
TMPDIR="$W" ILIOS_AGENT_STATE_DIR="$W/agent" "$BIN" collect --module linux.process --seconds 3 > "$W/events" 2> "$W/log" || true
outside="$(creation)"
echo "  | process.creation: in the unit \"$inside\", outside \"$outside\""
r=0; [ -n "$inside" ] && [ "$inside" = "$outside" ] || r=1
check $r "linux.process sees new processes as it does without the unit"

r=0; in_unit sock "$(command -v python3)" -c 'import socket, sys
for f in ("AF_INET", "AF_INET6", "AF_PACKET"):
    try:
        socket.socket(getattr(socket, f), socket.SOCK_DGRAM); print(f"  | {f}: a socket could be created"); sys.exit(1)
    except OSError as e:
        print(f"  | {f}: {e.strerror}")' || r=1
check $r "the unit cannot create internet or packet sockets"
exit $bad
