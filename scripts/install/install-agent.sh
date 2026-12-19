#!/usr/bin/env bash
# Installs the ILIOS agent on a systemd Linux host and enrolls it.
# Wraps the agent's own `ilios-agent service install` (binary to /usr/bin,
# system user ilios-agent, /etc/ilios/agent.toml, /var/lib/ilios-agent 0700,
# hardened ilios-agent.service + ilios-agent-helper.service, enabled).
#
#   sudo ./install/install-agent.sh --bundle-file bundle.txt [--name web-01]
#   sudo ./install/install-agent.sh --bundle 'ILIOS1....'
#   sudo ./install/install-agent.sh --no-enroll          # install only, enroll later
#
# The enrollment bundle comes from the server UI (Agents -> Enrollment tokens)
# or POST /api/v1/enrollment-tokens. It contains a one-time token: prefer
# --bundle-file over --bundle to keep it out of the shell history. Either way the
# bundle reaches the agent on stdin (ilios-agent enroll --bundle-stdin), never as a
# command-line argument, so it does not appear in process listings. The file is read
# by root, so it does not have to be readable by the ilios-agent account.
#
# Options:
#   --from DIR         release tree containing bin/ilios-agent (default: the directory above this script)
#   --bundle STR       enrollment bundle (ILIOS1...)
#   --bundle-file F    file containing the bundle
#   --name NAME        agent display name (default: host name)
#   --no-enroll        install only
#   --no-start         do not start the services
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo $0 ...)"
command -v systemctl >/dev/null || die "systemd is required"
FROM="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUNDLE=""; BUNDLE_FILE=""; NAME=""; ENROLL=1; START=1
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="$(cd "$2" && pwd)"; shift 2 ;;
    --bundle) BUNDLE="$2"; shift 2 ;;
    --bundle-file) BUNDLE_FILE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --no-enroll) ENROLL=0; shift ;;
    --no-start) START=0; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
BIN="$FROM/bin/ilios-agent"
[ -x "$BIN" ] || die "$BIN not found (use --from <release dir>)"
[ -n "$BUNDLE" ] && [ -n "$BUNDLE_FILE" ] && die "use either --bundle or --bundle-file"
if [ "$ENROLL" = 1 ]; then
  if [ -n "$BUNDLE_FILE" ]; then [ -f "$BUNDLE_FILE" ] && [ -r "$BUNDLE_FILE" ] || die "cannot read bundle file $BUNDLE_FILE"
  else [[ "$BUNDLE" == ILIOS1* ]] || die "an enrollment bundle is required: --bundle-file FILE or --bundle ILIOS1... (or --no-enroll)"; fi
fi
if command -v dpkg >/dev/null && dpkg -S /usr/bin/ilios-agent >/dev/null 2>&1; then die "ilios-agent is installed from a .deb; use the package"; fi
if command -v rpm >/dev/null && rpm -qf /usr/bin/ilios-agent >/dev/null 2>&1; then die "ilios-agent is installed from an .rpm; use the package"; fi
step() { echo "==> $*"; }

if systemctl is-active --quiet ilios-agent 2>/dev/null; then /usr/bin/ilios-agent service stop || true; fi

# 1. the agent installs itself (binary, user, config, state dir, units)
"$BIN" service install
# Licence texts travel with the binary (the packages put them in the same place).
for f in LICENSE THIRD-PARTY-NOTICES.md THIRD-PARTY-LICENSES.txt; do
  if [ -f "$FROM/$f" ]; then install -D -m 0644 -o root -g root "$FROM/$f" "/usr/share/doc/ilios-agent/$f"; fi
done
step "service install done; licence texts in /usr/share/doc/ilios-agent"

# 2. enrollment as the service account, so identity files are owned by it
if [ "$ENROLL" = 1 ]; then
  args=(enroll --bundle-stdin)
  [ -n "$NAME" ] && args+=(--name "$NAME")
  if [ -f /var/lib/ilios-agent/identity.json ]; then
    step "already enrolled (/var/lib/ilios-agent/identity.json); skipping enrollment (use: ilios-agent enroll --force)"
  else
    if [ -n "$BUNDLE_FILE" ]; then
      runuser -u ilios-agent -- /usr/bin/ilios-agent "${args[@]}" < "$BUNDLE_FILE"
    else
      printf '%s\n' "$BUNDLE" | runuser -u ilios-agent -- /usr/bin/ilios-agent "${args[@]}"
    fi
    step "enrolled"
  fi
  unset BUNDLE
fi

# 3. start
if [ "$START" = 1 ]; then
  if [ -f /var/lib/ilios-agent/identity.json ]; then
    /usr/bin/ilios-agent service start
    sleep 3
    systemctl --no-pager --lines=0 status ilios-agent-helper ilios-agent || true
    /usr/bin/ilios-agent status || true
  else
    step "not enrolled: services enabled but not started (enroll, then: ilios-agent service start)"
  fi
fi
