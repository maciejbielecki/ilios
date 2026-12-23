#!/usr/bin/env bash
# Removes an ILIOS agent installed by install-agent.sh (`ilios-agent service install`).
#
#   sudo ./uninstall-agent.sh            # stop + remove units and binary; keep config, identity, buffer
#   sudo ./uninstall-agent.sh --purge    # also /etc/ilios/agent.toml, /var/lib/ilios-agent and user ilios-agent
#
# Revoke the agent on the server as well (UI: Agents -> Revoke).
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
PURGE=0
case "${1:-}" in --purge) PURGE=1 ;; "") ;; -h|--help) sed -n '2,7p' "$0"; exit 0 ;; *) die "unknown argument: $1" ;; esac
if command -v dpkg >/dev/null && dpkg -S /usr/bin/ilios-agent >/dev/null 2>&1; then die "installed from a .deb: apt remove ilios-agent"; fi
if command -v rpm >/dev/null && rpm -qf /usr/bin/ilios-agent >/dev/null 2>&1; then die "installed from an .rpm: dnf remove ilios-agent"; fi

if [ -x /usr/bin/ilios-agent ]; then
  # an isolation ordered by the server would otherwise last until its end
  /usr/bin/ilios-agent response release >/dev/null 2>&1 || true
  /usr/bin/ilios-agent service uninstall || true
else
  systemctl disable --now ilios-agent ilios-agent-helper 2>/dev/null || true
  rm -f /etc/systemd/system/ilios-agent.service /etc/systemd/system/ilios-agent-helper.service
  systemctl daemon-reload
fi
systemctl reset-failed ilios-agent ilios-agent-helper 2>/dev/null || true
rm -f /usr/bin/ilios-agent
rm -rf /usr/share/doc/ilios-agent
echo "==> removed services, /usr/bin/ilios-agent and /usr/share/doc/ilios-agent"
if [ "$PURGE" = 1 ]; then
  rm -f /etc/ilios/agent.toml
  rmdir /etc/ilios 2>/dev/null || true
  rm -rf /var/lib/ilios-agent /var/lib/ilios-agent-helper /run/ilios-agent
  if getent passwd ilios-agent >/dev/null; then userdel ilios-agent; fi
  if getent group ilios-agent >/dev/null; then groupdel ilios-agent 2>/dev/null || true; fi
  echo "==> purged /etc/ilios/agent.toml, /var/lib/ilios-agent and user ilios-agent"
else
  echo "kept: /etc/ilios/agent.toml, /var/lib/ilios-agent (identity + buffered events), user ilios-agent"
fi
