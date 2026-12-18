#!/usr/bin/env bash
# Enrolls (if needed) and runs an ILIOS agent natively on Linux for the end-to-end run (foreground).
# Usage: linux-agent.sh <agent-binary> <state-root> <bundle-file> [name]
set -euo pipefail
BIN="$1"; ROOT="$2"; BUNDLE_FILE="$3"; NAME="${4:-linux-e2e}"
mkdir -p "$ROOT/agent-state"
cat > "$ROOT/agent.toml" <<EOF
log_level = "info"
log_format = "text"
privilege_mode = "single"
state_dir = "$ROOT/agent-state"
compression = true
[update]
enabled = true
EOF
if [ ! -f "$ROOT/agent-state/identity.json" ]; then
  "$BIN" --config "$ROOT/agent.toml" enroll --bundle "$(tr -d '\r\n' < "$BUNDLE_FILE")" --name "$NAME"
fi
exec "$BIN" --config "$ROOT/agent.toml" run
