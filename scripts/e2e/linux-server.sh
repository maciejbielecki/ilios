#!/usr/bin/env bash
# Starts an ILIOS server natively on Linux for the end-to-end run (foreground).
# Usage: linux-server.sh <server-binary> <data-root> <database-url> [http-port] [grpc-port] [static-dir]
set -euo pipefail
BIN="$1"; ROOT="$2"; DBURL="$3"; HTTP_PORT="${4:-10443}"; GRPC_PORT="${5:-10444}"; STATIC="${6:-}"
mkdir -p "$ROOT/server"
cat > "$ROOT/server.toml" <<EOF
[server]
data_dir = "$ROOT/server"
hostnames = ["localhost", "127.0.0.1", "$(hostname)"]
public_grpc_url = "https://localhost:$GRPC_PORT"

[database]
url = "$DBURL"

[http]
bind = "0.0.0.0:$HTTP_PORT"
tls = "internal"
static_dir = "$STATIC"

[grpc]
bind = "0.0.0.0:$GRPC_PORT"

[logging]
level = "info"
format = "text"
EOF
exec "$BIN" --config "$ROOT/server.toml" run
