#!/usr/bin/env bash
# Dependency policy (CONTRIBUTING.md rule 1): TLS is rustls + ring only.
# Fails if the normal (non-dev) dependency graph of the workspace, for any
# target, contains aws-lc*, openssl / openssl-sys / openssl-macros or native-tls.
# `openssl-probe` (pure Rust, locates CA bundle files, links nothing) is allowed.
#
#   scripts/build/check-deps.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tree="$(cargo tree --workspace --locked --target all -e normal --prefix none)"
bad="$(printf '%s\n' "$tree" | grep -Ei '^(aws-lc[a-z0-9_-]*|openssl|openssl-sys|openssl-macros|native-tls|tokio-native-tls|hyper-tls) v' | sort -u || true)"
if [ -n "$bad" ]; then
  echo "dependency policy violation (rustls + ring only):" >&2
  printf '  %s\n' "$bad" >&2
  echo "find the path with: cargo tree --workspace --target all -e normal -i <crate>" >&2
  exit 1
fi
n="$(printf '%s\n' "$tree" | sort -u | wc -l)"
echo "dependency policy OK: $n unique normal dependencies, no aws-lc / openssl / native-tls$(printf '%s\n' "$tree" | grep -q '^openssl-probe ' && echo ' (openssl-probe present: allowed)')"
