#!/usr/bin/env bash
# Publish a signed agent update through the server API (POST /api/v1/agent-updates).
# The server hashes the upload (SHA-256), signs it with its Ed25519 update key
# and stores it in <data_dir>/updates; agents verify both against the key they
# pinned at enrollment.
#
#   export ILIOS_API_TOKEN=ilios_pat_...     # API token with the updates:manage permission
#   ops/publish-agent-update.sh --server https://ilios.example.org:8443 --ca ca.pem \
#       --file dist/linux-x86_64/bin/ilios-agent --version 0.1.1 --os linux --arch x86_64 --package binary
#
# Options: --server URL --ca FILE (PEM of the ILIOS CA; GET /api/v1/pki/ca) --file F
#          --version V --os windows|linux --arch x86_64|aarch64 --package binary|deb|rpm|msi
#          [--notes TEXT]
# The token is read from $ILIOS_API_TOKEN only (never from the command line).
# Exit code 0 only if the server's SHA-256 of the stored artifact equals the local one.
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
SERVER=""; CA=""; FILE=""; VERSION=""; OS=""; ARCH=""; PKG=""; NOTES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="${2%/}"; shift 2 ;;
    --ca) CA="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --os) OS="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --package) PKG="$2"; shift 2 ;;
    --notes) NOTES="$2"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
for v in SERVER CA FILE VERSION OS ARCH PKG; do [ -n "${!v}" ] || die "--$(echo "$v" | tr 'A-Z' 'a-z' | sed 's/pkg/package/') is required"; done
[ -n "${ILIOS_API_TOKEN:-}" ] || die "set ILIOS_API_TOKEN (API token whose scopes name updates:manage)"
[ -f "$FILE" ] || die "$FILE not found"; [ -f "$CA" ] || die "$CA not found"
case "$OS" in windows|linux) ;; *) die "--os must be windows or linux";; esac
case "$PKG" in binary|deb|rpm|msi) ;; *) die "--package must be binary, deb, rpm or msi";; esac

LOCAL_SHA="$(sha256sum "$FILE" | cut -d' ' -f1)"
HDR="$(mktemp)"; RESP="$(mktemp)"; trap 'rm -f "$HDR" "$RESP"' EXIT
chmod 600 "$HDR"; printf 'Authorization: Bearer %s\n' "$ILIOS_API_TOKEN" > "$HDR"
code="$(curl -sS --cacert "$CA" -H @"$HDR" -o "$RESP" -w '%{http_code}' \
  --form-string "version=$VERSION" --form-string "os=$OS" --form-string "arch=$ARCH" \
  --form-string "package=$PKG" --form-string "release_notes=$NOTES" \
  -F "file=@$FILE;type=application/octet-stream" "$SERVER/api/v1/agent-updates")"
[ "$code" = 201 ] || [ "$code" = 200 ] || die "server answered $code: $(cat "$RESP")"
REMOTE_SHA="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-f]*\)".*/\1/p' "$RESP" | head -1)"
echo "published: $(cat "$RESP")"
[ "$REMOTE_SHA" = "$LOCAL_SHA" ] || die "SHA-256 mismatch: local $LOCAL_SHA, server $REMOTE_SHA"
echo "OK: server stored and signed $FILE (sha256 $LOCAL_SHA)"
