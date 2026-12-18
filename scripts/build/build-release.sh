#!/usr/bin/env bash
# Builds an ILIOS release for Linux: web UI, ilios-server, ilios-agent, staged
# into dist/linux-<arch>/ with LICENSE, example configs, systemd units,
# install/ops scripts, SHA256SUMS, plus a .tar.gz.
#
# The web UI is built in a scratch copy (<out>/.work/web), so web/node_modules
# and web/dist of the checkout are never touched. File modes are set in a
# Linux temp directory, so the archive is correct even when the checkout lives
# on a Windows drive (WSL /mnt/*).
#
# Usage:
#   scripts/build/build-release.sh [--out DIR] [--target TRIPLE] [--web-dist DIR] [--no-archive] [--no-locked]
# Env: CARGO_TARGET_DIR is honoured (WSL helper scripts use /root/ilios-target).
#
# Output:
#   dist/linux-x86_64/                          staged tree
#     bin/ilios-server, bin/ilios-agent
#     web/                                      built UI
#     config/server.example.toml, config/agent.toml.example
#     systemd/ilios-server.service, ilios-agent.service, ilios-agent-helper.service
#     install/*.sh, ops/*.sh, LICENSE, SHA256SUMS
#   dist/ilios-<version>-linux-x86_64.tar.gz (+ .sha256)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$REPO/dist"
TARGET=""
WEB_DIST=""
ARCHIVE=1
LOCKED="--locked"
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --target) TARGET="$2"; shift 2 ;;
    --web-dist) WEB_DIST="$2"; shift 2 ;;
    --no-archive) ARCHIVE=0; shift ;;
    --no-locked) LOCKED=""; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

VERSION="$(awk '/^\[workspace\.package\]/{p=1;next} /^\[/{p=0} p && /^[[:space:]]*version[[:space:]]*=/{gsub(/.*=[[:space:]]*"|".*/,"");print;exit}' "$REPO/Cargo.toml")"
[ -n "$VERSION" ] || { echo "version not found in Cargo.toml" >&2; exit 1; }
if [ -n "$TARGET" ]; then ARCH="${TARGET%%-*}"; else ARCH="$(uname -m)"; fi
NAME="linux-$ARCH"
STAGE="$OUT/$NAME"
echo "ILIOS $VERSION -> $STAGE"

# ---------------------------------------------------------------- 1. web UI
if [ -n "$WEB_DIST" ]; then
  WEB_OUT="$(cd "$WEB_DIST" && pwd)"
  [ -f "$WEB_OUT/index.html" ] || { echo "$WEB_OUT has no index.html" >&2; exit 1; }
else
  command -v npm >/dev/null || { echo "npm not found (Node.js 20.19+ is required to build the UI, or pass --web-dist)" >&2; exit 1; }
  WORK="$OUT/.work/web-linux"
  rm -rf "$WORK"; mkdir -p "$WORK"
  (cd "$REPO/web" && tar --exclude=./node_modules --exclude=./dist -cf - .) | (cd "$WORK" && tar -xf -)
  echo "==> npm ci / npm run build (scratch copy $WORK)"
  (cd "$WORK" && npm ci --no-audit --no-fund && npm run build)
  WEB_OUT="$WORK/dist"
fi

# ---------------------------------------------------------------- 1b. third-party licence texts
# Verbatim licence/notice files of every shipped crate and bundled npm package (offline: cargo
# metadata + the npm ci copy). Fails the build if a package's sources cannot be found.
command -v node >/dev/null || { echo "node not found (needed for THIRD-PARTY-LICENSES.txt)" >&2; exit 1; }
LIC_WEB="${WORK:-$REPO/web}"
LICENCES="$OUT/.work/THIRD-PARTY-LICENSES.txt"
mkdir -p "$OUT/.work"
# The licence file covers the Windows and Linux builds: make sure every platform's crate sources are in the registry.
cargo fetch --locked
node "$REPO/scripts/build/gen-third-party-licenses.mjs" --out "$LICENCES" --web "$LIC_WEB"

# ---------------------------------------------------------------- 2. Rust
CARGO_ARGS=(build --release -p ilios-server -p ilios-agent)
[ -n "$LOCKED" ] && CARGO_ARGS+=("$LOCKED")
[ -n "$TARGET" ] && CARGO_ARGS+=(--target "$TARGET")
echo "==> cargo ${CARGO_ARGS[*]}"
cargo "${CARGO_ARGS[@]}"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
if [ -n "$TARGET" ]; then BIN_DIR="$TARGET_DIR/$TARGET/release"; else BIN_DIR="$TARGET_DIR/release"; fi

# ---------------------------------------------------------------- 3. stage (Linux fs, exact modes)
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
S="$TMP/ilios-$VERSION-$NAME"
install -d -m 0755 "$S" "$S/bin" "$S/config" "$S/systemd" "$S/install" "$S/ops"
install -m 0755 "$BIN_DIR/ilios-server" "$BIN_DIR/ilios-agent" "$S/bin/"
cp -r "$WEB_OUT" "$S/web"
install -m 0644 "$REPO/LICENSE" "$REPO/THIRD-PARTY-NOTICES.md" "$LICENCES" "$S/"
install -m 0644 "$REPO/crates/ilios-server/config/server.example.toml" "$REPO/crates/ilios-agent/dist/agent.toml.example" "$S/config/"
install -m 0644 "$REPO/deploy/systemd/ilios-server.service" \
  "$REPO/crates/ilios-agent/dist/ilios-agent.service" "$REPO/crates/ilios-agent/dist/ilios-agent-helper.service" "$S/systemd/"
install -m 0755 "$REPO"/scripts/install/*.sh "$S/install/"
install -m 0755 "$REPO/scripts/ops/backup.sh" "$REPO/scripts/ops/restore.sh" \
  "$REPO/scripts/ops/upgrade-server.sh" "$REPO/scripts/ops/publish-agent-update.sh" "$S/ops/"
find "$S/web" -type d -exec chmod 0755 {} +
find "$S/web" -type f -exec chmod 0644 {} +

"$S/bin/ilios-server" version | grep -q "$VERSION" || { echo "ilios-server version mismatch" >&2; exit 1; }
"$S/bin/ilios-agent" version | grep -q "$VERSION" || { echo "ilios-agent version mismatch" >&2; exit 1; }
echo "    $("$S/bin/ilios-server" version)"
echo "    $("$S/bin/ilios-agent" version)"

(cd "$S" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)

# ---------------------------------------------------------------- 4. archive + copy out
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -r "$S/." "$STAGE/"
if [ "$ARCHIVE" = 1 ]; then
  TGZ="$OUT/ilios-$VERSION-$NAME.tar.gz"
  tar --owner=0 --group=0 --numeric-owner -C "$TMP" -czf "$TMP/out.tar.gz" "ilios-$VERSION-$NAME"
  cp "$TMP/out.tar.gz" "$TGZ"
  (cd "$OUT" && sha256sum "$(basename "$TGZ")" > "$(basename "$TGZ").sha256")
fi

echo
echo "Release staged in $STAGE"
mib() { awk -v b="$1" 'BEGIN { printf "%8.1f MiB", b / 1048576 }'; }
for f in ilios-server ilios-agent; do
  printf '%-34s %s\n' "bin/$f" "$(mib "$(stat -c %s "$S/bin/$f")")"
done
printf '%-34s %s\n' "web/" "$(mib "$(du -sb "$S/web" | cut -f1)")"
if [ "$ARCHIVE" = 1 ]; then printf '%-34s %s\n' "$(basename "$TGZ")" "$(mib "$(stat -c %s "$TGZ")")"; fi
exit 0
