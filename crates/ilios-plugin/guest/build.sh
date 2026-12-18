#!/bin/sh
# Rebuild the example plugin and refresh the test fixture used by
# crates/ilios-plugin/tests.
#
#   sh crates/ilios-plugin/guest/build.sh
#
# Requires the wasm32-unknown-unknown target (rustup target add wasm32-unknown-unknown).
set -eu
guest="$(cd "$(dirname "$0")" && pwd)"
fixture="$guest/../tests/fixtures/exec_from_dir"

(cd "$guest" && cargo build --release --target wasm32-unknown-unknown)

mkdir -p "$fixture"
cp "$guest/target/wasm32-unknown-unknown/release/ilios_example_exec_from_dir.wasm" "$fixture/exec_from_dir.wasm"
cp "$guest/manifest.json" "$fixture/manifest.json"
cp "$guest/README.md" "$fixture/README.md"
ls -l "$fixture"
