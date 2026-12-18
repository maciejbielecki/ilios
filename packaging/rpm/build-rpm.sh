#!/usr/bin/env bash
# Builds ilios-server-<v>-<rel>.<arch>.rpm and ilios-agent-<v>-<rel>.<arch>.rpm with
# rpmbuild from a Linux release tree produced by scripts/build/build-release.sh.
#
#   packaging/rpm/build-rpm.sh [--release dist/linux-x86_64] [--out dist/packages] [--revision 1]
#
# Needs: rpmbuild (Debian/Ubuntu: apt install rpm; Fedora/EL: dnf install rpm-build).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
REL="$REPO/dist/linux-$(uname -m)"; OUT="$REPO/dist/packages"; REV=1
while [ $# -gt 0 ]; do
  case "$1" in
    --release) REL="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --revision) REV="$2"; shift 2 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
REL="$(cd "$REL" && pwd)"
for f in LICENSE THIRD-PARTY-NOTICES.md THIRD-PARTY-LICENSES.txt; do
  [ -f "$REL/$f" ] || { echo "$REL/$f missing: build the release tree with scripts/build/build-release.sh" >&2; exit 1; }
done
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
command -v rpmbuild >/dev/null || { echo "rpmbuild is required" >&2; exit 1; }
VERSION="$("$REL/bin/ilios-server" version | awk '{print $2}')"
case "$(basename "$REL")" in
  *-x86_64) ARCH=x86_64 ;; *-aarch64) ARCH=aarch64 ;;
  *) echo "cannot derive the architecture from $(basename "$REL")" >&2; exit 1 ;;
esac
TOP="$(mktemp -d)"; trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
# Stage on the Linux filesystem so modes are exact even if the tree is on /mnt/*.
cp -r "$REL" "$TOP/SOURCES/release"
cp -r "$HERE/../common" "$TOP/SOURCES/common"
sed 's/^package = "binary"/package = "rpm"/' "$REL/config/agent.toml.example" > "$TOP/SOURCES/agent.toml"
grep -q '^package = "rpm"' "$TOP/SOURCES/agent.toml" || { echo "could not set update.package in agent.toml" >&2; exit 1; }

for spec in ilios-server ilios-agent; do
  # %changelog is generated (rpm does not expand the version macros there reliably).
  cp "$HERE/$spec.spec" "$TOP/SPECS/$spec.spec"
  # Version needs that the binary marks WEAK (e.g. Rust std's optional pidfd_spawnp,
  # GLIBC_2.39) do not stop the loader on an older glibc, but rpm's dependency
  # generator would still require them. Exclude exactly those, nothing else.
  # (Bracket expressions instead of backslash escapes: escaped parentheses did not
  # match with rpm 6.0's dependency filter.)
  weak="$(readelf -V "$REL/bin/$spec" | awk '$2 == "Name:" && $4 == "Flags:" && $5 == "WEAK" && $3 ~ /^GLIBC_/ {print $3}' | sort -u | paste -sd'|')"
  if [ -n "$weak" ]; then
    sed -i "1i %global __requires_exclude ^lib(c|m)[.]so[.]6[(](${weak//./[.]})[)]" "$TOP/SPECS/$spec.spec"
    echo "$spec: not requiring weak glibc versions: $weak"
  fi
  printf '\n%%changelog\n* %s ILIOS contributors <ilios@invalid.invalid> - %s-%s\n- Release %s built from the ILIOS release tree\n' \
    "$(LC_ALL=C date -u '+%a %b %d %Y')" "$VERSION" "$REV" "$VERSION" >> "$TOP/SPECS/$spec.spec"
  rpmbuild -bb --quiet --target "$ARCH" \
    --define "_topdir $TOP" \
    --define "ilios_version $VERSION" \
    --define "ilios_release $REV" \
    --define "ilios_src $TOP/SOURCES/release" \
    --define "ilios_common $TOP/SOURCES/common" \
    --define "ilios_agent_toml $TOP/SOURCES/agent.toml" \
    --define "_binary_payload w6.xzdio" \
    "$TOP/SPECS/$spec.spec"
done
find "$TOP/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;
(cd "$OUT" && sha256sum ./*.rpm | sed 's# \./# #' > SHA256SUMS-rpm.txt)
ls -1 "$OUT"/*.rpm
