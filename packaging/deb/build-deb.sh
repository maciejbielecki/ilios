#!/usr/bin/env bash
# Builds ilios-server_<v>-1_<arch>.deb and ilios-agent_<v>-1_<arch>.deb with plain
# dpkg-deb from a Linux release tree produced by scripts/build/build-release.sh.
#
#   packaging/deb/build-deb.sh [--release dist/linux-x86_64] [--out dist/packages] [--revision 1]
#
# Packages:
#   ilios-server: /usr/bin/ilios-server, /usr/share/ilios/web, /usr/sbin/ilios-server-setup-db,
#                 /usr/lib/systemd/system/ilios-server.service,
#                 conffile /etc/ilios/server.toml (0640 root:ilios), user/group `ilios`,
#                 /var/lib/ilios 0700. Not enabled, not started on first install.
#   ilios-agent:  /usr/bin/ilios-agent, ilios-agent.service + ilios-agent-helper.service,
#                 conffile /etc/ilios/agent.toml (0640 root:ilios-agent, update.package = "deb"),
#                 user `ilios-agent`, /var/lib/ilios-agent 0700. Not enabled, not started
#                 (it must be enrolled first).
# Upgrades restart services that were running. Purge removes the agent's state;
# the server's /var/lib/ilios (key material) is only removed when
# ILIOS_PURGE_DATA=yes is set during the purge.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
REL="$REPO/dist/linux-$(uname -m)"; OUT="$REPO/dist/packages"; REV=1
while [ $# -gt 0 ]; do
  case "$1" in
    --release) REL="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --revision) REV="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
REL="$(cd "$REL" && pwd)"
for f in LICENSE THIRD-PARTY-NOTICES.md THIRD-PARTY-LICENSES.txt; do
  [ -f "$REL/$f" ] || { echo "$REL/$f missing: build the release tree with scripts/build/build-release.sh" >&2; exit 1; }
done
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
command -v dpkg-deb >/dev/null || { echo "dpkg-deb is required" >&2; exit 1; }
VERSION="$("$REL/bin/ilios-server" version | awk '{print $2}')"
case "$(basename "$REL")" in   # release dirs are named linux-<arch>
  *-x86_64) DEB_ARCH=amd64 ;;
  *-aarch64) DEB_ARCH=arm64 ;;
  *) echo "cannot derive the architecture from $(basename "$REL") (expected linux-x86_64 / linux-aarch64)" >&2; exit 1 ;;
esac
FULLV="$VERSION-$REV"
MAINT="ILIOS contributors <ilios@invalid.invalid>"
HOMEPAGE="https://github.com/maciejbielecki/ilios"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

size_kb() { du -sk --exclude=DEBIAN "$1" | cut -f1; }
finish() {  # finish <root> <name>
  local root="$1" name="$2"
  (cd "$root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums)
  chmod 0644 "$root/DEBIAN/md5sums" "$root/DEBIAN/control" "$root/DEBIAN/conffiles"
  chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
  [ -f "$root/DEBIAN/preinst" ] && chmod 0755 "$root/DEBIAN/preinst"
  dpkg-deb --root-owner-group -Zxz --build "$root" "$OUT/${name}_${FULLV}_${DEB_ARCH}.deb" >/dev/null
  echo "built $OUT/${name}_${FULLV}_${DEB_ARCH}.deb"
}

# ======================================================================= server
R="$TMP/server"
install -d -m 0755 "$R/DEBIAN" "$R/usr/bin" "$R/usr/sbin" "$R/usr/share/ilios" "$R/usr/lib/systemd/system" \
  "$R/etc/ilios" "$R/usr/share/doc/ilios-server"
install -m 0755 "$REL/bin/ilios-server" "$R/usr/bin/"
install -m 0755 "$HERE/../common/ilios-server-setup-db.sh" "$R/usr/sbin/ilios-server-setup-db"
cp -r "$REL/web" "$R/usr/share/ilios/web"
find "$R/usr/share/ilios/web" -type d -exec chmod 0755 {} +; find "$R/usr/share/ilios/web" -type f -exec chmod 0644 {} +
install -m 0644 "$REL/systemd/ilios-server.service" "$R/usr/lib/systemd/system/"
install -m 0640 "$HERE/../common/server.toml" "$R/etc/ilios/server.toml"
install -m 0644 "$REL/LICENSE" "$R/usr/share/doc/ilios-server/copyright"
install -m 0644 "$REL/THIRD-PARTY-NOTICES.md" "$R/usr/share/doc/ilios-server/THIRD-PARTY-NOTICES.md"
install -m 0644 "$REL/THIRD-PARTY-LICENSES.txt" "$R/usr/share/doc/ilios-server/THIRD-PARTY-LICENSES.txt"
cat > "$R/DEBIAN/control" <<EOF
Package: ilios-server
Version: $FULLV
Architecture: $DEB_ARCH
Maintainer: $MAINT
Installed-Size: $(size_kb "$R")
Depends: libc6 (>= 2.34), passwd, systemd
Recommends: postgresql (>= 14)
Section: admin
Priority: optional
Homepage: $HOMEPAGE
Description: ILIOS infrastructure security monitoring - management server
 Central server of ILIOS: HTTPS REST API and web UI (port 8443), agent
 gRPC endpoint with mutual TLS (port 8444), PostgreSQL storage, detection
 pipeline. Self-hosted, AGPL-3.0-or-later.
 .
 The service is installed but not enabled: configure the database in
 /etc/ilios/server.toml (or run ilios-server-setup-db), then
 systemctl enable --now ilios-server.
EOF
echo "/etc/ilios/server.toml" > "$R/DEBIAN/conffiles"
cat > "$R/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group ilios >/dev/null || groupadd --system ilios
  getent passwd ilios >/dev/null || useradd --system --gid ilios --home-dir /var/lib/ilios --no-create-home \
    --shell /usr/sbin/nologin --comment "ILIOS server" ilios
  install -d -m 0700 -o ilios -g ilios /var/lib/ilios
  chown root:ilios /etc/ilios/server.toml
  chmod 0640 /etc/ilios/server.toml
  [ ! -f /etc/ilios/server.env ] || { chown root:ilios /etc/ilios/server.env; chmod 0640 /etc/ilios/server.env; }
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null || true
    if [ -n "$2" ]; then
      was_active=no
      if systemctl is-active --quiet ilios-server.service; then was_active=yes; fi
      systemctl try-restart ilios-server.service >/dev/null || true
      if [ "$was_active" = yes ] && ! systemctl is-active --quiet ilios-server.service; then
        echo "WARNING: ilios-server ran before the upgrade and does not run now. The cause: journalctl -u ilios-server" >&2
        echo "  To go back, install the old package and restore the database backup (https://github.com/maciejbielecki/ilios/blob/main/docs/install/UPGRADE.md)." >&2
      fi
    fi
  fi
  if [ -z "$2" ]; then
    cat <<'MSG'
ilios-server installed but NOT started. Next steps:
  1. database: sudo ilios-server-setup-db        (creates a local PostgreSQL role + database
                                                   and writes the URL into /etc/ilios/server.toml)
     or edit [database] url in /etc/ilios/server.toml
  2. set [server] hostnames / public_grpc_url in /etc/ilios/server.toml
  3. sudo systemctl enable --now ilios-server
MSG
  fi
fi
exit 0
EOF
cat > "$R/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl disable --now ilios-server.service >/dev/null 2>&1 || true
fi
exit 0
EOF
cat > "$R/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = purge ]; then
  rm -f /etc/ilios/server.env
  rmdir /etc/ilios 2>/dev/null || true
  if [ "${ILIOS_PURGE_DATA:-}" = yes ]; then
    rm -rf /var/lib/ilios
    getent passwd ilios >/dev/null && userdel ilios || true
    getent group ilios >/dev/null && groupdel ilios 2>/dev/null || true
  elif [ -d /var/lib/ilios ]; then
    echo "ilios-server: kept /var/lib/ilios (master key, CA, update key) and user ilios."
    echo "  Remove them with: ILIOS_PURGE_DATA=yes apt purge ilios-server  (or rm -rf /var/lib/ilios; userdel ilios)"
  fi
fi
exit 0
EOF
finish "$R" ilios-server

# ======================================================================= agent
R="$TMP/agent"
install -d -m 0755 "$R/DEBIAN" "$R/usr/bin" "$R/usr/lib/systemd/system" "$R/etc/ilios" "$R/usr/share/doc/ilios-agent"
install -m 0755 "$REL/bin/ilios-agent" "$R/usr/bin/"
install -m 0644 "$REL/systemd/ilios-agent.service" "$REL/systemd/ilios-agent-helper.service" "$R/usr/lib/systemd/system/"
sed 's/^package = "binary"/package = "deb"/' "$REL/config/agent.toml.example" > "$R/etc/ilios/agent.toml"
grep -q '^package = "deb"' "$R/etc/ilios/agent.toml" || { echo "could not set update.package in agent.toml" >&2; exit 1; }
chmod 0640 "$R/etc/ilios/agent.toml"
install -m 0644 "$REL/LICENSE" "$R/usr/share/doc/ilios-agent/copyright"
install -m 0644 "$REL/THIRD-PARTY-NOTICES.md" "$R/usr/share/doc/ilios-agent/THIRD-PARTY-NOTICES.md"
install -m 0644 "$REL/THIRD-PARTY-LICENSES.txt" "$R/usr/share/doc/ilios-agent/THIRD-PARTY-LICENSES.txt"
cat > "$R/DEBIAN/control" <<EOF
Package: ilios-agent
Version: $FULLV
Architecture: $DEB_ARCH
Maintainer: $MAINT
Installed-Size: $(size_kb "$R")
Depends: libc6 (>= 2.34), passwd, systemd
Section: admin
Priority: optional
Homepage: $HOMEPAGE
Description: ILIOS infrastructure security monitoring - agent
 Native monitoring agent for ILIOS: collects security telemetry, buffers it
 locally and delivers it to the ILIOS server over mutual TLS. Runs as an
 unprivileged main service plus a privileged collector helper without
 network access.
 .
 Not started until enrolled:
 sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt
 sudo systemctl enable --now ilios-agent-helper ilios-agent
EOF
echo "/etc/ilios/agent.toml" > "$R/DEBIAN/conffiles"
cat > "$R/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group ilios-agent >/dev/null || groupadd --system ilios-agent
  getent passwd ilios-agent >/dev/null || useradd --system --gid ilios-agent --home-dir /nonexistent --no-create-home \
    --shell /usr/sbin/nologin --comment "ILIOS agent" ilios-agent
  install -d -m 0700 -o ilios-agent -g ilios-agent /var/lib/ilios-agent
  chown root:ilios-agent /etc/ilios/agent.toml
  chmod 0640 /etc/ilios/agent.toml
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null || true
    if [ -n "$2" ]; then
      active=""
      for u in ilios-agent-helper ilios-agent; do
        if systemctl is-active --quiet "$u.service"; then active="$active $u"; fi
      done
      systemctl try-restart ilios-agent-helper.service ilios-agent.service >/dev/null || true
      for u in $active; do
        systemctl is-active --quiet "$u.service" ||
          echo "WARNING: $u ran before the upgrade and does not run now. The cause: journalctl -u $u" >&2
      done
    fi
  fi
  if [ -z "$2" ]; then
    cat <<'MSG'
ilios-agent installed but NOT started. Enroll it, then enable the services:
  sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt
  sudo systemctl enable --now ilios-agent-helper ilios-agent
MSG
  fi
fi
exit 0
EOF
cat > "$R/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  # an isolation ordered by the server would otherwise last until its end
  /usr/bin/ilios-agent response release >/dev/null 2>&1 || true
  systemctl disable --now ilios-agent.service ilios-agent-helper.service >/dev/null 2>&1 || true
fi
exit 0
EOF
cat > "$R/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = purge ]; then
  rm -rf /var/lib/ilios-agent /var/lib/ilios-agent-helper /run/ilios-agent
  rmdir /etc/ilios 2>/dev/null || true
  getent passwd ilios-agent >/dev/null && userdel ilios-agent || true
  getent group ilios-agent >/dev/null && groupdel ilios-agent 2>/dev/null || true
fi
exit 0
EOF
finish "$R" ilios-agent
(cd "$OUT" && sha256sum ./*.deb | sed 's# \./# #' > SHA256SUMS-deb.txt)
