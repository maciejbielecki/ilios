# Built by packaging/rpm/build-rpm.sh from a prebuilt Linux release tree
# (scripts/build/build-release.sh); no compilation happens in rpmbuild.
# Required defines: ilios_version, ilios_release, ilios_src (release tree), ilios_common (packaging/common).
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name:           ilios-server
Version:        %{ilios_version}
Release:        %{ilios_release}
Summary:        ILIOS infrastructure security monitoring - management server
License:        AGPL-3.0-or-later
URL:            https://github.com/maciejbielecki/ilios
Packager:       ILIOS contributors <ilios@invalid.invalid>
ExclusiveArch:  x86_64 aarch64
Requires(pre):  shadow-utils
Requires:       systemd
Recommends:     postgresql-server >= 14
Recommends:     postgresql-contrib >= 14

%description
Central server of ILIOS: HTTPS REST API and web UI (port 8443), agent gRPC
endpoint with mutual TLS (port 8444), PostgreSQL storage, detection pipeline.
The service is installed but not enabled: configure the database in
/etc/ilios/server.toml (or run ilios-server-setup-db, which also checks that
PostgreSQL accepts password login on 127.0.0.1: the EL9 default pg_hba.conf uses
ident there and must allow scram-sha-256 for the ILIOS role), then
systemctl enable --now ilios-server.

%prep
%build

%install
install -D -m 0755 %{ilios_src}/bin/ilios-server %{buildroot}/usr/bin/ilios-server
install -D -m 0755 %{ilios_common}/ilios-server-setup-db.sh %{buildroot}/usr/sbin/ilios-server-setup-db
install -D -m 0644 %{ilios_src}/systemd/ilios-server.service %{buildroot}/usr/lib/systemd/system/ilios-server.service
install -D -m 0640 %{ilios_common}/server.toml %{buildroot}/etc/ilios/server.toml
install -D -m 0644 %{ilios_src}/LICENSE %{buildroot}/usr/share/licenses/ilios-server/LICENSE
install -D -m 0644 %{ilios_src}/THIRD-PARTY-NOTICES.md %{buildroot}/usr/share/doc/ilios-server/THIRD-PARTY-NOTICES.md
install -D -m 0644 %{ilios_src}/THIRD-PARTY-LICENSES.txt %{buildroot}/usr/share/doc/ilios-server/THIRD-PARTY-LICENSES.txt
mkdir -p %{buildroot}/usr/share/ilios %{buildroot}/var/lib/ilios
# sysusers.d: rpm >= 4.19 creates the account from it and the package provides user(ilios);
# %pre below covers older rpm (EL8/EL9).
install -d %{buildroot}/usr/lib/sysusers.d
printf 'u ilios - "ILIOS server" /var/lib/ilios /sbin/nologin\n' > %{buildroot}/usr/lib/sysusers.d/ilios-server.conf
cp -r %{ilios_src}/web %{buildroot}/usr/share/ilios/web
find %{buildroot}/usr/share/ilios/web -type d -exec chmod 0755 {} +
find %{buildroot}/usr/share/ilios/web -type f -exec chmod 0644 {} +

%pre
getent group ilios >/dev/null || groupadd --system ilios
getent passwd ilios >/dev/null || useradd --system --gid ilios --home-dir /var/lib/ilios --no-create-home \
  --shell /sbin/nologin --comment "ILIOS server" ilios
# for the check after the transaction
rm -f /run/ilios-server.upgrade
if [ "$1" -ge 2 ] && [ -d /run/systemd/system ]; then
  for u in ilios-server; do
    if systemctl is-active --quiet "$u.service"; then echo "$u" >> /run/ilios-server.upgrade || :; fi
  done
fi
exit 0

%post
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi
if [ "$1" -eq 1 ]; then
  echo "ilios-server installed but NOT started: run ilios-server-setup-db (or edit /etc/ilios/server.toml),"
  echo "set hostnames/public_grpc_url, then: systemctl enable --now ilios-server"
  echo "PostgreSQL on this system: the default pg_hba.conf of the EL9 family uses 'ident' for 127.0.0.1;"
  echo "allow password (scram-sha-256) login for the ILIOS role there, e.g."
  echo "  host  ilios  ilios  127.0.0.1/32  scram-sha-256   (above the existing host lines; then reload)"
  echo "The first migration needs pgcrypto: dnf install postgresql-contrib. ilios-server-setup-db checks both."
fi
exit 0

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
  systemctl disable --now ilios-server.service >/dev/null 2>&1 || :
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  if [ "$1" -ge 1 ]; then systemctl try-restart ilios-server.service >/dev/null 2>&1 || :; fi
fi
if [ "$1" -eq 0 ] && [ -d /var/lib/ilios ]; then
  echo "ilios-server: kept /var/lib/ilios (master key, CA, update key) and user ilios; remove them manually after a backup."
fi
exit 0

# After an upgrade the old package restarts the service in its postun. This runs after it.
%posttrans
if [ -f /run/ilios-server.upgrade ]; then
  for u in $(cat /run/ilios-server.upgrade); do
    if ! systemctl is-active --quiet "$u.service"; then
      echo "WARNING: $u ran before the upgrade and does not run now. The cause: journalctl -u $u" >&2
      echo "  To go back, install the old package and restore the database backup (https://github.com/maciejbielecki/ilios/blob/main/docs/install/UPGRADE.md)." >&2
    fi
  done
  rm -f /run/ilios-server.upgrade
fi
exit 0

%files
%dir /usr/share/licenses/ilios-server
%license /usr/share/licenses/ilios-server/LICENSE
%dir /usr/share/doc/ilios-server
%doc /usr/share/doc/ilios-server/THIRD-PARTY-NOTICES.md
%doc /usr/share/doc/ilios-server/THIRD-PARTY-LICENSES.txt
/usr/bin/ilios-server
/usr/sbin/ilios-server-setup-db
/usr/lib/systemd/system/ilios-server.service
/usr/lib/sysusers.d/ilios-server.conf
/usr/share/ilios
%dir %attr(0755,root,root) /etc/ilios
%config(noreplace) %attr(0640,root,ilios) /etc/ilios/server.toml
%dir %attr(0700,ilios,ilios) /var/lib/ilios
