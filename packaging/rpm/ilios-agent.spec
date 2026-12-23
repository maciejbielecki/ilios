# Built by packaging/rpm/build-rpm.sh from a prebuilt Linux release tree
# (scripts/build/build-release.sh); no compilation happens in rpmbuild.
# Required defines: ilios_version, ilios_release, ilios_src (release tree), ilios_agent_toml.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name:           ilios-agent
Version:        %{ilios_version}
Release:        %{ilios_release}
Summary:        ILIOS infrastructure security monitoring - agent
License:        AGPL-3.0-or-later
URL:            https://github.com/maciejbielecki/ilios
Packager:       ILIOS contributors <ilios@invalid.invalid>
ExclusiveArch:  x86_64 aarch64
Requires(pre):  shadow-utils
Requires:       systemd

%description
Native monitoring agent for ILIOS: collects security telemetry, buffers it
locally and delivers it to the ILIOS server over mutual TLS. Runs as an
unprivileged main service plus a privileged collector helper without network
access. Not started until enrolled:
  runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt
  systemctl enable --now ilios-agent-helper ilios-agent

%prep
%build

%install
install -D -m 0755 %{ilios_src}/bin/ilios-agent %{buildroot}/usr/bin/ilios-agent
install -D -m 0644 %{ilios_src}/systemd/ilios-agent.service %{buildroot}/usr/lib/systemd/system/ilios-agent.service
install -D -m 0644 %{ilios_src}/systemd/ilios-agent-helper.service %{buildroot}/usr/lib/systemd/system/ilios-agent-helper.service
install -D -m 0640 %{ilios_agent_toml} %{buildroot}/etc/ilios/agent.toml
install -D -m 0644 %{ilios_src}/LICENSE %{buildroot}/usr/share/licenses/ilios-agent/LICENSE
install -D -m 0644 %{ilios_src}/THIRD-PARTY-NOTICES.md %{buildroot}/usr/share/doc/ilios-agent/THIRD-PARTY-NOTICES.md
install -D -m 0644 %{ilios_src}/THIRD-PARTY-LICENSES.txt %{buildroot}/usr/share/doc/ilios-agent/THIRD-PARTY-LICENSES.txt
mkdir -p %{buildroot}/var/lib/ilios-agent
# sysusers.d: rpm >= 4.19 creates the account from it and the package provides user(ilios-agent);
# %pre below covers older rpm (EL8/EL9).
install -d %{buildroot}/usr/lib/sysusers.d
printf 'u ilios-agent - "ILIOS agent" /nonexistent /sbin/nologin\n' > %{buildroot}/usr/lib/sysusers.d/ilios-agent.conf

%pre
getent group ilios-agent >/dev/null || groupadd --system ilios-agent
getent passwd ilios-agent >/dev/null || useradd --system --gid ilios-agent --home-dir /nonexistent --no-create-home \
  --shell /sbin/nologin --comment "ILIOS agent" ilios-agent
# for the check after the transaction
rm -f /run/ilios-agent.upgrade
if [ "$1" -ge 2 ] && [ -d /run/systemd/system ]; then
  for u in ilios-agent-helper ilios-agent; do
    if systemctl is-active --quiet "$u.service"; then echo "$u" >> /run/ilios-agent.upgrade || :; fi
  done
fi
exit 0

%post
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi
if [ "$1" -eq 1 ]; then
  echo "ilios-agent installed but NOT started. Enroll, then enable:"
  echo "  runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt"
  echo "  systemctl enable --now ilios-agent-helper ilios-agent"
fi
exit 0

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
  # an isolation ordered by the server would otherwise last until its end
  /usr/bin/ilios-agent response release >/dev/null 2>&1 || :
  systemctl disable --now ilios-agent.service ilios-agent-helper.service >/dev/null 2>&1 || :
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  if [ "$1" -ge 1 ]; then systemctl try-restart ilios-agent-helper.service ilios-agent.service >/dev/null 2>&1 || :; fi
fi
exit 0

# After an upgrade the old package restarts the service in its postun. This runs after it.
%posttrans
if [ -f /run/ilios-agent.upgrade ]; then
  for u in $(cat /run/ilios-agent.upgrade); do
    if ! systemctl is-active --quiet "$u.service"; then
      echo "WARNING: $u ran before the upgrade and does not run now. The cause: journalctl -u $u" >&2
    fi
  done
  rm -f /run/ilios-agent.upgrade
fi
exit 0

%files
%dir /usr/share/licenses/ilios-agent
%license /usr/share/licenses/ilios-agent/LICENSE
%dir /usr/share/doc/ilios-agent
%doc /usr/share/doc/ilios-agent/THIRD-PARTY-NOTICES.md
%doc /usr/share/doc/ilios-agent/THIRD-PARTY-LICENSES.txt
/usr/bin/ilios-agent
/usr/lib/systemd/system/ilios-agent.service
/usr/lib/systemd/system/ilios-agent-helper.service
/usr/lib/sysusers.d/ilios-agent.conf
%dir %attr(0755,root,root) /etc/ilios
%config(noreplace) %attr(0640,root,ilios-agent) /etc/ilios/agent.toml
%dir %attr(0700,ilios-agent,ilios-agent) /var/lib/ilios-agent
