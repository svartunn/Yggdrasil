# Yggdrasil's RPMs. contrib/rpm/build-rpm.sh builds the programs with cargo and
# then this spec, so there's no %build here. Three packages:
#   yggdrasil-cli     the command line: all a device needs, and the server's bridge
#   yggdrasil-server  the service, its own account, sshd's lock on that account,
#                     the SELinux label sshd needs to read its keys, and
#                     Yggdrasil's own playbooks (read only)
#   yggdrasil-gui     the window, with its menu entry and icon
# How the pieces fit: docs/remote-access.md and docs/adr/0001.
# No package is called plain `yggdrasil`: Fedora has one by that name (Red Hat's
# Insights client), and its updates would replace ours.

%global debug_package %{nil}
# Builds are told apart by their release, not by a changelog.
%global source_date_epoch_from_changelog 0
%global account ratatoskr
%global home %{_sharedstatedir}/%{account}

Name:           yggdrasil
Version:        %{ygg_version}
Release:        %{ygg_release}%{?dist}
Summary:        Homelab manager
License:        MIT
Source0:        %{name}-%{version}.tar.gz
Source1:        yggdrasild.service
Source2:        yggdrasil.sysusers
Source3:        yggdrasil.tmpfiles
Source4:        45-yggdrasil.conf
Source5:        yggdrasil.cil
Source6:        yggdrasil-admin
Source7:        server.env
Source8:        yggdrasil.desktop
Source9:        yggdrasil.svg

BuildRequires:  systemd-rpm-macros

%description
Yggdrasil, a homelab manager: the command line (yggdrasil-cli), the service
(yggdrasil-server) and the window (yggdrasil-gui).

%package cli
Summary:        Homelab manager: the command line
Requires:       openssh-clients
# Called yggdrasil up to 0.1.0; this takes its place. Fedora's own yggdrasil
# starts at 0.4, so it's left alone.
Obsoletes:      yggdrasil < 0.1.1

%description cli
The yggdrasil command line. On a device it reaches a Yggdrasil server through
ssh, with the device's own key; on the server it is also the bridge that sshd
runs for those keys.

%package server
Summary:        Homelab manager: the service, for a server of its own
Requires:       %{name}-cli%{?_isa} = %{version}-%{release}
Requires:       ansible-core
Requires:       ansible-collection-ansible-posix
Requires:       openssh-clients
Requires:       openssh-server
# Logging in to a new host once with a typed password (Ansible's and Yggdrasil's own).
Requires:       sshpass
Requires:       iproute
# Certificates: watched names are checked with openssl s_client.
Requires:       openssl
Requires:       util-linux-core
Requires(post): systemd
Requires(post): policycoreutils
%{?systemd_requires}

%description server
yggdrasild, the service that keeps the inventory, checks and scans the hosts
and runs Ansible on them, as a locked-down system service under its own
account. Devices reach it through sshd, where their keys may only run the
bridge. Add them with yggdrasil-admin.

%package gui
Summary:        Homelab manager: the window
# It reaches the server through ssh.
Requires:       openssh-clients
# Loaded when it runs, so rpm can't find them on its own: Vulkan to draw,
# Wayland or X11 for the window and keyboard, fontconfig for fonts.
Requires:       libvulkan.so.1()(64bit)
Requires:       libwayland-client.so.0()(64bit)
Requires:       libxkbcommon.so.0()(64bit)
Requires:       libxkbcommon-x11.so.0()(64bit)
Requires:       libX11.so.6()(64bit)
Requires:       libX11-xcb.so.1()(64bit)
Requires:       libxcb.so.1()(64bit)
Requires:       libXcursor.so.1()(64bit)
Requires:       libXi.so.6()(64bit)
Requires:       libfontconfig.so.1()(64bit)
Requires:       hicolor-icon-theme
# A Vulkan driver: Mesa's for most graphics; NVIDIA's own driver brings its own.
Recommends:     mesa-vulkan-drivers
# The command line, for what the window doesn't do.
Recommends:     %{name}-cli%{?_isa} = %{version}-%{release}

%description gui
yggdrasil-gui, the window: hosts and their health, Docker, runs and their
logs, playbooks, schedules, security and accepted risks, on a Yggdrasil
server reached through ssh. Its Servers page adds the server: its host key,
this computer's key, and the command that lets that key in.

%prep
%setup -q

%install
install -Dpm 0755 bin/yggdrasil %{buildroot}%{_bindir}/yggdrasil
install -Dpm 0755 bin/yggdrasild %{buildroot}%{_bindir}/yggdrasild
install -Dpm 0755 bin/yggdrasil-inventory %{buildroot}%{_bindir}/yggdrasil-inventory
install -Dpm 0755 %{SOURCE6} %{buildroot}%{_bindir}/yggdrasil-admin
install -Dpm 0644 %{SOURCE1} %{buildroot}%{_unitdir}/yggdrasild.service
install -Dpm 0644 %{SOURCE7} %{buildroot}%{_prefix}/lib/yggdrasil/server.env
install -Dpm 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/%{account}.conf
install -Dpm 0644 %{SOURCE3} %{buildroot}%{_tmpfilesdir}/%{account}.conf
install -Dpm 0600 %{SOURCE4} %{buildroot}%{_sysconfdir}/ssh/sshd_config.d/45-yggdrasil.conf
install -Dpm 0644 %{SOURCE5} %{buildroot}%{_datadir}/selinux/packages/yggdrasil.cil
# The window, in the menu with its icon.
install -Dpm 0755 bin/yggdrasil-gui %{buildroot}%{_bindir}/yggdrasil-gui
install -Dpm 0644 %{SOURCE8} %{buildroot}%{_datadir}/applications/yggdrasil.desktop
install -Dpm 0644 %{SOURCE9} %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/yggdrasil.svg
# Yggdrasil's own playbooks: read only, updated with the package.
mkdir -p %{buildroot}%{_datadir}/yggdrasil
cp -r playbooks %{buildroot}%{_datadir}/yggdrasil/playbooks
find %{buildroot}%{_datadir}/yggdrasil -type d -exec chmod 0755 {} +
find %{buildroot}%{_datadir}/yggdrasil -type f -exec chmod 0644 {} +

%post server
# The account, then its home and SSH folder, labelled for sshd before they're made.
systemd-sysusers %{_sysusersdir}/%{account}.conf || :
if command -v semodule >/dev/null; then
    semodule -X 200 -i %{_datadir}/selinux/packages/yggdrasil.cil ||
        echo "yggdrasil-server: couldn't add the SELinux label for %{home}/.ssh, so sshd may not read its keys" >&2
fi
systemd-tmpfiles --create %{_tmpfilesdir}/%{account}.conf || :
restorecon -R %{home} >/dev/null 2>&1 || :
%systemd_post yggdrasild.service
# sshd takes its settings for the account now, if they check out.
if systemctl -q is-active sshd.service; then
    if sshd -t; then
        systemctl reload sshd.service || :
    else
        echo "yggdrasil-server: sshd's settings don't check out (sshd -t), so sshd wasn't reloaded" >&2
    fi
fi

%preun server
%systemd_preun yggdrasild.service

%postun server
%systemd_postun_with_restart yggdrasild.service
if [ "$1" -eq 0 ]; then
    # Removed: the SELinux label goes too. The account and its data stay.
    if command -v semodule >/dev/null; then semodule -X 200 -r yggdrasil >/dev/null 2>&1 || :; fi
    if systemctl -q is-active sshd.service && sshd -t; then systemctl reload sshd.service || :; fi
fi

%files cli
%{_bindir}/yggdrasil

%files server
%{_bindir}/yggdrasild
%{_bindir}/yggdrasil-inventory
%{_bindir}/yggdrasil-admin
%{_unitdir}/yggdrasild.service
%dir %{_prefix}/lib/yggdrasil
%{_prefix}/lib/yggdrasil/server.env
%{_sysusersdir}/%{account}.conf
%{_tmpfilesdir}/%{account}.conf
%config(noreplace) %{_sysconfdir}/ssh/sshd_config.d/45-yggdrasil.conf
%{_datadir}/selinux/packages/yggdrasil.cil
%{_datadir}/yggdrasil

%files gui
%{_bindir}/yggdrasil-gui
%{_datadir}/applications/yggdrasil.desktop
%{_datadir}/icons/hicolor/scalable/apps/yggdrasil.svg
