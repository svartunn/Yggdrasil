#!/usr/bin/env bash
# Once, on a server installed before 2026-11-30, whose service still runs as the
# account `yggdrasil`: moves it to the account `ratatoskr` (docs/adr/0005).
# Fedora's own yggdrasil package (Red Hat's Insights client) uses the old
# account and /var/lib/yggdrasil too. Run it as root, with the new packages:
#
#   sudo ./move-to-ratatoskr.sh ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm
#
# It stops the service, backs up /var/lib/yggdrasil, installs the packages
# (they make the ratatoskr account), moves the data to /var/lib/ratatoskr,
# starts the service and removes the old account. Hosts follow Yggdrasil's key
# to its new folder when the service starts. If a step fails it says where
# things stand; run it again once that's fixed and it carries on.
#
# Devices then sign in as ratatoskr@<server>: on each, save the server again
# under the same name with that account (Servers page, or `yggdrasil servers
# add <name> ratatoskr@<server> --identity <key>`), which replaces it.
set -euo pipefail

old=/var/lib/yggdrasil
new=/var/lib/ratatoskr
socket=/run/ratatoskr/yggdrasil.sock
sshd_conf=/etc/ssh/sshd_config.d/45-yggdrasil.conf
stage=checking
backup=

say() { printf '== %s\n' "$*"; }
die() { printf 'move-to-ratatoskr: %s\n' "$*" >&2; exit 1; }
explain() {
    case $stage in
        checking) echo "Nothing was changed." >&2 ;;
        stopped)
            echo "The packages weren't changed; starting the service as it was." >&2
            systemctl start yggdrasild || echo "It didn't start: journalctl -u yggdrasild" >&2
            ;;
        *)
            echo "Stopped while $stage. The service is off. Fix what's above and run this again: it carries on." >&2
            ;;
    esac
    [ -z "$backup" ] || echo "Your data as it was: $backup (tar -C /var/lib -xpf it to put it back)." >&2
}
trap 'rc=$?; [ $rc -eq 0 ] || explain' EXIT

[ "$(id -u)" -eq 0 ] || die "run it as root (sudo $0 …)"
[ $# -gt 0 ] || die "give it the new packages: $0 ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm"
for f in "$@"; do [ -r "$f" ] || die "can't read $f"; done
printf '%s\n' "$@" | grep -q 'yggdrasil-cli-' || die "the yggdrasil-cli package is missing from the list"
printf '%s\n' "$@" | grep -q 'yggdrasil-server-' || die "the yggdrasil-server package is missing from the list"
# Ours was 0.1.0; Red Hat's starts at 0.4 and would share the old account.
if rpm -q yggdrasil >/dev/null 2>&1 && ! rpm -q --qf '%{VERSION}\n' yggdrasil | grep -qx '0\.1\.0'; then
    die "Fedora's own yggdrasil package (Red Hat's Insights client) is installed here and uses the same account; move by hand"
fi
if [ -f "$old/yggdrasil.redb" ] && [ -f "$new/yggdrasil.redb" ]; then
    die "both $old and $new hold a database; sort that out by hand"
elif [ -f "$old/yggdrasil.redb" ]; then
    moved=
elif [ -f "$new/yggdrasil.redb" ]; then
    moved=yes
    say "The data is already in $new"
else
    die "no Yggdrasil database in $old or $new: nothing to move"
fi

say "Stopping the service"
systemctl stop yggdrasild
stage=stopped
if [ -z "$moved" ]; then
    backup=/root/yggdrasil-before-ratatoskr-$(date +%Y%m%d-%H%M%S).tar
    say "Backing up $old to $backup"
    (umask 077 && tar --acls --xattrs --selinux -C /var/lib -cpf "$backup" yggdrasil)
fi

say "Installing the packages"
dnf install -y "$@"
stage="installing the packages"
id ratatoskr >/dev/null 2>&1 || die "the packages didn't make the ratatoskr account (systemd-sysusers)"
grep -qx 'Match User ratatoskr' "$sshd_conf" ||
    die "$sshd_conf still lets in the old account (changed by hand?): take the new one from $sshd_conf.rpmnew, then sshd -t && systemctl reload sshd"

if [ -z "$moved" ]; then
    stage="moving the data"
    # The packages made an empty $new; the data takes its place.
    if [ -e "$new" ]; then
        extra=$(find "$new" -mindepth 1 ! -path "$new/.ssh" ! -path "$new/.ssh/authorized_keys" ! -path "$new/playbooks")
        [ -z "$extra" ] && [ ! -s "$new/.ssh/authorized_keys" ] || die "$new already has files in it; it should be empty"
        rm -f "$new/.ssh/authorized_keys"
        rmdir "$new/.ssh" "$new/playbooks" "$new"
    fi
    # Devices' lines name the bridge's socket (sshd's own setting decides, but keep them true).
    if [ -f "$old/.ssh/authorized_keys" ]; then
        sed -i 's#--socket /run/yggdrasil/#--socket /run/ratatoskr/#' "$old/.ssh/authorized_keys"
    fi
    say "Moving $old to $new"
    mv "$old" "$new"
fi
stage="handing the data to ratatoskr"
chown -R ratatoskr:ratatoskr "$new"
# The SSH folder's label lets sshd read the devices' keys (as the package does).
restorecon -R "$new" 2>/dev/null || :

stage="starting the service"
since=$(date '+%Y-%m-%d %H:%M:%S')
say "Starting the service"
systemctl start yggdrasild
for _ in $(seq 30); do [ -S "$socket" ] && break; sleep 1; done
systemctl -q is-active yggdrasild && [ -S "$socket" ] || die "the service didn't start: journalctl -u yggdrasild"
journalctl -u yggdrasild --since "$since" --no-pager -o cat | grep -E "started|key from its current folder" || :
yggdrasil-admin inventory list | tail -n 1

stage="removing the old account"
if id yggdrasil >/dev/null 2>&1; then
    say "Removing the old account"
    # Devices still signed in as it run the old bridge, which has no service now.
    pkill -KILL -u yggdrasil 2>/dev/null && sleep 1 || :
    userdel yggdrasil || echo "Couldn't remove the account yggdrasil; remove it later with: userdel yggdrasil" >&2
    if getent group yggdrasil >/dev/null; then groupdel yggdrasil || :; fi
fi

stage=done
say "Done. The service runs as ratatoskr, with its data in $new."
[ -z "$backup" ] || echo "Your data as it was is in $backup; delete it once all is well."
echo "Devices now sign in as ratatoskr@<server>: on each, save the server again under the same name with that account."
