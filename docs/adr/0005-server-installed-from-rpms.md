---
status: accepted
date: 2026-11-24
---

# The server is installed from RPMs, with the package's own names

The server was first set up by a script that took the account name and the
program folder as parameters and wrote the unit, sshd's settings and the SELinux
label itself. Two RPMs, built by `contrib/rpm/build-rpm.sh`, replace it:
`yggdrasil` (the command line) and `yggdrasil-server` (the service, its account,
sshd's lock on that account, the label). An RPM installs, upgrades and removes as
one piece, restarts the service on upgrade, pulls in Ansible and sshd, and lets
`rpm -V` say whether anything it installed was changed.

The price is fixed names: the account is `yggdrasil`, the programs are in
`/usr/bin`, the data in `/var/lib/yggdrasil`, as with any packaged service. They
belong to the package, not to your setup: addresses, users and keys still come
from you, when you add devices and hosts.

The packages hold the programs cargo built on the build machine, rather than
building from source themselves; RPM's automatic dependencies make dnf refuse a
system whose C library is older than the build machine's. The SELinux label is
a one-line CIL module, so the server needs no Python tools for it, and it goes
when the package does. Installing reloads sshd only if `sshd -t` approves of the
result.
