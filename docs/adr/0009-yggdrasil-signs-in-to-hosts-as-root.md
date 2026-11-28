---
status: accepted
date: 2026-11-27
---

# Yggdrasil signs in to hosts as root, with a key only

Yggdrasil's checks, scans, updates and reboots need root on a host. Adding
Yggdrasil's key (ADR 0006) put it on whichever account the host signed in as,
and signing in as root needed root's password, which most systems refuse over
SSH. So:

- **Root is the default account.** Add host starts with "Signs in as: root".
- **Root's key can be added through another account.** "Sign in once as: An
  account with sudo" signs in as that account with its password, uses sudo
  (the same password) to add Yggdrasil's key to root's `authorized_keys`,
  confirms root can sign in with the key, and switches the host to root. The
  password goes to sshpass through its environment and to sudo through the
  session's input, which carries nothing else; it's never stored. The same
  is a per-host action for hosts already added, and `yggdrasil key install
  <host> --via <account>`.
- **Root signs in with a key, never a password.** Whenever Yggdrasil's key is
  added for root, sshd's effective `PermitRootLogin` for the server's address
  (`sshd -T`) is made `prohibit-password`: from `no` or `forced-commands-only`
  before the key is tried (otherwise it couldn't sign in), and from `yes` only
  after the key has signed in, using the key itself, so a host is never left
  with no way in.
- **The change is Yggdrasil's own and reversible.** It's written to
  `/etc/ssh/sshd_config.d/00-yggdrasil-root.conf` when sshd reads that folder,
  otherwise at the top of `sshd_config` with the previous file kept beside it
  as `sshd_config.yggdrasil-before`. It's checked with `sshd -t` and read back
  before sshd reloads; if sshd rejects it, another setting overrides it, or
  root still can't sign in with the key, it's undone and the host isn't
  switched.
- **Nothing else is touched.** Other keys in root's `authorized_keys` stay, and
  Yggdrasil only ever adds or removes its own line.
