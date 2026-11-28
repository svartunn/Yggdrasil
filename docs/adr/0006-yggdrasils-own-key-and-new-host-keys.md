---
status: accepted
date: 2026-11-24
---

# Yggdrasil's own key, and trusting a new host's key from the window

A fresh server couldn't reach a new host from the window. The service account
had no key, nothing put one on a host, and host keys could only be trusted by
hand on the server. So:

- **Yggdrasil makes its own key.** It's ed25519, in the service account's
  `~/.ssh`, and never leaves the server. It has no passphrase, because the
  service uses it unattended; the account and the server protect it. New hosts
  log in with it.
- **Putting it on a host** logs in once, with the host's current key or with a
  password you type. The password goes to `sshpass` through its environment, is
  used once and is never stored. The key line is added if it's missing, and the
  host is switched to the key only after the key logs in. Only Yggdrasil's own
  lines (`yggdrasil-key:<name>`) are ever added or taken off; nothing else in
  `authorized_keys` is touched.
- **Rotating happens only when you ask.** For each host, in order:
  1. the next key goes on, logging in with the current one;
  2. it's checked;
  3. the old line comes off, logging in with the new key;
  4. the host is switched.

  Every step can be repeated safely. A host that's off keeps the old key and
  moves the next time it answers a health check, tried at most every six
  hours. The old key is deleted once no host uses it.
- **A new host's key** is trusted from the window only after you compare its
  fingerprint with what the host itself shows on its console. The server scans
  again before trusting, and takes only the key with that fingerprint. It never
  replaces a key already trusted for an address, so a changed key is still
  refused everywhere.

Amended by [ADR 0009](0009-yggdrasil-signs-in-to-hosts-as-root.md): root is
the default account, its key can be added through an account with sudo, and
root then signs in with a key only.

The scripts that add or remove the key line are the first ones Yggdrasil sends
over SSH that change a host; the ABOM scan's only read. They carry nothing but
the key line, which is checked to hold only key characters, and the removal
writes the file beside the original and moves it into place, so it's never
half-written.
