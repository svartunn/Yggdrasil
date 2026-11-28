---
status: accepted
date: 2026-11-23
---

# The service runs on its own server, and clients reach it through SSH

`yggdrasild` moves to a dedicated internal VM, and the window and the CLI become
remote clients. They reach the service through `ssh` with a per-device key that
the server only lets run `yggdrasil bridge`, which relays to the service's local
socket. We chose this over Yggdrasil listening on a port of its own because it
opens no new port, adds the least security-critical code of our own, and gets
hardware (FIDO2) keys for free; the price is that every client needs `ssh` and a
key on the server.

## Considered options

- **Yggdrasil's own TLS port** with device certificates from a key held by the
  server and pairing by one-time code. Self-contained and phone/web-ready, but a
  new exposed port and several times more code to write and review (certificate
  issuing, pairing, revocation, renewal, key storage). Revisit if phone or web
  clients become wanted; the transport switch point in `ygg-ipc` takes a second
  adapter.
- **The heartwood key as the login key.** It's an age X25519 key: it can't sign,
  so logging in would need a home-made protocol; and it decrypts every secret,
  so a copy on each device would mean a stolen laptop opens every sapling and no
  device could be revoked without re-encrypting everything. Devices get their own
  keys instead; heartwood stays on the server.
- **VPN only, plus a shared token.** Being on an internal network isn't
  authentication, and a shared token can't tell devices apart or revoke one. A VPN
  is fine as an extra layer, not as the lock.
- **An HTTP API.** More parsing and browser-style attacks, for clients nobody needs yet.

## Consequences

- The service's only boundary used to be "same Unix user". Now every request
  carries a device and a role (viewer, operator, admin), checked in one place;
  four requests are refused from the network entirely (Ansible's inventory
  lookups and the playbook callbacks), because a client could otherwise forge
  results.
- The device name and role come from the service's own device list, matched
  against the key sshd authenticated (`ExposeAuthInfo`), never from anything the
  client sends.
- An SSH connection kept open for reuse (`ControlMaster`) skips authentication for
  new sessions, so revoking a device can't rely on `authorized_keys` alone: the
  service refuses a revoked device on every new session and closes its open ones.
- Fleet SSH keys, the database, heartwood and the saplings live only on the
  server. The desktop's root-capable fleet key is replaced during the move and
  removed from the hosts.
