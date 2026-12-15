# Trust boundaries

Part of [How Yggdrasil works](how-it-works.md).

Every way into Yggdrasil, who can reach it, and what checks it. The stakes: an
admin can edit a playbook and run it, or run an ad-hoc command, which means root
on every host. So the question for each door is who gets through and with what.

## Who is trusted with what

| Party | Trusted with | Not trusted with |
|---|---|---|
| The server (its root, the service account, sshd) | Everything: the database, the fleet keys, the heartwood key | — |
| A process on the server running as the service account | Any request, including the server-only ones | — |
| A device (window or CLI elsewhere) | What its role allows ([Remote access](remote-access.md#roles)) | Its own name or role; the server-only requests |
| A managed host | Answering health checks and scans | Anything it says: scan output is data, checked before use |
| OSV.dev, Fedora's mirrors | Vulnerability data | Your hostnames, IPs or anything but package names and versions |

## The doors

| Door | Who can reach it | What checks it | Code |
|---|---|---|---|
| The service's socket | Processes on the server | Mode 0600 and the peer's user id: only the service's own user | `ygg-service/src/server.rs` (`bind`, `serve`) |
| SSH to the service account | Anyone who can reach the server's sshd (firewall: your network only) | sshd: keys only; the key must have an `authorized_keys` line (`restrict`, may only run the bridge), and `ForceCommand` forces the bridge anyway | sshd configuration ([Remote access](remote-access.md#setting-up-the-server)) |
| The bridge | A device whose key sshd accepted | The key sshd reports (`SSH_USER_AUTH`), never the device's word; no report, no bridge | `yggdrasil/src/remote.rs` |
| The greeting (`Hello`) | The bridge | First line of a connection only; the key must be in the device list; a second greeting ends the connection | `server.rs` (`connection`), `ygg-service/src/devices.rs` |
| Each request | That connection | `Request::access` against the connection: read, operate, admin, or server only. Exhaustive, so new requests must be placed | `ygg-ipc/src/lib.rs`, `server.rs` |
| A device's open connections | A device that's removed or changes role | Closed at once; each new connection is checked again | `server.rs` (`revoked`) |
| Paths a client sends | Admins | A host's SSH key must be a file in the service account's `~/.ssh`; playbooks are read and saved only in the playbook folders | `devices.rs` (`check_key_path`), `playbooks.rs` |
| Playbook text | Admins | Parsed as YAML and `ansible-playbook --syntax-check` before saving; the previous version kept | `ygg-service/src/playbooks.rs` |
| Ansible's inventory, playbook callbacks | Ansible and playbooks on the server | Server only: refused from any device | `Request::access` |
| Extensions | Root on the server (`yggdrasil-admin extensions add`) | Server only. A copy is checked (manifest, icon, probes, playbooks) and moved in only if it passes; plain files and folders only, no links; the icon may only be plain shapes, so it can't run, load or link anything; values are shown as plain text. Its hosts and settings are set by admins, and the settings reach its probes as named values on standard input, quoted, never in a command line, and its playbooks as extra variables marked unsafe, never evaluated as templates. Its probes and playbooks run with Yggdrasil's login, so adding one is trusting it like a playbook | `ygg-service/src/extensions.rs`, [ADR 0010](adr/0010-extensions-are-declarative-and-live-on-the-server.md) |
| The device's own files | That device's user | `servers.json` 0600 in a 0700 folder; the shared SSH connection's folder used only if it's 0700 and the user's own | `ygg-ipc/src/transport.rs` |
| `ssh`'s command line on a device | Whatever's saved in `servers.json` | Server names and `user@host` checked so nothing reads as an option, and `--` before the host; keys only (`PasswordAuthentication=no`), and nothing may ask anything except, in a terminal, the device key's passphrase | `transport.rs` (`SshServer::validate`, `command`) |
| A server's host key, on a device | You, on the window's Servers page | The fingerprint you compared with the server's console; scanned again before trusting; a different key already trusted is never replaced | `ygg-ui/src/ssh_local.rs` |
| A device key's passphrase | You, typing it in the window | Given to ssh-keygen or ssh-add through a pipe, by a helper that answers only passphrase questions: never on a command line, in the environment or in a file; the window keeps it no longer than that | `ygg-ui/src/ssh_local.rs` |
| What the window offers | The device's role, from the server | Buttons the role can't use aren't shown, and a device counts as a viewer until the server says otherwise. Only a convenience: the service checks every request anyway | `ygg-ui` (`State::can`) |
| Managed hosts | The service | The fleet key, `known_hosts` checked strictly; their answers parsed as data | `ygg-service/src/health.rs`, `abom.rs` |
| Scanning a network for SSH | Admins (Scan a network…, `inventory scan`) | A range of at most 1024 IPv4 addresses; connects to port 22 and reads the host keys offered, trusting and storing nothing | `ygg-service/src/hostkeys.rs` (`scan_network`), `ygg-core/src/hostkey.rs` (`scan_addresses`) |
| Trusting a new host's key | Admins (Add host, `inventory hostkey --trust`) | The fingerprint you compared with the host's own; scanned again before trusting, and only that key taken; a different key already trusted for the address is never replaced | `ygg-service/src/hostkeys.rs`, `ygg-core/src/hostkey.rs` |
| Accepting a risk for a group or every host | Admins | Never covers an internet-facing host unless that's ticked; host problems only per host; the group must exist | `ygg-core/src/accept.rs`, `server.rs` |
| Yggdrasil's key on hosts | Admins (add, rotate); health rounds (finishing a rotation) | Only Yggdrasil's own key lines added or taken off; each step checked before the next; a typed password reaches `sshpass` only through its environment, and sudo only through the session's input, which carries nothing else (the script goes as an argument, so a password sudo doesn't ask for is never run) | `ygg-service/src/fleet.rs` |
| sshd's password logins on hosts | Operators (`turn-off-ssh-password-logins.yaml`) | Only ever turned off (`PasswordAuthentication no`, keyboard-interactive no), in Yggdrasil's own file (or first in `sshd_config`, the old file kept), judged by `sshd -T`; nothing changes while an account with a password has no SSH key (unless asked to go ahead) or logins need a password too; checked with `sshd -t` and read back before sshd reloads, undone otherwise | `playbooks/roles/ssh_passwords/files/ssh-passwords.sh` |
| Your CA's key | The service account | Made on the server by openssl, 0600 in a 0700 folder, never sent anywhere (requests answer its certificate only). Its certificate's name constraints permit only the domains given at creation (no IP addresses), so whatever it signs is limited to them wherever the CA is trusted. It signs only certificate requests, so hosts' keys stay where they're made; every name must be a DNS name within its domains; the subject is the first name, whatever the request said; certificates for servers and clients only, never another CA. Made once, by an admin; signed for admins only (and the server itself) | `ygg-service/src/ca.rs`, `ygg-core/src/ca.rs` |
| Your CA on hosts | Operators (`get-certificate-from-yggdrasil-ca.yaml`, `trust-yggdrasil-ca.yaml`) | A host's key is made on the host and never leaves it; only its certificate request reaches the server, signed through the server's own command line during the run, so an operator gets certificates within the CA's domains and no further. Names and the folder checked before anything runs; one host at a time. Trusting adds one file, `yggdrasil-ca.crt`, and runs the system's own tool; it must verify afterwards | the two playbooks, `playbooks/roles/ca_trust/files/ca-trust.sh` |
| Certificates on hosts | Operators (`renew-certificates.yaml`) | Only the host's own client renews (certbot, root's acme.sh), what it manages and nothing else; only nginx, Apache and HAProxy reloaded, and only after a renewal; Caddy, Traefik, nginx-proxy-manager, Plex Media Server and Cockpit never touched. Asks the CA for no new names | `playbooks/roles/cert_renew/files/cert-renew.sh` |
| sshd's root setting on hosts | Admins (adding Yggdrasil's key for root) | Only ever made `PermitRootLogin prohibit-password`, in Yggdrasil's own file (or first in `sshd_config`, the old file kept); checked with `sshd -t` and read back before sshd reloads; undone if rejected, overridden, or root's key still can't sign in; root's password turned off only after the key has signed in | `fleet.rs` (`root_login_script`), [ADR 0009](adr/0009-yggdrasil-signs-in-to-hosts-as-root.md) |

## What a stolen device can do

What its role allows, until it's removed (`yggdrasil devices remove`, on the
server or from another admin device), which closes its connections at once. It
can't add itself another key (adding devices is server only), can't forge health
reports or scan results, and holds no fleet key, no secrets and no passwords.
A hardware (`-sk`) device key can't be copied off the device at all; one with
a passphrase (the window's default for a new key) is no use copied without it.

## Rules that apply everywhere

- **Only the service's own user, or a device it knows,** can talk to the service
  (socket mode 0600 + a check of the connecting process's user id; devices through
  the bridge, with their role checked on every request).
- **No passwords on disk, ever.** Typed passwords go to one run's environment and
  are scrubbed from its log. From a device they travel inside SSH.
- **Strict host keys.** Nothing in Yggdrasil accepts a changed host key, ever.
  A new host's key is trusted only after you compare its fingerprint with the
  host's own (Add host shows it; [ADR 0006](adr/0006-yggdrasils-own-key-and-new-host-keys.md)).
  The server's own key, a device checks the same way on the window's Servers
  page (or by hand with `ssh-keyscan`).
- **Keys stay where they are.** Yggdrasil stores a key's path and lets `ssh` read
  it; it reads `.pub` files only to list keys and for Install SSH key.
- **Secrets are encrypted** with age to the heartwood key, and refused if their
  files' permissions are loose. The heartwood key never leaves the server.
- **What leaves the house:** the vulnerability check sends package names and
  versions (and Yggdrasil's library list) to OSV.dev; nothing else, no hostnames
  or IPs, with a generic user agent. Fedora hosts ask their own mirrors.
- **Nothing from a host is trusted as a command.** Values that come from scans
  (Compose project names, folders, container names) are checked before they reach
  Ansible, and anything that looks like an Ansible template (`{`, `}`) is refused.
- **Typed text is never a template.** A run form's text fields reach Ansible
  marked unsafe, so `{{ }}` in them is passed on, never evaluated (an admin's
  Extra variables line goes as typed).
- **Operators set only a playbook's own variables.** Ansible's extra variables
  can run code on the server and the hosts (its connection settings, a
  template), so a playbook run from an operator device is of a playbook the
  Playbooks page lists, its `-e` is JSON naming only the playbook's form fields
  and the variables its form documents (`vars_help`), every string in it goes
  marked unsafe, and its limit can't read a file (`@`). Anything else is
  refused. Admins and the server itself aren't limited (`runner.rs`,
  `operator_terms`).
- **Commands are argv, never a shell string** (except the scripts Yggdrasil
  itself sends over SSH: the read-only scans, and the ones that add or remove its
  own key line, which carry only key characters; and the bridge command sshd
  runs, which carries only plain path characters).
- **Fail closed.** No device list entry, no key report, a lagging revocation
  notice, an unknown role: each ends the connection rather than guessing.
