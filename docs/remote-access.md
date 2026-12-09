# Remote access

Part of [How Yggdrasil works](how-it-works.md). Why it's built this way:
[ADR 0001](adr/0001-remote-service-over-ssh.md).

The service runs on its own server. The window and the command line run on
your computers (**devices**) and reach it through `ssh`, with a key per device.
On the server that key can do exactly one thing: run `yggdrasil bridge`, which
relays the device's requests to the service's local socket.

```mermaid
flowchart LR
    subgraph device["A device (your laptop)"]
        GUI["yggdrasil-gui"]
        CLI["yggdrasil"]
        SSHC["ssh<br/>(device key, known_hosts,<br/>one shared connection)"]
    end
    subgraph server["The Yggdrasil server"]
        SSHD["sshd<br/>(keys only; this account may<br/>only run the bridge)"]
        BR["yggdrasil bridge<br/>(says which key sshd accepted)"]
        SOCK(["service socket (0600)"])
        SVC["yggdrasild<br/>(device list → name and role;<br/>checks every request)"]
        LOCAL["on the server: CLI, Ansible's<br/>inventory, playbook callbacks"]
    end
    HOSTS["your hosts"]
    GUI --> SSHC
    CLI --> SSHC
    SSHC -->|SSH| SSHD
    SSHD --> BR --> SOCK --> SVC
    LOCAL --> SOCK
    SVC -->|fleet key, ssh / Ansible| HOSTS
```

Three locks, each enough on its own to stop a stranger:

1. **sshd** takes only keys for the service account, and only a key it has a
   line for (`authorized_keys`).
2. **That key may only run the bridge**: its `authorized_keys` line says
   `restrict,command="… bridge …"` (no terminal, no forwarding), and sshd's own
   configuration forces the same command for the account, whatever the line says.
3. **The service decides who it is.** The bridge reads which key sshd accepted
   (sshd's `ExposeAuthInfo`) and sends only that; the service looks the key up in
   its device list and treats the connection as that device, with that device's
   role. Nothing the device sends can choose its name or role.

## Roles

| Role | May | Requests |
|---|---|---|
| Viewer | See everything: hosts, health, runs (live too), Security, Docker, schedules, playbooks | reading only |
| Operator | Also run the playbooks that are there (setting only each one's own variables: [Trust boundaries](trust-boundaries.md)), health checks, ABOM scans, the vulnerability check and schedules; cancel runs | + `StartRun` (playbooks), `HealthCheck`, `CancelRun`, `RunScheduleNow`, `AbomScan`, `VulnCheck` |
| Admin | Also change hosts, groups, schedules, playbook text, settings, accepted risks and roles; remove devices; run ad-hoc commands; export the inventory | everything else a device may send |
| (the server itself) | Anything, including the requests no device may send | the local socket |

**Never from a device:** Ansible's inventory lookups (`AnsibleList`,
`AnsibleHost`), the playbook callbacks (`HealthReport`, `DockerImages`, an
`AbomScan` that names its playbook run) and adding a device (`AddDevice`). A device
could otherwise forge a health report to hide a down host, or add itself a
second key. Which request needs what is `Request::access` in `ygg-ipc`.

A refusal says why ("laptop is a viewer: that needs an operator or admin device").
Every request an operator or admin device makes is logged with the device's name,
and a run it starts records the device (`started_by`).

## Adding a device

**From the window**: its Servers page (where it opens when no server is saved,
or the connection line at the foot of the navigation) does it in four steps:
the server's address, its host key (compared with what the server's console
shows before it's trusted), this computer's key (one in `~/.ssh`, or a new one,
with a passphrase unless you tick No passphrase; ssh-agent keeps it unlocked
until you log out) and the command to run on the server that lets the key in.
**Save and connect** then saves it as the default ([Window](window.md#servers-the-line-at-the-foot-of-the-navigation),
[ADR 0008](adr/0008-the-window-connects-itself.md)).

**By hand**: on the device, make it a key. A hardware key (FIDO2, `-sk`) is
best: a stolen laptop can't connect without the key and a touch.

```sh
ssh-keygen -t ed25519-sk -f ~/.ssh/yggdrasil_device     # with a hardware key
ssh-keygen -t ed25519    -f ~/.ssh/yggdrasil_device     # without one (set a passphrase)
```

On the server, allow it with a role (`yggdrasil-admin` is the command line run
as the service account; the `yggdrasil-server` package installs it):

```sh
yggdrasil-admin devices add laptop --role operator --key-file laptop.pub
```

Back on the device, check the server's host key the safe way (compare the
fingerprint the server shows for itself with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
before trusting it), then save the server and try it:

```sh
ssh-keyscan -t ed25519 <server> | ssh-keygen -lf -       # compare with the server's own
ssh-keyscan -t ed25519 <server> >> ~/.ssh/known_hosts    # only once they match
yggdrasil servers add lab <account>@<server> --identity ~/.ssh/yggdrasil_device
yggdrasil servers test lab
```

The first server saved becomes the default: from then on the window and every
command use it (`--server local` for this computer's own service). Picking
another on the window's Servers page makes that one the default.

**A key with a passphrase** has to be unlocked before anything connects: the
window's Unlock box (or `ssh-add`) puts it in ssh-agent until you log out. The
window never asks ssh to prompt; the command line, in a terminal, may ask for
the passphrase itself. Neither ever logs in with a password.

## Changing or removing a device

```sh
yggdrasil devices role laptop viewer
yggdrasil devices remove laptop
```

Either one closes the device's open connections at once, and every new
connection is checked against the list again. That matters because `ssh` keeps
one shared connection open for ten minutes (so the window's frequent requests
don't each log in): new sessions on it skip sshd's key check, but not the
service's. To drop that shared connection on the device itself:
`ssh -O exit -o ControlPath=$XDG_RUNTIME_DIR/yggdrasil-ssh/%C <account>@<server>`.

## What travels, and what stays where

- Everything between a device and the server is inside SSH, typed passwords
  included; they're still never stored ([Trust boundaries](trust-boundaries.md)).
- A device keeps only its key and `~/.config/yggdrasil/servers.json` (where its
  servers are; 0600 in a 0700 folder). The shared connection's socket lives in
  `$XDG_RUNTIME_DIR/yggdrasil-ssh/` (0700, used only when it's yours and private).
- The server keeps everything else: the database, the fleet keys that log in to
  your hosts, `known_hosts`, the heartwood key and the saplings.

## Setting up the server

Done once, as root, on a dedicated internal machine running Fedora (not one
reachable from the internet). Build the packages on a Fedora machine with
[`contrib/rpm/build-rpm.sh`](../contrib/rpm/build-rpm.sh); they land in
`target/rpm/`. Copy `yggdrasil-cli` and `yggdrasil-server` to the server, then:

```sh
dnf install ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm
systemctl enable --now yggdrasild
```

To update: build again, copy, `dnf upgrade` the same files. The service
restarts by itself and keeps its data and devices. A package's release ends in
the build ID the Status page shows (`rpm -q yggdrasil-server`).

A server installed before 2026-11-30 runs the service as `yggdrasil`, with its
data in `/var/lib/yggdrasil`. Update it once with
[`contrib/rpm/move-to-ratatoskr.sh`](../contrib/rpm/move-to-ratatoskr.sh)
instead (as root, with the new `yggdrasil-cli` and `yggdrasil-server`): it backs
the data up, installs the packages, moves the data and removes the old account.
Then, on each device, save the server again under the same name with the
account `ratatoskr` (`yggdrasil servers add <name> ratatoskr@<server> --identity
<key>`, or the Servers page), which replaces it, and install `yggdrasil-cli`
there with `dnf install`, since the command line's package had a different name
before.

On a desktop, the window: `dnf install ./yggdrasil-cli-*.rpm ./yggdrasil-gui-*.rpm`.
`yggdrasil-gui` puts it in the menu (Yggdrasil, under System) with its icon,
and brings what it loads when it runs (Vulkan, Wayland or X11, fontconfig);
`yggdrasil-cli` is the command line, which every device needs too. Window and
server must be the same build: update them together.

`yggdrasil-server` is the rest, from [`contrib/rpm/`](../contrib/rpm/)
(tested on Fedora 44 with SELinux enforcing):

- A system account, `ratatoskr` (home `/var/lib/ratatoskr`; named after the
  squirrel who carries messages up and down Yggdrasil): no password, a
  normal shell (sshd runs the forced command through it), its own `~/.ssh`
  (0700; a one-line SELinux rule labels it so sshd may read it).
- Ansible, its POSIX collection, `ssh`, sshd and `sshpass` (for logging in to
  a new host once with a password) as dependencies; the programs in `/usr/bin`,
  owned by root, so the service can run them but not change them.
- Yggdrasil's own playbooks in `/usr/share/yggdrasil/playbooks`: always listed,
  read only, updated with the package. Your own go in
  `/var/lib/ratatoskr/playbooks` (made for you, and your playbook folder until
  you pick others), where the window can edit them. Your probes go in
  `/var/lib/ratatoskr/probes` (made for you too).
- The service as a systemd **system** service (`yggdrasild.service`) running as
  that account, with `UMask=0077`, `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, no capabilities, and write access only to its own
  folder. Its paths are in `/usr/lib/yggdrasil/server.env`, among them
  `YGG_AUTHORIZED_KEYS`, so `yggdrasil devices` keeps the account's
  `authorized_keys` in step. It doesn't start until you enable it.
- sshd, for that account only (`/etc/ssh/sshd_config.d/45-yggdrasil.conf`):

  ```
  Match User ratatoskr
      AuthenticationMethods publickey
      ForceCommand /usr/bin/yggdrasil bridge --socket /run/ratatoskr/yggdrasil.sock
      ExposeAuthInfo yes
      DisableForwarding yes
      PermitTTY no
      PermitTunnel no
      PermitUserRC no
  ```

  Installing reloads sshd, if `sshd -t` approves. The block ends with its file,
  so nothing changes for any other account.
- `yggdrasil-admin`: the command line run as the service account, for what only
  the server may do, like adding devices. Run it as root: it reads a
  `--key-file` itself, so the key can be anywhere root can read. On the server,
  every command goes through it (plain `yggdrasil` there has no service to
  reach): `sudo yggdrasil-admin init` sets up secrets, and `sudo
  yggdrasil-admin setup` the defaults for new hosts (an admin device can run
  `yggdrasil setup` instead).

Removing the packages leaves the account and its data in `/var/lib/ratatoskr`.

After installing: add a device (above; the window's Servers page walks you
through it), then add your hosts from the window.
For each, Add host checks its host key with you and puts Yggdrasil's own key on
it with a password typed once ([ADR 0006](adr/0006-yggdrasils-own-key-and-new-host-keys.md)).

Not in the packages: a firewall that lets SSH in from your own network only.
