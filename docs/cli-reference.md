# Command-line reference

Part of [How Yggdrasil works](how-it-works.md). [Command line](cli.md) is the
short table of commands and the requests behind them; this page is the long
version: every command and subcommand of `yggdrasil`, with what it does, who may
run it, its options, examples and what they print, and what its errors mean. It
repeats itself on purpose, so each command's entry stands on its own.

Every example uses the same made-up setup (documentation addresses and
example names), described under [The examples](#the-examples). Output is shown
as the command prints it; times, fingerprints and counts will be yours.

## Contents

- [Before you start](#before-you-start): the examples, roles, where to run, exit codes, picking hosts, choosing the server, getting help
- [`init`](#yggdrasil-init) · [`setup`](#yggdrasil-setup) · [`status`](#yggdrasil-status) · [`secret`](#yggdrasil-secret)
- [`inventory`](#yggdrasil-inventory): add, scan, list, name, group, exposure, hostkey, export, import, rm, ansible
- [`health`](#yggdrasil-health): latest, check, show, missed, probe, report
- [`run`](#yggdrasil-run) · [`adhoc`](#yggdrasil-adhoc) · [`runs`](#yggdrasil-runs): list, show, log, cancel, retry
- [`playbook`](#yggdrasil-playbook): list, dirs, add, remove
- [`probes`](#yggdrasil-probes): list, show, check, hosts, add, update, remove, history
- [`extensions`](#yggdrasil-extensions): list, check, add, remove
- [`certs`](#yggdrasil-certs): list, watch, unwatch, check · [`ca`](#yggdrasil-ca): show, cert, create, sign
- [`schedules`](#yggdrasil-schedules): list, run, system
- [`abom`](#yggdrasil-abom): list, scan, show · [`vulns`](#yggdrasil-vulns): list, check, show · [`docker`](#yggdrasil-docker): list, report-images
- [`accept`](#yggdrasil-accept): list, add, remove
- [`servers`](#yggdrasil-servers): list, add, remove, default, test · [`devices`](#yggdrasil-devices): list, add, role, remove
- [`key`](#yggdrasil-key): show, make, install, rotate · [`bridge`](#yggdrasil-bridge)
- [`yggdrasil-admin`](#yggdrasil-admin) · [`yggdrasil-inventory`](#yggdrasil-inventory-1) · [`yggdrasild`](#yggdrasild)
- [Recipes](#recipes): common jobs from start to finish
- [When a command fails](#when-a-command-fails)

---

## Before you start

### The examples

| What | In the examples |
|---|---|
| The server | `lab`: its service account `ratatoskr@ygg.example.lan` |
| This device | `laptop` (an admin device), its key `~/.ssh/ygg_device` |
| Hosts | `nas.example.lan` (192.0.2.10, root, groups lan and storage) · `web1.example.lan` (192.0.2.11, root, lan) · `media.example.lan` (192.0.2.26, root, lan and docker; runs Docker) · `proxmox.example.lan` (192.0.2.20, signs in as `admin` with sudo; lan and appliances) · `vps.example.com` (198.51.100.7, root, reachable from the internet) |
| Yggdrasil's own key | `yggdrasil-20261201-091500` |
| Your CA | `Home Lab CA`, for `example.lan` |

### Who may run what

The server knows each device by its key and gives it a role; the command line
asks the server, and the server refuses what the role doesn't allow.

| Role | May |
|---|---|
| Viewer | Look at everything: hosts, health, runs, playbooks, probes, certificates, the ABOM, vulnerabilities, Docker, accepted risks, schedules, Yggdrasil's key |
| Operator | Also run what's there: playbooks (only the ones listed, setting only what their forms offer), health checks, scans, vulnerability and certificate checks, probes' Check now, schedules' Run now; cancel and retry runs |
| Admin | Also change things: hosts, groups, playbooks and their folders, probes, schedules, settings, accepted risks, devices, Yggdrasil's key, watched names, your CA; run ad-hoc commands |
| Server only | On the server itself, as the service account (`sudo yggdrasil-admin …`): add devices, add or remove extensions, read Ansible's inventory, and the callbacks playbooks make |

Each entry below says which role it needs. A refusal looks like this:

```console
$ yggdrasil inventory rm 192.0.2.11
Error: laptop is an operator: that needs an admin device
```

### Where to run it

- **On a device** (your desktop or laptop, with `yggdrasil-cli`): every command
  goes to the server over SSH, as your device. Save the server once with
  `yggdrasil servers add` (see [`servers`](#yggdrasil-servers)).
- **On the server**: `sudo yggdrasil-admin <command>` runs the same command as
  the service account, with nothing refused. Use it for what only the server
  may do: adding devices, extensions, the master key and secrets.
- `init` and `secret` never travel: the master key and secrets stay on the
  server. Run from a device, they say so and what to run on the server instead.

### Exit codes

| Code | Means |
|---|---|
| 0 | It worked (for `run` and `adhoc`: the run succeeded) |
| 1 | It didn't: the message after `Error:` says why. For `run` and `adhoc`, the run failed or was partial |
| 2 | The command line itself was wrong (an unknown option, a missing argument): the usage is printed |

### Picking hosts

Wherever a command takes hosts (`-l`, `inventory group`, `key install`,
`probes hosts`), each can be:

| Form | Example | Means |
|---|---|---|
| An IP | `192.0.2.10` | That host |
| A full name | `nas.example.lan` | The host with that display name |
| A short name | `nas` | The part before the first dot |
| A group | `lan` | Every host in it |
| A wildcard | `'web*'`, `'*.example.lan'` | Every host whose name matches (quote it, so the shell leaves the `*`) |
| An exclusion (`-l` and `adhoc` only) | `'lan:!web1'` | Every host in lan except web1 |

Several are separated by spaces (`inventory group`, `key install`,
`probes hosts`) or commas (`-l`, `adhoc`).

### Choosing the server

Every command takes `--server <name>` to pick a saved server for that command;
`--server local` means the service on this computer.

```console
$ yggdrasil --server lab status
$ yggdrasil --server local health
```

Without it, the command line uses, in order:

1. `$YGG_SERVER`, if it's set: `YGG_SERVER=lab yggdrasil health`
2. the saved default (`yggdrasil servers default lab`)
3. the service on this computer

The window makes the same choice, and a server picked on its Servers page
becomes the default here too.

### Getting help

```console
$ yggdrasil --help                 every command, one line each
$ yggdrasil inventory --help       one command, its subcommands and examples
$ yggdrasil inventory add -h       a short summary
$ yggdrasil --version
yggdrasil 0.1.0 (build 28bb60bd19ab)
```

The build ID must match the server's: `yggdrasil status` says whether it does.

---

## `yggdrasil init`

**Does:** creates the master key that encrypts every secret, once.
**Who:** the server only. **Where:** on the server: `sudo yggdrasil-admin init`.

```text
yggdrasil init
```

No options. It refuses if the key already exists.

```console
$ sudo yggdrasil-admin init
Master key created: /var/lib/ratatoskr/.treeroot/heartwood.key
Public key: age1qz6x0l3d0m8yq7n6m2r2y4v6t3u9h0w8k5e2c7f4a1s9d3g6j8l0p2q4r6

Back this file up somewhere offline. Without it, every secret is unrecoverable.

Next, with the service running, choose the defaults for new hosts: run `sudo yggdrasil-admin setup` on this server, or `yggdrasil setup` on an admin device.
```

Run again:

```console
$ sudo yggdrasil-admin init
Error: master key /var/lib/ratatoskr/.treeroot/heartwood.key already exists; refusing to overwrite it
```

From a device:

```console
$ yggdrasil init
Error: secrets and their master key are kept on the server, lab (ratatoskr@ygg.example.lan), and never leave it: sign in to it and run `sudo yggdrasil-admin init`
```

Only `secret` needs the master key; everything else works without one.

---

## `yggdrasil setup`

**Does:** shows or saves your defaults for new hosts: who they sign in as,
which key, which groups, and your home networks. Nothing is built in: a fresh
server has none, and defaults are only ever offered, never used without asking.
**Who:** everyone may show them; admins may change them. **Where:** anywhere.

```text
yggdrasil setup [--user USER] [--key PATH] [--group GROUP]... [--network CIDR]... [--show] [--clear]
```

| Option | Means |
|---|---|
| `--user USER` | Default login user (`root`, `admin`) |
| `--key PATH` | Default private key, a path on the server (`~/.ssh/yggdrasil-20261201-091500`) |
| `--group GROUP` | A default group; repeat for several |
| `--network CIDR` | A home network (`192.0.2.0/24`); repeat for several |
| `--show` | Only show what's saved |
| `--clear` | Forget every default |

With no options, at a terminal, it shows what it finds (users and keys your
hosts already use, the keys on the server, the networks it's on) and asks for
each.

Show them:

```console
$ yggdrasil setup --show
Login user   root
Key          ~/.ssh/yggdrasil-20261201-091500
Groups       lan
Networks     192.0.2.0/24
```

Save them in one go:

```console
$ yggdrasil setup --user root --key ~/.ssh/yggdrasil-20261201-091500 --group lan --network 192.0.2.0/24
Saved. Adding a host offers these first (Enter takes them); nothing is used without asking.
Login user   root
Key          ~/.ssh/yggdrasil-20261201-091500
Groups       lan
Networks     192.0.2.0/24
```

Forget them:

```console
$ yggdrasil setup --clear
Defaults cleared: everything is asked for, with suggestions.
$ yggdrasil setup --show
Login user   (none: always asked)
Key          (none: always asked)
Groups       (none)
Networks     (none)
```

---

## `yggdrasil status`

**Does:** Yggdrasil's own health: the service and its build, the database,
Ansible, and the permissions of every file it depends on, with the command that
fixes any that are wrong.
**Who:** everyone. **Where:** anywhere.

```text
yggdrasil status
```

```console
$ yggdrasil status
Service
  version    0.1.0 (protocol v3, build 28bb60bd19ab)
  this CLI   build 28bb60bd19ab, the same as the service
  machine    ygg, Fedora Linux 45 (Server Edition)
  up for     3d  (pid 912, user ratatoskr)
  runs       0 in progress
  checks     Every 5 minutes (Schedules page, built in), last round 2m ago

Database
  file       /var/lib/ratatoskr/yggdrasil.redb  (14M)
  schema     v2
  holds      5 hosts, 4 groups, 5 health records, 212 runs, 18304 log events
  secrets    2

Ansible
  core       2.22.1
  posix      2.2.2
  inventory  /usr/bin/yggdrasil-inventory
  playbooks  /usr/share/yggdrasil/playbooks (14)
  playbooks  /var/lib/ratatoskr/playbooks (3)

Files and permissions, on the server
  ok    Service socket           600  /run/ratatoskr/yggdrasil.sock
  ok    Database folder          700  /var/lib/ratatoskr
  ok    Database                 600  /var/lib/ratatoskr/yggdrasil.redb
  ok    Master key folder        700  /var/lib/ratatoskr/.treeroot
  ok    Master key               600  /var/lib/ratatoskr/.treeroot/heartwood.key
  ok    Secrets folder           700  /var/lib/ratatoskr/saplings
  ok    SSH folder               700  /var/lib/ratatoskr/.ssh
  ok    Devices' keys            600  /var/lib/ratatoskr/.ssh/authorized_keys
  ok    SSH key, used by 5 hosts 600  /var/lib/ratatoskr/.ssh/yggdrasil-20261201-091500
  ok    Known hosts              600  /var/lib/ratatoskr/.ssh/known_hosts
  ok    Inventory script         755  /usr/bin/yggdrasil-inventory

Everything is in order.
```

What to look for:

- **`this CLI … DIFFERENT from the service`**: this computer's `yggdrasil` and
  the server's were built from different sources. Install the same packages on
  both and restart the service (`sudo systemctl restart yggdrasild`).
- **`FIX`** lines: a file whose permissions are wrong, with the `chmod` that
  fixes it on the line under it.
- **`posix not installed`**: Ansible's `ansible.posix` collection is missing,
  and every run fails until it's there (the server package requires it).

---

## `yggdrasil secret`

**Does:** keeps encrypted secrets (API tokens and the like) on the server, each
in an age-encrypted file unlocked by the master key. Login passwords are never
stored here or anywhere: Ansible asks for those (`-k`, `-K`).
**Who:** the server only. **Where:** on the server: `sudo yggdrasil-admin secret …`.
From a device it says so:

```console
$ yggdrasil secret list
Error: secrets and their master key are kept on the server, lab (ratatoskr@ygg.example.lan), and never leave it: sign in to it and run `sudo yggdrasil-admin secret list`
```

Names are 1 to 128 of `a-z 0-9 _ - .`, not starting with a dot:
`proxmox.api-token`, `cloudflare.token`.

### `yggdrasil secret set`

**Does:** stores a secret, replacing one with the same name. The value is never
an argument (it would end up in shell history): it's typed at a hidden prompt
(twice), piped in, or read from a file.

```text
yggdrasil secret set <NAME> [--file FILE]
```

| Option | Means |
|---|---|
| `--file FILE` | Read the value from this file instead of asking |

```console
$ sudo yggdrasil-admin secret set proxmox.api-token
Value for `proxmox.api-token`:
Again:
Stored `proxmox.api-token`.

$ printf %s "$TOKEN" | sudo yggdrasil-admin secret set proxmox.api-token
Stored `proxmox.api-token`.

$ sudo yggdrasil-admin secret set cloudflare.token --file token.txt
Stored `cloudflare.token`.
```

A trailing newline in piped input is dropped. An empty value is refused
(`refusing to store an empty secret`); a bad name is refused with the rules
above.

### `yggdrasil secret get`

**Does:** prints a secret. `--reveal` is required, so one is never printed by
accident.

```text
yggdrasil secret get <NAME> --reveal
```

```console
$ sudo yggdrasil-admin secret get proxmox.api-token
Error: add --reveal to print `proxmox.api-token` to the terminal

$ sudo yggdrasil-admin secret get proxmox.api-token --reveal
PVEAPIToken=automation@pve!ygg=0d3c…

$ TOKEN=$(sudo yggdrasil-admin secret get proxmox.api-token --reveal)
```

Piped or captured, it's the value exactly, with no newline added.

### `yggdrasil secret list`

**Does:** lists secret names, never values.

```console
$ sudo yggdrasil-admin secret list
cloudflare.token
proxmox.api-token
```

With none stored, at a terminal: `No secrets yet. Store one: yggdrasil secret set <name>`.

### `yggdrasil secret rm`

**Does:** deletes a secret.

```console
$ sudo yggdrasil-admin secret rm cloudflare.token
Removed `cloudflare.token`.
```

---

## `yggdrasil inventory`

**Does:** the hosts Yggdrasil manages. Each host is keyed by its IP (what
Ansible connects to) and shown as `name (ip)`. Ansible reads the inventory
through `yggdrasil-inventory`.

### `yggdrasil inventory add`

**Does:** adds a host. **Who:** admins.

```text
yggdrasil inventory add <IP> [--name NAME] [--user USER] [--key PATH] [--group GROUP]... [--defaults]
```

| Option | Means |
|---|---|
| `--name NAME` | Display name: `nas.example.lan` |
| `--user USER` | Who Ansible and Yggdrasil sign in as: `root`, or an account with sudo |
| `--key PATH` | The private key, a path on the server (only the path is stored) |
| `--group GROUP` | A group to put it in; repeat for several. Letters, digits and `_` |
| `--defaults` | Take your saved defaults (`yggdrasil setup`) for anything not given, without asking |

Anything not given is asked for at a terminal, with suggestions (your defaults,
what your hosts already use, the server's keys). Without a terminal (a script),
give `--user` and `--key`; groups are left empty when you have no default
groups.

```console
$ yggdrasil inventory add 192.0.2.10 --name nas.example.lan --user root --key ~/.ssh/yggdrasil-20261201-091500 --group lan --group storage
Added nas.example.lan (192.0.2.10)

$ yggdrasil inventory add 192.0.2.11 --name web1.example.lan --defaults
Added web1.example.lan (192.0.2.11)
```

Asked at a terminal:

```console
$ yggdrasil inventory add 192.0.2.26 --name media.example.lan
Who does it sign in as?
  in use: root (4 hosts), admin (1 host)
  1) root   (your default)
  2) admin
Number, or type one [root]:
Which private key? (empty: ssh's own default keys)
  1) ~/.ssh/yggdrasil-20261201-091500   (your default)
Number, or type one [~/.ssh/yggdrasil-20261201-091500]:
Which groups? Separated by commas (empty: none).
  in use: lan (4 hosts), storage (1 host), appliances (1 host)
Number, or type one [lan]: lan,docker
Added media.example.lan (192.0.2.26)
```

A new machine with no key on it yet: add it, then put Yggdrasil's key on it
(see [`key install`](#yggdrasil-key-install)), or run first-time setup:

```console
$ yggdrasil run first-time-server-setup -l 192.0.2.60 -e ssh_key=yggdrasil-20261201-091500 -k
```

Errors:

| Message | Means |
|---|---|
| `Which private key? … Give --key …, or run it at a terminal to be asked.` | No terminal to ask at: give `--key` |
| `no key file …` | The key path doesn't exist on the server |
| `invalid value 'nas' for '<IP>'` | The first argument must be an IP; the name goes in `--name` |
| `group … must start with a letter or _ …` | Groups are letters, digits and `_` (`home_lab`, not `home-lab`) |

### `yggdrasil inventory list`

**Does:** every host, with its login user, groups and latest health. **Who:** everyone.

```console
$ yggdrasil inventory list
nas.example.lan (192.0.2.10)      root   lan,storage      ok
web1.example.lan (192.0.2.11)     root   lan              ok
proxmox.example.lan (192.0.2.20)  admin  appliances,lan   degraded
media.example.lan (192.0.2.26)    root   docker,lan       ok
vps.example.com (198.51.100.7)    root   internet_facing  ok

5 hosts
```

Empty: `No hosts yet. Add one: yggdrasil inventory add <ip>`.

### `yggdrasil inventory name`

**Does:** sets or clears a host's display name. **Who:** admins.

```text
yggdrasil inventory name <IP> [NAME]
```

```console
$ yggdrasil inventory name 192.0.2.10 nas.example.lan
nas.example.lan (192.0.2.10)

$ yggdrasil inventory name 192.0.2.10
192.0.2.10
```

The second clears it: the host is then shown by its IP.

### `yggdrasil inventory group`

**Does:** puts hosts in a group, or takes them out. **Who:** admins.

```text
yggdrasil inventory group <GROUP> add|remove <HOSTS>...
```

Hosts as [Picking hosts](#picking-hosts) describes.

```console
$ yggdrasil inventory group appliances add proxmox nas
Added to appliances: proxmox.example.lan (192.0.2.20), nas.example.lan (192.0.2.10).

$ yggdrasil inventory group appliances add proxmox
In appliances already: proxmox.example.lan (192.0.2.20).

$ yggdrasil inventory group web add 'web*'
Added to web: web1.example.lan (192.0.2.11).

$ yggdrasil inventory group appliances remove nas
Taken out of appliances: nas.example.lan (192.0.2.10).

$ yggdrasil inventory group appliances remove nas
Not in appliances already: nas.example.lan (192.0.2.10).
```

Errors: `no host matches nas2 (a name, short name, IP, group or * wildcard)`;
`group `home-lab` must start with a letter or `_` and contain only letters, digits and `_``.

### `yggdrasil inventory exposure`

**Does:** shows or sets how a host can be reached from the internet, which ranks
its vulnerabilities: a vulnerable package listening on an exposed port is an
"exposed service" and alerts sooner. **Who:** everyone may show it; admins set it.

```text
yggdrasil inventory exposure <IP> [internal | public | PORTS]
```

| Value | Means |
|---|---|
| `internal` | Not reachable from the internet (outbound only) |
| `public` | Every port it has open can be reached (a VPS, a DMZ host) |
| `PORTS` | Only these ports are forwarded to it: `32400`, `443,8443` |

It's stored as the `internet_facing` group plus an `exposed_ports` host
variable, so playbooks can target `-l internet_facing`.

```console
$ yggdrasil inventory exposure 192.0.2.10
nas.example.lan (192.0.2.10): reachable from the internet: nothing (internal only)

$ yggdrasil inventory exposure 192.0.2.26 32400
media.example.lan (192.0.2.26): reachable from the internet: only port 32400 (forwarded)

$ yggdrasil inventory exposure 192.0.2.11 443,8443
web1.example.lan (192.0.2.11): reachable from the internet: only ports 443, 8443 (forwarded)

$ yggdrasil inventory exposure 198.51.100.7 public
vps.example.com (198.51.100.7): reachable from the internet: every open port

$ yggdrasil inventory exposure 192.0.2.11 internal
web1.example.lan (192.0.2.11): reachable from the internet: nothing (internal only)
```

Error: `` `banana` isn't a port (1 to 65535), internal or public ``.

### `yggdrasil inventory hostkey`

**Does:** shows the SSH host keys a host offers and whether the server trusts
them, or trusts one you've compared with the host's own. Yggdrasil never trusts
a host key on its own. **Who:** admins.

```text
yggdrasil inventory hostkey <IP> [--trust SHA256:…]
```

| Option | Means |
|---|---|
| `--trust FINGERPRINT` | Trust this key, once it matches what the host itself shows |

```console
$ yggdrasil inventory hostkey 192.0.2.60
192.0.2.60 offers:
  ssh-ed25519            SHA256:7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE

None of them is trusted yet. On the host's console (not over SSH), run:
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
If the fingerprint matches, trust it:
  yggdrasil inventory hostkey 192.0.2.60 --trust SHA256:7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE

$ yggdrasil inventory hostkey 192.0.2.60 --trust SHA256:7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE
Trusted SHA256:7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE for 192.0.2.60.
192.0.2.60 offers:
  ssh-ed25519            SHA256:7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE  trusted
```

A fingerprint it isn't offering is refused:
`192.0.2.60 isn't offering a key with the fingerprint SHA256:… now; check it again`.
A key that differs from one already trusted is never replaced: if a host was
reinstalled, take its old line out of the service account's `known_hosts` on
the server first.

### `yggdrasil inventory scan`

**Does:** finds the machines in a range that answer SSH, to add several at
once: each one's name, host key and whether it's added already. Without
`--add` it trusts and adds nothing. **Who:** admins.

```text
yggdrasil inventory scan <RANGE> [--add [--user USER] [--key PATH] [--group GROUP]... [--defaults]]
```

| Option | Means |
|---|---|
| `--add` | Then add some of them (needs a terminal: see below) |
| `--user`, `--key`, `--group`, `--defaults` | How the hosts added sign in, and their groups, as for [`inventory add`](#yggdrasil-inventory-add); asked when not given |

A range is an IPv4 network (at most a /22: 1024 addresses), a span
(`192.0.2.10-192.0.2.60`, or `192.0.2.10-60`) or one address. A network's
first and last addresses (network and broadcast) are left out. The scan
connects to port 22 on every address, which an intrusion detection system may
report. Names come from the server's resolver (/etc/hosts, then DNS).

```console
$ yggdrasil inventory scan 192.0.2.0/24
Scanning 254 addresses in 192.0.2.0/24 for SSH (port 22)…
4 of 254 addresses in 192.0.2.0/24 answer SSH:

    #  IP          NAME             HOST KEY                                                         STATE
    1  192.0.2.2   ygg.example.lan  ssh-ed25519 SHA256:Lq2v8dJ0mZcR5nYt3kXw1aHfB7sE9uG4oP6iT0yNc8M  this server
    2  192.0.2.10  nas.example.lan  ssh-ed25519 SHA256:7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE  new
    3  192.0.2.11  vps.example.lan  ssh-ed25519 SHA256:Xc4nP9wQ2eL7tR1yU5iO3aS6dF8gH0jK2lZ4xC6vB8n  added, key trusted
    4  192.0.2.40  -                -                                                                Port 22 answered, but not as SSH
```

`Nothing in 192.0.2.0/24 answered on port 22 (254 addresses tried).` when
nothing does.

With `--add`, after the table it asks which to add (numbers, spans like `2-5`,
or IPs; Enter for every new one), then whether their host keys match what each
host shows on its console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`):
only a yes trusts them, each the key shown, and a key that changed since the
scan is refused and that host left out. Then it asks how they sign in, adds
them and gives the command for Yggdrasil's key:

```console
$ yggdrasil inventory scan 192.0.2.0/24 --add --user root --group lan
…
Add which? Numbers or IPs, separated by commas [all 1 new]:
Compare each one's host key above with what the host itself shows, on its console (not over SSH):
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
Does it match? Trust it [y/N]: y

Added nas.example.lan (192.0.2.10)

To put Yggdrasil's key on them, signing in once with a password:
  yggdrasil key install 192.0.2.10            (or --via <an account with sudo>)
```

Without a terminal, `--add` refuses: a host key needs comparing by a person.
Add hosts one at a time then (`inventory add`, then `inventory hostkey --trust`). A range over the limit, or an IPv6 one, is refused:
`198.51.100.0/21 has 2048 addresses; a scan tries at most 1024 (a /22)`,
`Network scans are for IPv4: add IPv6 hosts one at a time`.

### `yggdrasil inventory export`

**Does:** writes every host and group as YAML, the format `inventory import`
reads, to edit as text and load back. **Who:** admins.

```text
yggdrasil inventory export [FILE] [--force]
```

| Option | Means |
|---|---|
| `FILE` | Where to write it; to the screen without one |
| `--force` | Replace the file if it exists |

```console
$ yggdrasil inventory export
# Yggdrasil inventory, exported 2026-12-15 09:12 (`yggdrasil inventory export`).
#
# Each host is keyed by its IP; `name` is the display name shown as `name (ip)`.
# Edit, then load it back with:  yggdrasil inventory import <this file>
#
# Import adds hosts and updates the fields written here. It never deletes: a host
# taken out of this file stays (remove it with `yggdrasil inventory rm <ip>`), a
# field taken out keeps its value, and a group taken off a host stays on it.

groups:
  lan:
    hosts:
      192.0.2.10:
        name: nas.example.lan
        ansible_user: root
        ssh_key: /var/lib/ratatoskr/.ssh/yggdrasil-20261201-091500
…

$ yggdrasil inventory export ~/inventory.yaml
Wrote 5 hosts to /home/you/inventory.yaml. Load edits back with: yggdrasil inventory import /home/you/inventory.yaml

$ yggdrasil inventory export ~/inventory.yaml
Error: /home/you/inventory.yaml already exists; add --force to replace it
```

The file is written on the computer you run it on.

### `yggdrasil inventory import`

**Does:** adds and updates hosts and groups from a YAML file. It never deletes:
a host taken out of the file stays until `inventory rm`. **Who:** admins.

```text
yggdrasil inventory import <FILE>
```

```console
$ yggdrasil inventory import ~/inventory.yaml
1 host added, 4 updated, 4 groups.
```

The format is in [Hosts](workflows/hosts.md) ("Inventory files"); the easiest
start is a file `inventory export` wrote.

### `yggdrasil inventory rm`

**Does:** removes a host, with its health, ABOM and Docker records. Its runs
stay. **Who:** admins.

```text
yggdrasil inventory rm <IP>
```

```console
$ yggdrasil inventory rm 192.0.2.60
Removed test.example.lan (192.0.2.60), with its health, ABOM and Docker records.

$ yggdrasil inventory rm 192.0.2.60
Error: no host 192.0.2.60
```

### `yggdrasil inventory ansible`

**Does:** prints what Ansible sees: the same JSON as `yggdrasil-inventory --list`
(or `--host`). **Who:** the server only (`sudo yggdrasil-admin inventory ansible`).

```text
yggdrasil inventory ansible [--host IP]
```

```console
$ sudo yggdrasil-admin inventory ansible --host 192.0.2.11
{
  "ansible_ssh_private_key_file": "/var/lib/ratatoskr/.ssh/yggdrasil-20261201-091500",
  "ansible_user": "root",
  "exposed_ports": [
    443,
    8443
  ],
  "ygg_name": "web1.example.lan"
}

$ sudo yggdrasil-admin inventory ansible
{
  "_meta": {
    "hostvars": {
      "192.0.2.10": { … },
      …
    }
  },
  "all": { "children": ["appliances", "docker", "lan", "storage", "ungrouped"] },
  "lan": { "children": [], "hosts": ["192.0.2.10", "192.0.2.11", "192.0.2.20", "192.0.2.26"], "vars": {} },
  …
}
```

---

## `yggdrasil health`

**Does:** each host's latest health check, or checks now. The service checks
every host every 5 minutes (the built-in Health checks schedule): whether SSH
answers and the host key matches, uptime, load (as a share of its CPUs; not for
containers, which see their host's), memory, disk use, whether it's a
container, and whether it can run unattended (root, or sudo with no password,
which schedules need). A filesystem at 90% or more marks it degraded; mounts
under `/mnt` are listed but never count.
**Who:** everyone may look; operators may check.

| Status | Means |
|---|---|
| `ok` | Answered, nothing wrong |
| `degraded` | Answered, but a filesystem is 90% full or more |
| `unreachable` | No answer (off, wrong address, a firewall) |
| `auth failed` | It answered but refused the key |
| `host key unknown` | The server doesn't trust its host key yet: [`inventory hostkey`](#yggdrasil-inventory-hostkey) |
| `HOST KEY CHANGED` | It offered a different key than the trusted one: find out why before anything else |
| `error` | The check itself failed (timed out, or its output couldn't be read) |

### `yggdrasil health`

**Does:** the latest result for every host.

```console
$ yggdrasil health
nas.example.lan (192.0.2.10)      ok                2m ago    up 41d · load 3% (4 CPUs) · mem 5.1 / 16 GB · fullest / 62%
web1.example.lan (192.0.2.11)     ok                2m ago    up 12d · load 1% (2 CPUs) · mem 0.9 / 4.0 GB · fullest / 38%
proxmox.example.lan (192.0.2.20)  degraded          2m ago    / 93% full
media.example.lan (192.0.2.26)    ok                2m ago    up 6d · load 22% (8 CPUs) · mem 11 / 32 GB · fullest /var 71%
vps.example.com (198.51.100.7)    ok                2m ago    up 88d · load 2% (1 CPU) · mem 0.6 / 1.0 GB · fullest / 44%
```

### `yggdrasil health check`

**Does:** checks every host now (or one) and prints the results. **Who:** operators.

```text
yggdrasil health check [IP]
```

```console
$ yggdrasil health check
Checking all hosts…
nas.example.lan (192.0.2.10)      ok                0s ago    up 41d · load 3% (4 CPUs) · mem 5.1 / 16 GB · fullest / 62%
…

$ yggdrasil health check 192.0.2.11
Checking 192.0.2.11…
web1.example.lan (192.0.2.11)     ok                0s ago    up 12d · load 1% (2 CPUs) · mem 0.9 / 4.0 GB · fullest / 38%
```

A host that's off:

```console
$ yggdrasil health check 192.0.2.11
Checking 192.0.2.11…
web1.example.lan (192.0.2.11)     unreachable       0s ago    Connection refused (os error 111)
```

### `yggdrasil health show`

**Does:** everything from one host's latest check, every filesystem included.

```text
yggdrasil health show <IP>
```

```console
$ yggdrasil health show 192.0.2.10
nas.example.lan (192.0.2.10)
  status     ok
  checked    2m ago
  latency    1 ms
  uptime     41d
  load       3% 4% 4% of 4 CPUs  (1, 5, 15 min)
  memory     5.1 / 16 GB used

  Filesystems
  MOUNT                  SIZE      USED      FREE   USE
  /                       98G       61G       37G   62%
  /boot                  974M      312M      595M   35%
  /mnt/backup            7.3T      4.1T      3.2T   56%  (mount: not in summary or alerts)

$ yggdrasil health show 192.0.2.60
Error: no host 192.0.2.60
```

A host that's never been checked says `not checked yet; run yggdrasil health check 192.0.2.60`.

### `yggdrasil health missed`

**Does:** what the monitored hosts' health checks missed over a span: each host
that missed checks, with each run of back-to-back misses (when, how many, and
why); the checks missed while one of Yggdrasil's runs was rebooting a host
(maintenance, left out of uptime), by run; and the runs that started then and
ended partial, failed or in an error, with their first problem. The last 24
hours unless told otherwise. Why a check was missed is kept for 30 days; older
days have hourly counts only.

```text
yggdrasil health missed [--day <YYYY-MM-DD | today | yesterday> | --since <24h | 7d>]
```

```console
$ yggdrasil health missed --day yesterday
Mon 14 Dec: 3 of 2520 checks missed. 4 checks during maintenance, not counted.

Missed
  vps.example.com (198.51.100.7)  2 checks
    03:10–03:15  2 checks  Connection timed out
  web1.example.lan (192.0.2.11)  1 check
    17:42  1 check  No route to host (os error 113)

Maintenance
  Run #412  Full update
    nas.example.lan (192.0.2.10)  04:02–04:07  2 checks
    media.example.lan (192.0.2.26)  04:03–04:08  2 checks

Failed runs
  Run #410  Update Docker containers  partial, failed on media.example.lan (192.0.2.26)
    error from registry: toomanyrequests: You have reached your pull rate limit
```

```console
$ yggdrasil health missed --since 7d
Last 7 days: 0 of 18144 checks missed.
Every check was answered.

$ yggdrasil health missed --day 2026-09-01
Tue 1 Sep: 4 of 3744 checks missed.
Older than 30 days, only hourly counts are kept: those spans are whole hours, without reasons.

Missed
  web1.example.lan (192.0.2.11)  4 checks
    Tue 1 Sep, 02:00–03:00  4 checks

$ yggdrasil health missed --day 14-12-2026
Error: `14-12-2026` isn't a date: give YYYY-MM-DD, today or yesterday
```

### `yggdrasil health probe`

**Does:** prints the exact command a health check runs on each host over SSH.
`health-hosts-fallback.yaml` runs the same command through Ansible, so its
results match the service's own. **Who:** anyone; no server needed.

```console
$ yggdrasil health probe
sh -c 'cat /proc/uptime; echo @@; cat /proc/loadavg; echo @@; LC_ALL=C df -P -k … true'
```

### `yggdrasil health report`

**Does:** stores a health check done outside the service, judged exactly like
the service's own: JSON on standard input with `latency_ms`, `connect_error`,
`error`, `rc`, `stdout` and `stderr` (the probe's output).
`health-hosts-fallback.yaml` runs it for you.
**Who:** the server only (it's a playbook's callback).

```text
yggdrasil health report <IP>    (JSON on standard input)
```

```console
$ echo '{"latency_ms": 4, "connect_error": "No route to host", "error": null, "rc": null, "stdout": "", "stderr": ""}' \
    | yggdrasil health report 192.0.2.11
web1.example.lan (192.0.2.11)     unreachable       0s ago    No route to host
```

A report whose output has nothing to read is an error, not "ok":
`the health check's output couldn't be read: it printed nothing`.

---

## `yggdrasil run`

**Does:** runs a playbook through the service and shows it live. Hosts are
reached with their SSH key; if some refuse it, it offers to try just those again
with a password you type (never stored). Ctrl-C stops watching, not the run:
follow it again with `yggdrasil runs log <id>`, stop it with
`yggdrasil runs cancel <id>`.
**Who:** operators may run the playbooks listed, setting only what each one's
form offers; admins may run any playbook, with any variables.

```text
yggdrasil run <PLAYBOOK> [-l HOSTS] [-e VAR]... [-b] [-k] [-K] [-t TAGS] [--skip-tags TAGS] [-C] [-D] [-v]
```

| Option | Means |
|---|---|
| `PLAYBOOK` | A playbook's name from `yggdrasil playbook list` (`check-for-updates`), its file name, or a path on the server |
| `-l, --limit HOSTS` | Only these hosts ([Picking hosts](#picking-hosts)); many playbooks that change things refuse to run without it |
| `-e, --extra-vars VAR` | A variable, `key=value` or JSON; repeat for several |
| `-b, --become` | Run tasks with sudo |
| `-k, --ask-pass` | Ask for the SSH password (the key is still tried first; never stored) |
| `-K, --ask-become-pass` | Ask for the sudo password (never stored) |
| `-t, --tags TAGS` | Only tasks with these tags (comma-separated, or repeat) |
| `--skip-tags TAGS` | Skip tasks with these tags |
| `-C, --check` | Dry run: change nothing, report what would change |
| `-D, --diff` | Show file and template differences |
| `-v, --verbose` | Show command output for tasks that succeeded too, not just failures |

Check for updates on one host:

```console
$ yggdrasil run check-for-updates -l nas
Run #213 started. Ctrl-C stops watching; the run keeps going (stop it with `yggdrasil runs cancel 213`).
  ! Targeting by name: nas → 192.0.2.10

PLAY  Check for updates
TASK  Gathering Facts
  ok          nas.example.lan (192.0.2.10)
TASK  List pending updates (dnf)
  ok          nas.example.lan (192.0.2.10)
TASK  Collect the list
  ok          nas.example.lan (192.0.2.10)
TASK  Report
  ok          nas.example.lan (192.0.2.10): 3 update(s) available: curl, kernel, openssl

RECAP  run #213 succeeded in 14s
  nas.example.lan (192.0.2.10)  ok=3  changed=0  failed=0  unreachable=0  skipped=0  ignored=0
```

A dry run of a full update on a group:

```console
$ yggdrasil run update-and-reboot-if-needed -l lan --check
```

Variables, as `key=value` or JSON:

```console
$ yggdrasil run docker-container-functions -l media -e docker_action=restart -e container=jellyfin
$ yggdrasil run renew-certificates -l 198.51.100.7 -e renew_which=all
$ yggdrasil run get-certificate-from-yggdrasil-ca -l nas -e '{"cert_names": "nas.example.lan, *.nas.example.lan", "cert_dir": "/etc/ssl/yggdrasil"}'
```

A host that signs in as an account whose sudo asks for a password:

```console
$ yggdrasil run check-for-updates -l proxmox
…
TASK  Gathering Facts
  FAILED      proxmox.example.lan (192.0.2.20): Task failed: Missing sudo password

RECAP  run #214 failed in 1s
  proxmox.example.lan (192.0.2.20)  ok=0  changed=0  failed=1  unreachable=0  skipped=0  ignored=0

sudo asked for a password on proxmox.example.lan (192.0.2.20): run it again with -K to be asked for it (never stored).
Error: run #214 failed

$ yggdrasil run check-for-updates -l proxmox -K
BECOME password:
…
```

A new machine that only has a password yet:

```console
$ yggdrasil run first-time-server-setup -l 192.0.2.60 -e ssh_key=yggdrasil-20261201-091500 -k
SSH password:
…
```

Hosts that refuse the key, at a terminal:

```console
2 host(s) refused the SSH key: web1.example.lan (192.0.2.11), 192.0.2.61
Retry them with a password? [y/N] y
SSH password:
```

Errors:

| Message | Means |
|---|---|
| `no playbook `x`: not a file, and not in your playbook directories` | Check the name with `yggdrasil playbook list` |
| `Pick the host(s) with -l, e.g. -l 192.0.2.50` (in the run) | The playbook changes things and wants `-l` |
| `Missing sudo password` | Add `-K` |
| `… isn't one of the playbooks here` | An operator may only run the playbooks listed |

---

## `yggdrasil adhoc`

**Does:** runs one Ansible module on hosts, like `ansible <pattern> -m …`. With
`-a` and no `-m`, runs a command (the `command` module, no shell); with neither,
pings. What each host answers is shown.
**Who:** admins.

```text
yggdrasil adhoc <PATTERN> [-m MODULE] [-a ARGS] [-l HOSTS] [-e VAR]... [-b] [-k] [-K]
```

| Option | Means |
|---|---|
| `PATTERN` | Hosts: `all`, names, short names, groups, IPs, or a pattern like `'lan:!web1'` |
| `-m, --module MODULE` | The module: `ansible.builtin.dnf`, `ansible.builtin.setup` (default `command` with `-a`, else `ping`) |
| `-a, --args ARGS` | Its arguments (for `command`: the command line) |
| `-l, --limit HOSTS` | Narrow the pattern further |
| `-e`, `-b`, `-k`, `-K` | As for [`run`](#yggdrasil-run) |

Ping everything:

```console
$ yggdrasil adhoc all
Run #215 started. Ctrl-C stops watching; the run keeps going (stop it with `yggdrasil runs cancel 215`).

PLAY  Ansible Ad-Hoc
TASK  ansible.builtin.ping
  ok          nas.example.lan (192.0.2.10)
      │ {
      │   "ping": "pong"
      │ }
  ok          web1.example.lan (192.0.2.11)
      │ {
      │   "ping": "pong"
      │ }
…
RECAP  run #215 succeeded in 2s
```

Run a command:

```console
$ yggdrasil adhoc lan -a uptime
…
TASK  ansible.builtin.command
  changed     nas.example.lan (192.0.2.10)
      │  09:14:02 up 41 days,  2:11,  0 users,  load average: 0.12, 0.10, 0.09
…
```

By name, with one left out, and a module with sudo:

```console
$ yggdrasil adhoc nas,web1 -a 'df -h /'
$ yggdrasil adhoc '*.example.lan:!web1' -a uptime
$ yggdrasil adhoc 192.0.2.10 -m ansible.builtin.dnf -a 'name=htop state=present' -b
```

Facts from a module:

```console
$ yggdrasil adhoc nas -m ansible.builtin.setup -a 'filter=ansible_distribution*'
…
TASK  ansible.builtin.setup
  ok          nas.example.lan (192.0.2.10)
      │ {
      │   "ansible_facts": {
      │     "ansible_distribution": "Fedora",
      │     "ansible_distribution_major_version": "45",
      │     "ansible_distribution_version": "45"
      │   }
      │ }
```

A command that fails shows what it printed, or its exit code:

```console
$ yggdrasil adhoc nas -a 'systemctl is-active nginx'
…
  FAILED      nas.example.lan (192.0.2.10): The command exited with a non-zero return code.
      │ inactive
…
$ yggdrasil adhoc nas -a false
…
  FAILED      nas.example.lan (192.0.2.10): The command exited with a non-zero return code.
      │ exit code 1
```

The `command` module runs no shell: pipes, `>` and `$VARS` don't work. For those,
`-m ansible.builtin.shell -a 'df -h | grep /mnt'`.

---

## `yggdrasil runs`

**Does:** past runs: playbooks, ad-hoc commands, scans and checks, each with a
number. **Who:** everyone may look; operators may cancel and retry.

### `yggdrasil runs`

**Does:** the latest runs, newest first.

```text
yggdrasil runs [-n COUNT]
```

| Option | Means |
|---|---|
| `-n, --limit COUNT` | How many (20) |

```console
$ yggdrasil runs -n 6
#215  succeeded    1m ago    2s  ansible.builtin.ping @ all              5 hosts
#214  failed       3m ago    1s  check-for-updates.yaml                  1 host, 1 failed
#213  succeeded    5m ago   14s  check-for-updates.yaml                  1 host
#212  partial      1h ago    4m  update-and-reboot-if-needed.yaml        4 hosts, 1 unreachable
#211  succeeded    5h ago   41s  ABOM scan for vulnerability check #210  5 hosts
#210  succeeded    5h ago   58s  Vulnerability check                     5 hosts
```

Notes at the end of a line: `check mode`, `retry of #N`, `N failed`,
`N unreachable`, `N not monitored left out`.

### `yggdrasil runs show`

**Does:** one run: what ran, with what, each host's tally, and what failed.

```text
yggdrasil runs show <ID>
```

```console
$ yggdrasil runs show 212
Run #212: update-and-reboot-if-needed.yaml
  playbook  /usr/share/yggdrasil/playbooks/update-and-reboot-if-needed.yaml
  options   limit=lan

RECAP  run #212 partial in 4m
  nas.example.lan (192.0.2.10)      ok=9  changed=2  failed=0  unreachable=0  skipped=3  ignored=0
  web1.example.lan (192.0.2.11)     ok=0  changed=0  failed=0  unreachable=1  skipped=0  ignored=0
  …

Full output: yggdrasil runs log 212

$ yggdrasil runs show 999
Error: no run #999
```

### `yggdrasil runs log`

**Does:** replays a run's output; if it's still going, keeps following it.

```text
yggdrasil runs log <ID>
```

```console
$ yggdrasil runs log 213

PLAY  Check for updates
TASK  Gathering Facts
  ok          nas.example.lan (192.0.2.10)
…
RECAP  run #213 succeeded in 14s
```

### `yggdrasil runs cancel`

**Does:** stops a running run (Ctrl-C to Ansible, then harder if needed).

```text
yggdrasil runs cancel <ID>
```

```console
$ yggdrasil runs cancel 216
Cancelling run #216. Follow it with `yggdrasil runs log 216`.

$ yggdrasil runs cancel 213
Error: run #213 isn't running
```

### `yggdrasil runs retry`

**Does:** runs a partial, failed or interrupted playbook or command run again,
with the same settings, on the hosts that failed or were unreachable (on all of
them, when it stopped before saying which). It asks again for the passwords
the run used; they're never stored. Left out, with why: hosts whose host key
isn't trusted, and hosts that refused the key when the run used no password.

```text
yggdrasil runs retry <ID>
```

```console
$ yggdrasil runs retry 212
Run #217 started. Ctrl-C stops watching; the run keeps going (stop it with `yggdrasil runs cancel 217`).
…

$ yggdrasil runs retry 213
Error: run #213 succeeded: nothing to retry

$ yggdrasil runs retry 216
Error: run #216 was cancelled: start it again with yggdrasil run
```

Scans and checks can't be retried this way: run them again
(`yggdrasil abom scan`, `yggdrasil vulns check`).

---

## `yggdrasil playbook`

**Does:** the playbooks Yggdrasil can run: its own (read only, updated with the
package) and yours, in your playbook folders.

### `yggdrasil playbook list`

**Does:** every playbook, its name, title and file. **Who:** everyone.

```console
$ yggdrasil playbook list
check-for-updates                  Check for updates  /usr/share/yggdrasil/playbooks/check-for-updates.yaml
docker-container-functions         Docker Functions  /usr/share/yggdrasil/playbooks/docker-container-functions.yaml
first-time-server-setup            First-time setup  /usr/share/yggdrasil/playbooks/first-time-server-setup.yaml
get-certificate-from-yggdrasil-ca  Get a certificate from Yggdrasil's CA  /usr/share/yggdrasil/playbooks/get-certificate-from-yggdrasil-ca.yaml
health-docker-containers           Docker container health  /usr/share/yggdrasil/playbooks/health-docker-containers.yaml
health-hosts-fallback              Host health check (fallback)  /usr/share/yggdrasil/playbooks/health-hosts-fallback.yaml
install-available-updates          Install updates  /usr/share/yggdrasil/playbooks/install-available-updates.yaml
install-ssh-key-with-password      Install an SSH key  /usr/share/yggdrasil/playbooks/install-ssh-key-with-password.yaml
reboot-and-wait-for-hosts          Reboot  /usr/share/yggdrasil/playbooks/reboot-and-wait-for-hosts.yaml
renew-certificates                 Renew certificates  /usr/share/yggdrasil/playbooks/renew-certificates.yaml
trust-yggdrasil-ca                 Trust Yggdrasil's CA  /usr/share/yggdrasil/playbooks/trust-yggdrasil-ca.yaml
turn-off-ssh-password-logins       Turn off SSH password logins  /usr/share/yggdrasil/playbooks/turn-off-ssh-password-logins.yaml
update-and-reboot-if-needed        Full update  /usr/share/yggdrasil/playbooks/update-and-reboot-if-needed.yaml
update-running-docker-containers   Update Docker containers  /usr/share/yggdrasil/playbooks/update-running-docker-containers.yaml
restart-plex-server                Restart Plex server  /var/lib/ratatoskr/playbooks/restart-plex-server.yaml
```

What each of Yggdrasil's own does, and what it needs: [Playbooks](playbooks.md).

### `yggdrasil playbook dirs`

**Does:** shows your playbook folders, or adds or removes one. A folder's
top-level `.yml` and `.yaml` playbooks become runnable by name. Removing one
only takes it off the list: its files stay. **Who:** everyone may look; admins
change them.

```text
yggdrasil playbook dirs
yggdrasil playbook dirs add <PATH>
yggdrasil playbook dirs rm <PATH>
```

```console
$ yggdrasil playbook dirs
/var/lib/ratatoskr/playbooks

$ yggdrasil playbook dirs add /srv/ansible/playbooks
Added /srv/ansible/playbooks

$ yggdrasil playbook dirs rm /srv/ansible/playbooks
Removed /srv/ansible/playbooks

$ yggdrasil playbook dirs add /srv/nowhere
Error: /srv/nowhere: No such file or directory (os error 2)
```

The paths are on the server, readable by the service account.

### `yggdrasil playbook add`

**Does:** creates a playbook in the first of your playbook folders. Its name
becomes the file name ("Restart Plex server" → `restart-plex-server.yaml`), and
it's saved only if it passes the check: the YAML, then
`ansible-playbook --syntax-check`. **Who:** admins.

```text
yggdrasil playbook add <NAME> [FILE]    (or the YAML on standard input)
```

```console
$ yggdrasil playbook add "Restart Plex server" restart.yaml
Created /var/lib/ratatoskr/playbooks/restart-plex-server.yaml: it passes the syntax check.

$ cat restart.yaml | yggdrasil playbook add "Restart Plex server"
Error: there's already a playbook called restart-plex-server.yaml (in /var/lib/ratatoskr/playbooks)

$ printf 'not: [valid' | yggdrasil playbook add "Broken one"
YAML: did not find expected ',' or ']' at line 2 column 1, while parsing a flow sequence at line 1 column 6
Error: not saved: it doesn't pass the check
```

A name already used by any playbook, Yggdrasil's own included, is refused. To
change a playbook afterwards, edit it in the window (Playbooks → Edit).

### `yggdrasil playbook remove`

**Does:** deletes one of your playbooks, keeping it as a hidden
`.<name>.deleted` beside it. Refused while a schedule runs it, and for
Yggdrasil's own. **Who:** admins.

```text
yggdrasil playbook remove <PLAYBOOK>
```

```console
$ yggdrasil playbook remove restart-plex-server
Deleted /var/lib/ratatoskr/playbooks/restart-plex-server.yaml. A copy is kept beside it as .restart-plex-server.yaml.deleted.

$ yggdrasil playbook remove check-for-updates
Error: /usr/share/yggdrasil/playbooks/check-for-updates.yaml comes with Yggdrasil, so it can't be deleted
```

---

## `yggdrasil probes`

**Does:** probes are short scripts the service streams to hosts over SSH, on a
schedule of their own, each printing named values: a disk's temperature, a
game server's players. Two are built in (the health check and the ABOM scan);
yours live in the server's probes folder; extensions bring their own. How to
write one: [Probes](workflows/probes.md).

### `yggdrasil probes list`

**Does:** every probe. **Who:** everyone.

```console
$ yggdrasil probes
health                 built in   Health check
abom                   built in   ABOM scan
disk-temp              yours      Disk temperature
minecraft/players      extension  Players and tick time
```

A probe that can't run says why at the end of its line: `(can't run: …)`.

### `yggdrasil probes show`

**Does:** one probe: what it's for, where and how often it runs, its latest
readings, and its script. **Who:** everyone.

```text
yggdrasil probes show <NAME>
```

```console
$ yggdrasil probes show disk-temp
Disk temperature (disk-temp)
Each drive's temperature, from smartctl.
Its header suggests running it every 15m with sh, for at most 20s on each host.
Runs on: group storage, every 30m.
192.0.2.10       {"sda":34,"sdb":36}  (4m ago)

#!/bin/sh
# ---
# yggdrasil_probe: 1
# name: Disk temperature
…
```

With no hosts yet: `No hosts yet (the Schedules page, or yggdrasil probes hosts disk-temp <hosts>), so it doesn't run.`

### `yggdrasil probes hosts`

**Does:** where and how often one of your probes (or an extension's) runs,
replacing what was set. With no hosts, it stops running. **Who:** admins.

```text
yggdrasil probes hosts <NAME> [HOSTS AND GROUPS]... [--every TIME] [--off]
```

| Option | Means |
|---|---|
| `HOSTS AND GROUPS` | Names, short names, IPs and groups |
| `--every TIME` | How often, `1m` to `24h` (`5m`, `1h`); as its header suggests when left out |
| `--off` | Don't run on its own; `probes check` still does |

```console
$ yggdrasil probes hosts disk-temp nas storage
disk-temp runs on group storage, nas.example.lan (192.0.2.10), every 15m.

$ yggdrasil probes hosts disk-temp storage --every 30m
disk-temp runs on group storage, every 30m.

$ yggdrasil probes hosts disk-temp nas --off
disk-temp runs on nas.example.lan (192.0.2.10), only when checked (yggdrasil probes check).

$ yggdrasil probes hosts disk-temp
disk-temp runs on no hosts now, so it doesn't run.

$ yggdrasil probes hosts disk-temp nas --every 10s
Error: `10s` isn't how often a probe can run: 1m to 24h, like 5m or 1h
```

A group named here covers hosts added to it later.

### `yggdrasil probes check`

**Does:** runs one of your probes (or an extension's) on its hosts now and
prints what each reported. **Who:** operators.

```text
yggdrasil probes check <NAME>
```

```console
$ yggdrasil probes check disk-temp
192.0.2.10       {"sda":34,"sdb":36}  (0s ago)

$ yggdrasil probes check health
Error: the health check is built in: it runs with its job, at the timing on the Schedules page

$ yggdrasil probes check load-avg
Error: Load average has no hosts yet: pick them on the Schedules page, or with yggdrasil probes hosts load-avg <hosts>
```

### `yggdrasil probes add`

**Does:** creates a probe from a file (or what's piped in), saved only if it
passes the check: its header and its syntax. **Who:** admins.

```text
yggdrasil probes add <NAME> [FILE]
```

The name is lowercase letters, digits, `-` and `_`. The file has the header
between two `# ---` lines:

```sh
#!/bin/sh
# ---
# yggdrasil_probe: 1
# name: Load average
# about: The 1-minute load average.
# every: 5m
# timeout: 10s
# interpreter: sh
# ---
read one rest < /proc/loadavg
printf '{"load1": %s}\n' "$one"
```

```console
$ yggdrasil probes add load-avg load-avg.sh
Created load-avg: it passes the check.

$ yggdrasil probes add load-avg load-avg.sh
Error: there's already a probe called load-avg

$ printf '#!/bin/sh\necho hi\n' | yggdrasil probes add no-header
no header naming its interpreter: start the file with its header between two `# ---` lines, with `interpreter: sh` or `interpreter: python3`
Error: not saved: it doesn't pass the check
```

A new probe runs nowhere until it has hosts: [`probes hosts`](#yggdrasil-probes-hosts).

### `yggdrasil probes update`

**Does:** replaces one of your probes with a new version, saved only if it
passes the check; the version before is kept, hidden, beside it. **Who:** admins.

```text
yggdrasil probes update <NAME> [FILE]
```

```console
$ yggdrasil probes update load-avg load-avg.sh
Saved load-avg: it passes the check.
```

### `yggdrasil probes remove`

**Does:** deletes one of your probes (its script kept, hidden, beside the
others), with where it ran, its readings and its history. **Who:** admins.

```text
yggdrasil probes remove <NAME>
```

```console
$ yggdrasil probes remove load-avg
Deleted load-avg: its script is kept, hidden, beside your probes.

$ yggdrasil probes remove load-avg
Error: there's no probe called load-avg: `yggdrasil probes` lists them
```

### `yggdrasil probes history`

**Does:** one of a probe's numbers over time, on each of its hosts: every
reading for 30 days, then hourly averages for a year. **Who:** everyone.

```text
yggdrasil probes history <NAME> <VALUE> [--days DAYS]
```

| Option | Means |
|---|---|
| `VALUE` | One of the names it prints: `sda` in `{"sda": 34}` |
| `--days DAYS` | How far back (7) |

```console
$ yggdrasil probes history disk-temp sda --days 1
Tue 15 Dec, 08:30  192.0.2.10       34
Tue 15 Dec, 09:00  192.0.2.10       35

$ yggdrasil probes history disk-temp sdz
No sdz from disk-temp in the last 7 days.
```

---

## `yggdrasil extensions`

**Does:** extensions are folders on the server that give the window a page of
their own, with their probes, playbooks, settings and buttons. They're added
and removed on the server only, as root, since adding one is trusting it like a
playbook. How they're made: [Extensions](workflows/extensions.md).

### `yggdrasil extensions list`

**Does:** every extension in the server's extensions folder: loaded, or why
not. **Who:** everyone.

```console
$ yggdrasil extensions
minecraft  0.1.0       Minecraft

$ yggdrasil extensions
No extensions. Add one on the server: sudo yggdrasil-admin extensions add <folder>
```

One that doesn't load ends its line with `(not loaded: …)`: its manifest, icon,
probes or playbooks failed their checks, or it's written for a newer
Yggdrasil.

### `yggdrasil extensions check`

**Does:** checks an extension's folder on the server without adding it: its
manifest, icon, probes and playbooks (`ansible-playbook --syntax-check`).
**Who:** the server only.

```text
sudo yggdrasil-admin extensions check <FOLDER>
```

```console
$ sudo yggdrasil-admin extensions check ~/minecraft
minecraft passes the check.

$ sudo yggdrasil-admin extensions check ~/nowhere
yggdrasil-admin: there's no folder '/root/nowhere'
```

### `yggdrasil extensions add`

**Does:** checks the folder and, if it passes, adds it, over an earlier version
of it (that one kept as a hidden `.<id>.replaced`). **Who:** the server only.

```text
sudo yggdrasil-admin extensions add <FOLDER>
```

```console
$ sudo yggdrasil-admin extensions add ~/minecraft
Added minecraft: pick its hosts and settings in Settings on its page.
```

Its probes run once it has hosts: its page's Settings in the window, or
`yggdrasil probes hosts minecraft/players <hosts>`.

### `yggdrasil extensions remove`

**Does:** removes an extension, with its probes' schedules, readings and
history; its runs stay, and its folder is kept, hidden. **Who:** the server only.

```text
sudo yggdrasil-admin extensions remove <ID>
```

```console
$ sudo yggdrasil-admin extensions remove minecraft
Removed minecraft: its folder is kept, hidden, as .minecraft.removed in the extensions folder.

$ sudo yggdrasil-admin extensions remove minecraft
Error: there's no extension called minecraft: `yggdrasil extensions` lists them
```

---

## `yggdrasil certs`

**Does:** certificates. Each host's security scan lists what its own ports
serve; you can also have the server watch names and ports (a public site behind
a reverse proxy, a port the scan skips), checked as a visitor would: who it's
for, who issued it, when it expires, whether it's trusted. More:
[Certificates](workflows/certificates.md).

| Status | Means |
|---|---|
| `valid` | Trusted (watched names), and 30 days or more left |
| `expires in N days` | Under 30 days left |
| `has expired` | Past its date |
| `isn't trusted: …` | A watched name's certificate that openssl doesn't trust, and why: `self-signed certificate`, `hostname mismatch`, `unable to get local issuer certificate` |
| `can't be checked: …` | A watched name the server couldn't reach: `Connection refused`, `Name or service not known` |
| `not checked yet` | Watched, not checked since |

### `yggdrasil certs list`

**Does:** every certificate, the hosts' own and the watched names: one that
can't be checked first, then soonest to expire. Days left, where, who it's for,
who issued it (the issuer's organization, like "Let's Encrypt", rather than
its intermediate "YE2"; "Self-signed"), status. **Who:** everyone.

```console
$ yggdrasil certs
        —  files.example.com:443 (watched)                                                can't be checked: Connection refused
  18 days  media.example.com:443 (watched)            media.example.com    Let's Encrypt  expires in 18 days
  52 days  vps.example.com (198.51.100.7) port 443    vps.example.com      Let's Encrypt  valid
  61 days  wiki.example.com:443 (watched)             proxy.example.lan    Let's Encrypt  isn't trusted: hostname mismatch
 300 days  docker1.example.lan (192.0.2.26) port 443  docker1.example.lan  Home Lab CA    valid
 640 days  media.example.lan (192.0.2.26) port 8006   media.example.lan    Self-signed    valid
```

With none: `No certificates yet: hosts' scans find the ones they serve, and yggdrasil certs watch <name> watches a name.`

### `yggdrasil certs watch`

**Does:** watches a name's certificate; it's checked after the daily
vulnerability check, or now with `certs check`. **Who:** admins.

```text
yggdrasil certs watch <NAME[:PORT]>
```

A DNS name or an IP; the port is 443 when left out. IPv6 goes in brackets.

```console
$ yggdrasil certs watch plex.example.com
Watching plex.example.com:443: it's checked with the daily vulnerability check, or now with `yggdrasil certs check`.

$ yggdrasil certs watch mail.example.com:993
Watching mail.example.com:993: …

$ yggdrasil certs watch '[2001:db8::10]:8443'
Watching [2001:db8::10]:8443: …

$ yggdrasil certs watch plex.example.com
Error: plex.example.com:443 is watched already

$ yggdrasil certs watch 'plex example'
Error: "plex example" isn't a name to look up (like plex.example.com) or an IP address
```

### `yggdrasil certs unwatch`

**Does:** stops watching a name, and forgets its checks. **Who:** admins.

```text
yggdrasil certs unwatch <NAME[:PORT]>
```

```console
$ yggdrasil certs unwatch mail.example.com:993
Stopped watching mail.example.com:993.

$ yggdrasil certs unwatch mail.example.com:993
Error: mail.example.com:993 isn't watched
```

### `yggdrasil certs check`

**Does:** checks every watched name now, from the server (up to 10 seconds
each, all at once), and prints the list. **Who:** operators.

```console
$ yggdrasil certs check
        —  files.example.com:443 (watched)                                                can't be checked: Connection refused
  18 days  media.example.com:443 (watched)            media.example.com    Let's Encrypt  expires in 18 days
…
```

Renewing a host's certificates is a playbook:

```console
$ yggdrasil run renew-certificates -l vps --check        certbot's test renewal, nothing saved
$ yggdrasil run renew-certificates -l vps                what's due
$ yggdrasil run renew-certificates -l vps -e renew_which=all
```

---

## `yggdrasil ca`

**Does:** your own certificate authority, for your internal domains. Its key is
made on the server and never leaves it; its name constraints permit only the
domains you give (and nothing by IP address), so whatever it signs is limited
to them. More: [Your own CA](workflows/certificates.md#your-own-ca).

### `yggdrasil ca show`

**Does:** the CA: its name, domains, expiry, SHA-256 fingerprint, and every
certificate it issued, newest first. **Who:** everyone. `yggdrasil ca` alone does
the same.

```console
$ yggdrasil ca
Home Lab CA, for example.lan and everything under them
Made 1 Dec 2026, valid until 28 Nov 2036
SHA-256 fingerprint: 8C:87:7F:B0:1D:73:65:78:5C:AA:78:ED:F5:B7:FE:8D:C2:77:FB:27:7F:54:4D:54:B0:15:B5:5D:CC:9B:5A:2B
Its certificate, to trust on devices: yggdrasil ca cert > ca.crt (compare the fingerprint first)
Issued:
  nas.example.lan, *.nas.example.lan  until 14 Jan 2028  serial 750022e93da4b61d09e78af650887e47, asked by laptop
  media.example.lan  until 27 Dec 2027  serial 3f1c9a0d5e7b2c4a8f6e1d0b9a7c5e3f

$ yggdrasil ca
No CA yet. An admin makes one, limited to your internal domains: yggdrasil ca create --name "Home Lab CA" --domain example.lan
```

### `yggdrasil ca cert`

**Does:** prints the CA's certificate (PEM) alone, to save and trust on hosts
and devices. **Who:** everyone.

```console
$ yggdrasil ca cert > home-lab-ca.crt
$ openssl x509 -in home-lab-ca.crt -noout -fingerprint -sha256
sha256 Fingerprint=8C:87:7F:B0:…:9B:5A:2B
```

Compare the fingerprint with the one `yggdrasil ca` shows before trusting it.
On a Fedora device: `sudo cp home-lab-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`.
For hosts, the playbook does it: `yggdrasil run trust-yggdrasil-ca -l lan`.

### `yggdrasil ca create`

**Does:** makes the CA, once: an ECDSA P-256 key and a certificate for 10 years,
limited to these domains. **Who:** admins.

```text
yggdrasil ca create --name NAME --domain DOMAIN [--domain DOMAIN]...
```

| Option | Means |
|---|---|
| `--name NAME` | What devices show for it: "Home Lab CA" (letters, digits, spaces and `- _ . ( ) '`) |
| `--domain DOMAIN` | A domain it may sign for, with everything under it; at least one, repeat for more |

```console
$ yggdrasil ca create --name "Home Lab CA" --domain example.lan --domain home.arpa
Home Lab CA, for example.lan, home.arpa and everything under them
Made 15 Dec 2026, valid until 12 Dec 2036
SHA-256 fingerprint: C6:F1:6F:24:CC:A3:5E:FB:21:8E:CC:7E:CA:1A:2F:9E:68:F5:98:5B:9E:B3:E7:CF:CC:2C:FB:6A:DF:E5:1D:68
Its certificate, to trust on devices: yggdrasil ca cert > ca.crt (compare the fingerprint first)
It hasn't issued any certificates yet.

$ yggdrasil ca create --name Another --domain example.lan
Error: there's a CA already: Home Lab CA (for example.lan, home.arpa). It's made once; its certificates and the hosts that trust it depend on it
```

### `yggdrasil ca sign`

**Does:** signs a certificate request (PEM, on standard input) for 397 days,
and prints the certificate. Every name in the request must be a DNS name (or a
wildcard) within the CA's domains; the subject is the first name, whatever the
request said. The key stays wherever the request was made. **Who:** admins.

```text
yggdrasil ca sign [--chain]    (the request on standard input)
```

| Option | Means |
|---|---|
| `--chain` | Follow the certificate with the CA's, as servers send them |

```console
$ openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout nas.key \
    -subj /CN=nas.example.lan -addext subjectAltName=DNS:nas.example.lan,DNS:*.nas.example.lan \
  | yggdrasil ca sign --chain > nas.crt
$ openssl verify -CAfile home-lab-ca.crt nas.crt
nas.crt: OK

$ yggdrasil ca sign < shop.csr
Error: shop.example.com isn't within this CA's domains (example.lan, home.arpa)

$ yggdrasil ca sign < ip.csr
Error: only DNS names are signed, and the request has IP Address:192.0.2.10

$ yggdrasil ca sign < /dev/null
Error: that isn't a certificate request (PEM, -----BEGIN CERTIFICATE REQUEST-----)
```

For a host, the playbook makes the key there and installs the result:

```console
$ yggdrasil run get-certificate-from-yggdrasil-ca -l nas \
    -e 'cert_names="nas.example.lan, *.nas.example.lan"' -e cert_dir=/etc/ssl/yggdrasil -e cert_reload=nginx
```

---

## `yggdrasil schedules`

**Does:** scheduled tasks: the two built in (Health checks and Vulnerability
check) and yours. Yours are made and edited in the window (Schedules).
**Who:** everyone may look; operators run one now; admins change the built-ins'
timing.

### `yggdrasil schedules`

**Does:** lists them with their timing, next time and last run.

```console
$ yggdrasil schedules
Built in
  Health checks          Every 5 minutes                  [*/5 * * * *]  next Tue 15 Dec, 09:20  last 3m ago
  Vulnerability check    Every day at 05:00               [0 5 * * *]    next Wed 16 Dec, 05:00  last 4h ago

Yours
  1  Weekly updates            Every Sunday at 04:00  [0 4 * * 0]  next Sun 20 Dec, 04:00
     last succeeded 6d ago
  2  Docker updates            Every day at 03:30  [30 3 * * *]  next Wed 16 Dec, 03:30
     last partial 5h ago
     skipped proxmox.example.lan (192.0.2.20): its sudo needs a password
```

### `yggdrasil schedules run`

**Does:** runs a schedule now, whatever its time (and even if it's off).
**Who:** operators.

```text
yggdrasil schedules run <ID>
```

```console
$ yggdrasil schedules run 1
Schedule 1 started. Watch it with `yggdrasil runs`.

$ yggdrasil schedules run 9
Error: no schedule 9
```

### `yggdrasil schedules system`

**Does:** changes a built-in job's timing: `health` (the health checks) or
`vulns` (the vulnerability check, which scans every host first, then checks
the watched certificates). **Who:** admins.

```text
yggdrasil schedules system health|vulns [--cron 'M H DOM MON DOW'] [--on] [--off]
```

| Option | Means |
|---|---|
| `--cron` | New timing: 5-field cron, local time |
| `--on` / `--off` | Turn it on or off |

```console
$ yggdrasil schedules system health --cron '*/10 * * * *'
Health checks: Every 10 minutes

$ yggdrasil schedules system vulns --cron '30 3 * * *'
Vulnerability check: Every day at 03:30

$ yggdrasil schedules system vulns --off
Vulnerability check: off

$ yggdrasil schedules system vulns --on
Vulnerability check: Every day at 03:30

$ yggdrasil schedules system health --cron nonsense
Error: Use 5 fields: minute hour day-of-month month day-of-week (e.g. 0 4 * * 0).

$ yggdrasil schedules system nightly --off
Error: `nightly` isn't a built-in job: health or vulns
```

---

## `yggdrasil abom`

**Does:** the ABOM (a bill of materials) of each host, from an on-demand scan
over SSH, read-only on the host: kernel (running, and the newest installed),
OS, machine type, every package with its version, open ports, SSH server
settings, firewall, the certificates on its own ports, and Docker. Findings are
worked out from that: password SSH logins, no firewall, a kernel waiting for a
reboot, certificates expired or expiring. Hosts are scanned before every
vulnerability check, after first-time setup, and after Docker actions.

### `yggdrasil abom`

**Does:** every host's latest scan, one line each. **Who:** everyone.

```console
$ yggdrasil abom
nas.example.lan (192.0.2.10)      Physical          Fedora Linux 45 (Server Edition)  7.3.8-300.fc45.x86_64   1312 pkgs  3 ports open to the network, 4 local only  4h ago
media.example.lan (192.0.2.26)    KVM guest         Debian GNU/Linux 13 (trixie)      6.12.48+deb13-amd64      702 pkgs  6 ports open to the network, 3 local only  4h ago
…
```

With none: `No scans yet. Run yggdrasil abom scan.`

### `yggdrasil abom scan`

**Does:** scans every host now, or one (a few seconds each, all at once),
recorded as a run. **Who:** operators.

```text
yggdrasil abom scan [IP]
```

```console
$ yggdrasil abom scan 192.0.2.10
Scanning 192.0.2.10…
nas.example.lan (192.0.2.10)      Physical          Fedora Linux 45 (Server Edition)  7.3.8-300.fc45.x86_64   1312 pkgs  3 ports open to the network, 4 local only  5s ago

$ yggdrasil abom scan
Scanning every host…
…
```

### `yggdrasil abom show`

**Does:** one host's findings, SSH settings, firewall, kernel, certificates,
open ports, and with `--packages` (or `--grep`) its packages. **Who:** everyone.

```text
yggdrasil abom show <IP> [--packages] [--grep TEXT]
```

| Option | Means |
|---|---|
| `--packages` | List every installed package |
| `--grep TEXT` | Only packages whose name contains this |

```console
$ yggdrasil abom show 192.0.2.10
nas.example.lan (192.0.2.10)
  hostname   nas
  type       Physical
  os         Fedora Linux 45 (Server Edition)

  Findings
    PasswordAuthentication is yes: no line sets it (commented-out ones don't count), so OpenSSH's default applies
    kernel 7.3.9-300.fc45 is installed; 7.3.8-300.fc45 is still running: reboot to use it

  SSH server (sshd -T)
    …

  Firewall: firewalld
    Zone: FedoraServer
    Allowed services: cockpit dhcpv6-client ssh

  Certificates
     9090  nas                             expires 18 Dec 2027 (368 days)  self-signed

  Open ports
    tcp     22  0.0.0.0                 network
    tcp   9090  *                       network
    …

$ yggdrasil abom show 192.0.2.10 --grep openssl
…
  Packages
    openssl                                  4.0.4-1.fc45                   x86_64
    openssl-libs                             4.0.4-1.fc45                   x86_64

$ yggdrasil abom show 192.0.2.60
Error: 192.0.2.60 hasn't been scanned; run `yggdrasil abom scan 192.0.2.60`
```

When the latest scan didn't reach the host (it's off, or SSH refused it), the
last scan that did is shown, with when and why the latest one didn't:

```console
$ yggdrasil abom show 192.0.2.40
games.example.lan (192.0.2.40)
  scanned    18d ago (the last scan that reached it)
  latest     11h ago, didn't reach it: ssh: connect to host 192.0.2.40 port 22: No route to host
  hostname   games
  …
```

`yggdrasil abom` adds the same under the host's line:
`the scan 11h ago didn't reach it: …`.

A scan that signed in as an account without root says what it couldn't read:
`(SSH server settings weren't readable without root)`,
`(Fedora's security advisories weren't read (needs root and dnf5))`.

---

## `yggdrasil vulns`

**Does:** Critical and High vulnerabilities in what each host has installed:
Fedora's own security advisories on Fedora hosts, OSV.dev on Debian and Ubuntu
hosts (package names and versions are sent to OSV.dev; no hostnames or IPs).
Ones with no fix yet are listed with `--all` but don't count, unless they score
10.0. Alerts: every Critical with a fix; a High with a fix in an exposed service
at once, others after 7 days. Exposure: [`inventory exposure`](#yggdrasil-inventory-exposure).

| Fix | Means |
|---|---|
| `Update ready` | A fixed version is out: install updates |
| `Installed, needs reboot` | The fix is installed but not running (the kernel): reboot |
| `No fix yet` | Nothing released; listed with `--all`, doesn't count |
| `Waits for a TrueNAS release` | Debian has fixed it; TrueNAS's packages change only with TrueNAS releases |

### `yggdrasil vulns`

**Does:** what counts, by host; `!` marks one that's alerting. **Who:** everyone.

```text
yggdrasil vulns [--all]
```

```console
$ yggdrasil vulns
nas.example.lan (192.0.2.10)      nothing with a fix waiting  (Fedora advisories, 4h ago)
media.example.lan (192.0.2.26)    1 Critical, 2 High with a fix; 4 more that don't count (--all)  (OSV.dev (Debian), 4h ago)
    ! Critical CVE-2026-1234          openssl              Update ready             Exposed service (32400)
      High     CVE-2026-2345          curl                 Update ready             Internal
      High     CVE-2026-3456          linux                Installed, needs reboot  Internal
Yggdrasil (this app)  nothing with a fix waiting  (OSV.dev (crates.io), 4h ago)

$ yggdrasil vulns --all
…   (adds the ones with no fix yet)
```

### `yggdrasil vulns check`

**Does:** scans and checks now, every host or the ones given (30 seconds to a
minute and a half), recorded as a run. **Who:** operators.

```text
yggdrasil vulns check [IP]...
```

```console
$ yggdrasil vulns check
Scanning and checking every host…
nas.example.lan (192.0.2.10)      nothing with a fix waiting  (Fedora advisories, 0s ago)
…

$ yggdrasil vulns check 192.0.2.10 192.0.2.26
Scanning and checking 192.0.2.10, 192.0.2.26…
…

$ yggdrasil vulns check 192.0.2.60
Error: no host 192.0.2.60 (`yggdrasil inventory list` shows them)
```

### `yggdrasil vulns show`

**Does:** one vulnerability (CVE or advisory id, or one of its aliases) on
every host it's on. **Who:** everyone.

```text
yggdrasil vulns show <ID>
```

```console
$ yggdrasil vulns show CVE-2026-1234
CVE-2026-1234  Critical 9.8  (rated by NVD)
  Buffer overflow in X.509 name checks
  also: DSA-6012-1
  https://osv.dev/vulnerability/CVE-2026-1234
  media.example.lan (192.0.2.26)               openssl 3.5.1-1 -> 3.5.1-1+deb13u1  Update ready  Exposed service (ports 32400)

$ yggdrasil vulns show CVE-2026-9999
Error: CVE-2026-9999 isn't on any host (or isn't Critical/High)
```

To fix: `yggdrasil run install-available-updates -l media`, then for a kernel,
`yggdrasil run reboot-and-wait-for-hosts -l media`.

---

## `yggdrasil docker`

**Does:** Docker containers (running or stopped) and Compose projects on each
host, from the latest ABOM scan. A project that's been taken down (no
containers left) is still listed, so it can be brought back up. It only lists:
act on containers on the window's Docker page, or with
`docker-container-functions.yaml`.

### `yggdrasil docker`

**Who:** everyone.

```console
$ yggdrasil docker
media.example.lan (192.0.2.26)  Docker 29.1.2, Compose 2.40.3, 4 running of 5, scanned 4h ago
  images checked 6h ago (health-docker-containers): 1 container has a newer image
  media  dir /docker/media, files /docker/media/compose.yaml
    jellyfin                     running    Up 6 days (healthy)          8096->8096/tcp  newer image on the registry
    sonarr                       running    Up 6 days                    8989->8989/tcp
    radarr                       running    Up 6 days                    7878->7878/tcp
    sabnzbd                      exited     Exited (0) 2 days ago
  not in a Compose project
    watchtower                   running    Up 6 days

$ yggdrasil docker
No Docker found. ABOM scans look for it: `yggdrasil abom scan`.
```

Acting on them:

| Action | Command |
|---|---|
| Restart one container | `yggdrasil run docker-container-functions -l media -e docker_action=restart -e container=jellyfin` |
| Stop / start | `… -e docker_action=stop -e container=sabnzbd` |
| Pull and recreate a project | `… -e docker_action=pull-up -e compose_project=media` |
| Bring a project down / up | `… -e docker_action=down -e compose_project=media` |
| Remove unused images | `… -e docker_action=prune` |
| Update every running project | `yggdrasil run update-running-docker-containers -l media` (`--check` first) |
| Find problems and newer images | `yggdrasil run health-docker-containers` |

### `yggdrasil docker report-images`

**Does:** stores an image check for a host: a JSON list of
`{container_id, container, image, verdict}` on standard input, the verdict being
`current`, `newer`, `pulled` or `unknown`. It replaces the host's last check.
`health-docker-containers.yaml` runs it for you.
**Who:** the server only (it's a playbook's callback).

```console
$ echo '[{"container_id": "3f9a", "container": "jellyfin", "image": "jellyfin/jellyfin:latest", "verdict": "newer"}]' \
    | yggdrasil docker report-images 192.0.2.26
Stored the image check for 192.0.2.26: 1 running, 1 with a newer image.

$ echo 'not json' | yggdrasil docker report-images 192.0.2.26
Error: reading the image check (JSON on stdin): expected ident at line 1 column 2
```

---

## `yggdrasil accept`

**Does:** accepted risks: an alert you've looked at and decided to live with,
on one host, every host in a group, or every host. While it holds, it doesn't
alert, a host whose every problem is accepted counts as healthy, and it's shown
as accepted; when it runs out (or is revoked) it alerts again. A group's or
every host's covers hosts added later too, but not internet-facing ones unless
you say `--internet-facing`. Host problems (`health:…`) are one host at a time.
**Who:** everyone may look; admins accept and revoke.

| Key | Accepts |
|---|---|
| `disk:<mount>` | A full disk: `disk:/` (another disk filling still alerts) |
| `health:<problem>` | `health:unreachable`, `health:auth-failed`, `health:host-key-unknown`, `health:error` (never a changed host key) |
| `finding:<name>` | An ABOM finding: `finding:no-firewall`, `finding:ssh-passwords` |
| `vuln:<id>` | A vulnerability: `vuln:CVE-2026-1234` |
| `image:<container>` | A newer image for a container: `image:jellyfin` |

### `yggdrasil accept`

**Does:** every accepted risk.

```console
$ yggdrasil accept
proxmox.example.lan (192.0.2.20)  / 93% full  (disk:/)
    accepted 12d ago, until revoked: small root disk; VMs live elsewhere
every host in appliances  finding:no-firewall
    accepted 3d ago, for 87d more: firewalled upstream
every host  vuln:CVE-2026-1234
    accepted 1h ago, for 29d more

$ yggdrasil accept
Nothing accepted. `yggdrasil accept add <host>` lists what can be.
```

One that ran out says `EXPIRED 2d ago, alerting again`.

### `yggdrasil accept add`

**Does:** accepts a risk on a host, a group or every host. Without a key, lists
what's alerting there, with its key.

```text
yggdrasil accept add <HOST> [KEY] [--reason TEXT] [--for LENGTH]
yggdrasil accept add --group <GROUP> <KEY> [--internet-facing] [--reason TEXT] [--for LENGTH]
yggdrasil accept add --all <KEY> [--internet-facing] [--reason TEXT] [--for LENGTH]
```

| Option | Means |
|---|---|
| `--group GROUP` | Every host in this group, later ones too (instead of a host) |
| `--all` | Every host, later ones too |
| `--internet-facing` | A group's or every host's covers internet-facing hosts too |
| `--reason TEXT` | Why (optional; shown wherever it's listed) |
| `--for LENGTH` | How long: `30d`, `90d`, `1y`, or `never` (90d) |

What can be accepted on a host:

```console
$ yggdrasil accept add proxmox
disk:/                           / 93% full
finding:no-firewall              No firewall is running

$ yggdrasil accept add web1
Nothing alerting on web1.example.lan (192.0.2.11) to accept.
```

Accepting:

```console
$ yggdrasil accept add proxmox disk:/ --for never --reason "small root disk; VMs live elsewhere"
Accepted on proxmox.example.lan (192.0.2.20): / 93% full, until revoked.

$ yggdrasil accept add media vuln:CVE-2026-2345 --for 30d
Accepted on media.example.lan (192.0.2.26): CVE-2026-2345 in curl (High), for 30 days.

$ yggdrasil accept add --group appliances finding:no-firewall --reason "firewalled upstream"
Accepted for every host in appliances: finding:no-firewall, for 90 days.

$ yggdrasil accept add --all vuln:CVE-2026-1234 --for 1y
Accepted for every host: vuln:CVE-2026-1234, for 365 days.
Internet-facing hosts still alert (1 left out); --internet-facing takes them in.

$ yggdrasil accept add web1 bogus:thing
Error: `bogus` isn't a kind that can be accepted (disk, health, finding, vuln, image)
```

Accepting the same key again replaces it, with the new length and reason.

### `yggdrasil accept remove`

**Does:** revokes an accepted risk, so it alerts again.

```text
yggdrasil accept remove <HOST> <KEY>
yggdrasil accept remove --group <GROUP> <KEY>
yggdrasil accept remove --all <KEY>
```

```console
$ yggdrasil accept remove proxmox disk:/
Revoked on proxmox.example.lan (192.0.2.20): disk:/ alerts again.

$ yggdrasil accept remove --group appliances finding:no-firewall
Revoked for every host in appliances: finding:no-firewall alerts again.

$ yggdrasil accept remove proxmox disk:/
Error: nothing accepted as disk:/ for 192.0.2.20
```

---

## `yggdrasil servers`

**Does:** the Yggdrasil servers this computer can manage. A device reaches a
server over SSH, as its service account, with the device's own key; on the
server that key may only run `yggdrasil bridge`. Saved in
`~/.config/yggdrasil/servers.json`. The server must already be in your
`known_hosts`: connect once with plain `ssh` and check its fingerprint first.
**Who:** you, on this computer (nothing goes to a server except `test`).

### `yggdrasil servers`

**Does:** what's saved, and the default.

```console
$ yggdrasil servers
lab  ratatoskr@ygg.example.lan, key /home/you/.ssh/ygg_device  (default)
test  ratatoskr@ygg-test.example.lan port 2200, key /home/you/.ssh/ygg_device

$ yggdrasil servers
No servers saved; this computer's service is used. Add one: yggdrasil servers add <name> <user@host>
```

### `yggdrasil servers add`

**Does:** saves a server; the first one saved becomes the default. Saving a
name again replaces it.

```text
yggdrasil servers add <NAME> <DESTINATION> [--port PORT] [--identity KEY] [--default]
```

| Option | Means |
|---|---|
| `NAME` | What to call it: `lab` (`local` is taken: it means this computer) |
| `DESTINATION` | Its service account: `ratatoskr@ygg.example.lan` |
| `--port PORT` | Its SSH port, when it isn't 22 |
| `--identity KEY` | This device's private key (a full path); ssh's agent and defaults otherwise |
| `--default` | Make it the default |

```console
$ yggdrasil servers add lab ratatoskr@ygg.example.lan --identity ~/.ssh/ygg_device
Saved lab as the default.
Check it: yggdrasil servers test lab

$ yggdrasil servers add test ratatoskr@ygg-test.example.lan --port 2200 --identity ~/.ssh/ygg_device
Saved test.
Check it: yggdrasil servers test test

$ yggdrasil servers add lab ratatoskr@ygg.example.lan --identity ~/.ssh/nope
Error: there's no key file /home/you/.ssh/nope: give this device's private key (ssh-keygen -t ed25519 makes one)
```

The server's admin then allows this device's key (see [`devices add`](#yggdrasil-devices-add)).

### `yggdrasil servers test`

**Does:** connects and says which device and role you are there.

```text
yggdrasil servers test <NAME>
```

```console
$ yggdrasil servers test lab
Connected to lab (ratatoskr@ygg.example.lan) as device laptop (admin).

$ yggdrasil servers test lab
Error: can't find ygg.example.lan (its name doesn't resolve)

$ yggdrasil servers test nosuch
Error: no server called `nosuch` (saved: lab, test; add one with `yggdrasil servers add`)
```

When it can't connect, the message says which side is wrong: the name, the
network, the server's host key, or this device's key not being allowed there.

### `yggdrasil servers default`

**Does:** the server commands use unless `--server` names another; `local`
means this computer's service.

```text
yggdrasil servers default <NAME>
```

```console
$ yggdrasil servers default lab
Commands now use lab unless you pass --server.

$ yggdrasil servers default local
Commands now use this computer's service unless you pass --server.
```

### `yggdrasil servers remove`

**Does:** forgets a server (nothing changes on the server).

```text
yggdrasil servers remove <NAME>
```

```console
$ yggdrasil servers remove test
Removed test.
```

---

## `yggdrasil devices`

**Does:** the devices allowed to manage this server from elsewhere, each with
its own SSH key and a role (viewer, operator, admin). Adding one is done on the
server itself; changing a role or removing a device closes its open
connections at once.
**Who:** admins (adding: the server only).

### `yggdrasil devices`

```console
$ yggdrasil devices
desktop          operator  ssh-ed25519, added 28 Nov 2026
laptop           admin     ssh-ed25519, added 2 Dec 2026

$ yggdrasil devices
No devices yet. Add one on the server: yggdrasil devices add <name> --role viewer|operator|admin --key-file its.pub
```

### `yggdrasil devices add`

**Does:** allows a device: its public key goes in the service account's
`authorized_keys`, allowed only to run the bridge. **Who:** the server only.

```text
sudo yggdrasil-admin devices add <NAME> --role viewer|operator|admin (--key-file FILE | --key "ssh-ed25519 AAAA…")
```

| Option | Means |
|---|---|
| `NAME` | A short name: `laptop` |
| `--role ROLE` | `viewer`, `operator` or `admin` |
| `--key-file FILE` | The device's public key file (its `.pub`), read as root, so it can be anywhere |
| `--key KEY` | Or the key itself, quoted |

```console
$ sudo yggdrasil-admin devices add laptop --role admin --key-file /home/you/laptop.pub
laptop may now connect (its key may only run the bridge).
laptop           admin     ssh-ed25519, added 15 Dec 2026

$ sudo yggdrasil-admin devices add tablet --role boss --key-file tablet.pub
Error: `boss` isn't a role: viewer, operator or admin

$ sudo yggdrasil-admin devices add laptop2 --role viewer --key-file /home/you/laptop.pub
Error: that key is already device laptop

$ sudo yggdrasil-admin devices add old --role viewer --key "ssh-rsa AAAA…"
Error: `ssh-rsa` keys aren't taken; use ssh-ed25519 (or an ed25519-sk hardware key): ssh-keygen -t ed25519
```

From a device it's refused: `that can only be done on the server itself`.

### `yggdrasil devices role`

**Does:** changes a device's role; its open connections close.

```text
yggdrasil devices role <NAME> <ROLE>
```

```console
$ yggdrasil devices role desktop viewer
desktop is now viewer; its open connections were closed.
desktop          viewer    ssh-ed25519, added 28 Nov 2026

$ yggdrasil devices role nobody admin
Error: no device called nobody
```

### `yggdrasil devices remove`

**Does:** stops allowing a device; its open connections close.

```text
yggdrasil devices remove <NAME>
```

```console
$ yggdrasil devices remove desktop
desktop may no longer connect; its open connections were closed.
laptop           admin     ssh-ed25519, added 2 Dec 2026
```

---

## `yggdrasil key`

**Does:** Yggdrasil's own SSH key: the one the service signs in to hosts with.
It's made on the server and never leaves it. Adding it to a host signs in once
(with the host's current key, or with `-k` a password you type, used once and
never stored), adds the key, and checks it signs in; from then on the host
signs in with it. Rotating makes the next key and moves every host over.
**Who:** everyone may look; admins make, install and rotate.

### `yggdrasil key`

**Does:** the key, and which hosts sign in with it.

```console
$ yggdrasil key
Yggdrasil's key     yggdrasil-20261201-091500  SHA256:EOCXYg3XXN4QjsGdWYnr41K3O1U4xBm7RGm49um3EUs  created 1 Dec 2026
  used by           4 hosts: nas.example.lan, web1.example.lan, media.example.lan, vps.example.com
  using other keys  1 host: proxmox.example.lan

$ yggdrasil key
Yggdrasil has no key yet.
Create it with `yggdrasil key make`, or add it to a host with `yggdrasil key install <host> -k` (that creates it too).
```

During a rotation it also shows `replaces <old key>` and `waiting to move`:
hosts that were off, each moving when it next answers a health check.

### `yggdrasil key make`

**Does:** makes the key, when there's none.

```console
$ yggdrasil key make
Created Yggdrasil's key. Add it to a host with `yggdrasil key install <host>` (-k to sign in once with a password, --via <account> to use an account with sudo).
Yggdrasil's key     yggdrasil-20261201-091500  SHA256:EOCXYg3XXN4QjsGdWYnr41K3O1U4xBm7RGm49um3EUs  created 1 Dec 2026
```

### `yggdrasil key install`

**Does:** puts the key on hosts, checks it signs in, and uses it for them from
then on. Shown live, as a run.

```text
yggdrasil key install <HOSTS>... [-k] [--via ACCOUNT]
```

| Option | Means |
|---|---|
| `HOSTS` | As [Picking hosts](#picking-hosts) describes (they must be in the inventory) |
| `-k, --ask-pass` | Sign in this once with a password (asked; never stored) instead of the host's current key |
| `--via ACCOUNT` | Sign in once as this account and use sudo to add the key for root (asks its password); root then signs in with the key only (`PermitRootLogin prohibit-password`), and Yggdrasil signs in as root |

```console
$ yggdrasil key install 192.0.2.60 -k
SSH password:
Run #219 started. Ctrl-C stops watching; the run keeps going.
…
RECAP  run #219 succeeded in 3s

$ yggdrasil key install proxmox --via admin
Password for admin (signs in once and runs sudo; not stored):
Run #220 started. …

$ yggdrasil key install lan
Run #221 started. …

$ yggdrasil key install 192.0.2.99
Error: no host matches 192.0.2.99 (a name, short name, IP, group or * wildcard)
```

Add the host first (`yggdrasil inventory add`), and trust its host key
(`yggdrasil inventory hostkey`).

### `yggdrasil key rotate`

**Does:** makes the next key and moves every host onto it, removing the old
one from each; a host that's off moves when it next answers a health check, and
the old key is deleted once nothing uses it. Run it again to carry on with an
unfinished rotation.

```console
$ yggdrasil key rotate
Run #222 started. Ctrl-C stops watching; the run keeps going.
…
```

---

## `yggdrasil bridge`

**Does:** what a device's SSH key may run on the server (its `authorized_keys`
line and sshd's `ForceCommand` say so): it tells the service which key sshd
accepted, then relays the device's requests. Not for running by hand.

```console
$ yggdrasil bridge
Error: no SSH_USER_AUTH: the bridge only runs from an SSH login with ExposeAuthInfo on (see docs/remote-access.md)
```

---

## `yggdrasil-admin`

**Does:** on the server, runs any `yggdrasil` command as the service account,
with the server's paths: the command line with nothing refused. It must be run
as root, and it reads `--key-file` as root, so the file can be anywhere.
**Where:** on the server, from the `yggdrasil-server` package.

```text
sudo yggdrasil-admin <any yggdrasil command>
```

What it's for:

| Job | Command |
|---|---|
| The master key | `sudo yggdrasil-admin init` |
| Secrets | `sudo yggdrasil-admin secret set proxmox.api-token` |
| Allow a device | `sudo yggdrasil-admin devices add laptop --role admin --key-file /home/you/laptop.pub` |
| Extensions | `sudo yggdrasil-admin extensions add /home/you/minecraft` |
| Your defaults, on the server | `sudo yggdrasil-admin setup` |
| What Ansible sees | `sudo yggdrasil-admin inventory ansible` |
| Anything else, as the server | `sudo yggdrasil-admin status`, `sudo yggdrasil-admin health check` |

```console
$ yggdrasil-admin status
yggdrasil-admin: run it as root (sudo yggdrasil-admin …)

$ sudo yggdrasil-admin status
yggdrasil-admin: the service isn't running; start it with: systemctl enable --now yggdrasild
Error: …
```

---

## `yggdrasil-inventory`

**Does:** Ansible's dynamic inventory, read from the service. Ansible runs it
for you; by hand it prints the same JSON as `yggdrasil inventory ansible`.
**Where:** on the server, as the service account.

```text
yggdrasil-inventory --list
yggdrasil-inventory --host <IP>
yggdrasil-inventory --help
```

```console
$ sudo -u ratatoskr yggdrasil-inventory --host 192.0.2.10
{"ansible_ssh_private_key_file":"/var/lib/ratatoskr/.ssh/yggdrasil-20261201-091500","ansible_user":"root","ygg_name":"nas.example.lan"}

$ sudo -u ratatoskr ansible all -i "$(command -v yggdrasil-inventory)" -m ping
```

---

## `yggdrasild`

**Does:** the service: it owns the database, answers `yggdrasil` and
`yggdrasil-inventory` on its socket, and runs the health checks, scans, probes
and schedules. systemd starts it (`yggdrasild.service`, from the server
package).

```console
$ sudo systemctl status yggdrasild
$ sudo journalctl -u yggdrasild -f
$ sudo systemctl restart yggdrasild
$ yggdrasild --version
yggdrasild 0.1.0 (build 28bb60bd19ab)
```

Where it keeps things, each movable with a variable (the package sets them in
`/usr/lib/yggdrasil/server.env`):

| Variable | What | On a packaged server |
|---|---|---|
| `YGG_DATABASE` | The database | `/var/lib/ratatoskr/yggdrasil.redb` |
| `YGG_SOCKET` | The socket the command line talks to | `/run/ratatoskr/yggdrasil.sock` |
| `YGG_TREEROOT` | The master key's folder | `/var/lib/ratatoskr/.treeroot` |
| `YGG_SAPLINGS` | Secrets | `/var/lib/ratatoskr/saplings` |
| `YGG_PROBES` | Your probes | `/var/lib/ratatoskr/probes` |
| `YGG_EXTENSIONS` | Extensions | `/var/lib/ratatoskr/extensions` |
| `YGG_CA` | Your CA | `/var/lib/ratatoskr/ca` |
| `YGG_BUILTIN_PLAYBOOKS` | Yggdrasil's own playbooks | `/usr/share/yggdrasil/playbooks` |
| `YGG_OWN_PLAYBOOKS` | Your playbooks, until you pick folders | `/var/lib/ratatoskr/playbooks` |
| `YGG_AUTHORIZED_KEYS` | The devices' keys sshd reads | `/var/lib/ratatoskr/.ssh/authorized_keys` |
| `RUST_LOG` | How much it logs (`info`; `debug` for more) | |

---

## Recipes

The same commands as above, in the order a job needs them.

### A new server, from a device

```console
# On the server, once the packages are installed:
$ sudo yggdrasil-admin init
$ sudo yggdrasil-admin devices add laptop --role admin --key-file /home/you/laptop.pub

# On the laptop (after `ssh ratatoskr@ygg.example.lan` once, to compare and save its host key):
$ yggdrasil servers add lab ratatoskr@ygg.example.lan --identity ~/.ssh/ygg_device
$ yggdrasil servers test lab
$ yggdrasil status
$ yggdrasil key make
$ yggdrasil setup --user root --key ~/.ssh/yggdrasil-20261201-091500 --group lan --network 192.0.2.0/24
```

### A new host

```console
$ yggdrasil inventory add 192.0.2.60 --name test.example.lan --defaults
$ yggdrasil inventory hostkey 192.0.2.60
$ yggdrasil inventory hostkey 192.0.2.60 --trust SHA256:…      # after comparing on its console
$ yggdrasil key install 192.0.2.60 -k                           # root's password, once
$ yggdrasil health check 192.0.2.60
$ yggdrasil abom scan 192.0.2.60
```

A host where root can't sign in, with an account that has sudo:

```console
$ yggdrasil inventory add 192.0.2.61 --name app.example.lan --user admin --key ~/.ssh/yggdrasil-20261201-091500
$ yggdrasil key install 192.0.2.61 --via admin
```

### What needs looking at

```console
$ yggdrasil health
$ yggdrasil vulns
$ yggdrasil certs
$ yggdrasil abom show 192.0.2.20
$ yggdrasil runs -n 5
```

### Updating hosts

```console
$ yggdrasil run check-for-updates -l lan
$ yggdrasil run install-available-updates -l nas --check
$ yggdrasil run install-available-updates -l nas
$ yggdrasil run update-and-reboot-if-needed -l lan -e reboot_after_days=30
$ yggdrasil run install-available-updates -l proxmox -K        # its sudo asks for a password
```

### A run went wrong

```console
$ yggdrasil runs
$ yggdrasil runs show 212
$ yggdrasil runs log 212
$ yggdrasil runs retry 212
```

### Living with an alert

```console
$ yggdrasil accept add proxmox                                  # what's alerting, with keys
$ yggdrasil accept add proxmox disk:/ --for 1y --reason "VM storage lives elsewhere"
$ yggdrasil accept
$ yggdrasil accept remove proxmox disk:/
```

### A probe of your own

```console
$ yggdrasil probes add disk-temp disk-temp.sh
$ yggdrasil probes hosts disk-temp storage --every 15m
$ yggdrasil probes check disk-temp
$ yggdrasil probes history disk-temp sda --days 7
```

### Certificates

```console
$ yggdrasil certs watch plex.example.com
$ yggdrasil certs check
$ yggdrasil run renew-certificates -l vps --check
$ yggdrasil ca create --name "Home Lab CA" --domain example.lan
$ yggdrasil run get-certificate-from-yggdrasil-ca -l nas -e cert_names=nas.example.lan -e cert_dir=/etc/ssl/yggdrasil -e cert_reload=nginx
$ yggdrasil run trust-yggdrasil-ca -l lan
$ yggdrasil ca cert > home-lab-ca.crt
```

### Another server, for one command

```console
$ yggdrasil --server test health
$ YGG_SERVER=test yggdrasil runs
```

---

## When a command fails

| Message | Means | Do |
|---|---|---|
| `… is a viewer: that needs an operator or admin device` | Your device's role doesn't allow it | Ask an admin: `yggdrasil devices role <device> operator` |
| `that can only be done on the server itself` | Devices, extensions, Ansible's inventory | Run it on the server: `sudo yggdrasil-admin …` |
| `secrets and their master key are kept on the server, …` | `secret` or `init` from a device | Run it on the server: `sudo yggdrasil-admin secret …` |
| `there's no master key yet (…)` | `secret` before `init` | `sudo yggdrasil-admin init` |
| `can't find ygg.example.lan (its name doesn't resolve)` | The saved server's name doesn't resolve here | Check the name, or save it by IP |
| `protocol mismatch …` | This computer's `yggdrasil` and the server's are different versions | Install the same packages on both |
| `this CLI … DIFFERENT from the service` (in `status`) | Built from different sources | The same |
| `no host 192.0.2.60` / `no host matches …` | Not in the inventory, or a typo | `yggdrasil inventory list` |
| `Missing sudo password` (in a run) | The host's sudo asks for a password | Run it again with `-K` |
| `Pick the host(s) with -l …` (in a run) | The playbook changes things and wants hosts named | Add `-l` |
| `Permission denied (publickey)` / `auth failed` | The host refused Yggdrasil's key | `yggdrasil key install <host> -k` |
| `host key unknown` | The server hasn't trusted the host's key yet | `yggdrasil inventory hostkey <ip>`, compare, `--trust` |
| `HOST KEY CHANGED` | The host offered a different key than the trusted one | Find out why (reinstalled? someone in between?) before anything else |
| `Could not load 'ansible.posix.jsonl' callback plugin` (in a run) | Ansible's `ansible.posix` collection is missing on the server | Install `ansible-collection-ansible-posix` |
| `… isn't one of the playbooks here` | An operator ran a playbook that isn't listed | Use `yggdrasil playbook list`'s names |
| `the service isn't running` (`yggdrasil-admin`) | yggdrasild is stopped | `sudo systemctl enable --now yggdrasild` |
| `error: unexpected argument …` (exit 2) | A typo in the command | `yggdrasil <command> --help` |
