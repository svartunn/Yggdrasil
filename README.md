# Yggdrasil

A homelab manager for Linux machines, written in Rust. Yggdrasil checks every
machine's health every few minutes, runs Ansible playbooks on them (updates,
reboots and your own), records what each one runs and checks that for known
vulnerabilities, follows Docker containers, and does any of it on a schedule.
You use it from a desktop window or from the command line; both do the same
things.

![The Hosts page](docs/guide/images/hosts.png)

## How it fits together

- **The server** runs the service, `yggdrasild`, on a small dedicated machine on
  your network. It holds the database, the playbooks and Yggdrasil's own SSH key,
  and it's the only part that connects to your machines.
- **Devices** are the computers you manage it from: the window (`yggdrasil-gui`)
  and the command line (`yggdrasil`) reach the server over SSH, each with a key of
  its own that can do nothing on the server but talk to the service.
- **Hosts** are the machines it manages. The server signs in to them as root with
  its own key, added the first time with a password you type once and that is
  never stored.

Devices have roles (viewer, operator, admin), and the server checks every request
against them.

## Features

- **Health**: reachability, load, memory, disks and latency every five minutes,
  with alerts and 30 days of history (a year in hourly summaries).
- **Playbooks**: run Ansible playbooks with a form built from each playbook,
  follow the live log, and retry just the hosts that failed. Add your own from
  the window; each is checked with `ansible-playbook --syntax-check` before it's
  saved.
- **Updates and reboots** for one host or many at once.
- **Security**: a bill of materials for each host (packages, open ports, SSH
  settings, firewall, certificates, Docker), checked against OSV.dev and Fedora's
  advisories; risks you accept stop alerting until they expire.
- **Docker**: containers and Compose projects on every host, with newer images.
- **Probes**: short scripts of your own (shell or Python) that Yggdrasil streams
  to hosts over SSH on their own schedule, leaving nothing behind, with each
  host's latest figures and their history.
- **Extensions**: pages of your own, from a folder on the server: figures from
  its probes (tiles, tables, charts) and buttons that run its playbooks, by
  role. The [Minecraft example](examples/extensions/minecraft/README.md) shows
  who's playing and how the server's coping, and sends everyday commands.
- **Schedules** for any of it, and secrets kept encrypted with age.

## Platform support

- **Server and devices:** tested only on Fedora (Fedora 44, SELinux enforcing),
  and packaged as RPMs. Yggdrasil is plain Rust on Linux with systemd and
  OpenSSH, so it can likely be deployed on other distributions, but none has been
  tested and there are no packages for them yet.
- **Managed hosts:** Linux over SSH. Updates and vulnerability checks handle
  Fedora, Debian and Ubuntu.
- **Windows hosts:** not supported yet.

## Getting started

Yggdrasil is packaged as RPMs for Fedora. Read the **[user guide (PDF)](docs/guide/Yggdrasil-User-Guide.pdf)**:
it covers setting up the server and your computer, everyday tasks in the window
and on the command line side by side, the Status page, and the database.

In short:

```sh
contrib/rpm/build-rpm.sh                     # builds the packages into target/rpm/

# on the server:
sudo dnf install ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm
sudo systemctl enable --now yggdrasild

# on your computer:
sudo dnf install ./yggdrasil-cli-*.rpm ./yggdrasil-gui-*.rpm
```

Then open Yggdrasil: its Servers page walks you through connecting to the server,
and **+** on the Hosts page adds your first host.

## Building from source

Needs Rust 1.94 or newer. The window draws with Vulkan on Wayland or X11.

```sh
cargo build --release          # yggdrasild, yggdrasil, yggdrasil-gui, yggdrasil-inventory
cargo test --workspace
cargo clippy --workspace --all-targets
```

`contrib/rpm/build-rpm.sh` builds the packages, using `rpmbuild` if it's
installed and a Podman container of your Fedora release if not.

## Documentation

- [User guide](docs/guide/Yggdrasil-User-Guide.pdf): for people using Yggdrasil.
- [How Yggdrasil works](docs/how-it-works.md): for people working on it. The
  parts, the protocol, the database, each workflow and each page of the window,
  the trust boundaries, and the decisions behind them ([docs/adr](docs/adr)).
- [Glossary](GLOSSARY.md) and a generated [code map](docs/code-map.md).
- Writing playbooks: [.claude/skills/yggdrasil-playbooks/SKILL.md](.claude/skills/yggdrasil-playbooks/SKILL.md).
- Writing probes and extensions: [docs/workflows/extensions.md](docs/workflows/extensions.md) and [.claude/skills/yggdrasil-probes/SKILL.md](.claude/skills/yggdrasil-probes/SKILL.md).

## Project layout

| Path | What |
|---|---|
| `crates/ygg-service` | The service, `yggdrasild` |
| `crates/yggdrasil` | The command line, the SSH bridge and Ansible's inventory script |
| `crates/ygg-ui` | The window |
| `crates/ygg-core`, `ygg-ipc`, `ygg-store`, `ygg-inventory`, `ygg-secrets` | Shared types, the protocol and SSH transport, the database, inventory files, secrets |
| `playbooks/` | The playbooks that ship with Yggdrasil |
| `examples/extensions/` | Example extensions, not packaged: Minecraft |
| `contrib/` | RPM packaging and the desktop entry |
| `docs/` | Documentation |

## License

MIT. See [LICENSE](LICENSE).
