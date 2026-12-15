# Overview

Part of [How Yggdrasil works](how-it-works.md).

The programs, the service in the middle, and where everything lives.

## The big picture

One long-running service, **yggdrasild**, owns everything: the database, the
health checks, the schedules, the playbook runs and the scans. Everything else
(the window, the command line, Ansible's inventory lookups) is a client that asks
the service over its socket. Nothing but the service opens the database.

The service runs on its own **server**. On the server, programs talk to its
socket directly; from your other computers (**devices**), the window and the
command line reach it through `ssh` and `yggdrasil bridge`, each device with its
own key and role ([Remote access](remote-access.md)). The diagram shows the
server's side; the same window can run on the server or on a device.

```mermaid
flowchart LR
    subgraph clients["Clients (your user only)"]
        GUI["yggdrasil-gui<br/>(the window)"]
        CLI["yggdrasil<br/>(command line)"]
        INV["yggdrasil-inventory<br/>(called by Ansible)"]
    end

    SOCK(["Unix socket<br/>$XDG_RUNTIME_DIR/yggdrasil.sock"])

    subgraph service["yggdrasild (systemd user service)"]
        SRV["server<br/>(one task per connection)"]
        HC["health scheduler<br/>(every 5 min)"]
        SCH["schedule runner<br/>(wakes when one is due)"]
        RUN["runner<br/>(starts and follows Ansible)"]
        ABOM["ABOM scanner"]
        STAT["status<br/>(app self-check)"]
    end

    DB[("redb database<br/>yggdrasil.redb")]
    ANS["ansible-playbook / ansible<br/>(child processes)"]
    SSH["system ssh<br/>(your key, known_hosts)"]
    HOSTS["your servers"]
    SECRETS[("secrets<br/>.saplings + heartwood key")]

    GUI --> SOCK
    CLI --> SOCK
    INV --> SOCK
    SOCK --> SRV
    SRV --> DB
    HC --> DB
    SCH --> RUN
    RUN --> DB
    ABOM --> DB
    RUN --> ANS
    ANS -->|inventory lookup| INV
    ANS --> SSH
    HC --> SSH
    ABOM --> SSH
    SSH --> HOSTS
    CLI -. "init / secret only:<br/>files, no service" .-> SECRETS
```

Three rules shape everything:

- **The service is the only thing that touches the database.** The window and
  the command line never read it; they ask.
- **Every login to a server goes through the system `ssh`,** with your key file
  (Yggdrasil stores only its path) and your `known_hosts`, checked strictly. Health
  checks and ABOM scans call `ssh` directly; playbooks reach it through Ansible.
- **Passwords are never stored.** A password typed into a form or a prompt
  travels with one request and is gone when that run ends.
- **Devices are only as trusted as their role.** The service decides who a device
  is from the key sshd accepted, and checks every request against its role
  ([Trust boundaries](trust-boundaries.md)).

## Programs and code

### The four programs

| Program | Built from | What it is |
|---|---|---|
| `yggdrasild` | `crates/ygg-service` | The service. On a server, a systemd system service running as its own account; on a desktop, the systemd user unit `yggdrasil`. |
| `yggdrasil` | `crates/yggdrasil` | The command line. Every command except `init`, `secret`, `servers` and `bridge` asks the service; `yggdrasil bridge` is what a device's key runs on the server. |
| `yggdrasil-gui` | `crates/ygg-ui` | The window (Rune UI). |
| `yggdrasil-inventory` | `crates/yggdrasil/src/bin` | Ansible's dynamic inventory: Ansible runs it, it asks the service for the hosts. |

### The code (crates)

| Crate | Holds | Notable pieces |
|---|---|---|
| `ygg-core` | Shared types and rules; no I/O | `Host` (+ host patterns), `device` (roles, device keys, the `authorized_keys` line), `accept` (accepted risks), `health` (`HostHealth`, statuses), `run` (`RunKind`, `RunRecord`, `RunEvent`), `schedule` (cron, the *unattended* rule), `abom` (scan data, **findings** rules), `docker` (containers, projects, action validation), `paths`, the **build ID** |
| `ygg-store` | The redb database | One method per thing stored; migrations; tightens the file to 0600 on open |
| `ygg-ipc` | The protocol | `Request` / `Response`, `Request::access` (who may send what), `PROTOCOL_VERSION`, the blocking `Client` over a socket or `ssh` (`transport`: `Target`, saved `Servers`), `Password` (redacts itself, wipes its memory) |
| `ygg-service` | `yggdrasild` | `server` (connections, the role check, requests), `devices` (the device list, `authorized_keys`, key paths), `health`, `runner` + `events` (Ansible), `schedules`, `abom`, `playbooks` (finding, checking, editing, creating and deleting them), `probes` (their list: the built-ins, then the probe files, headers read and syntax checked), `reach` (running a script on a host over SSH, or here in tests), `status` |
| `ygg-inventory` | Hosts in and out | Seed YAML import; turning hosts into Ansible inventory JSON |
| `ygg-secrets` | Encrypted secrets | age encryption, the heartwood key, strict file-permission checks |
| `yggdrasil` | The CLI and `yggdrasil-inventory` | Pretty printing of runs (`runs.rs`), the bridge and the `servers`/`devices` commands (`remote.rs`) |
| `ygg-ui` | The window | One file per page (`hosts`, `docker`, `runs`, `playbooks`, `schedules`, `abom`, `status`), `nav` (the rail, page titles, alerts), `data` (the background worker), `rows` (table row lines), `theme` |

### Build IDs

`ygg-core/build.rs` fingerprints all the source into a 12-character **build ID**,
compiled into every program. The service and its clients compare them: a window
built from different code than the service says so on its Status page (and refuses
to talk if the protocol version differs). That's why the service, the CLI and the
window are always reinstalled together.

## Where things live

As installed from the packages ([Remote access](remote-access.md#setting-up-the-server)).

**On the server** (`yggdrasil-server`, plus `yggdrasil`):

| Path | What | Who reads/writes it |
|---|---|---|
| `/usr/bin/{yggdrasild,yggdrasil,yggdrasil-inventory,yggdrasil-admin}` | The programs, owned by root | the packages |
| `/usr/lib/systemd/system/yggdrasild.service`, `/usr/lib/yggdrasil/server.env` | The service unit and its paths | systemd, `yggdrasil-admin` |
| `/etc/ssh/sshd_config.d/45-yggdrasil.conf` | sshd's rules for the service account: keys only, the bridge only | sshd |
| `/run/ratatoskr/yggdrasil.sock` | The socket (0600) | service listens; the bridge and `yggdrasil-admin` connect |
| `/var/lib/ratatoskr/yggdrasil.redb` | The database (0600) | **service only** |
| `/var/lib/ratatoskr/.treeroot/heartwood.key` | The master key (age identity, 0600, folder 0700), once `yggdrasil-admin init` made it | `init` writes; `secret` reads |
| `/var/lib/ratatoskr/saplings/<name>.age` | Encrypted secrets (0600, folder 0700) | `yggdrasil secret` |
| `/usr/share/yggdrasil/playbooks`, `/var/lib/ratatoskr/playbooks` | Yggdrasil's own playbooks (read only), and yours (until you pick other folders) | service lists, runs, edits and creates them |
| `/var/lib/ratatoskr/probes` | Your probes: one `.sh` or `.py` script each, with its header (`YGG_PROBES`) | service lists them |
| `/var/lib/ratatoskr/extensions` | Extensions: one folder each, with its manifest, icon, probes and playbooks (`YGG_EXTENSIONS`, folder 0700) | `yggdrasil-admin extensions` adds and removes them; service reads them |
| `/var/lib/ratatoskr/ca` | Your CA, once made: its key (0600), certificate, and what it issued (`YGG_CA`, folder 0700) | **service only** |
| `/var/lib/ratatoskr/.ssh/` | Yggdrasil's own key, `known_hosts` (the host keys it trusts) and `authorized_keys` (one line per device, allowed only to run the bridge) | the service |

**On a device** (`yggdrasil-cli`, plus `yggdrasil-gui` for the window):

| Path | What | Who reads/writes it |
|---|---|---|
| `/usr/bin/{yggdrasil,yggdrasil-gui}`, `/usr/share/applications/yggdrasil.desktop` and its icon | The programs and the menu entry | the packages |
| `~/.config/yggdrasil/servers.json` | The servers this device can manage, and the default (0600, folder 0700) | `yggdrasil servers`, the Servers page |
| `~/.ssh/<device key>`, `~/.ssh/known_hosts` | This device's key and the server's host key | `ssh`; the Servers page can make the key and add the host key once you've compared it |
| `$XDG_RUNTIME_DIR/yggdrasil-ssh/` | `ssh`'s shared connection to the server (0700) | `ssh` |

Run by hand instead (`cargo build`), every path can be moved with an environment
variable (`YGG_SOCKET`, `YGG_DATABASE`, `YGG_TREEROOT`, `YGG_SAPLINGS`, `YGG_PROBES`, `YGG_EXTENSIONS`, `YGG_CA`; see
`ygg-core/src/paths.rs`); without them the service uses `$XDG_RUNTIME_DIR/yggdrasil.sock`,
`~/.local/share/yggdrasil/yggdrasil.redb` and `~/.treeroot`.
| `$XDG_RUNTIME_DIR/yggdrasil-ssh/` (device) | The shared SSH connection's socket (0700) | `ssh` |
| `~/.config/yggdrasil/window.json` (device) | The window's own preferences (the details panel's width) | the window |

Every path can be moved with an environment variable: `YGG_TREEROOT`,
`YGG_SAPLINGS`, `YGG_DATABASE`, `YGG_SOCKET` (and `YGG_SERVER` picks the server).
