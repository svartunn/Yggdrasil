# ABOM scans

Part of [How Yggdrasil works](../how-it-works.md).

**When:** only when asked: Scan all, Scan this host, Docker → Refresh,
`yggdrasil abom scan [ip]`, the end of `first-time-server-setup.yaml` (the **init scan**), and
after every Docker action except prune. Nothing scans on a timer.

```mermaid
sequenceDiagram
    participant T as Trigger
    participant S as yggdrasild (abom)
    participant H as Host
    participant D as Database
    T->>S: AbomScan {ip?, parent?}
    S->>D: new run record (kind AbomScan; "init" if the parent run is first-time-server-setup.yaml)
    par up to 8 hosts at once
        S->>H: ssh … sh -s  (script sent on stdin, 2-minute limit)
        H-->>S: @@system @@virt @@os @@packages @@ports @@kernels @@sshd @@sshd-lines @@firewall @@certs @@docker @@end
        S-->>T: one log line per host as it finishes
    end
    S->>D: a host it didn't reach keeps its last scan that did (marked unreached); else keep remembered Compose projects, and old Docker data if a scan failed
    S->>D: put_abom per host, run events, final run status
    S-->>T: every host's summary
```

**What the script reads** (all read-only; some parts need a root login):

| Section | Command(s) | Becomes |
|---|---|---|
| `@@system` | `uname -r`, `uname -m`, `hostname`, `id -u` | kernel, architecture, hostname, root? |
| `@@virt` | `systemd-detect-virt` | Type (Physical, VM, LXC container…) |
| `@@os` | `/etc/os-release` | OS name |
| `@@packages` | `dpkg-query` or `rpm -qa` | every package with version and arch |
| `@@ports` | `ss -tuln` (`-p` with root, for process names) | open ports, network vs local-only |
| `@@kernels` | `ls /boot` | newest installed kernel |
| `@@sshd` | `sshd -T` (root), else each config file after an `@file <path>` line (the drop-ins, then `sshd_config`). From the files: comments and blank lines are skipped, the first value wins, a `Match` block runs to the end of its own file, and settings left out get OpenSSH's defaults | SSH server settings, `UsePAM` included |
| `@@sshd-lines` | For each config file it can read (the drop-ins, then `sshd_config`): `read <file>`, and its first uncommented `PasswordAuthentication` line outside a `Match` block as `set <file>:<line>:<text>` | Where `PasswordAuthentication` comes from: the first line that sets it, when it says what sshd uses, or OpenSSH's default when the files were read and none sets it |
| `@@firewall` | `systemctl is-active` firewalld/ufw/nftables/pve-firewall/iptables, + rules (root) | which firewall, what it allows |
| `@@certs` | `openssl s_client` to each of its own TCP ports | certificate name, issuer, expiry |
| `@@docker` | `docker version`, `docker compose version`, `docker ps -a` with Compose labels | containers (stopped too), Compose projects |

**Findings** (`ygg-core/src/abom.rs`, `Abom::findings`) are worked out from
that each time they're shown, not stored, so a rule change applies to old scans:

| Finding (gold) | When |
|---|---|
| SSH allows empty passwords | `PermitEmptyPasswords yes` |
| SSH lets root sign in with a password | root login allowed **and** password logins on |
| SSH allows password logins (and which setting) | `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` with `UsePAM yes` (PAM asks for the password); `PasswordAuthentication no` alone isn't enough. Scans from before `UsePAM` was recorded count keyboard-interactive as on. When the scan could tell, it says where `PasswordAuthentication` comes from: the file and line, or that no line sets it (commented-out ones don't count), so OpenSSH's default, yes, applies. Operators get **Turn off…** on it, which opens `turn-off-ssh-password-logins.yaml` for the host ([Playbooks](../playbooks.md)) |
| No firewall is running | none of the five active (or ufw / Proxmox firewall installed but off) |
| Kernel waiting for a reboot | running ≠ newest in `/boot` (not for containers) |
| Certificate expired / expiring | expired, or under 30 days left |

Root login with **keys only** is not a finding.
