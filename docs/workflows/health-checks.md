# Health checks

Part of [How Yggdrasil works](../how-it-works.md).

**When:** on the built-in **Health checks** schedule (default every 5 minutes; see the Schedules page), plus once 10 seconds after the service starts,
plus Health check (one host, or the hosts selected on the Hosts page), `yggdrasil health
check [ip]`, and right after a host is added or edited in the window.

```mermaid
sequenceDiagram
    participant T as Trigger (timer / button / CLI)
    participant S as yggdrasild (health)
    participant H as Host
    participant D as Database
    T->>S: HealthCheck {ip?} (or the 5-minute timer)
    par up to 16 hosts at once
        S->>H: TCP connect to port 22 (5 s limit)
        S->>H: ssh with the host's key and user, BatchMode,<br/>StrictHostKeyChecking=yes: run PROBE (25 s limit)
        H-->>S: uptime @@ loadavg @@ df @@ meminfo @@ nproc @@ container @@ privilege
    end
    S->>S: parse, classify, decide status
    S->>D: put_health (one record per host)
    S-->>T: results
```

- **The probe** (`ygg-core/src/health.rs`, `PROBE`; `yggdrasil health probe` prints it) is one read-only shell
  command: uptime, load average, `df` (no tmpfs/overlay), memory, CPU count,
  `systemd-detect-virt -c` (container?), whether the login is root, has
  passwordless sudo, or needs a password, the RAM present (`/proc/zoneinfo`)
  and ZFS's cache size (`arcstats`; nothing without ZFS). None of it needs root.
- **Status** (`ygg-core/src/health.rs`):

  | Status | Shown as | Meaning |
  |---|---|---|
  | `Ok` | Healthy (plain text) | answered, nothing wrong |
  | `Degraded` | Low on disk (gold) | a filesystem is ≥ 90% (mounts under `/mnt` never count) |
  | `HostKeyUnknown` | Unknown host key (gold) | not in the server's `known_hosts`: verify it from Edit (Fetch host key) or with `yggdrasil inventory hostkey` |
  | `HostKeyChanged` | Host key changed (red) | different key than `known_hosts`: verify before reconnecting |
  | `AuthFailed` | Key refused (red) | the key wasn't accepted |
  | `Unreachable` | Unreachable (red) | no route, refused, timed out |
  | `Error` | Check failed (red) | anything else |

- **Load** is shown as a % of the CPU count; containers show "Container" instead
  (they see their host's load).
- **Privilege** feeds the *unattended* rule used by schedules ([Schedules](../workflows/schedules.md)).
- **Judging** is `HostHealth::from_probe` in `ygg-core`: the service's check fills a
  `ProbeReport` (TCP latency or connect error, ssh's exit code, output, stderr) and
  judges it there, and so does the fallback below.
- **Fallback: `health-hosts-fallback.yaml`.** The same check through Ansible, for
  hosts the service's own ssh can't reach but Ansible can (another SSH port, a
  jump host, ssh options in the inventory), or as a schedule step. Per host: a
  TCP connect from this machine to `ansible_host`:`ansible_port` (5 s, Python on
  this machine, errors worded like the service's); `raw` with the exact `PROBE`
  (from `yggdrasil health probe`; no Python on the host, no sudo, 25 s); then
  `yggdrasil health report <ip>` with the `ProbeReport` as JSON → `HealthReport`
  → judged by `from_probe` and stored like any check (same log line on a status
  change). Ansible's unreachable message carries ssh's own words, so key, host-key
  and refusal problems get the same statuses. `raw` output comes through a
  terminal (`\r\n`), which `from_probe` normalises. Checked against the service on
  all 13 hosts: same statuses and numbers.
- **Alerts** (the ⓘ in the title bar) are every host whose status isn't `Ok`,
  plus each Docker host with newer images waiting ([Docker health](../workflows/docker.md#docker-health-read-only)).
