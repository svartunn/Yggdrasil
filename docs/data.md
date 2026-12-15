# What the database holds

Part of [How Yggdrasil works](how-it-works.md).

One redb file; values are JSON.

| Table | Key | Holds | Written by |
|---|---|---|---|
| `hosts` | IP | `Host`: IP, display name, login user, key path, groups, variables | Hosts page, CLI, inventory import |
| `groups` | name | Group variables and children | inventory import |
| `health` | IP | Latest `HostHealth` per host | health checks |
| `health_history` | (checked at, IP) | Every health check reduced to a `Sample`, kept 30 days | health checks, alongside `health` |
| `health_hourly` | (hour start, IP) | Older checks, one `Hourly` per host per hour, kept a year | rolled up after each health round |
| `runs` | run number | `RunRecord`: what ran, options, status, per-host tally, started/finished, schedule, parent | runner, ABOM scanner |
| `run_events` | (run, sequence) | Every log line of every run | runner (flushed every 2 s), ABOM scanner |
| `schedules` | id | `Schedule`: name, cron, steps, hosts/groups, last results | Schedules page, scheduler |
| `abom` | IP | Latest `Abom` per host: system, packages, ports, SSH, firewall, kernels, certificates, Docker | ABOM scanner |
| `vulns` | IP | Latest `HostVulns` per host (and `::` for Yggdrasil) | vulnerability check |
| `osv` | OSV id | OSV.dev records already fetched | vulnerability check |
| `probe_readings` | (probe, IP) | Each probe's latest `Reading` from each of its hosts: when, how long it took, and its values or why it failed | a probe's round |
| `probe_history` | (probe, at, IP) | Every reading's numbers (`{name: number}`), kept 30 days | a probe's round, alongside `probe_readings` |
| `probe_hourly` | (probe, hour start, IP) | Older numbers, one `{name: {sum, count}}` per host per hour, kept a year | rolled up after each of the probe's rounds |
| `settings` | name | Playbook folders, setup defaults, built-in job timings, **accepted risks** (`accepted_risks`), etc. | CLI `playbook dirs`, `setup`, `accept`; Schedules page |
| `meta` | name | Schema version, id counters | store |

Only the **latest** health and ABOM scan of each host is kept; runs and their logs
are kept in full.

Your CA isn't in the database: it's the CA folder (`YGG_CA`,
`/var/lib/ratatoskr/ca` on a packaged server, 0700), files private to the service
account: `ca.key` (its key, 0600, never sent anywhere), `ca.crt` (its
certificate), `ca.json` (`{name, domains, created_at, not_after, fingerprint}`)
and `issued.json` (every certificate it signed: `[{names, serial, issued_at,
not_after, by?}]`) ([Certificates](workflows/certificates.md#your-own-ca)).

## Data formats

Every value is a Rust type from `ygg-core`, saved with `serde_json`. The type
*is* the format: change the struct and you've changed what's stored. The rules
that apply everywhere:

- **Times** are Unix seconds (`1795222366`); **sizes** are KB (`size_kb`);
  **IPs** are strings (`"192.0.2.50"`).
- **Missing means "not known"**: optional fields are `null` (or absent), lists
  are `[]`. Nearly every field has `#[serde(default)]`, so older records still
  load when a field is added.
- **Choices** are lowercase snake_case words: `"ok"`, `"host_key_changed"`,
  `"passwordless_sudo"`. Types that come in kinds carry a tag: `"type"` for run
  kinds, `"event"` for run events.
- **Keys** are text (the IP, a name) except `runs` and `schedules` (a number) and
  `run_events` (a pair: run number, line number). `meta` holds plain numbers.
- **Nothing outside the service writes the file** (redb lets one program open it).
  To get data in, use a request ([Talking to the service](protocol.md)), normally through the CLI; the
  service checks it, takes the right lock, and saves.

**`hosts`**, key = IP → `Host` (`ygg-core/src/lib.rs`)

```json
{"ip": "198.51.100.7", "name": "vps.example.net", "ansible_user": "root",
 "ssh_key": "~/.ssh/homelab", "groups": ["remote"], "vars": {}}
```

`name` is the display name (`null` = none); `vars` are extra Ansible variables
(any JSON); `groups` is a sorted set.

**`groups`**, key = name → `Group`: `{"name": "lan", "children": [], "vars": {}}`.

**`health`**, key = IP → `HostHealth` (`ygg-core/src/health.rs`)

```json
{"ip": "192.0.2.50", "status": "ok", "detail": null, "checked_at": 1795222366,
 "last_seen": 1795222366, "latency_ms": 4, "uptime_secs": 894359,
 "load": [0.34, 0.17, 0.11], "cpus": 6, "container": null,
 "memory": {"total_kb": 32851588, "available_kb": 30835888, "installed_kb": 33423360,
            "zfs_cache_kb": null}, "privilege": "root",
 "filesystems": [{"mount": "/", "size_kb": 172949504, "used_kb": 24449492,
                  "avail_kb": 148500012, "use_percent": 15}]}
```

- `status`: `ok`, `degraded`, `unreachable`, `host_key_changed`,
  `host_key_unknown`, `auth_failed`, `error`; `detail` says why when it isn't `ok`.
- `privilege`: `root`, `passwordless_sudo`, `needs_password` (`null` if unknown).
- `container`: what `systemd-detect-virt -c` said (`"lxc"`), `null` if not one.
- `last_seen` survives failed checks: it's the last time the host answered.
- `memory`: `total_kb` is `MemTotal`, what Linux can hand out after the
  firmware and kernel reserve theirs; `installed_kb` is the RAM present (pages
  in `/proc/zoneinfo`; `null` for containers, which see their host's);
  `zfs_cache_kb` is ZFS's cache above its minimum (`/proc/spl/kstat/zfs/arcstats`),
  which the kernel doesn't count as available but which is given back on
  demand. What the host reports as used = total − (available + ZFS cache).
- `memory` on a host running VMs (QEMU/KVM) also has `vms` and `vms_kb`: how
  many VMs and the memory they hold, which the host counts as used whatever
  the VMs do with it (their proportional share, `Pss` in
  `/proc/<pid>/smaps_rollup`, where the check can read it, else `VmRSS`). The
  service adds `vms_used_kb`, what they actually use: each VM that's a host
  here (its Runs on names this host) at what its own latest check says it uses,
  and whatever the VMs hold beyond those guests' size at what it is;
  `vms_unmeasured` counts the VMs that aren't hosts here. **In use** (the
  Overview, the Hosts page, the history) = what the host reports − `vms_kb` +
  `vms_used_kb`, never more than what the host reports. The 80% readings use
  what the host reports, since memory a VM holds isn't free for anything else.

**`runs`**, key = run number → `RunRecord` (`ygg-core/src/run.rs`)

```json
{"id": 71, "kind": {"type": "playbook", "path": "/…/playbooks/health-hosts-fallback.yaml"},
 "options": {"limit": null, "tags": [], "skip_tags": [], "extra_vars": [], "check": false,
             "diff": false, "become": false, "forks": null},
 "started_at": 1795222364, "finished_at": 1795222367, "status": "succeeded", "exit_code": 0,
 "hosts": {"192.0.2.50": {"ok": 4, "changed": 0, "failed": 0, "unreachable": 0, "skipped": 0,
                             "rescued": 0, "ignored": 0, "auth_failed": false,
                             "host_key_problem": false, "last_error": null}},
 "used_password": false, "used_become_password": false, "retry_of": null, "schedule": null,
 "error": null}
```

Two fields appear only when set: `not_monitored` (a whole-inventory run's hosts that
aren't monitored: scanned but not counted, or left out of a playbook) and
`started_by` (the device that started it from another computer).

- `kind.type`: `playbook` (`path`), `ad_hoc` (`pattern`, `module`, `args`),
  `abom_scan` (`ip` or `null` for all, `parent`: `{"run": 12, "playbook": "…"}`),
  `vuln_check` (`ip` or `null` for all). A scan or check of several hosts has
  `ips` instead of `ip` (left out otherwise).
- `status`: `running`, `succeeded`, `partial`, `failed`, `cancelled`, `error`.
- `used_password` and `used_become_password` only record *that* an SSH or sudo
  password was typed (so a retry asks for it again); passwords are never stored.

**`run_events`**, key = (run number, line number) → `RunEvent`, one per log line:

```json
{"event": "play_start", "name": "Host health check (fallback)"}
{"event": "task_start", "name": "Report"}
{"event": "host_result", "host": "192.0.2.50", "task": "Report", "outcome": "ok",
 "msg": "ok, 0s ago, up 10d …", "output": null, "action": "ansible.builtin.debug"}
{"event": "output", "line": "[WARNING]: …"}
{"event": "finished", "record": { …the RunRecord… }}
```

`outcome`: `ok`, `changed`, `failed`, `unreachable`, `skipped`. Passwords are
redacted before an event is stored.

**`schedules`**, key = id → `Schedule` (`ygg-core/src/schedule.rs`)

```json
{"id": 3, "name": "Plex Stack Updates", "description": "…", "cron": "0 4 * * 0,3",
 "enabled": true, "steps": ["/…/playbooks/update-and-reboot-if-needed.yaml"],
 "hosts": ["198.51.100.7", "192.0.2.50"], "groups": [],
 "last_fired": 1795071298, "last_runs": [53], "last_status": "partial", "last_skipped": []}
```

`steps` are **full paths**: renaming or moving a playbook means re-saving the
schedules that use it (or they fail when they fire). `cron` is 5 fields, local time.

**`abom`**, key = IP → `Abom` (`ygg-core/src/abom.rs`, Docker in `docker.rs`).
The largest record (arr's is 824 packages and 23 ports):

```json
{"ip": "192.0.2.50", "scanned_at": 1795220905, "error": null, "hostname": "docker1",
 "os": "Fedora Linux 43 (Server Edition)", "kernel": "7.2.15-100.fc43.x86_64",
 "kernel_installed": "7.3.4-100.fc43.x86_64", "arch": "x86_64", "virtualization": "kvm",
 "package_manager": "rpm",
 "packages": [{"name": "7zip", "version": "26.06-1.fc43", "arch": "x86_64"}],
 "ports": [{"proto": "tcp", "port": 22, "address": "0.0.0.0", "process": "sshd"}],
 "ssh": {"source": "sshd -T", "permit_root_login": "without-password",
         "password_authentication": "yes", "kbd_interactive_authentication": "no",
         "pubkey_authentication": "yes", "permit_empty_passwords": "no",
         "x11_forwarding": "yes", "ports": [22], "use_pam": "yes", "password_set_by": ""},
 "firewall": {"kind": "firewalld",
              "details": ["Zone: public", "Allowed services: cockpit dhcpv6-client ssh"]},
 "certs": [{"port": 9090, "subject": "O=9797…, CN=docker1", "issuer": "O=9797…, CN=docker1",
            "not_after": 1829191514}],
 "notes": [],
 "docker": {"version": "29.10.0", "compose_version": "5.8.0", "error": null,
            "containers": [{"id": "99f1542ade0e", "name": "prowlarr", "image": "ghcr.io/hotio/prowlarr",
                            "state": "running", "status": "Up 45 hours", "ports": "0.0.0.0:9696->9696/tcp",
                            "project": "media_stack", "service": "prowlarr"}],
            "projects": [{"name": "media_stack", "working_dir": "/docker/media_stack",
                          "config_files": ["/docker/media_stack/compose.yaml"], "last_seen": 1795220905}],
            "images": [{"container_id": "b817d91db7fa…", "container": "sabnzbd",
                        "image": "lscr.io/linuxserver/sabnzbd:latest", "verdict": "newer"}],
            "images_checked_at": 1795220905}}
```

- Each scan replaces the record, except `docker.projects` (projects taken down are
  remembered) and `docker.images`/`images_checked_at` (only the Docker health
  playbook sets them).
- A scan that doesn't reach the host (an `error` and no `hostname`: it's off, or
  SSH refused it) keeps the last scan that did, adding
  `"unreached": {"at": 1795307305, "error": "ssh: connect to host 192.0.2.50 port 22: No route to host"}`;
  the next scan that reaches it replaces the record, and `unreached` goes. A
  host never reached is stored as the failed scan, empty but for `error`.
- `verdict`: `current`, `newer`, `pulled`, `unknown`. A check applies while the
  container with that ID (scans keep the short 12-character form) is running.
- `firewall.kind`: `firewalld`, `ufw`, `nftables`, `pve-firewall`, `iptables`, `none`.

**`vulns`**, key = IP → `HostVulns` (`ygg-core/src/vuln.rs`); Yggdrasil's own is
under `::`.

```json
{"ip": "192.0.2.21", "checked_at": 1795230000, "source": "OSV.dev (Ubuntu:24.04:LTS)",
 "error": null, "notes": [], "checked_digest": "9f0c…",
 "findings": [{"id": "CVE-2026-31402", "aliases": ["UBUNTU-CVE-2026-31402"], "severity": "critical",
               "score": 9.8, "rated_by": "Ubuntu", "summary": "…", "package": "linux",
               "installed": "6.8.0-124.124", "fixed": "6.8.0-130.130", "fix": "needs_reboot",
               "tier": "exposed_host", "ports": [], "first_seen": 1795229000,
               "url": "https://osv.dev/vulnerability/UBUNTU-CVE-2026-31402"}]}
```

`severity`: `critical`, `high`. `fix`: `update_ready`, `needs_reboot`, `no_fix`,
`vendor_release`. `tier`: `exposed_service`, `exposed_host`, `internal`.
`checked_digest` fingerprints what was checked, so unchanged hosts are skipped.

**`osv`**, key = OSV id → `OsvRecord`, the trimmed record: `id`, `modified` (as
the batch query reports it), `cves`, `summary`, `vendor_rating`, `score`,
`affected: [{ecosystem, package, fixed, urgency}]`.

New `abom` fields: `os_id`, `os_version_id`, `running_kernel_package`,
`advisories: [{id, severity, title, issued, cves, packages}]`, packages'
`source`/`source_version` (dpkg), ports' `owner`/`owner_source`.

Exposure lives on the host: the `internet_facing` group, plus `exposed_ports`
(a list) in its vars for port forwards; no `exposed_ports` = every port.
What it runs on lives there too: `runs_on` in its vars, another host's name
or IP for a VM or container (`"runs_on": "pve.example.lan"`), or a place
outside the inventory (`"a hosting provider"`). No `runs_on` = its own hardware.
Monitoring is `monitor` in its vars (`false` = not monitored; no `monitor` =
monitored), and `monitored_since` (Unix seconds) is when it was last turned
back on: set by the service, it leaves the host's earlier checks out of the
figures, since it wasn't being watched. Those checks are kept. An update that
sends no vars keeps the stored ones, except `monitor`: leaving it out means
monitored.

**`settings`**, key = name → any JSON:

| Key | Holds | Changed by |
|---|---|---|
| `playbook_dirs` | The playbook folders: `["/home/you/yggdrasil/playbooks"]` | `yggdrasil playbook dirs` |
| `setup_defaults` | Defaults for new hosts: login user, key, groups, home networks | `yggdrasil setup` |
| `system_schedules` | The built-in jobs' timings (health checks, vulnerability check) | Schedules page, `yggdrasil schedules system` |
| `accepted_risks` | Accepted risks: `[{ip \| group \| all, internet_facing?, key, what, reason, accepted_at, expires_at}]`: one of `ip` (one host), `group` or `all: true`; `internet_facing: true` when a group's or every host's covers internet-facing hosts too. Ones from before groups have only `ip` ([Accepted risks](workflows/accepted-risks.md)) | Accept…, `yggdrasil accept` |
| `devices` | Devices allowed to connect: `[{name, role, key, added_at}]`, `key` as `TYPE BASE64` ([Remote access](remote-access.md)) | `yggdrasil devices` |
| `memory_load_since` | When this server began counting a VM host's memory by what its VMs use (Unix seconds); history from before counts what they hold, and the Overview says from when | the service, once, at its first start with this version |
| `cert_watch` | The names whose certificates the server watches: `[{name, port}]`, sorted ([Certificates](workflows/certificates.md)) | `yggdrasil certs watch`, `unwatch` |
| `cert_watch_results` | Each watched name's latest check: `[{name, port, checked_at, cert?: {port, subject, issuer, not_after}, untrusted?, error?}]` | The certificate checks |
| `extension_settings` | Each extension's hosts and settings' values, by its id: `{id: {hosts: [IP], groups: [group], values: {name: value}}}`. Its probes run on its hosts unless one has hosts of its own in `probe_schedules`, and get its values as `YGG_<NAME>` ([Extensions](workflows/extensions.md)) | Extension page's Settings |
| `probe_schedules` | Where and how often each of your probes runs, by its name: `{name: {hosts: [IP], groups: [group], every_secs?, off}}` (`every_secs` missing: its header's suggestion; `off`: only Check now runs it); a probe with no hosts doesn't run ([ADR 0011](adr/0011-probes-are-scripts-streamed-over-ssh.md)) | Schedules page's Probes section |
| `fleet_key` | Yggdrasil's own key: `{current: {name, created_at}, previous?}`, `previous` only while a rotation is unfinished. The key itself is a file in the service account's `~/.ssh`; which hosts use it, their `ssh_key` says ([ADR 0006](adr/0006-yggdrasils-own-key-and-new-host-keys.md)) | Status page, `yggdrasil key` |

**`health_history`**, key = (Unix seconds, IP) → `Sample`, written with every
`health` record (`ygg-core/src/history.rs`):

```json
{"up": true, "load": 4, "mem": 14, "disk": 15, "latency_ms": 15, "cpus": 2, "mem_mb": 3328}
```

A missed check adds why, from the check's error (its first line, at most 200
characters), and, if one of Yggdrasil's runs of a playbook that reboots its
hosts was in progress on the host, that run:
`{"up": false, "reason": "Connection refused", "maintenance": 412, …}`.

`up`: the host answered (anything but Unreachable or a failed check); `reason`:
why it wasn't (only on missed checks; ones stored before reasons were kept have
none); `maintenance`: the run rebooting it (a planned miss, left out of
uptime); `load`: the
1-minute load as a % of the CPUs (`null` for containers); `mem`: memory in use,
% (a VM host's VMs at what they use; before the `memory_load_since` setting, at
what they hold); `disk`: the fullest filesystem not under `/mnt`, %; `cpus` and `mem_mb` weight
the fleet's figures. Time comes first in the key so taking everything older than
30 days is one range. About 13 hosts × 288 checks a day × 30 days ≈ 110,000 small
rows (about 10 MB).

**`health_hourly`**, key = (hour start, IP) → `Hourly`. After each health round,
checks older than 30 days are summed into their host's hour (merging into a row
that's already there) and dropped; summaries older than a year go:

```json
{"checks": 12, "up": 12, "load_sum": 48, "load_n": 12, "mem_sum": 168, "mem_n": 12,
 "latency_sum": 180, "latency_n": 12, "cpus": 2, "mem_mb": 3328}
```

`checks` and `up` leave maintenance out; `"maintenance": 4` counts those
checks apart (missing when none). Sums and counts, not averages, so two parts
of one hour add up exactly. Reasons
aren't summed: an hour older than 30 days says how many checks were missed, not
why. 13 hosts ×
24 hours × 365 days ≈ 114,000 rows.

**`meta`**, key = name → number: `schema` (2), `next_run_id`,
`next_schedule_id`. Schema 2 added `probe_readings`, `probe_history` and
`probe_hourly`; opening a schema 1 database adds them. Builds before the first release numbered the schema 1–8
under `schema_version`; those databases only ever had fewer tables, so opening
one adds what's missing and makes it the current schema.

**`probe_readings`**, key = (probe, IP) → `Reading`
(`ygg-core/src/probe.rs`): `{probe, ip, at, took_ms, values?, error?}`, with
`values` the one JSON object the probe printed (at most 64 KB) when it
answered, and `error` why not when it didn't (it exited with a code, took longer
than its time limit, printed something other than one JSON object, or more than
64 KB). A round replaces every earlier reading of that probe, so hosts it no
longer runs on drop out; removing a host removes its readings and their
history. History keeps only a reading's top-level numbers (text, lists and
nested objects stay in the latest reading), as health history does: every one
for 30 days, then one sum and count per host per hour for a year
([ADR 0004](adr/0004-health-history-retention.md)), so an hour's average is its
sum over its count.

**What playbooks send in** (JSON on stdin; the service fills in the time):

| Command | JSON | Stored as |
|---|---|---|
| `yggdrasil health report <ip>` | `ProbeReport`: `{"latency_ms": 4, "connect_error": null, "error": null, "rc": 0, "stdout": "…", "stderr": ""}`. `connect_error` = unreachable, `error` = check failed, `rc` 255 = ssh's own failure (`stderr` says why), otherwise `stdout` is the probe's output | `health` (judged by `HostHealth::from_probe`) |
| `yggdrasil docker report-images <ip>` | a list of `{"container_id", "container", "image", "verdict"}` | `abom` → `docker.images` |

**Changing a format.** Add new fields with `#[serde(default)]` (old records then
load with the default). A new table needs `SCHEMA_VERSION` raised and the table
created in `Store::open`'s upgrade step. Renaming or removing a field needs an
upgrade step that rewrites the records. A changed request needs
`PROTOCOL_VERSION` raised, and the service, CLI and window reinstalled together.
