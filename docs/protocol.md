# Talking to the service

Part of [How Yggdrasil works](how-it-works.md).

## The socket and the checks on it

- The service listens on one Unix socket, mode 0600, and also checks the connecting
  process's user id: **only the service's own user** gets in. Code: `ygg-service/src/server.rs`.
- From another computer, a **device** reaches that socket through `ssh` and
  `yggdrasil bridge` on the server ([Remote access](remote-access.md)). The bridge
  says which key sshd accepted in a `Hello` as the connection's first line; the
  service looks the key up in its device list and from then on treats the
  connection as that device, with its role. A `Hello` later on, or from a key that
  isn't a device, ends the connection.
- **Every request is checked before it runs**, the streaming one included: what it
  needs (`Request::access`: read, operate, admin, or server only) against the
  connection (a device's role; a local process may do anything). A refusal says
  why and leaves the connection usable. The match is exhaustive, so a new request
  can't be added without deciding who may send it.
- One JSON object per line. Every request is wrapped as `{"v": <protocol>, "req": …}`.
  A different protocol version is refused with a message saying which side is older.
  The first release is protocol 1 (builds before it counted up to 27); this one is
  protocol 5 (probes and extensions brought 2, certificates 3, missed checks 4,
  network scans 5).
- Requests are answered one at a time per connection, except `FollowRun`, which
  streams a run's events until it finishes.
- When a device is removed or its role changes, its open connections are closed.

```mermaid
sequenceDiagram
    participant C as Client (window / CLI)
    participant B as yggdrasil bridge (on the server)
    participant S as yggdrasild
    participant D as Database
    Note over C,B: from another computer: ssh, device key, bridge only
    B->>S: {"v":1,"req":{"op":"hello","key":"ssh-ed25519 AAAA…"}}
    S->>D: which device has this key?
    S-->>B: {"kind":"hello","data":{"device":"laptop","role":"operator"}}
    C->>B: {"v":1,"req":{"op":"hosts"}}
    B->>S: (relayed as is)
    S->>S: same protocol? may an operator read hosts?
    S->>D: read hosts
    S-->>C: {"kind":"hosts","data":[…]} (through the bridge)
```

A process on the server itself skips the bridge and the greeting: it connects to
the socket directly and may send anything.

## Every request

| Request | Does | Used by |
|---|---|---|
| `Ping` | Version, protocol, build ID | CLI `status` |
| `Hosts`, `Host` | Read the inventory | everything |
| `AddHost`, `UpdateHost`, `SetName`, `RemoveHost` | Change the inventory. `UpdateHost` saves the host as sent, its variables included, so taking off the last one (forwarded ports, "runs on") takes it off; `RemoveHost` also deletes its health and ABOM/Docker data | Hosts page, CLI `inventory` |
| `ImportSeed` | Import a seed YAML (adds/updates, never deletes) | CLI `inventory import` |
| `ExportSeed` | The whole inventory as seed YAML (a string in `Json`) | CLI `inventory export` |
| `AnsibleList`, `AnsibleHost` | The inventory as Ansible JSON | `yggdrasil-inventory`, CLI `inventory ansible` |
| `Health` | Latest health of every host | window, CLI |
| `HealthCheck {ip?, ips?}` | Check one host, several (`ips`, the window's selection) or all, **now** | Health check buttons, CLI `health check` |
| `HealthReport {ip, report}` | Judge and store a check done elsewhere | `yggdrasil health report`, sent by `health-hosts-fallback.yaml` |
| `StartRun` | Start a playbook or ad-hoc run (with typed passwords, if any). An extension's playbook needs the least role of the actions that run it (an admin device for an admin's action), whatever path names it; a playbook in the extensions folder that isn't a loaded extension's isn't run, for anyone. An extension's playbook also gets the extension's settings, as one `-e` ahead of the run's own, each value marked unsafe. From an operator device: only a playbook `Playbooks` lists, each `-e` a JSON object naming only its form's fields and `vars_help` variables (every string passed marked unsafe), and no limit that reads a file (`@`) | every playbook button, an extension's actions, CLI `run` / `adhoc` |
| `FollowRun {id}` | Stream a run's events (replays a finished one) | Runs page, CLI `run` / `runs log` |
| `CancelRun {id}` | Stop a run | Cancel, CLI `runs cancel` |
| `Runs {limit}`, `Run {id}` | Run records | Runs page, CLI `runs` |
| `Playbooks` | Playbooks found, with their titles, run-form fields, what they run on a host (`runs`) and whether they reboot their hosts (`reboots`, from `yggdrasil_reboots`); then those of the extensions that load, read-only (`builtin`) and with `extension`: its name | Playbooks page, schedule form |
| `CheckProbe {id}` / `SetProbeSchedule {id, schedule}` | Run one of your probes (or an extension's) on its hosts now, answered with its `Readings` (refused while a round of it runs, and for a built-in, a broken probe, or one with no hosts) / where and how often one of your probes (or an extension's) runs: `{hosts: [IP], groups: [group], every_secs?, off}`, `every_secs` between 60 and 86400 and no shorter than its time limit (admins) | Playbooks page's Check now, Schedules page's Probes section, CLI `probes check` |
| `CreateProbe {id, text}` / `SaveProbe {id, text}` / `DeleteProbe {id}` | Write one of your probes (`id` is its file's name: lowercase letters, digits, `-` and `_`; its header's interpreter picks `.sh` or `.py`), saved only if its header and syntax pass, answered `ProbeSaved {problems}` (empty: saved); saving keeps the version before as a hidden `.<file>.previous` / delete it, kept as a hidden `.<file>.deleted`, forgetting where it ran, its readings and its history. Never a built-in or an extension's (admins) | Playbooks page's Probes section, CLI `probes add`, `update`, `remove` |
| `ProbeHistory {id, value, since}` | One of a probe's numbers on its hosts since `since` (Unix seconds): `[{at, ip, value}]`, hourly averages for the part past 30 days | CLI `probes history`; extension pages' charts |
| `Probes` / `Probe {id}` | Every probe: the built-ins (health check, ABOM scan), the files in the probes folder, then the probes of the extensions that load (`<extension>/<probe>`, with `extension`: its name; `extension_hosts` when it runs on the extension's hosts, having none of its own; `settings_only` when only the extension's Settings runs it), each with what its header says and anything wrong with it / one probe and its script ([ADR 0011](adr/0011-probes-are-scripts-streamed-over-ssh.md)) | Playbooks page's Probes section, CLI `probes` |
| `Certs` | Every certificate: `{watched: [{watch: {name, port}, check?: {name, port, checked_at, cert?: {port, subject, issuer, not_after}, untrusted?, error?}}], hosts: [{ip, scanned_at, cert}]}`, the hosts' from their latest scans ([Certificates](workflows/certificates.md)) | CLI `certs` |
| `WatchCert {name, port}`, `UnwatchCert {name, port}` | Admins: watch a name's certificate, or stop (its checks go with it). A name that isn't a DNS name or an IP is refused | CLI `certs watch`, `certs unwatch` |
| `CheckCerts` | Operators: check every watched name now (from the server, with openssl); answers as `Certs` | CLI `certs check` |
| `Ca` | Your CA and what it issued: `Ca {ca?: {name, domains, created_at, not_after, fingerprint, pem}, issued: [{names, serial, issued_at, not_after, by?}]}`, `pem` its certificate (never its key), `by` the device that asked ([Certificates](workflows/certificates.md#your-own-ca)) | CLI `ca`, `ca cert` |
| `CreateCa {name, domains}` | Admins: make the CA, for these domains (at least one) and everything under them; refused when there's one. Answers as `Ca` | CLI `ca create` |
| `SignCsr {csr}` | Admins: sign a certificate request (PEM) for 397 days; every name in it must be a DNS name within the CA's domains, or it's refused naming the one that isn't. Answers `Signed {cert, ca}` (PEM) | CLI `ca sign` |
| `Extensions` | Every folder in the extensions folder: `{id, name, version, author, about, icon?, problem?}`, `icon` being its icon's shapes once checked (none: the window draws a plain one), `problem` saying why one isn't loaded (its manifest, icon, probes or playbooks fail their checks, or it's written for a newer Yggdrasil) ([ADR 0010](adr/0010-extensions-are-declarative-and-live-on-the-server.md)) | Status page, CLI `extensions` |
| `CheckExtension {folder}` / `AddExtension {folder}` | Check an extension's folder on the server (a full path): a copy of it is made in the extensions folder, then checked as every load does, plus `ansible-playbook --syntax-check` on its playbooks; answered `ExtensionChecked {id?, problems}` / the same, and if there are no problems the copy is moved in as `<id>`, an earlier version kept as a hidden `.<id>.replaced` (server only) | CLI `extensions check`, `add` (through `yggdrasil-admin`) |
| `RemoveExtension {id}` | Remove an extension, kept as a hidden `.<id>.removed`, with its probes' schedules, readings and history, and its settings; its runs stay (server only) | CLI `extensions remove` |
| `ExtensionPage {id}` | What a loaded extension's page is drawn from: `{info, manifest, settings, readings, charts}`, its settings being `{hosts, groups, values}`, its readings the latest of each of its probes from each host, and its charts' lines each host's `{value, days, ip, step, points}`: the value's average over each `step` seconds of the last `days`, as `[start, average]` pairs, oldest first, a step with no number left out; `None` when it isn't loaded | Extension pages |
| `SetExtensionSettings {id, settings}` | An extension's hosts and settings' values, from now on: only settings its manifest has, a required one not empty, a choice one of its choices (admin) | Extension page's Settings |
| `ExtensionSuggestions {id, hosts}` | What an extension's Settings suggests: `{hosts: [{ip, why}], values: [{setting, ip, value}], problems}`, the hosts whose latest scan found a port its manifest lists listening, and the values its suggesting probes read on `hosts` (run then, never on a schedule) (admin) | Extension page's Settings, when it opens |
| `ReadPlaybook {path}` / `SavePlaybook {path, text, force}` | A playbook's text / check it and save it (`force` saves even if the check fails); only `.yaml`/`.yml` files directly in a playbook folder (an extension's can be read, not saved) | Playbooks page Edit |
| `CreatePlaybook {name, text}` | Create a playbook in the first of your playbook folders, its file named from `name` ("Restart Plex server" → `restart-plex-server.yaml`), only if `text` passes the same check (no forcing); never over a playbook of that name in any folder. Answered with `PlaybookCreated {path?, problems}` | Playbooks page New playbook…, `yggdrasil playbook add` |
| `DeletePlaybook {path}` | Delete one of your playbooks, keeping it as a hidden `.<name>.deleted` beside it; refused for Yggdrasil's own and for one a schedule runs | Playbooks page Delete…, `yggdrasil playbook remove` |
| `PlaybookDirs`, `SetPlaybookDirs` | Which folders hold playbooks | CLI `playbook dirs` |
| `Schedules`, `SaveSchedule`, `DeleteSchedule`, `RunScheduleNow` | Schedules | Schedules page, CLI `schedules` |
| `AbomList`, `AbomHost {ip}` | Scan summaries / one host's full scan | ABOM page, CLI `abom` |
| `AbomScan {ip?, parent?}` | Scan now (recorded as a run); hosts whose packages changed are re-checked for vulnerabilities in the background | Scan buttons, CLI `abom scan`, playbooks via `abom_scan` |
| `Vulns` | Every host's latest vulnerability check | Security page, CLI `vulns` |
| `Trends` | The environment's uptime (24 hours, 7 days, 30 days, 12 months) and each host's, 90 days of daily uptime (each day's checks missed during maintenance counted apart), and the fleet's hourly CPU, memory and latency over 7 days, from both history tables; worked out at most once a minute | Overview |
| `MissedChecks {from, to}` | What the monitored hosts' checks from `from` until before `to` missed: checks, answered and during maintenance; each host that missed checks with its spans (back-to-back misses, ended by an answered check: first and last time, how many, the distinct reasons); maintenance by run (its id and title, the hosts and spans); and the runs that started then and ended partial, failed or in an error (id, title, status, the hosts that failed, the first problem). Older than 30 days, spans are whole hours without reasons or runs (`partly_hourly`). Refused when `to` isn't after `from` | Overview's Health tile, CLI `health missed` |
| `VulnCheck {ip?, ips?}` | Scan, then check (one run, plus the scan's): one host (`ip`), several (`ips`) or every host (neither) | Check now, Security scan (Hosts), CLI `vulns check` |
| `AppBom` | Yggdrasil's own libraries, tools and system | ABOM tab's Yggdrasil row |
| `SystemSchedules` / `SaveSystemSchedule {job, timing}` | The built-in jobs with timing, next/last time / change one (applies at once) | Schedules page, `yggdrasil schedules [system]` |
| `SearchRuns {text}` | Runs whose log, name or limit mention it, newest first | Runs page search |
| `Setup` / `SaveSetup {defaults}` | Saved defaults for new hosts, plus this machine's networks, addresses and user (for suggestions) / save them | Add host, `inventory add`, `yggdrasil setup` |
| `Docker` | Docker hosts, containers, Compose projects | Docker page, CLI `docker` |
| `ForgetCompose {ip, project}` | Stop listing a project that's down | Docker page |
| `DockerImages {ip, checks}` | Store a host's image check (replaces the last one) | `yggdrasil docker report-images`, sent by `health-docker-containers.yaml` |
| `Accepted` / `Accept {scope, key, what, reason, days, internet_facing}` / `Unaccept {scope, key}` | Every accepted risk / accept one for a host (`{"host": ip}`), a group (`{"group": name}`) or every host (`"all"`), replacing one with the same scope and key; `days` or until revoked; `internet_facing` takes in internet-facing hosts (a group's or every host's only) / revoke one. All three answer with the list ([Accepted risks](workflows/accepted-risks.md)) | Accept… buttons, Security → Accepted, `yggdrasil accept` |
| `AppStatus` | The service's self-check | Status page, CLI `status` |
| `Hello {key}` | The bridge's greeting: which device this connection is (first line only; server only) | `yggdrasil bridge` |
| `WhoAmI` | This connection's device and role (none: the server itself) | Status page, CLI `servers test` |
| `SshKeys` | The public keys (names) in the service account's `~/.ssh`: what the key pickers offer | Add host, Install SSH key, playbook key fields |
| `Devices` / `AddDevice {name, role, key}` / `SetDeviceRole {name, role}` / `RemoveDevice {name}` | The devices allowed to connect / allow one (on the server only) / change a role / stop allowing one; all answer with the list, and the last two close that device's open connections | CLI `devices` |
| `FleetKey` / `MakeFleetKey` | Yggdrasil's own key, and which hosts log in with it (`FleetKey`) / make it when it has none ([ADR 0006](adr/0006-yggdrasils-own-key-and-new-host-keys.md)) | Status page, CLI `key` |
| `InstallFleetKey {ips, password?, via?}` | Add Yggdrasil's key to hosts, check it signs in, switch them to it; the first sign-in uses the password when given (used once, never stored), else each host's key. With `via`, it signs in as that account and uses sudo to add the key for root, and switches the host to root. For root, sshd is made to accept only keys for root ([ADR 0009](adr/0009-yggdrasil-signs-in-to-hosts-as-root.md)). Makes the key first if there's none. Answers `RunStarted` | Add host, host details, Status page, CLI `key install` |
| `RotateFleetKey` | Make the next key and move every host on the current one over, old line off each; hosts that don't answer move when they next do. With one unfinished, carries on. Answers `RunStarted` | Status page, CLI `key rotate` |
| `ScanHostKey {ip}` / `TrustHostKey {ip, fingerprint}` | The host keys a host offers and which the server trusts (`HostKeys`) / trust the one with that fingerprint, checked again first; a different key already trusted for it is never replaced | Add host, CLI `inventory hostkey` |
| `ScanNetwork {range}` | Which addresses in an IPv4 range (a network up to a /22, a span `192.0.2.10-60`, or one address) answer on port 22: a TCP connect to each (1.5 s, 128 at a time), then for each that connects its host keys (`ssh-keyscan`), its name (`getent hosts`), the fingerprints already trusted, whether it's added or the server itself, or that it didn't answer as SSH (`NetworkScan {range, addresses, found}`). Trusts and stores nothing. Admins | Scan a network…, CLI `inventory scan` |

## The window's background worker

The window never waits on the service. A background thread (`ygg-ui/src/data.rs`)
sends requests and drops the answers into an inbox the window picks up:

```mermaid
sequenceDiagram
    participant UI as Window (UI thread)
    participant W as Worker thread
    participant S as yggdrasild
    loop every 5 seconds
        W->>S: Hosts, Health, Runs(200), Playbooks, AppStatus, Schedules, AbomList, Docker
        S-->>W: answers
        W-->>UI: Snapshot (redraw)
    end
    UI->>W: a command (Start a run, Add host, Scan…)
    W->>S: the request
    S-->>W: answer
    W-->>UI: result, then a fresh Snapshot
    Note over W,S: Following a run gets its own thread,<br/>so a long run never blocks the rest.
```
