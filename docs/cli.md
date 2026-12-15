# Command line

Part of [How Yggdrasil works](how-it-works.md).

Every command has `--help` with examples; the [Command-line
reference](cli-reference.md) has every command and subcommand with its options,
examples, what they print and what its errors mean. Everything except `init`,
`secret`, `servers` and `bridge` goes through the service.

**Which service.** `--server <name>` (any command) picks a server saved with
`yggdrasil servers`; `--server local` means this computer's. Without it:
`$YGG_SERVER`, then the saved default, then this computer's
([Remote access](remote-access.md)). The window makes the same choice, and a
server picked on its Servers page becomes the default here too. The
playbook callbacks (`health report`, `docker report-images`, and `abom scan`
from inside a playbook) always go to the service on the computer they run on:
they only make sense on the server.

**A locked device key.** In a terminal, ssh may ask for the device key's
passphrase (nothing else: password logins are off, and an unknown host key is
refused); one unlocked in ssh-agent (`ssh-add`, or the window's Unlock) isn't
asked for. Outside a terminal nothing is asked.

| Command | Request(s) |
|---|---|
| `yggdrasil init` | none (writes the master key, on the server: `sudo yggdrasil-admin init`) |
| `yggdrasil secret set\|get\|list\|rm` | none (encrypted files on the server: `sudo yggdrasil-admin secret …`; from a device it says so instead) |
| `yggdrasil status` | `Ping`, `AppStatus` |
| `yggdrasil inventory add\|import\|export\|list\|name\|rm\|ansible` | `AddHost`, `ImportSeed`, `ExportSeed`, `Hosts`+`Health`, `SetName`, `RemoveHost`, `AnsibleList`/`AnsibleHost` |
| `yggdrasil health [check [ip] \| show <ip>]` | `Health`, `HealthCheck` |
| `yggdrasil health missed [--day <date> \| --since <24h\|7d>]` | `MissedChecks` |
| `yggdrasil health probe` | none (prints the probe command) |
| `yggdrasil health report <ip>` | `HealthReport` (JSON on stdin) |
| `yggdrasil run <playbook> [-l -e -t -C -D -b -k -K -v]` | `StartRun`, `FollowRun` (+ password retry). From an operator device, `-e` is JSON naming only the playbook's own variables (`-e '{"message": "hi"}'`) |
| `yggdrasil adhoc <pattern> -m <module> [-a …]` | `StartRun` (ad-hoc), `FollowRun` |
| `yggdrasil runs [show\|log\|cancel\|retry <id>]` | `Runs`, `FollowRun`, `CancelRun`; `retry`: `Run`, then `StartRun` with the same settings on the hosts that failed or were unreachable |
| `yggdrasil playbook list \| dirs [add\|rm]` | `Playbooks`, `PlaybookDirs`, `SetPlaybookDirs` |
| `yggdrasil probes hosts <name> [hosts and groups…] [--every 15m] [--off]` | `SetProbeSchedule`: where and how often one of your probes (or an extension's) runs, replacing what was set; no hosts: it doesn't run (admins) |
| `yggdrasil probes add <name> [file]` / `update <name> [file]` / `remove <name>` | `CreateProbe`, `SaveProbe`, `DeleteProbe`: from the file or standard input, saved only if it passes the check |
| `yggdrasil probes [list \| show <name> \| check <name> \| history <name> <value>]` | `Probes`, `Probe`, `CheckProbe`, `ProbeHistory`: every probe; one's details, where it runs, its latest readings and its script; a round of one now; or one of its numbers over the last `--days` (7) |
| `yggdrasil certs [list \| check \| watch <name[:port]> \| unwatch <name[:port]>]` | `Certs`; `CheckCerts` (operators); `WatchCert`, `UnwatchCert` (admins) ([Certificates](workflows/certificates.md)) |
| `yggdrasil ca [show \| cert \| create --name <name> --domain <domain>... \| sign [--chain]]` | `Ca`; `CreateCa`, `SignCsr` (admins; `sign` reads the request on standard input and prints the certificate, then with `--chain` the CA's) ([Your own CA](workflows/certificates.md#your-own-ca)) |
| `yggdrasil extensions [list \| check <folder> \| add <folder> \| remove <id>]` | `Extensions`; on the server only: `CheckExtension`, `AddExtension` (a copy of the folder is checked, and moved in only if it passes, over an earlier version), `RemoveExtension` (kept as a hidden `.<id>.removed`). `sudo yggdrasil-admin extensions …` first copies the folder somewhere the service account can read it |
| `yggdrasil playbook add <name> [file]` | `CreatePlaybook`: from the file or standard input, saved only if it passes the check |
| `yggdrasil playbook remove <playbook>` | `Playbooks`, `DeletePlaybook`: by file name or name; kept as a hidden `.<name>.deleted` |
| `yggdrasil schedules [run <id>]` | `Schedules`, `RunScheduleNow` |
| `yggdrasil abom [scan [ip] \| show <ip> [--packages] [--grep …]]` | `AbomList`, `AbomScan`, `AbomHost` |
| `yggdrasil vulns [--all] [check [ip…] \| show <id>]` | `Vulns`, `VulnCheck` |
| `yggdrasil setup [--user --key --group --network \| --show \| --clear]` | `Setup`, `SaveSetup` |
| `yggdrasil inventory exposure <ip> [internal\|public\|PORTS]` | `Hosts`, `UpdateHost` |
| `yggdrasil inventory group <group> add\|remove <hosts…>` | `Hosts`, `UpdateHost` each; hosts as `-l` takes them (names, short names, IPs, groups, `*`) |
| `yggdrasil docker` | `Docker` |
| `yggdrasil docker report-images <ip>` | `DockerImages` (JSON on stdin) |
| `yggdrasil servers [add <name> <user@host> [--port --identity --default] \| remove \| default <name\|local> \| test <name>]` | none to list and save (`~/.config/yggdrasil/servers.json`); `test`: `WhoAmI` through the server |
| `yggdrasil devices [add <name> --role R --key\|--key-file \| role <name> R \| remove <name>]` | `Devices`, `AddDevice` (on the server only), `SetDeviceRole`, `RemoveDevice` |
| `yggdrasil key [make \| install <hosts…> [-k \| --via <account>] \| rotate]` | `FleetKey`, `MakeFleetKey`, `InstallFleetKey` (`-k`: root's password, asked, used once; `--via`: sign in as that account and use sudo, its password asked), `RotateFleetKey`; the runs are followed like any other |
| `yggdrasil inventory hostkey <ip> [--trust SHA256:…]` | `ScanHostKey`; with `--trust`, `TrustHostKey` (after comparing with the host's own fingerprint) |
| `yggdrasil inventory scan <range> [--add]` | `ScanNetwork`; with `--add` (at a terminal), `TrustHostKey` (on a yes, with the fingerprint shown) then `AddHost` for each host picked |
| `yggdrasil bridge [--socket PATH]` | `Hello`, then relays (what a device's key runs on the server; not by hand) |
| `yggdrasil accept [add <host> [key] [--for 30d\|90d\|1y\|never] [--reason …] \| remove <host> <key>]` | `Accepted`, `Accept`, `Unaccept`; `add <host>` without a key lists what's alerting there, with keys. `--group <name>` or `--all` instead of the host: for every host in the group, or every host (`--internet-facing` takes those in too) |

`yggdrasil abom scan` run from inside a playbook passes the playbook's run number
(`YGG_RUN_ID`) along, which is how a scan knows it's the init scan or a
post-Docker scan.
