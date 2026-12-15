# The window, page by page

Part of [How Yggdrasil works](how-it-works.md).

Every page has its name in the title bar and the **alerts** button (ⓘ) at the
right: gold with a count when hosts need you, grey when nothing does; it opens the
list, and picking one shows that host (or, for a newer Docker image, that container on
the Docker page). The rail on the left is collapsed to icons
by default; its top button expands it to names and counts.

The window opens on **Overview**, the gauge just below the tree; with no server
saved yet, on **Servers**.

**What you may do.** Buttons the connected device's role can't use aren't
shown: a viewer sees no button that runs or changes anything, an operator none
that changes things (inventory, schedules, playbooks, accepted risks,
Yggdrasil's key). Until the server has said which device this is, it's taken to
be a viewer. The service refuses such requests anyway
([Remote access](remote-access.md)); this only keeps the window from offering them.

**The look** (`ygg-ui/src/theme.rs`): two surfaces, the page and a step lighter
around it (the rail, window edges and details pane); tables drawn with lines
only. The Status columns on Hosts and Docker show a coloured dot beside the
word (mint fine, gold needs you, red broken, grey stopped); elsewhere status
words carry no dot and are coloured only when something needs you (gold) or
broke (red), so "Succeeded" and "Enabled" are plain. The alert
lists colour each alert the same way (Critical red, the rest gold). Mint marks
selection, toggles and focus. Restyled 2026-11-21 after a Hallmark audit.

## Overview

The whole environment on one page (`ygg-ui/src/overview.rs`), top to bottom.
Needs you leads, on the page itself; the four parts after it each sit on a tile
(the lighter surface, with a line around it), so each reads as its own unit. It's
about the environment as a whole: a host is named only when it needs you,
missed checks, or is near a limit. Every part opens the page with the details.

| Part | Shows | From |
|---|---|---|
| Needs you | "3 alerts.", then the first 3 alerts inline (Show all for the rest): the security alerts (Critical red, High gold) and the hosts' own (gold), each opening its host, container or vulnerability. Under them, in plain text, the readings at or past 80% (disk, memory, CPU), most first; a disk past 90% is left out there, since it's already an alert. "No alerts." (mint) when there are none | the two alert lists, `Health` |
| Health | Monitored hosts healthy now (gold when not all); uptime over the last 7 days as the figure (gold under 99%, red under 95%), with 24 hours, 30 days and 12 months beside it, smaller and plain; a share reads 100% only when every check was answered, and is otherwise rounded down (99.96% for one missed check in 2520); one faint line (since when, and which hosts aren't monitored), the full explanation in its tooltip; daily uptime for 90 days, one cell a day (every check answered, some missed, under 95%, not recorded), its tooltip adding how many checks were missed during maintenance, which don't change its colour; clicking a day, the 7-day figure, the 24-hour line or "Lowest this week" opens what was missed then (`MissedChecks`): the headline ("Mon 14 Dec: 3 of 1152 checks missed"), the hosts that missed checks with each span's times, count and reasons, Maintenance (each run, its title, the hosts and spans) and Failed runs (each run, its title, status, the hosts that failed and its first problem); a run opens on Runs, a host on Hosts; it opens at the top each time; the lowest host this week if any missed a check, in plain text | `Health`, `Trends`, `MissedChecks` |
| Performance | (Each line's scale runs from 0 to the next 10 above its 7-day peak, 8% → 10%, 13% → 20%, never past 100%, shown under it.) Right now: CPU in use over all CPUs and memory actually in use over all memory, on the machines only. A host running VMs counts them at what they use (from each VM's own check), not what they hold: a line under the figures says how much the VMs reserve in all (what their hosts count as in use), how many VMs aren't hosts in Yggdrasil and so count at what they reserve, and, while the 7-day chart still has older points, from when memory has counted this way. The machines only: a host whose `runs_on` names another host here is a guest, already inside that host's figures, so it isn't added on top. VMs and containers (by their ABOM) without `runs_on` are named, since they're counted as machines of their own. The median latency; 7-day hourly lines of the same. The note on what counts is one faint line, the full text in its tooltip | `Health`, `Trends`, `AbomList` |
| Activity | Runs a day over 14 days, stacked succeeded/partial/failed, with a legend of totals; the next scheduled runs (the vulnerability check included, health checks left out); Docker's running containers and newer images | `Runs`, `Schedules`, `SystemSchedules`, `Docker` |
| Security | Critical and High that count, what's listed but doesn't count, ports open to the network, ABOM findings; the counted ones by exposure and by age | `Vulns`, `AbomList` |

Uptime is the share of health checks answered, across the monitored hosts:
hours the service wasn't running count as neither. Health and Performance count
only hosts with Monitor on; the rest are listed by name under Health. It starts with the history (2026-11-21).
A host whose Monitor was turned back on counts from that moment (`monitored_since`):
its checks from while it wasn't monitored are kept but left out, so the time it
was off doesn't count as missed. "Closest to a limit" readings at 80% use what
each host reports, so a VM host's memory there counts what its VMs reserve
(and says so), since that memory isn't free for anything else.

## Hosts

| Part | Shows | From |
|---|---|---|
| Table | A checkbox, then each host: name, IP (its own column), status, the account it signs in as (muted when it's the one most hosts use), uptime, load (% of CPUs), memory actually in use (a VM host's VMs at what they use), fullest disk | `Hosts` + `Health` |
| Details (one host selected) | Health (for a host running VMs, a line under Memory: what its VMs reserve and use, how many count at what they reserve, and what the host itself reports), disks, sudo password box (for non-root logins), actions; "From the internet": nothing, every open port, or only the forwarded ports | same |
| Several hosts selected | Who; Health check, Check for updates, Install updates…, Reboot… and Security scan, on them all, each with the commands it runs under it, for their package managers (Install updates and Reboot confirm, with a checklist and the commands for the hosts still ticked); their groups, each on all or "n of m" (Add to all…, Remove, a box to add one, a click to add one used elsewhere); Monitor all / Stop monitoring. Adding them to a group asks first, listing by name and IP the hosts it adds (and how many are in it already) | `HealthCheck {ips}`, `StartRun`, `VulnCheck {ips}`, `UpdateHost` each |
| "+" | Add a host: signs in as root (unless changed) with Yggdrasil's key, added now by signing in once as root or as an account with sudo (its password typed once), or with another key; "Fetch host key" shows the host key to compare with the host's own | `ScanHostKey`, `TrustHostKey`, `AddHost`, `InstallFleetKey` |
| Scan a network… (in Add host) | Several hosts at once: a range (the server's networks and your home networks suggested), then every machine that answers SSH; the new ones as ticked rows with their host key, the rest (added already, this server, not SSH) a line each. One login and groups for them all, "The host keys match what the hosts show" (only then trusted, each the key shown, unless one is trusted already), and "Add Yggdrasil's key to them" (as Add host's, one password for all). Add N hosts trusts and adds each, then starts one key run and opens it; what failed stays in the dialog | `ScanNetwork`, then `TrustHostKey` and `AddHost` each, `InstallFleetKey` |
| Host actions | Health check, Check for updates, Install updates, Reboot (asks), Security scan and Install SSH key, one under another, each with the command it runs under it, for the host's package manager (the playbook's `runs` line; Health check's and Security scan's in short, `yggdrasil health probe` prints the health check's whole command); **Add Yggdrasil's key to host…** for a host not on it yet (signs in once as root or as an account with sudo) | `HealthCheck`, `StartRun`, `VulnCheck`, `InstallFleetKey` |
| Edit / Delete host | Edit changes everything but the IP. While the server doesn't trust the host's key (Host key unknown), Edit also shows Fetch host key; once you confirm the fingerprints match, Save trusts the key and then saves | `TrustHostKey`, `UpdateHost`, `RemoveHost` |

**Selecting.** One selection, kept by the window (`State::host_picks`; the
table itself can only select one row from code): a click selects that host
alone, Ctrl/Cmd-click or its checkbox adds or takes out one, Shift-click
selects a range, and **Select all** (the checkbox in the header above the
others) every host the search shows, a dash when some are. One host shows its details; several, the panel
for them all, with no row highlighted (the ticks show them). Hosts selected
then hidden by a search stay selected, and the panel says how many are hidden.

A host with anything running on it shows **Busy** (blue) until it's done.

**Security scan** (one host's actions, or the panel for several) runs an ABOM
scan of those hosts, then checks what it found for known vulnerabilities: one
vulnerability check, recorded as a run along with its scan, whatever the number
of hosts. The results show on the Security page.

The details panel is dragged wider or narrower by its left edge (the short bar
in the gap), 260 to 720 points; the width is kept in
`~/.config/yggdrasil/window.json` (`details_width`).

## Docker

| Part | Shows | From |
|---|---|---|
| Table | A checkbox, then each Docker host, its Compose projects, their containers (stopped too): state, status, image, published ports | `Docker` |
| Details (one row) | Host: versions, counts, Prune images. Project: folder, files, Up/Pull and up/Rebuild/Down, Remove from list. Container: status, image, ports, Start/Stop/Restart, and Update (pull its newer image; recreate it if it's running) when it's in Compose | same |
| Several containers ticked | Who, on which hosts; Start, Stop…, Restart…, Update… on them all, one under another with the command under each, one run per host at the same time (Stop, Restart and Update ask first, with a list you can untick and the exact command for each host); Accept the newer images of those that have one | `StartRun` per host, `Accept` |
| Refresh | Scan all hosts | `AbomScan` |

**Ticking.** Only containers are ticked: a Compose project's box ticks all its
containers (a dash when some are), hosts have none. A click shows one row's
details; Ctrl/Cmd-click or a checkbox adds or takes out a container (or a
project's), Shift-click ticks the containers in a range, and the box in the
header every container the search shows. Update works on Compose services, so
a container outside Compose is left out of it, and says so.

## Runs

| Part | Shows | From |
|---|---|---|
| Table | The latest 200 runs: status, what and on which hosts, started, took, result | `Runs` |
| Log | The selected run, live while it runs (skipped results hidden unless asked) | `FollowRun` |
| Retry with password | When hosts refused the key: re-run those hosts with a password | `StartRun` (retry) |
| Retry… | A playbook or command run that ended partial, failed or in an error: a dialog runs it again with the same settings on the hosts that failed or were unreachable (on everything it was for, when it stopped before saying which), and asks again for the passwords it used. Hosts with an untrusted host key are left out, and so are hosts that refused the key when no password was used (Retry with password is for those). Shown to operators (playbooks) and admins (commands, and an extension's admin actions) | `StartRun` (retry) |
| Cancel | Stop a running run | `CancelRun` |

ABOM scans are runs too: "ABOM scan", "ABOM init scan", "ABOM scan after docker-container-functions.yaml".

## Playbooks

**Probes**, at the top: every short script Yggdrasil streams to hosts over SSH
([ADR 0011](adr/0011-probes-are-scripts-streamed-over-ssh.md)), laid out like
"Built in" on the Schedules page. The built-in health check and ABOM scan come
first (their timing is their job's; the ABOM scan is recorded on Runs), then
your probe files from the probes folder, with what their header suggests, then
the probes of the server's extensions, each marked "From the Minecraft
extension." and read-only ([Extensions](workflows/extensions.md)). A
file with no header, a bad one or a syntax error says why it can't run. Every
role sees them; a row opens each host's latest reading (its values, or why it
failed) and its script (`Probes`, `Probe`). Your own probes and extensions' also say how their
last round went: "12 of 13 hosts answered, 2m ago.", or "No rounds yet.". On
them, admins also get **Edit** and **Delete…** (asks first; the script is kept
hidden, and where it runs, its readings and its history go), and **+** by the
heading starts a new one from a header that passes the check. Saving checks the
header and the script's syntax and saves only if both pass, keeping the version
before (`CreateProbe`, `SaveProbe`, `DeleteProbe`). On your own and extensions'
probes, operators and admins get **Check now**: a round on its hosts at once,
not a run (`CheckProbe`). Where they run is set on the Schedules page.

| Part | Shows | From |
|---|---|---|
| Table | Every playbook in the playbook folders: its title, and its file name (the folders are on the Status page); then the extensions' playbooks, read-only, the file name followed by the extension's name (`say.yaml (Minecraft extension)`) | `Playbooks` |
| Run form (the panel on the right) | Limit; **the playbook's own fields**; **Extra variables** with the playbook's list of what it reads; dry run, diffs, sudo, passwords, one switch a line. The form scrolls; **Run** stays at the bottom of the panel | `StartRun` |
| Edit (run form's header) | The playbook's text in an editor | `ReadPlaybook`, `SavePlaybook` |
| New playbook… (admins) | A name, which becomes the file name ("Restart Plex server" → `restart-plex-server.yaml`, shown as you type), and the playbook's YAML to paste; saved in the first of your playbook folders only if it passes the check | `CreatePlaybook` |
| Delete… (run form's header; admins, your own playbooks only) | Asks first; the file is kept as a hidden `.<name>.deleted` beside it. Refused while a schedule runs it | `DeletePlaybook` |

**Editing a playbook.** Edit opens the picked playbook's file. Save checks it
first, in two steps, and only saves if both pass:

1. **YAML**: it has to parse, and be a list of plays (mappings).
2. **Ansible**: `ansible-playbook --syntax-check` on a hidden copy
   (`.ygg-check-<pid>-<name>`) in the same folder, so its roles and relative
   paths resolve as they will for a real run. The copy is removed afterwards.

If either fails the dialog lists the problems with **Keep editing** or **Save
anyway** (a forced save; it's logged as such). Cancel with unsaved changes asks
before throwing them away. Every save keeps the version it replaced as
`.<name>.previous` next to it (hidden, so it isn't listed as a playbook) and
writes through a temporary file, so a crash never leaves half a playbook; the
file's permissions are kept. The service only reads or writes `.yaml`/`.yml`
files directly inside the playbook folders (after resolving links), at most
1 MiB. Schedules keep working: the path doesn't change. The syntax check
doesn't run anything on a host, so it can't catch a wrong module option or a
task that fails; `--check` on one host does that.

**A new playbook** (New playbook…) goes through the same check, with no
Save anyway: it's saved only once it passes. Its file is created without
replacing anything (a playbook with that file name in any folder, Yggdrasil's
own included, is refused, since built-in playbooks are found by name).
**Deleting** one of your playbooks renames it to a hidden `.<name>.deleted`
in the same folder (rename it back to restore it); a playbook a schedule runs
can't be deleted until it's taken out of the schedule.

**The form a playbook asks for.** A playbook describes its form in its first
play's `vars`, under `yggdrasil_form`. Ansible ignores it; the service reads it
(`ygg-service/src/playbooks.rs`) every time the playbooks are listed, so editing
it shows in an open window within 5 seconds, with no rebuild.

```yaml
vars:
  yggdrasil_form:
    runs:                             # what it runs on a host (or one line for all: runs: shutdown -r 0)
      dnf: dnf upgrade -y
      apt: apt-get dist-upgrade -y
    password: true                    # turn on "Ask SSH password" when it's picked
    fields:                           # each sets one variable: -e name=value
      - name: docker_action           # the variable (letters, digits, _)
        label: Action                 # what the form calls it
        type: choice                  # text (default) | ssh_key | choice
        required: true                # Run refuses while it's empty (and shown)
        choices:                      # for choice: a dropdown
          - prune                     #   just a value (shown as is)
          - { value: pull-up, label: Pull and up, help: docker compose up -d --pull always }
      - name: compose_project
        label: Compose project
        help: Shown in small type under the field.
        show_if: { field: docker_action, values: [up, down, pull-up, rebuild] }
    vars_help:                        # listed under Extra variables
      - { name: compose_dir, help: "The project's folder, for one the host can't find." }
```

| Key | Meaning |
|---|---|
| `runs` | The commands it runs on a host, shown as "Runs: …" at the top of its form and under the buttons that start it (Hosts, Security). One line for every host, or one per package manager (`dnf`, `apt`): the window shows the one for the host's package manager, from its latest ABOM scan, and both while that isn't known. Every built-in has one, unless each choice's `help` says it instead |
| `password` | `true`: the form turns on "Ask SSH password" (the playbook logs in with a typed password) |
| `fields[].name` | The variable it sets. Anything that isn't a plain name is dropped |
| `fields[].label`, `help` | The field's title, and small text under it |
| `fields[].type` | `text` (default); `ssh_key`: buttons for each `~/.ssh/*.pub` (the file name is sent); `choice`: a dropdown of `choices` |
| `fields[].choices` | For `choice`: plain values, or `{value, label, help}`. The chosen one's `help` shows under the dropdown as "Runs: …". A `choice` with no choices becomes a text field |
| `fields[].required` | Run says "<label> is needed to run this." while it's empty, but only while it's shown |
| `fields[].show_if` | `{field, values}`: shown, checked and sent only while that field has one of these values. A condition on a field the form doesn't have is dropped |
| `vars_help` | `{name, help}` for variables without a field of their own (settings with defaults), listed under Extra variables |

Each field is read on its own, so one broken entry doesn't hide the rest.

**A playbook that reboots its hosts** says so beside its form, in the same
`vars`: `yggdrasil_reboots: true`. While a run of it is in progress, a health
check that a host its limit names misses is recorded as maintenance, with the
run, and left out of uptime ([Health checks](workflows/health-checks.md)).
Yggdrasil's Reboot and Full update declare it; declare it in one that only
might reboot too.

**What Run sends.** Filled-in, shown fields go as one JSON `--extra-vars`. Typed
text goes marked unsafe (`{"message": {"__ansible_unsafe": "…"}}`), so Ansible
passes it on as it is and never evaluates `{{ }}` in it; a picked key or choice
goes as it is. Then the **Extra variables** line, if any, as a second one, so it
wins (a later `-e` beats an earlier one), exactly as typed. From an operator
device the service takes only the playbook's own variables (its fields and those
listed under Extra variables), as values, and refuses anything else with the
names it may set. That line takes what `-e` takes: `key=value` pairs
separated by spaces (values are text), or a JSON object for values with spaces,
lists or numbers (`{"docker_update_skip": ["docker"]}`). Anything else is refused
with the reason, and nothing starts. The line is cleared when another playbook is
picked.

## Schedules

**Built in** (top of the page): Yggdrasil's own recurring jobs, each with its
timing in words, next and last time, an on/off switch and **Change** (a cron
field with a live reading and a few presets). Changes apply at once; no restart.

**Probes** (below Built in, when you have probes of your own): how often each
runs, "Every 15 minutes." (its header's suggestion until changed), and where:
"On the lan group, nas (192.0.2.10).", or that it has no hosts yet and so doesn't
run. Admins get an on/off switch (off, it runs only with Check now) and
**Change…**: how often (`5m`, `1h`; between a minute and 24 hours, and no
shorter than its time limit, checked as you type), then its groups and hosts as
in the schedule form; a new probe has none (`SetProbeSchedule`). An extension's
probe runs on the extension's hosts ("On the Minecraft extension's hosts: nas
(192.0.2.10).") until it's given hosts of its own here; with none ticked again,
it's back on the extension's. One only the extension's Settings runs says so,
with nothing to set. Each probe runs on its own, apart from the health checks:
neither ever waits for the other.

| Job | Default | Does |
|---|---|---|
| Health checks | `*/5 * * * *` (every 5 minutes) | 6.1, every host |
| Vulnerability check | `0 5 * * *` (every day at 05:00) | 6.5a: a full ABOM scan of every host, then the check |

Stored in `settings` as `system_schedules` (`SystemSchedules`), read by
`schedules::system` (one loop per job, woken by `SaveSystemSchedule`). An install
that hasn't saved any starts from the old `YGG_HEALTH_INTERVAL` /
`YGG_VULN_INTERVAL` environment settings (seconds, converted to cron), so
upgrading changes nothing; after a save they're ignored. Missed times aren't
caught up. CLI: `yggdrasil schedules` lists them, `yggdrasil schedules system
health|vulns --cron '…' [--on|--off]` changes them.

**Yours** (below):

| Part | Shows | From |
|---|---|---|
| Table | Name, when (in words), steps, Enabled, hosts/groups, last result | `Schedules` |
| New / Edit | Name, description, Enabled, cron, steps in order, groups, hosts (only hosts that can run unattended) | `SaveSchedule` |
| Run now / Delete | | `RunScheduleNow`, `DeleteSchedule` |

## Security (ABOM, Vulnerabilities, Certificates)

The sidebar's shield. Four tabs; the shield in the title bar (beside ⓘ) lists
security alerts only: vulnerabilities, and watched certificates that need
looking at (expired or not trusted in red; expiring or out of reach in gold).

**ABOM tab**

| Part | Shows | From |
|---|---|---|
| Yggdrasil row | First row: Yggdrasil itself. Its details list every library (source in the Arch column) and its tools, and its libraries' vulnerability result | `AppBom` |
| Summary line | Hosts scanned, oldest scan, ports open, findings | `AbomList` |
| Table | Type, OS, kernel, packages, open ports, findings, **Scan** (Scanning / Not reached / Scan problem / how long ago). Not reached: the latest scan didn't reach the host, and the details show the last scan that did, with when and why the latest one didn't | `AbomList` + running scan runs |
| Details | Findings, SSH server, firewall, kernel, certificates, open ports; every package, searchable; Scan log; Scan this host. A password finding has **Turn off…** (operators and admins), which opens the run form of `turn-off-ssh-password-logins.yaml` for the host, Dry run included | `AbomHost`, `StartRun` |

**Vulnerabilities tab** ([Vulnerability check](workflows/vulnerability-check.md))

| Part | Shows | From |
|---|---|---|
| Summary | Critical and High with a fix, on how many hosts; alerts; how many more don't count; when checked | `Vulns` |
| Switches | Critical, High, and "also the ones that don't count" | |
| Table | One row per vulnerability across hosts: id (gold when alerting), severity and score, package, hosts, fix, exposure | `Vulns` |
| Details | Rating and who rated it, summary, other ids, link; each host's installed → fixed version, fix, exposure, first seen; **Install updates on N hosts** (install-available-updates.yaml on the ones with an update ready, its command under it); reboot or TrueNAS notes; Yggdrasil's own: the `cargo update` to make | `StartRun` |
| Check now | Scan and check every host (a run; 30 s to a minute and a half) | `VulnCheck` |

**Certificates tab** ([Certificates](workflows/certificates.md)); its label
counts the ones that need looking at.

| Part | Shows | From |
|---|---|---|
| Summary | How many on hosts' own ports and watched by name, how many need looking at | `Certs` |
| Table | Every certificate, the hosts' own (from their latest scans) and the watched names: where (host and port, or the name and port, "watched"), who it's for, who issued it (its organization, like "Let's Encrypt" rather than its intermediate "YE2"; "Self-signed"; "Your CA"), expires (date and days left), status (can't be checked, expired, not trusted and why, days left under 30, valid, not checked yet). One that can't be checked first, then by days left | `Certs` |
| Issuers | Under the table, in a panel beside Your CA's: each issuer, how many of the certificates it signed and where (the first 6), the most first, divided by lines; a grey (i) beside self-signed ones and your CA's says what they mean | `Certs`, `Ca` |
| Details | Status in full, who it's for, who issued it ("Let's Encrypt (YE2)") and the issuer in full, when it expires; where it's from (the server's check, or the host's scan) and how long ago; **Stop watching** (admins) on a watched name; **Renew…** (operators) on a host's, which opens the run form of `renew-certificates.yaml` for the host, Dry run included | `UnwatchCert`, `StartRun` |
| Watch a name… (admins) | A name (or IP) and a port (443); a bad one is refused in the dialog. Once watched, it's checked straight away | `WatchCert`, `CheckCerts` |
| Check now (operators) | Checks every watched name from the server (up to 10 s each) | `CheckCerts` |
| Your CA | None yet: what it's for, and **Make a CA…** (admins: a name and its domains, checked in the dialog). Made: its name, domains and expiry, its SHA-256 fingerprint (selectable), **Copy its certificate**, and for operators **Get a certificate…** and **Trust on hosts…**, which open the run forms of `get-certificate-from-yggdrasil-ca.yaml` and `trust-yggdrasil-ca.yaml` (the hosts picked in the form); what it issued, newest first (the latest 5) | `Ca`, `CreateCa`, `StartRun` |

**Accepted tab** ([Accepted risks](workflows/accepted-risks.md))

| Part | Shows | From |
|---|---|---|
| List | Every accepted risk: what, host and key, reason, until when, how long ago; the expired ones first, in gold ("alerting again"), with Accept again… and Remove | `Accepted` |
| Revoke | Alert on it again | `Unaccept` |

Wherever something can be accepted, **Accept…** opens a dialog: what it is,
what it covers (this host, every host in one of its groups, or every host, the
ones added later too; host problems are for the host only), whether to include
internet-facing hosts (off, and named, when the group has any), for how long
(30 days, 90 days, 1 year, never; 90 days unless picked) and an optional
reason. A vulnerability on several hosts also has **Accept on all N…**, and
ticked containers **Accept N newer images…**: one dialog, each listed host or
(for one kind of thing) a group or every host. Once accepted, the same place
says "Accepted until …" (or "Accepted for every host in lan, until …"), the
reason, and Revoke.

## Extension pages (below the line)

Each extension the server has loaded gets a row in the navigation after the
built-in pages, below a line, in name order, with its own icon (a plain puzzle
piece when it has none) (`ygg-ui/src/extensions.rs`;
[Extensions](workflows/extensions.md)). Its page is drawn from its manifest
for one of its hosts at a time: with several, a list at the top picks which,
and "Last read" in the title bar says when its probes last read that one.

| Part | Shows | From |
|---|---|---|
| Top | What it's for, and the host shown. A probe whose latest reading from that host failed gets a red line saying why ("Players couldn't read nas 2 minutes ago: connection refused") | `ExtensionPage` |
| Tiles | Figures side by side: a value from a reading, or "3 of 20" with an `of`; "Failed" (red) when its probe's latest reading failed, "—" before there's a reading | same |
| Details | One probe's values (those named, or all of them), each name and value; "Failed." when its latest reading failed | same |
| Notice | Its line, with a gold dot, while its value is true, a number other than 0, or text or a list that isn't empty | same |
| Table | A list in a reading as rows, with a line between them: a list of objects gets a column for each key the manifest names (headed by its label; "—" where a row lacks it), or for each key, in alphabetical order, when it names none; a list of plain values gets one column. "None." when the list is empty, "Failed." when its probe's latest reading failed; at most 100 rows, then "And 12 more." | same |
| Chart | A number's history on that host, drawn as the Overview draws its charts: the average of each hour over the last 7 days (or its `days`), the latest beside its title, the scale from 0 to the next 10 above the peak. An hour with no number (its readings failed, or there were none) leaves a gap, joined by a faint thin line. A longer span or a probe that runs less often than every half hour gets longer steps (its tooltip then says "every 2 hours"), so a chart has at most 168 points. A value below 0 takes the scale down to the next 10 below it | `ExtensionPage.charts` |

Every value a host sent is shown as plain text: a list as its items ("alex,
robin, sam", or "None"), true and false as Yes and No, numbers to two decimals
at most. With no hosts yet, the page says to pick them in Settings.

**Its actions** are buttons under the host line, each shown only to the roles
its manifest allows. One opens its playbook's run form in a dialog titled by
the action ("Say"), the same form as on the Playbooks page, with Limit to set to
the host the page shows; Run starts an ordinary run and opens it on Runs. An
admin's action stays an admin's elsewhere too: operators get no Run for its
playbook on the Playbooks page ("Running this playbook needs an admin: it's an
admin's action on the Minecraft page.") and no Retry for its runs.

**Settings** (admins) sets its hosts and its settings' values
(`SetExtensionSettings`): the groups and hosts its probes read, as on the
Schedules page, those whose latest scan found a port its manifest lists marked
"Suggested: port 25575 is listening (java)"; then a field for each setting, text
or a choice of its values ("Not set" too, when it isn't required). Opening it
asks for suggestions (`ExtensionSuggestions`): the scans', and the values its
suggesting probes read on its hosts, run then. Each value appears under its
field as a button that fills it in ("/srv/game (on media)"); **Suggest again**
asks the hosts ticked now. Save refuses a required setting left empty.

## Status (the tree)

What the service and its build are, the database, Ansible, and file permissions
([Yggdrasil's own status](workflows/status.md)). The first section, **Server**,
says where this window is connected and as whom: the server's name and address
(or This computer and its socket), the machine the service runs on (its name and
system), this device and what its role allows ("Signed in as: laptop (Operator:
can run playbooks, checks and scans)"), and the device's key. When the server
can't be reached the section stays, under "Unable to connect to lab.", and the
dot at the foot of the navigation names the server too ("Connected to lab",
"Unable to connect to lab"). **Manage servers…** under it opens the Servers page. Next, **This computer**: what the
window needs here to reach the server (saved servers, the device key and whether
ssh-agent holds it, the server's key in known_hosts), shown even when the
server can't be reached. The **Files and permissions, on the server** further
down are the server's, checked by the service there
([Yggdrasil's own status](workflows/status.md)).

**Yggdrasil's key**, next: the key's name, fingerprint and date, the hosts that
sign in with it ("Used by") and those using other keys, with "Add to remaining
hosts" and "Rotate key…" (which asks first). During a rotation it lists the
hosts waiting to move off the old key, and "Resume rotation" retries them now
([ADR 0006](adr/0006-yggdrasils-own-key-and-new-host-keys.md)). Before the key
exists: "Create key".

**Extensions**, after Ansible: each extension in the server's extensions folder,
with its version, author and what it's for. One that can't be loaded (its
manifest, icon, probes or playbooks fail their checks, or it's written for a
newer Yggdrasil) is gold, with the reason, and counts in the verdict at the top
(`Extensions`; [Extensions](workflows/extensions.md)). With none, the page says
how to add one.

## Servers (the line at the foot of the navigation)

The Yggdrasil servers this window can manage (`ygg-ui/src/servers.rs`,
[ADR 0008](adr/0008-the-window-connects-itself.md)). It's where the window opens
when none is saved; otherwise the connection line at the foot of the navigation
opens it. When it needs you (no server configured, the device key locked, or the
server refusing this computer's sign-in), that line's dot turns red and pulses
(still, with reduced motion), and the Status page shows the reason with **Open
Servers**.

| Part | Shows |
|---|---|
| Saved servers | Each one's name, address and key, which one this window shows and which is the default; **Connect** to switch (it becomes the default for the command line too), **Retry** after a refused sign-in, **Remove…** (this computer's list only) |
| Unlock | When this device's key has a passphrase and ssh-agent doesn't hold it: the passphrase, to unlock it into ssh-agent until you sign out. Nothing connects until then |
| Add a server | Four steps, then **Save and connect** |

Adding one, step by step:

1. **Server address**: a name for it, the server's name or address (and port),
   and its account (the yggdrasil-server package makes `ratatoskr`).
2. **Verify host key**: **Fetch host key** shows the key it offers; compare it
   with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server's
   console and tick The fingerprints match. It's added to `~/.ssh/known_hosts`
   on Save; a key already trusted shows as such, and a different one already
   trusted is never replaced.
3. **Device key**: one in `~/.ssh` (ed25519 or ECDSA), or **Create a new
   key**: ed25519, with a passphrase unless you tick No passphrase. A new
   locked key is unlocked into ssh-agent at once.
4. **Authorize this device**: the device name on the server and its role give
   the command to run on the server as root (`sudo yggdrasil-admin devices add
   … --key '…'`), with **Copy**.

Leaving a field empty, or the host key unchecked, says what's missing; nothing
is saved or tried until it's all there. After a refused sign-in the window stops
retrying on its own (failed sign-ins get this computer shut out for a while);
**Retry** or any button tries once more.

---

## Search

Every list has a search box above it; it filters as you type, in any case.

| Page | Searches |
|---|---|
| Hosts | Name or IP |
| Docker | Host (name or IP), Compose project, container name or image. A matching host shows everything on it; a project, its containers; a container, with its project and host above it |
| Playbooks | File name or title |
| Runs | **The runs' logs**: every line, task, host result and message, plus each run's name and limit (`SearchRuns`, answered by the service from the `run_events` table; asked again on each refresh while a search is typed) |
| Security → Vulnerabilities | Host (name or IP), package, CVE or advisory id; plus the Critical/High and "don't count" switches, **Exposure** (any / exposed service / exposed host / internal) and **Fix** (any / update ready / needs reboot / no fix yet / TrueNAS) |
| Security → ABOM | A host's packages (name or version) |

## How fresh each page is

The window re-asks the service for everything **every 5 seconds**. That only
re-reads what the service already has; how current *that* is depends on how often
the service gathers it:

| Page | Gathered | So it's at most… |
|---|---|---|
| **Overview** | Health and history every health round; the rest as on its own page | as old as its timing |
| **Hosts** (health, alerts) | The built-in **Health checks** schedule (default every 5 minutes), plus Health check buttons, and after adding or editing a host | as old as its timing |
| **Runs** | Live: a run's log streams as Ansible prints; its status within 5 s | seconds |
| **Playbooks** | The playbook folder is re-read on every request | 5 s |
| **Schedules** | List every 5 s; the scheduler wakes when a schedule is due (at least once a minute, and as soon as one is saved); while one runs, it checks every **2 seconds** whether the current step has finished | 5 s |
| **Status** | Service, database, file permissions every 5 s; Ansible versions every **10 minutes** | 5 s / 10 min |
| **ABOM** | **Only when a scan runs** (see [ABOM scans](workflows/abom-scans.md)) | as old as the last scan |
| **Docker** | From the ABOM scan; Refresh scans all hosts | as old as the last scan |
| **Security → Vulnerabilities** | The built-in **Vulnerability check** schedule (default every day at 05:00, with a full ABOM scan), Check now, and after a scan that changed a host's packages | about a day |
| **Security → Certificates** | Hosts' own: as the ABOM. Watched names: after the vulnerability check, and Check now | about a day |

A run's per-host tally in the Runs table is saved when the run finishes; while it
runs, the live log is the place to look.
