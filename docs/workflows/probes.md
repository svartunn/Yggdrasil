# Probes

Part of [How Yggdrasil works](../how-it-works.md). Why they work this way:
[ADR 0011](../adr/0011-probes-are-scripts-streamed-over-ssh.md).

A **probe** is a short script the service streams to a host over its own SSH
login and runs there, leaving nothing behind, that reports back named values.
The health check is the built-in one. Write your own for anything Yggdrasil
doesn't know about: failed systemd units, a pool's health, a disk's
temperature, a game server's players.

**When:** on its own schedule (Schedules page, **Probes** section, or
`yggdrasil probes hosts <name> <hosts…> [--every 15m] [--off]`: its hosts, how
often, on or off), plus **Check now** on its row of the Playbooks page and
`yggdrasil probes check <name>`. Probes run apart from the health checks: neither
ever waits for the other, and a probe's rounds never overlap.

```mermaid
sequenceDiagram
    participant T as Trigger (its schedule / Check now / CLI)
    participant S as yggdrasild (probes)
    participant H as Host
    participant D as Database
    T->>S: CheckProbe {id} (or the scheduler, every 15 s, finding it due)
    par up to 8 hosts at once
        S->>H: ssh with the host's key and user, BatchMode,<br/>StrictHostKeyChecking=yes: sh -s (or python3 -),<br/>its settings, then the script, on standard input
        H-->>S: one JSON object (or an exit code, or nothing in time)
    end
    S->>D: replace_readings: each host's latest reading,<br/>and its numbers into the history
    S->>D: roll up the probe's history past 30 days
    S-->>T: the readings
```

## Probe or playbook?

| A probe | A playbook |
|---|---|
| Looks: reads something and reports it | Does: installs, changes, restarts |
| Runs often (every minute to every day), on its own schedule | Runs when asked, or on a schedule as a run |
| Over Yggdrasil's own SSH, in about a second | Through Ansible, a few seconds to start |
| Not a run: no log on the Runs page, its latest reading per host instead | A run, with its full log |
| One JSON object, at most 64 KB | Any amount of output |

Bigger or slower gathering is a playbook's job, and so is anything that changes
a host.

## The file

One file per probe, in the probes folder (`/var/lib/ratatoskr/probes` on a
packaged server, `YGG_PROBES`), written in the window (**Playbooks** page,
**+** by **Probes**) or with `yggdrasil probes add <name> <file>`. Its name is
its file's name: lowercase letters, digits, `-` and `_`. A shell script is
`<name>.sh`, a Python one `<name>.py`; one name has one script per system (a
Windows `<name>.ps1` will join them when Windows hosts are supported).

It starts with a header between two `# ---` lines (after any `#!` line):

```sh
#!/bin/sh
# ---
# yggdrasil_probe: 1
# name: Failed units
# about: How many systemd units have failed, and which.
# every: 15m
# timeout: 20s
# interpreter: sh
# ---
failed=$(systemctl --failed --no-legend --plain | awk '{print $1}')
count=$(printf '%s' "$failed" | grep -c . || true)
names=$(printf '%s' "$failed" | sed 's/.*/"&"/' | paste -sd, -)
printf '{"failed": %s, "units": [%s]}\n' "$count" "$names"
```

| Field | Holds |
|---|---|
| `yggdrasil_probe` | The format: `1`. A newer number than this Yggdrasil reads is refused, saying so |
| `name` | What it's called in the window |
| `about` | What it reports, in a sentence |
| `every` | How often it runs until an admin changes it: `1m` to `24h` (`30s`, `15m`, `1h` are the forms) |
| `timeout` | The longest it may take on one host: `1s` to `10m`, and no longer than `every` |
| `interpreter` | `sh` or `python3`, matching the file's extension |

A file with no header, a bad one, or a syntax error (`sh -n`, or compiling the
Python, both on the server) is listed with why it can't run, and never runs.
Saving from the window or the command line checks it first and saves only if it
passes, keeping the version before as a hidden `.<file>.previous`; deleting
keeps a hidden `.<file>.deleted`.

## What it gets, and what it prints

**In:** its settings, as named values in front of the script on standard input,
never in a command line: a shell probe has `$YGG_HOST` (the host's IP) and
`$YGG_NAME` (its name, or the IP), single-quoted so nothing in them runs; a
Python probe has `YGG["host"]` and `YGG["name"]`. An extension's probes also get
each of the extension's settings, as `$YGG_<NAME>` and `YGG["<name>"]`
([Extensions](extensions.md#its-hosts-and-settings)). Because they come first, a
shell probe's error line numbers are two higher than in the file (an
extension's, one more for each of its settings), and a Python probe can't use
`from __future__`. To run one by hand, give it the same values:
`YGG_HOST=192.0.2.10 YGG_NAME=nas sh failed-units.sh`, or in Python start with
`YGG = globals().get("YGG") or {"host": "127.0.0.1", "name": "here"}`.

**Where:** on the host, as the host's login (root on most hosts, ADR 0009). It
can read anything there, so keep probes to reading: anything that changes a host
belongs in a playbook. Nothing is written on the host: the script travels on
standard input into `sh -s` or `python3 -`.

**Out:** exactly one JSON object on standard output, of named values, at most
64 KB, and exit code 0. Anything else is a failed reading saying which: it exited
with a code (with the last line of its standard error), took longer than its
time limit, printed something that isn't one JSON object, or printed more than
64 KB (it's stopped there).

## What's kept

- **Its latest reading from each host**, whole: when, how long it took, and its
  values or why it failed. A round replaces the one before, so a host it no
  longer runs on drops out. The Playbooks page shows them when its row is open,
  and how the last round went on the row ("12 of 13 hosts answered, 2m ago").
- **History**, of its top-level numbers only (text, lists and nested objects stay
  in the latest reading): every reading for 30 days, then one average per host
  per hour for a year, like health history
  ([ADR 0004](../adr/0004-health-history-retention.md)).
  `yggdrasil probes history <name> <value>` prints it; extension pages chart it.

Deleting a probe forgets where it ran, its readings and its history. Removing a
host removes its readings and history.

## Who does what

| | Viewer | Operator | Admin |
|---|---|---|---|
| See probes, scripts and readings | ✓ | ✓ | ✓ |
| Check now | | ✓ | ✓ |
| Hosts, how often, on/off | | | ✓ |
| Write, edit, delete | | | ✓ |

The built-in probes (the health check, and the ABOM scan, which is recorded on
Runs) are listed with their scripts but never changed here: their timing is
their job's, under **Built in** on the Schedules page.
