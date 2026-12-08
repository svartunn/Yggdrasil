---
name: yggdrasil-probes
description: How to write, change or review Yggdrasil probes (short shell or Python scripts the service streams to hosts over SSH on their own schedule, in the probes folder or an extension), including their header, what they get and print, limits, and how to test them; and when a playbook fits better. Load before creating or editing any probe, or code that runs probes.
---

# Writing probes for Yggdrasil

A probe (ADR 0011, `docs/workflows/probes.md`) is a short script the service
streams over its own SSH login into `sh -s` or `python3 -` on a host, leaving
nothing behind, that prints one JSON object of named values. The service keeps
each host's latest reading and the numbers' history. The rules below keep every
probe working the same way.

## 0. Probe or playbook

- **A probe reads.** Anything that changes a host (installs, restarts, writes
  files) is a playbook: load the `yggdrasil-playbooks` skill instead.
- **A probe is small and quick**: one JSON object of at most 64 KB, within its
  time limit (seconds, at most 10 minutes). Bigger or slower gathering is a
  playbook too.
- **Nothing tailored to one setup** (as in the playbook skill): no IPs, users,
  host names, paths or networks from anyone's setup in a probe, its header or its
  examples. Use documentation addresses (`192.0.2.x`) and example names
  (`nas`, `*.example.lan`) in examples.

## 1. The file

- `<name>.sh` or `<name>.py`, the name lowercase letters, digits, `-` and `_`
  (`failed-units.sh`). Never `health` or `abom` (the built-ins').
- Your own: the probes folder (`YGG_PROBES`, `/var/lib/ratatoskr/probes` on a
  packaged server), written in the window or with `yggdrasil probes add`. An
  extension's: inside its folder.
- The header, between two `# ---` lines right after any `#!` line, every line a
  comment:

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
```

  `every` from `1m` to `24h`; `timeout` from `1s` to `10m` and no longer than
  `every`; `interpreter` `sh` or `python3`, matching the extension. Unknown
  fields are refused.

## 2. What it gets

- Settings come first on standard input, never on a command line: a shell probe
  has `$YGG_HOST` and `$YGG_NAME`; a Python probe has `YGG["host"]` and
  `YGG["name"]`. An extension's probes also get each of its settings
  (`$YGG_<NAME>`, `YGG["<name>"]`, empty when unset). Read them; never build a
  command line by pasting one into a string that a shell runs again (`eval`,
  `sh -c "$x"`): quote them.
- It runs as the host's login, usually root. Write it so a host without the
  thing it reads (no ZFS, no smartctl) says so in its values instead of failing:
  `{"zfs": false}`.
- Shell probes: POSIX `sh`, no bashisms; the line numbers in errors are two
  higher than in the file (an extension's: one more per setting). Python probes: standard library only, Python 3, no
  `from __future__` (the settings come before it).

## 3. What it prints

- Exactly one JSON object on standard output, exit 0. Build JSON with a tool
  that escapes (Python's `json.dumps`; in shell, only for values you know are
  plain numbers or names, as in the docs' example).
- Numbers you want charted or watched over time go at the top level as numbers
  (`{"temp": 31}`, not `{"temp": "31"}` or `{"disks": {"sda": 31}}`): history
  keeps only top-level numbers. Lists and nested objects are fine for the latest
  reading (who's online, which units).
- Diagnostics go to standard error: on a failure, its last line is shown.
- Host data is shown as plain text everywhere: never markup.

## 4. Test before saying it's done

All live commands run on the host (`flatpak-spawn --host bash -c '…'`).

1. `sh -n <file>`, or `python3 -I -c "compile(open('<file>').read(), 'p', 'exec')"`.
2. By hand, with the settings it'll get:
   `YGG_HOST=192.0.2.10 YGG_NAME=nas sh <file> | python3 -m json.tool`
   (Python: start with `YGG = globals().get("YGG") or {"host": "127.0.0.1", "name": "here"}`).
3. On a host without what it reads, and with what it reads failing.
4. Through Yggdrasil, on one host the user agrees to:
   `yggdrasil probes add <name> <file>`, pick its host (Schedules page,
   **Change…**), then `yggdrasil probes check <name>` and read each reading.
5. Code that runs probes: the service tests use the SSH stand-in
   (`Reach::Local`), which runs the streamed script on the test machine; follow
   `probes_*` and `check_now_*` in `ygg-service/src/server.rs`.

## 5. Docs

Update `docs/workflows/probes.md` with any change to the header, settings,
output or limits, and `docs/data.md` / `docs/protocol.md` for stored data or
requests.
