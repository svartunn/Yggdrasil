---
name: yggdrasil-probes
description: How to write, change or review Yggdrasil probes (short shell or Python scripts the service streams to hosts over SSH on their own schedule, in the probes folder or an extension) and extensions (a folder on the server that gives the window a page of its own, with its probes and playbooks), including a probe's header, what it gets and prints, limits, an extension's manifest, icon, settings and actions, and how to check and test them; and when a playbook fits better. Load before creating or editing any probe or extension, or code that runs them.
---

# Writing probes and extensions for Yggdrasil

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

## 5. Extensions

An extension (ADR 0010, `docs/workflows/extensions.md`) is a folder on the
server: `extension.yaml`, `icon.svg`, `probes/`, `playbooks/`. The window draws
its page from the manifest and never runs its code. `examples/extensions/minecraft/`
is the worked example: follow its shapes.

- **Folder and manifest.** The folder's name is its id (lowercase letters,
  digits, `-`, `_`). Unknown fields are refused, so use only the documented
  ones. A page or setting names values as `<probe>.<value>`; every probe it
  names must be in `probes/`.
- **Icon:** `viewBox="0 0 16 16"`, only `path`, `circle`, `ellipse`, `line`,
  `polyline`, `polygon` and `rect` (in `g` groups), `fill` and `stroke` only
  `currentColor` or `none`, a `fill` on every shape or one around it. Stroke
  about 1.2, as the built-in icons.
- **Its probes** follow sections 1–4, and:
  - print what the page names: top-level numbers for tiles and charts, lists
    for tables, true or false (or a count) for notices;
  - fail with the reason on standard error's last line when what it reads isn't
    there or doesn't answer: the page shows it;
  - a probe only `suggest:` names runs when an admin opens Settings, never on a
    schedule: keep it quick, and print the suggestion as non-empty text or a
    number (`{"folder": ""}` suggests nothing).
- **Nothing tailored to one setup**: what differs between setups is a setting,
  suggested from what Yggdrasil can find (a probe that looks, or
  `hosts.listening` for a port).
- **Its actions** are playbooks: load `yggdrasil-playbooks`, and also:
  - a run gets the form's fields and the extension's settings as extra
    variables (`{{ server_folder }}`), both marked unsafe;
  - write each command out in its task (`argv` with only the form's values as
    variables), never in a variable: an extra variable overrides any variable,
    and an operator would get an admin's action;
  - name every variable a run may set in the form (`fields`, `vars_help`): from
    an operator device, nothing else is taken;
  - give free-text power (a console) `role: admin` in the manifest;
  - stream helpers from `playbooks/files/` with
    `stdin: "{{ lookup('ansible.builtin.file', '<file>') }}"`. Code that a
    probe also needs is copied into it (probes are single files): keep the
    copies the same with a test (`the_minecraft_probe_and_playbooks_share_one_rcon_client`).
- **Check and test** (live commands on the host):
  1. Each probe as in section 4; `ansible-playbook --syntax-check -i localhost, <file>`
     on each playbook.
  2. Playbooks for real against a stand-in, on this machine:
     `ansible-playbook <file> -i localhost, -c local --limit=localhost --extra-vars='{"server_folder": {"__ansible_unsafe": "…"}}'`,
     then `--check` for its dry run.
  3. The service's own check: `yggdrasil extensions check <folder>` against a
     throwaway service (every `YGG_*` path under `target/`), or
     `sudo yggdrasil-admin extensions check <folder>` on a server.
  4. Tests: add the real folder (`Request::AddExtension`), set its settings,
     check its probes and run its playbooks against a stand-in of what they
     talk to; follow the `the_minecraft_*` tests in `ygg-service/src/server.rs`.
  5. On someone's real server only with their permission, read-only first;
     actions change things, so ask which ones.

## 6. Docs

Update `docs/workflows/probes.md` with any change to the header, settings,
output or limits, `docs/workflows/extensions.md` with any change to an
extension's manifest, widgets, settings or actions, and `docs/data.md` /
`docs/protocol.md` for stored data or requests.
