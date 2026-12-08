# 03: Check now: a probe runs and reports

Part of the probes and extensions spec (`../spec.md`).

**What to build:** An admin picks a probe's hosts in a new Probes section on the Schedules page, with a host picker and suggestions; a probe starts with no hosts, since nothing is assumed. An operator presses Check now on its row, and the service streams the script over SSH (ticket 01) to each of those hosts in parallel, with the probe's settings as named values on standard input behind a fixed bootstrap, never in the remote command line. Each host's latest **reading** is kept whole and shown in the probe's details: its values, or why it failed. A reading counts as answered when the script exits 0 within its time limit and prints exactly one JSON object of at most 64 KB; anything else is a failed reading with its reason. Check now isn't a run and doesn't appear on Runs. `yggdrasil probes check` does the same.

**Blocked by:** 01 (One way to send a script to a host), 02 (The Probes section, read-only)

**Status:** done

- [x] Only admins can set a probe's hosts; operators and admins get Check now, viewers don't, in the window and in the service's answers.
- [x] Each host's reading shows in the details; a non-zero exit, a time-out, output that isn't one JSON object, or more than 64 KB each give a failed reading that says which.
- [x] Settings reach the script as named values on standard input; a value full of shell characters arrives unchanged and is never run.
- [x] Nothing is written on the host.
- [x] Check now during a running round of the same probe doesn't start a second one.
- [x] The store keeps the latest reading per probe and host (schema version raised, with a migration), and the data reference describes it.
- [x] Tests: seam 1 with the SSH stand-in for all of the above; seam 2 for the Schedules section and the buttons by role.

## Comments

- 2026-12-07: Done on branch `probes-and-extensions`. Every probe gets two settings in version 1: `host` (its IP) and `name` (its display name, or the IP); a shell probe reads them as `YGG_HOST` and `YGG_NAME`, a Python one as `YGG["host"]` and `YGG["name"]`. The bootstrap goes in front of the script, so a shell probe's error line numbers are two higher, and a Python probe can't use `from __future__`. The exit-code and time-out tests ticket 01 left for here are in. A probe's hosts are groups plus single hosts, like a schedule's.
