# 06: Writing your own probes

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Admins create probes with + on the Probes section, edit them and delete them, in the window and with the command line. The editor works like the playbook editor: saving checks the header and the script's syntax on the server (`sh -n`, or compiling the Python) and keeps the previous version; a probe that fails the check never replaces the working one. Built-in and extension probes stay read-only.

**Blocked by:** 02 (The Probes section, read-only)

**Status:** done

- [x] Admins see +, Edit and Delete on their own probes only; operators and viewers don't, and the service refuses their requests.
- [x] Saving a probe with a bad header or a syntax error is refused with the reason, and the working version stays.
- [x] Saving keeps the previous version beside it, unlisted, as for playbooks.
- [x] A new probe shows in the section at once; a deleted one disappears, with anything kept about it (hosts, schedule, readings).
- [x] Tests at seams 1 and 2.

## Comments

- 2026-12-07: Done on branch `probes-and-extensions`. `CreateProbe` / `SaveProbe` answer `ProbeSaved {problems}` (empty: saved); `DeleteProbe` keeps `.<file>.deleted` and forgets the probe's schedule, readings and history. A probe's name is its file's: lowercase letters, digits, `-` and `_`; its header's interpreter picks `.sh` or `.py` (switching keeps the old script as the version before). A new probe starts from a header that passes the check. CLI: `probes add`, `update`, `remove`.
