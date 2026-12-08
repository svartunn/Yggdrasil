# 06: Writing your own probes

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Admins create probes with + on the Probes section, edit them and delete them, in the window and with the command line. The editor works like the playbook editor: saving checks the header and the script's syntax on the server (`sh -n`, or compiling the Python) and keeps the previous version; a probe that fails the check never replaces the working one. Built-in and extension probes stay read-only.

**Blocked by:** 02 (The Probes section, read-only)

**Status:** ready-for-agent

- [ ] Admins see +, Edit and Delete on their own probes only; operators and viewers don't, and the service refuses their requests.
- [ ] Saving a probe with a bad header or a syntax error is refused with the reason, and the working version stays.
- [ ] Saving keeps the previous version beside it, unlisted, as for playbooks.
- [ ] A new probe shows in the section at once; a deleted one disappears, with anything kept about it (hosts, schedule, readings).
- [ ] Tests at seams 1 and 2.
