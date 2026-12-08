# 11: Extension actions

Part of the probes and extensions spec (`../spec.md`).

**What to build:** An extension's actions appear as buttons on its page, each with the least role allowed to use it. A button opens the playbook's run form, its fields from the manifest, and starts the extension's playbook as an ordinary run: it shows on Runs with its log, follows roles, and can be scheduled like any playbook.

**Blocked by:** 09 (Extension pages: tiles, details, notice and settings)

**Status:** ready-for-agent

- [ ] Buttons show only for the roles allowed, and the service refuses everyone else.
- [ ] A button opens the run form and starts a run that appears on Runs with its log.
- [ ] An extension's playbook can be picked in a schedule.
- [ ] Tests at seams 1 and 2.
