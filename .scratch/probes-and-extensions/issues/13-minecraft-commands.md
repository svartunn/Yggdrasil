# 13: Minecraft commands

Part of the probes and extensions spec (`../spec.md`).

**What to build:** The Minecraft extension's actions, as playbooks that stream the RCON client through standard input, so nothing is stored on the host: Say, Kick, Whitelist add, Whitelist remove and Save for operators, and Console (one free-text field) for admins.

**Blocked by:** 11 (Extension actions), 12 (Minecraft statistics)

**Status:** ready-for-agent

- [ ] Each playbook passes the syntax check and shows its form; Console is admin-only.
- [ ] Each sends the right command and shows the server's reply in the run log, tested against the fake RCON server (seam 3).
- [ ] Player names and messages pass through as values and are never run by a shell.
- [ ] Checked on the owner's Minecraft server only with their permission.
