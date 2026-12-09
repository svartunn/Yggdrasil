# 13: Minecraft commands

Part of the probes and extensions spec (`../spec.md`).

**What to build:** The Minecraft extension's actions, as playbooks that stream the RCON client through standard input, so nothing is stored on the host: Say, Kick, Whitelist add, Whitelist remove and Save for operators, and Console (one free-text field) for admins.

**Blocked by:** 11 (Extension actions), 12 (Minecraft statistics)

**Status:** done

- [x] Each playbook passes the syntax check and shows its form; Console is admin-only.
- [x] Each sends the right command and shows the server's reply in the run log, tested against the fake RCON server (seam 3).
- [x] Player names and messages pass through as values and are never run by a shell.
- [x] Checked on the owner's Minecraft server only with their permission.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. Six playbooks in `examples/extensions/minecraft/playbooks/` (say, kick, whitelist-add, whitelist-remove, save, console), each a form, a few checks and its own command written out in its own task, which streams `files/rcon.py` into `python3 -` with the command's words as separate argv items (no shell); a shared `rcon_answer` role reports the server's answer. `rcon.py` repeats the probe's RCON client word for word between marked lines (`players.py` now keeps everything shared there, including the checks of `server.properties`), and a test keeps the two the same. Two changes outside the extension, both needed for "pass through as values": the window now sends a form's typed text marked unsafe (`{"__ansible_unsafe": …}`), since ansible-core 2.20 was found to evaluate `{{ }}` in a plain JSON `-e`; and the service gives every run of an extension's playbook the extension's settings the same way, ahead of the run's own `-e` (the spec has the playbooks use "the configured server folder", which only the probes got). Player names are checked (1–16 letters, digits, `_`), so `@a` never reaches the server. Vanilla's answers decide the outcome: "No player was found", "That player does not exist", an unknown command and a failed save fail the host after the report; "already whitelisted" and "not whitelisted" are unchanged. Save is `save-all flush`, so it ends when the world is on disk. Schedules have no per-step variables, so Say has a default message for unattended runs ("The server stops in 5 minutes."), named in its field's help. `--check` reports "Would send: …". Seam 3: the service test adds the real folder (syntax checks pass), checks each form and Console's admin role, then runs ten cases for real with `ansible-playbook -c local`, side by side, against the fake RCON: a message with `{{ 6 * 7 }}`, quotes and `$(id)` arrives as typed, `@a` isn't sent, refusals fail, a stopped server says "Not sent: not answering on port N". Not done yet: the check on the owner's server, which waits for their permission (these change the game).
- 2026-12-08, review: the command words first lived in a role variable, which an extra variable overrides, so an operator could make Say send any command (Console's, an admin's); each playbook now writes its command out in its own task, and a test tries that override. A `choice` field with no choices (a text box) now sends its typed text marked unsafe too.
- 2026-12-08: Checked on the owner's server with their permission (Save, Kick of a name not online, Console `whitelist list`, Say of a test message), run with Ansible from a workstation as root, becoming the server's own account through su, with the setting and fields passed as the service and the window pass them: Save answered "Saving the game (this may take a moment!)Saved the game" (changed), the kick failed with "No player was found" as designed, the console listed the whitelist, and Say reported "Said: …".
