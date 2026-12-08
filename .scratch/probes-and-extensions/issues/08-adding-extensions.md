# 08: Adding extensions

Part of the probes and extensions spec (`../spec.md`).

**What to build:** An **extension** is a folder in the extensions folder in the service account's home: a manifest, an icon, its probes and its playbooks (ADR 0010). On the server, `yggdrasil-admin extensions add` checks a folder and copies it in, handing it to the service account; `check` validates a folder without adding it; `list` and `remove` do what they say (removing one takes its probes, schedules, settings and readings; its runs stay on Runs). Every load checks the manifest (its format version `yggdrasil_extension: 1` is one the service reads), the icon (a 16×16 SVG of plain shapes drawn in the theme's colours), and that every probe and playbook it names exists and passes its own checks. A broken extension, or one written for a newer Yggdrasil, is listed on the Status page with the reason. An extension's probes join the Probes section, marked with its name and read-only; its playbooks are listed on the Playbooks page, read-only and marked with its name.

**Blocked by:** 02 (The Probes section, read-only)

**Status:** ready-for-agent

- [ ] `add`, `check`, `list` and `remove` work as admin on the server, and only there.
- [ ] A good extension's probes and playbooks show, marked with its name and read-only.
- [ ] A broken extension (bad manifest, bad icon, a missing probe or playbook) and a too-new one are listed on the Status page with the reason, and nothing of theirs shows anywhere else.
- [ ] Removing an extension removes its probes, schedules, settings and readings, and keeps its runs.
- [ ] The server package makes the extensions folder, private to the service account.
- [ ] The manifest format is in the reference docs (the full guide is ticket 14).
- [ ] Tests at seam 1 (good, broken, too new; add and remove) and seam 2 (marked rows, Status entries), with a made-up test extension.
