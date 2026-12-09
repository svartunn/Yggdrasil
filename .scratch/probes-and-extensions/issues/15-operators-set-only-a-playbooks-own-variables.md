# 15: Operators set only a playbook's own variables

Part of the probes and extensions spec (`../spec.md`). Found in ticket 13's review and added with the owner's go-ahead (2026-12-08).

**Why:** An operator device could pass any extra variables to any playbook, and any file as one. In Ansible that runs code on the server and the hosts (a ProxyCommand in `ansible_ssh_common_args`, a `{{ lookup('pipe', …) }}` template), so a determined operator could do anything an admin can, the Minecraft extension's admin-only Console included. A limit of `@<file>` also made Ansible read a file on the server.

**What to build:** For a playbook run started from an operator device (admins and the server itself are unchanged):
- Only a playbook the Playbooks page lists (the playbook folders and the loaded extensions').
- Every `-e` is a JSON object naming only the playbook's own variables: its form's fields and the variables its form documents (`vars_help`), which the Docker page's buttons send. Each string in a value, however deep, goes marked unsafe, so it's never a template. Anything else is refused, saying which names it may set.
- A limit can't read a file (`@`).

**Blocked by:** 13 (Minecraft commands)

**Status:** done

- [x] Refusals through requests from an operator device: a file that isn't a listed playbook, a variable the playbook doesn't name, a `-e` that isn't JSON, a limit with `@`.
- [x] What's allowed is passed with its strings marked unsafe.
- [x] Operators' own buttons keep working: the run form and an extension's actions (fields, and the Extra variables line for the documented variables), the Docker page's actions.
- [x] Docs: trust boundaries, roles, the run form, the protocol and the command line.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. `runner::operator_terms` runs for a playbook run from a device whose role is below admin (`Peer::operator`), after the role check and before anything starts: the playbook must be one `Playbooks` lists (`server::listed_playbooks`, now shared with that request), each `-e` a JSON object naming only the playbook's form fields and `vars_help` variables, with every string in it (at any depth) rewritten marked unsafe, objects of Ansible's own (`__ansible_vault`) refused, and a limit with `@` refused. The owner chose "only the form's fields"; the documented variables are in too because the Docker page's buttons (an operator's) send `compose_dir`, `compose_files`, `compose_updates` and `containers`, the last of which the Docker playbook now documents. A test runs the Docker page's real `extra_vars` for each kind of target through the rules, so a button that sends something undocumented fails it. Extension settings are added after the check, by the service. Tests: the rules themselves (runner), refusals through requests from an operator device, nothing started.
- 2026-12-08, review: the run record first kept an operator's variables rewritten, which emptied the Docker page's description of their runs (it reads the values as plain text); the record now keeps what was asked, Ansible alone gets the rewritten variables, and a retry is checked and rewritten again.
