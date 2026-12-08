# 11: Extension actions

Part of the probes and extensions spec (`../spec.md`).

**What to build:** An extension's actions appear as buttons on its page, each with the least role allowed to use it. A button opens the playbook's run form, its fields from the manifest, and starts the extension's playbook as an ordinary run: it shows on Runs with its log, follows roles, and can be scheduled like any playbook.

**Blocked by:** 09 (Extension pages: tiles, details, notice and settings)

**Status:** done

- [x] Buttons show only for the roles allowed, and the service refuses everyone else.
- [x] A button opens the run form and starts a run that appears on Runs with its log.
- [x] An extension's playbook can be picked in a schedule.
- [x] Tests at seams 1 and 2.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. An extension's page shows its actions as buttons under the host line, each only for the roles its manifest allows. A button opens a dialog titled by the action with its playbook's run form (the Playbooks page's own, now shared as `playbooks::fields`), Limit set to the host shown; Run starts an ordinary run (`StartRun`) and opens it on Runs. The form's fields are the playbook's own `yggdrasil_form`, as ticket 08's manifest format settled (an action is `{label, playbook, role}`), not fields in the manifest. There's no separate "run an action" request: the service holds every `StartRun` of an extension's playbook to the least role of the actions that run it, whatever path names it (`extensions::run_access`, checked in `runner::start_as` for devices and schedules alike), so a separate request would add nothing and leave `StartRun` as a way around it. A playbook in the extensions folder that isn't a loaded extension's (a broken one, the copy a removal keeps) isn't run for anyone. Schedules (admins') can run an extension's playbooks. The seam-1 test checks refusals through requests and the allowed cases against `run_access`, without starting Ansible. Screenshot: `YGG_SNAP_FIXTURE=1 YGG_SNAP_DIALOG=action target/debug/yggdrasil-gui --snap x.png --scene extension`.
