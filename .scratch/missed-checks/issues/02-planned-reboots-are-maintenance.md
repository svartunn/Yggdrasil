# 02: Planned reboots are maintenance

Part of the missed checks spec (`../spec.md`).

**What to build:** A playbook declares that it reboots its hosts with `yggdrasil_reboots: true` in its first play's vars, and the playbook list carries it. Yggdrasil's own `reboot-and-wait-for-hosts.yaml` and `update-and-reboot-if-needed.yaml` declare it. A health check that finds a host unanswered while a run of such a playbook is in progress for that host (from its start until it finishes; the hosts its limit named, as the runner resolves them) is recorded as maintenance, with the run's id. Uptime leaves maintenance checks out of the answered and the total in every window, day and hour; days and hours count them separately, and a day's cell tooltip says "N during maintenance". The colours don't change.

**Blocked by:** 01 (A missed check keeps its reason)

**Status:** needs-triage

- [ ] A missed check during a declaring playbook's run on that host is maintenance; during a non-declaring one's, or on another host, it isn't.
- [ ] Uptime leaves maintenance out; a day of nothing but maintenance stays mint, and its tooltip counts it.
- [ ] History recorded before is unchanged.
- [ ] The playbook guide documents `yggdrasil_reboots`; `docs/playbooks.md` marks the two built-ins; `docs/workflows/health-checks.md` explains maintenance.
