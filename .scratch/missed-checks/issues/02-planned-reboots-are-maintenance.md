# 02: Planned reboots are maintenance

Part of the missed checks spec (`../spec.md`).

**What to build:** A playbook declares that it reboots its hosts with `yggdrasil_reboots: true` in its first play's vars, and the playbook list carries it. Yggdrasil's own `reboot-and-wait-for-hosts.yaml` and `update-and-reboot-if-needed.yaml` declare it. A health check that finds a host unanswered while a run of such a playbook is in progress for that host (from its start until it finishes; the hosts its limit named, as the runner resolves them) is recorded as maintenance, with the run's id. Uptime leaves maintenance checks out of the answered and the total in every window, day and hour; days and hours count them separately, and a day's cell tooltip says "N during maintenance". The colours don't change.

**Blocked by:** 01 (A missed check keeps its reason)

**Status:** done

- [x] A missed check during a declaring playbook's run on that host is maintenance; during a non-declaring one's, or on another host, it isn't.
- [x] Uptime leaves maintenance out; a day of nothing but maintenance stays mint, and its tooltip counts it.
- [x] History recorded before is unchanged.
- [x] The playbook guide documents `yggdrasil_reboots`; `docs/playbooks.md` marks the two built-ins; `docs/workflows/health-checks.md` explains maintenance.

## Comments

- 2026-12-15: Built. `PlaybookInfo.reboots` from `yggdrasil_reboots` (`ygg-service/src/playbooks.rs`); `reboot-and-wait-for-hosts.yaml` and `update-and-reboot-if-needed.yaml` declare it. The runner keeps the runs in progress of such playbooks with the hosts their resolved limit matches (`Host::matches_pattern`; no limit: every host), from when Ansible starts until it exits (`Runner::rebooting`). `health::run` and `health::record` pass that run to `Store::put_health(health, maintenance)`, which marks only a missed check. `Sample.maintenance`, `Hourly.maintenance` and `Day.maintenance` count those checks apart from `checks`/`up`, so uptime leaves them out. The Overview's day cell tooltip adds ", N during maintenance"; a day of nothing but maintenance is mint ("<day>: N during maintenance"). Tests: `maintenance_is_left_out_of_uptime_and_counted_apart` (core), the store's history test, `checks_missed_while_a_run_reboots_the_host_are_maintenance` (service: which hosts a limit covers, declaring or not, missed vs answered, after the run), `a_day_cell_counts_maintenance_apart` (window). Docs: window.md (the form section and the Health tile), playbooks.md, protocol.md, data.md, workflows/health-checks.md, the playbook skill.
