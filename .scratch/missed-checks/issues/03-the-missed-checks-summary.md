# 03: The missed-checks summary

Part of the missed checks spec (`../spec.md`).

**What to build:** A request, `MissedChecks { from, to }` (View), answers a span's missed checks across the monitored hosts: checks answered, missed and during maintenance; each host that missed checks with its spans (back-to-back misses merged, ended by an answered check), each span's first and last time, count and distinct reasons; each host's maintenance spans with the run's id and title; and the runs that started in the span and ended partial, failed or in an error, with their failed hosts and first problem line. Older than 30 days, spans are whole hours without reasons, and the answer says so. `yggdrasil health missed [--day <date> | --since <24h|7d>]` prints the same.

**Blocked by:** 01 (A missed check keeps its reason), 02 (Planned reboots are maintenance)

**Status:** done

- [x] Spans merge back-to-back misses, end at an answered check, and carry their reasons.
- [x] Maintenance spans name their run; failed runs come with their first problem line.
- [x] Days older than 30 days answer hourly spans without reasons.
- [x] Every role may ask; the command line prints it.
- [x] `docs/protocol.md` and `docs/cli.md` describe it.

## Comments

- 2026-12-15: Built. `ygg-core/src/missed.rs`: `missed(samples, hourly, from, to)` builds the spans (back-to-back misses merged, ended by an answered check, distinct reasons in order; maintenance by run; hourly rows as whole-hour spans without reasons or runs, `partly_hourly`). The service (`health::missed`) keeps the monitored hosts as uptime does, names maintenance runs by their playbook's title, and adds the runs started in the span that ended partial, failed or in an error, with the hosts that failed and the first failed or unreachable result's message (else the run's error), one line. `Store::runs_started`. Request `MissedChecks {from, to}` (Read), protocol 4. CLI `yggdrasil health missed [--day <YYYY-MM-DD|today|yesterday> | --since <24h|7d>]` (24 hours by default, up to and including this second); `schedule::local_date_start`, `local_day_end`, `local_clock`. Tests: `spans_merge_*`, `hours_older_*` (core), `a_local_date_*`, `missed_checks_answer_by_host_with_maintenance_and_failed_runs` (service). Checked by hand against a throwaway service: a real run of a playbook declaring `yggdrasil_reboots` (a pause) with misses reported during it, and a run that failed on a registry message. Docs: protocol.md, cli.md, cli-reference.md, workflows/health-checks.md.
