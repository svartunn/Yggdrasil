# 03: The missed-checks summary

Part of the missed checks spec (`../spec.md`).

**What to build:** A request, `MissedChecks { from, to }` (View), answers a span's missed checks across the monitored hosts: checks answered, missed and during maintenance; each host that missed checks with its spans (back-to-back misses merged, ended by an answered check), each span's first and last time, count and distinct reasons; each host's maintenance spans with the run's id and title; and the runs that started in the span and ended partial, failed or in an error, with their failed hosts and first problem line. Older than 30 days, spans are whole hours without reasons, and the answer says so. `yggdrasil health missed [--day <date> | --since <24h|7d>]` prints the same.

**Blocked by:** 01 (A missed check keeps its reason), 02 (Planned reboots are maintenance)

**Status:** needs-triage

- [ ] Spans merge back-to-back misses, end at an answered check, and carry their reasons.
- [ ] Maintenance spans name their run; failed runs come with their first problem line.
- [ ] Days older than 30 days answer hourly spans without reasons.
- [ ] Every role may ask; the command line prints it.
- [ ] `docs/protocol.md` and `docs/cli.md` describe it.
