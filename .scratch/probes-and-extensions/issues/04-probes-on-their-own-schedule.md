# 04: Probes on their own schedule

Part of the probes and extensions spec (`../spec.md`).

**What to build:** An admin sets each probe's interval and turns it on or off in the Probes section on Schedules; the suggested interval comes from its header. Each probe runs on a schedule of its own, apart from health checks and from every other probe: a slow or failing probe never delays or fails a health check, or the reverse, and a round never overlaps that probe's previous one. Its row on the Playbooks page shows the last round ("12 of 13 hosts answered, 2 min ago").

**Blocked by:** 03 (Check now: a probe runs and reports)

**Status:** done

- [x] Only admins can set the interval and on/off; the row and Schedules show them.
- [x] Probes run at their interval with nobody pressing Check now; off means no rounds.
- [x] A test shows a probe hanging past its time limit doesn't delay a health round, and a failing health round doesn't stop a probe's round.
- [x] A round never overlaps the same probe's previous round.
- [x] The row shows how many hosts answered in the last round, and when.
- [x] Tests at seams 1 and 2; the docs for the Schedules page are updated.

## Comments

- 2026-12-07: Done on branch `probes-and-extensions`. The scheduler looks for due probes every 15 seconds; a probe is due when it has never run or its last reading came in at least its interval ago, so a "1m" probe runs every 60 to 75 seconds. A probe's schedule gained `every_secs` (none: its header's suggestion) and `off` (only Check now runs it). The last round shown on a row comes from its stored readings, so nothing new is kept. The isolation test holds the health round's lock while probes run, then runs a health round while a probe hangs.
