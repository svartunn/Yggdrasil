# 05: Probe history

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Keep the top-level numbers from each reading as history: every reading for 30 days, then one summary per hour for a year, as health history does (ADR 0004). The latest reading stays whole (ticket 03). A history request answers one value's history for a probe and host over a span, and `yggdrasil probes history` prints it. This feeds the charts on extension pages (ticket 10).

**Blocked by:** 04 (Probes on their own schedule)

**Status:** done

- [x] Numbers from readings are kept; strings, lists and nested objects aren't.
- [x] Readings older than 30 days are rolled into hourly summaries, kept for a year.
- [x] The history request and the command line return a value's history over a span.
- [x] The data reference describes the history.
- [x] Tests at seam 1, including the roll-up.

## Comments

- 2026-12-07: Done on branch `probes-and-extensions`. History lives in `probe_history` (every reading's top-level numbers, 30 days) and `probe_hourly` (a sum and count per value per host per hour, a year), both keyed by the probe first, so each probe's history is one range. They joined schema 2, since no schema 2 database was ever released. A probe's history is rolled up after each of its rounds. `ProbeHistory {id, value, since}` and `yggdrasil probes history <name> <value> [--days]`.
