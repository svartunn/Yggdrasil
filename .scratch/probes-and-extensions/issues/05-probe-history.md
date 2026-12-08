# 05: Probe history

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Keep the top-level numbers from each reading as history: every reading for 30 days, then one summary per hour for a year, as health history does (ADR 0004). The latest reading stays whole (ticket 03). A history request answers one value's history for a probe and host over a span, and `yggdrasil probes history` prints it. This feeds the charts on extension pages (ticket 10).

**Blocked by:** 04 (Probes on their own schedule)

**Status:** ready-for-agent

- [ ] Numbers from readings are kept; strings, lists and nested objects aren't.
- [ ] Readings older than 30 days are rolled into hourly summaries, kept for a year.
- [ ] The history request and the command line return a value's history over a span.
- [ ] The data reference describes the history.
- [ ] Tests at seam 1, including the roll-up.
