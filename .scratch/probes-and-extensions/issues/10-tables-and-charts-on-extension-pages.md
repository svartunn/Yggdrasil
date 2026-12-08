# 10: Tables and charts on extension pages

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Add the table (rows from a list in a reading, with the columns the manifest names) and the line chart (a numeric value's history over 7 days, drawn like the Overview's charts) to extension pages.

**Blocked by:** 05 (Probe history), 09 (Extension pages: tiles, details, notice and settings)

**Status:** ready-for-agent

- [ ] A table shows a reading's list as rows with the named columns, and says so when the list is empty.
- [ ] A chart shows a value's 7-day history in the Overview's chart style, with gaps where readings failed.
- [ ] Tests at seams 1 and 2, and a snapshot scene with made-up data for visual review.
