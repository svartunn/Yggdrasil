# 10: Tables and charts on extension pages

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Add the table (rows from a list in a reading, with the columns the manifest names) and the line chart (a numeric value's history over 7 days, drawn like the Overview's charts) to extension pages.

**Blocked by:** 05 (Probe history), 09 (Extension pages: tiles, details, notice and settings)

**Status:** done

- [x] A table shows a reading's list as rows with the named columns, and says so when the list is empty.
- [x] A chart shows a value's 7-day history in the Overview's chart style, with gaps where readings failed.
- [x] Tests at seams 1 and 2, and a snapshot scene with made-up data for visual review.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. `ExtensionPage` now carries each chart's lines (`charts`: per host, the value's average over each step of the chart's days, from `probe_history`; a step with no number left out). Steps are an hour, longer for a span over 7 days or a probe that runs less often than every half hour, so a chart has at most 168 points and every step can hold a reading (`ygg_core::extension::chart_step`, `chart_lines`). A chart must cover 1 to 365 days, checked on every load. The window draws charts with the Overview's own `line_chart` (now shared, taking a `Line`), and tables as plain ruled rows in a card: named columns, each key in alphabetical order when none are named, one column for plain values, "None." when empty, at most 100 rows. The kit's table can't serve here (its state is reached through function pointers, and a page has any number of tables). Screenshot: `YGG_SNAP_FIXTURE=1 target/debug/yggdrasil-gui --snap x.png --scene extension` (`YGG_SNAP_HOST=192.0.2.11` for the host with an empty table and no chart line).
