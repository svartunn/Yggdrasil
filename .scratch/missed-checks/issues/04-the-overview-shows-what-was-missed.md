# 04: The Overview shows what was missed

Part of the missed checks spec (`../spec.md`).

**What to build:** On the Overview's Health tile, each day cell, the 24-hour and 7-day figures, and "Lowest this week" open a popover with their span's summary (ticket 03): a headline ("Mon 14 Dec: 1 of 2520 checks missed"), the hosts with their spans and reasons, Maintenance (run, title, hosts, spans) and Failed runs (run, title, hosts, first problem line). A run opens on Runs, a host its details on Hosts. A day with nothing missed says so. The popover opens at the top each time and closes like the others.

**Blocked by:** 03 (The missed-checks summary)

**Status:** needs-triage

- [ ] Clicking a gold day asks for that day and shows its hosts, spans, reasons, maintenance and failed runs; the figures and "Lowest this week" ask for their spans.
- [ ] A run's link opens it on Runs; a host's opens it on Hosts.
- [ ] Every role sees it.
- [ ] A snapshot with made-up data for a visual check; `docs/window.md` and the user guide's Overview section (with its screenshot) describe it, and the PDF is rebuilt.
