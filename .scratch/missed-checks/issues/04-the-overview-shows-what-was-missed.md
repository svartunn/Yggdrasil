# 04: The Overview shows what was missed

Part of the missed checks spec (`../spec.md`).

**What to build:** On the Overview's Health tile, each day cell, the 24-hour and 7-day figures, and "Lowest this week" open a popover with their span's summary (ticket 03): a headline ("Mon 14 Dec: 1 of 2520 checks missed"), the hosts with their spans and reasons, Maintenance (run, title, hosts, spans) and Failed runs (run, title, hosts, first problem line). A run opens on Runs, a host its details on Hosts. A day with nothing missed says so. The popover opens at the top each time and closes like the others.

**Blocked by:** 03 (The missed-checks summary)

**Status:** done

- [x] Clicking a gold day asks for that day and shows its hosts, spans, reasons, maintenance and failed runs; the figures and "Lowest this week" ask for their spans.
- [x] A run's link opens it on Runs; a host's opens it on Hosts.
- [x] Every role sees it.
- [x] A snapshot with made-up data for a visual check; `docs/window.md` and the user guide's Overview section (with its screenshot) describe it, and the PDF is rebuilt.

## Comments

- 2026-12-15: Built. `ygg-ui/src/missed.rs`: the popup (a dialog like the others, its scroll area keyed by the opening so it starts at the top): the headline in its title ("Mon 14 Dec: 3 of 1152 checks missed", "every check answered", "no checks recorded"), a note on maintenance and on hourly-only days, then Missed (each host a link to Hosts, its spans with times, count and reasons), Maintenance (each run a link to Runs, the hosts' spans) and Failed runs (a link to Runs: title, "partial, failed on <hosts>", the first problem). An answer for a span no longer open is ignored. On the Health tile, every day cell, the 7-day figure, the 24-hour line and "Lowest this week" open it (the last two and the figure are focusable buttons; the cells answer the pointer). `Cmd::MissedChecks`, `Msg::MissedChecks`. `FailedRun::outcome` words a run's result for the window and the CLI. Test: `a_day_opens_what_was_missed_and_its_links_go_there` (viewer and admin). Snapshot: `YGG_SNAP_FIXTURE=1 YGG_SNAP_DIALOG=missed --scene overview` (the fixture now has 90 days of uptime). Docs: window.md, the user guide (Hosts and health, with `images/missed-checks.png`), PDF rebuilt.
