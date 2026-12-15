# Spec: Missed checks

## Problem Statement

The Overview's Health tile shows uptime (the share of health checks answered) and a 90-day strip of days: mint when every check was answered, gold when some were missed, red under 95%. A gold or red day says something went wrong but not what: which hosts missed checks, when, why, and whether it was routine. Today the server can't say why at all: each stored check keeps only whether it was answered, and only a host's latest check keeps its error.

Routine maintenance also counts against uptime. An update-and-reboot run that restarts four hosts turns the day gold, the same as an outage.

## Solution

Click a gold or red day, the 24-hour or 7-day uptime figure, or the "Lowest this week" line, and a popover shows that span's missed checks:

- the statistics: checks answered of the total, and for each host that missed some, how many and when, as spans of back-to-back misses with the reason ("03:10–03:25, 4 checks: Connection timed out");
- the runs in that span that failed, each with its first problem line and a link to its log on Runs (yesterday's Docker update: "error from registry: … allowed: 44000/minute");
- the checks missed while one of Yggdrasil's own runs was rebooting the host, shown as maintenance with the run's number and left out of uptime.

To make that possible, a missed check keeps its reason from now on, and a playbook that reboots its hosts says so, so the checks it causes to be missed are recorded as maintenance.

## User Stories

1. As a homelab owner, I want to click a gold day and see which hosts missed checks, so that I know where to look.
2. As a homelab owner, I want each missed span's time and reason ("No route to host", "Connection timed out", "key refused"), so that I can tell an outage from a network blip.
3. As a homelab owner, I want that day's failed runs listed with their first error and a link to their log, so that failures from playbooks are found from the same place.
4. As a homelab owner, I want checks missed while Yggdrasil rebooted a host on purpose (an update-and-reboot) left out of uptime, so that routine maintenance doesn't turn the day gold.
5. As a homelab owner, I want those reboots still shown, marked as maintenance with their run, so that nothing is hidden.
6. As a homelab owner, I want the 24-hour and 7-day figures and "Lowest this week" to open the same summary for their span, so that I can go from any figure to its cause.
7. As a viewer, I want to see all of this, since it changes nothing.
8. As someone at a terminal, I want the same summary from the command line.
9. As a playbook author, I want to declare that my playbook reboots its hosts, so that its runs count as maintenance too.

## Implementation Decisions

**What's recorded**

- Each stored health check (`ygg_core::history::Sample`, written with the host's latest result by `Store::put_health`) gains its reason when it wasn't answered: the check's error text, trimmed to one line of at most 200 characters. Answered checks carry none, so the history barely grows. Reasons last as long as the per-check history (30 days); the hourly summaries after that keep counts only.
- A check missed while a run of a playbook that reboots its hosts is in progress for that host is recorded as maintenance, with the run's id. A run is in progress for a host from its start until it finishes, for every host its limit named when it started (IPs, names and groups' members, as the runner resolves them); a run on every host covers every host.
- Uptime leaves maintenance checks out of both the answered and the total, in every window, the days and the hours. Days and hours count them separately, so the strip's tooltip can say "4 during maintenance". History recorded before this stays as it is.

**Which playbooks reboot**

- A playbook declares it in its first play's vars: `yggdrasil_reboots: true`. The playbook list carries it (`PlaybookInfo`), and its documentation goes with `yggdrasil_form` in the playbook guide.
- Yggdrasil's own `reboot-and-wait-for-hosts.yaml` and `update-and-reboot-if-needed.yaml` declare it. A playbook that only might reboot (the second reboots only when needed) still declares it: a check missed during its run is maintenance either way.

**The summary**

- A request, `MissedChecks { from, to }` (View, like the trends), answers for that span:
  - checks answered, missed and during maintenance, across the monitored hosts;
  - each host that missed checks: how many, and its spans (back-to-back misses merged; a span ends at an answered check), each with its first and last time, its count and its reasons (the distinct ones, in order);
  - each host's maintenance spans, with the run's id and its playbook's title;
  - the runs that started in the span and ended partial, failed or in an error: id, title, the hosts that failed and its first problem line, as `yggdrasil runs show` lists problems.
  For days older than 30 days, only hourly counts exist: spans are whole hours, without reasons, and the summary says reasons are kept for 30 days.
- `yggdrasil health missed [--day <date> | --since <24h|7d>]` prints the same.

**The window**

- On the Overview's Health tile, gold and red day cells, the 24-hour and 7-day figures, and "Lowest this week" open a popover for their span. Mint days open it too, saying every check was answered (and any maintenance).
- The popover: a headline ("Mon 14 Dec: 1 of 2520 checks missed"), then by host (name, how many, each span's times and reason), then Maintenance (run #N, its title, the hosts and spans), then Failed runs (run #N, title, hosts, first problem line). A run opens on Runs; a host opens its details on Hosts.
- A day's cell tooltip adds "N during maintenance" when there were any. The colours stay as they are: maintenance alone keeps a day mint.

**Docs**

- `docs/workflows/health-checks.md` (what's recorded, maintenance), `docs/window.md` (the Health tile), `docs/data.md` (the sample's new fields), `docs/protocol.md` (the request), `docs/cli.md`, the playbook guide (`yggdrasil_reboots`), and the user guide's Overview section.

## Testing Decisions

- A good test checks behaviour seen from outside: requests and their answers, what the window shows and which requests it sends, what the command line prints.
- **Core:** trends leave maintenance checks out of uptime and count them per day; spans merge back-to-back misses and end at an answered check.
- **Service (the existing harness):** health results with errors stored, then `MissedChecks` answers the hosts, spans and reasons; a run of a playbook declaring `yggdrasil_reboots` in progress turns a missed check into maintenance with its run, and one that doesn't declare it doesn't; failed runs come with their first problem line; days older than 30 days answer hourly spans without reasons.
- **Window (the existing state tests):** clicking a gold day asks for its span and shows the hosts, spans, maintenance and failed runs; a run's link opens it on Runs; every role sees it.

## Out of Scope

- Changing what a check is, how often it runs, or what counts as answered.
- Recording reasons for checks before this change.
- Alerts about missed checks.
- Maintenance windows set by hand, or for runs that don't declare a reboot.
- Reasons for checks older than 30 days.

## Further Notes

- Found on 2026-12-14: the Overview read "100%" on days with a missed check (fixed: a share reads 100% only when every check was answered). On that day, the one missed check was the internet VPS's, with no run to explain it, and the day before had a Docker update that failed on a registry rate limit.
- The owner's choices: statistics plus failed runs, reasons kept from now on, and planned reboots by Yggdrasil's own runs left out of uptime.
