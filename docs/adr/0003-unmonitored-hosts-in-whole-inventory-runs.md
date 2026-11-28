---
status: accepted
date: 2026-11-23
---

# Unmonitored hosts: still checked, never alerting, and treated differently by whole-inventory runs

A host can be turned off as **monitored** (often offline game servers): it is
still health-checked and its history kept, but it's left out of the Overview's
figures and raises no alerts. In a run on the whole inventory (no limit, `all`
or `*`), read-only scans still try it, so its data stays fresh when it's up, but
a failure there doesn't make the run Partial; playbooks leave it out entirely, so
a whole-inventory Install updates or Reboot never touches it. Anything that
names its hosts (a limit, a group, a schedule, a selection) counts every host it
names. We chose this split over "skip it everywhere" (its scan data would go
stale) and "try it everywhere" (an empty-limit reboot would reach machines you'd
set aside).
