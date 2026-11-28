---
status: accepted
date: 2026-11-21
---

# Every health check for 30 days, one summary per host per hour for a year

The Overview's uptime and trends come from the health check history: every
check is kept for 30 days (enough for the 7-day lines and 30-day uptime), then
rolled into one summary per host per hour, kept for a year (enough for 12-month
uptime and the daily strip). This keeps the database small (a check every five
minutes for 13 hosts is ~1.4 million rows a year) without losing what the pages
show. Hours when the service wasn't running are simply absent: they count as
neither up nor down.
