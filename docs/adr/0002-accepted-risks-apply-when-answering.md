---
status: accepted
date: 2026-11-23
---

# Accepted risks change what the service answers, never what it stores

An accepted risk (a full disk you live with, a pinned container, a CVE with no
fix you've weighed) is kept as its own list, and the service applies the ones
still holding to every answer about health, vulnerabilities, ABOM findings and
Docker images, however they were asked for. The data underneath is never
edited, so taking an acceptance back, or its end date passing, brings the alert
back on the next refresh without a new scan; and uptime history stays true to
what the checks found. Acceptances are per host and per thing (`disk:/`,
`vuln:CVE-…`), so another disk filling or the same CVE on another host still
alerts. A changed SSH host key can never be accepted.

Amended by [ADR 0007](0007-accepting-for-a-group-or-every-host.md): an acceptance
can also cover a group, or every host.
