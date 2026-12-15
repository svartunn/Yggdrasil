# 02: The Certificates tab

Part of the certificates spec (`../spec.md`).

**What to build:** A Certificates tab on the Security page: one table of every certificate, the hosts' own (from their latest scans) and the watched names, with where, for, issuer, expiry (date and days left) and status, sorted by days left. Admins get **Watch a name…** and **Stop watching**; operators **Check now**. Watched names' findings count with the security alerts.

**Blocked by:** 01 (Watch names)

**Status:** ready-for-agent

- [ ] Rows from both sources, sorted by days left, with their status.
- [ ] Buttons by role; watching asks for a name and port and refuses a bad one.
- [ ] A watched name that's expired, expiring or not trusted raises a security alert.
- [ ] `docs/window.md`; a snapshot with made-up data.
