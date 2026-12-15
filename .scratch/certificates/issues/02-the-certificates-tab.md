# 02: The Certificates tab

Part of the certificates spec (`../spec.md`).

**What to build:** A Certificates tab on the Security page: one table of every certificate, the hosts' own (from their latest scans) and the watched names, with where, for, issuer, expiry (date and days left) and status, sorted by days left. Admins get **Watch a name…** and **Stop watching**; operators **Check now**. Watched names' findings count with the security alerts.

**Blocked by:** 01 (Watch names)

**Status:** done

- [x] Rows from both sources, sorted by days left, with their status.
- [x] Buttons by role; watching asks for a name and port and refuses a bad one.
- [x] A watched name that's expired, expiring or not trusted raises a security alert.
- [x] `docs/window.md`; a snapshot with made-up data.

## Comments

- 2026-12-15: Built. `ygg-ui/src/certs.rs`: the tab (fourth segment, before Accepted; its label counts what needs looking at), the table (Where, For, Issuer, Expires, Status; one that can't be checked first, then by days left, then not checked yet), the details panel, **Watch a name…** (admins; Name and Port, refused in the dialog when bad; checked straight away once watched), **Stop watching** (admins), **Check now** (operators). Watched names that need looking at are security alerts (shield and Overview): expired or not trusted in red, expiring or out of reach in gold; picking one opens its row. The window drops ":443" from watched names. `yggdrasil certs` sorts the same way. Tests in `ygg-ui/src/main.rs` (`certificates_*`, `watching_*`, `a_watched_certificate_*`); snapshot: `YGG_SNAP_FIXTURE=1 YGG_SNAP_TAB=certs` on the `abom` scene (`YGG_SNAP_ROW`, `YGG_SNAP_WATCH`). The shield's empty line now also mentions certificates.
