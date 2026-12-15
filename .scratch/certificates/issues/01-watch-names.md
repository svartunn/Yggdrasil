# 01: Watch names

Part of the certificates spec (`../spec.md`).

**What to build:** A setting `cert_watch` of names and ports to watch (port 443 by default), set by admins. The server checks each one with `openssl s_client` (10 seconds) and `openssl x509`, keeping who it's for, the issuer, the expiry, why it isn't trusted when it isn't (openssl's verify result), or why it couldn't connect, in `cert_watch_results`. Checks run at the end of the daily vulnerability check and on request. Requests: the list with its results (View), watch and stop watching (Admin), check now (Operate). Findings: expired, under 30 days, not trusted, can't connect. `yggdrasil certs` lists every certificate (the hosts' from their latest scans and the watched ones, by days left); `certs watch`, `certs unwatch`, `certs check`. The server package requires `openssl`.

**Blocked by:** none

**Status:** ready-for-agent

- [ ] Against a TLS server the test makes: its subject, issuer and expiry; "self-signed" and a name mismatch read as not trusted; nothing listening reads as can't connect.
- [ ] Watching is an admin's; checking now an operator's; every role sees the list.
- [ ] The daily vulnerability check checks the watched names too.
- [ ] `docs/workflows/certificates.md` (new), `docs/protocol.md`, `docs/cli.md`, `docs/data.md`.
