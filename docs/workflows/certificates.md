# Certificates

Part of [How Yggdrasil works](../how-it-works.md).

Yggdrasil sees certificates two ways:

- **A host's own.** Each [security scan](abom-scans.md) opens a TLS connection to
  the host's own listening ports and keeps what each serves: who it's for, who
  issued it, when it expires. One that has expired or has under 30 days left is
  a finding of that host.
- **Watched names.** An admin lists names and ports (a public site behind a
  reverse proxy, a service on a port the scan skips), and the server checks
  each one itself.

Both are on the Security page's **Certificates** tab ([window](../window.md)),
and `yggdrasil certs` lists them: one that can't be checked first, then
soonest to expire.

## Watching names

The list is the setting `cert_watch` ([data](../data.md)), set by admins with
`yggdrasil certs watch <name[:port]>` and `certs unwatch`. A name is a DNS name
or an IP address; the port is 443 when left out.

The server checks each name from where it runs, as a visitor would:

```sh
openssl s_client -connect <name>:<port> -servername <name> -verify_hostname <name>
```

(`-verify_ip` for an address), at most 10 seconds each, trusting the
server's own CA list, then reads the certificate with `openssl x509`, as the
security scan does on hosts. It keeps, in the setting `cert_watch_results`:

- when it checked, who the certificate is for, who issued it, and when it
  expires;
- why it isn't trusted, when it isn't, in openssl's words: "self-signed
  certificate", "unable to get local issuer certificate", "hostname mismatch",
  "certificate has expired";
- or why it couldn't check: "Connection refused", "Name or service not known",
  no answer within 10 seconds.

**When:** after the daily [vulnerability check](vulnerability-check.md) (the
Schedules page's built-in), and on `yggdrasil certs check` (operators).

**What needs looking at,** worst first: it can't be checked, it has expired,
it isn't trusted, it has under 30 days left. A watched name that does is a
security alert (the shield in the title bar, and the Overview): expired or not
trusted in red, the others in gold. A host's own expiring certificate is a
finding of that host instead.

In the window, admins add a name with **Watch a name…** (checked straight
away) and remove one with **Stop watching**; operators have **Check now**.

| Command | Who |
|---|---|
| `yggdrasil certs` | Everyone |
| `yggdrasil certs check` | Operators and admins |
| `yggdrasil certs watch <name[:port]>`, `certs unwatch <name[:port]>` | Admins |

The server package requires `openssl` for this.

Code: `ygg-core/src/cert.rs` (a watched name, a check and what it says),
`ygg-service/src/certs.rs` (the list, the checks), `yggdrasil` (`certs`).
