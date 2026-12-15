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

## Renewing

`renew-certificates.yaml` ([playbooks](../playbooks.md)) renews a host's
certificates with the ACME client it already has; it gets no new ones. On each
host it's run on (operators; it refuses to run without `-l`):

- **certbot:** `certbot renew`, which renews what certbot says is due (30 days
  before expiry, for Let's Encrypt's), or with `renew_which=all`
  `certbot renew --force-renewal`, every one. certbot's own hooks run.
- **acme.sh** (root's, in `~/.acme.sh`): `acme.sh --cron`, or with `all`
  `acme.sh --renew-all --force`.
- **Caddy, Traefik, nginx-proxy-manager** (running programs or containers)
  renew their own certificates: they're named, never touched.

After a renewal it reloads nginx, Apache and HAProxy where they're running,
reports each certificate's new expiry, then scans the host again and checks
the watched names, so the Certificates tab shows it. A host with neither client
says so and doesn't fail. One renewal that fails fails the host, after the
others and the scan.

A dry run (**Dry run** in the form, `--check`) is certbot's test renewal,
`certbot renew --dry-run`: it gets test certificates from Let's Encrypt's
staging server and saves nothing (certbot still runs its pre and post hooks, as
it would to renew). acme.sh has no dry run, so a dry run only lists its
certificates.

```sh
yggdrasil run renew-certificates -l 192.0.2.10 --check
yggdrasil run renew-certificates -l 192.0.2.10
yggdrasil run renew-certificates -l 192.0.2.10 -e renew_which=all
```

In the window, a host's certificate on the Certificates tab has **Renew…**
(operators), which opens the playbook's form for that host.

Let's Encrypt allows 5 certificates for the same names a week: renew every one
only after a change (a new key, other names), not to test.

Code: `ygg-core/src/cert.rs` (a watched name, a check and what it says),
`ygg-service/src/certs.rs` (the list, the checks), `yggdrasil` (`certs`),
`ygg-ui/src/certs.rs` (the tab), `playbooks/renew-certificates.yaml` and
`playbooks/roles/cert_renew/files/cert-renew.sh` (renewing).
