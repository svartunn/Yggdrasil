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
soonest to expire. Each says who issued it by the issuer's organization
("Let's Encrypt", not its intermediate "YE2"), "Self-signed", or "Your CA"; the
tab's **Issuers** section groups them by issuer, with where each one's are.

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

## Your own CA

A certificate authority on the server for your internal domains, so internal
services get certificates your devices trust, without a public CA.

```sh
yggdrasil ca create --name "Home Lab CA" --domain example.lan --domain home.arpa
yggdrasil ca                     # its name, domains, expiry, SHA-256 fingerprint, what it issued
yggdrasil ca cert > ca.crt       # its certificate, to trust on devices
```

- **Made once, by an admin,** with at least one domain; nothing is assumed. Its
  key is ECDSA P-256, made on the server by openssl, and never leaves it; its
  certificate lasts 10 years. Its name constraints permit only the domains
  given (each with everything under it) and no IP addresses, so even a
  certificate it signed by mistake isn't trusted for anything else.
- **It signs certificate requests only,** so a host's key is made on the host
  and never travels: `yggdrasil ca sign < nas.csr > nas.crt` (`--chain` adds the
  CA's certificate after it). Every name in the request must be a DNS name
  (`nas.example.lan`, or a wildcard `*.nas.example.lan`) within the domains, or
  it's refused, naming the one that isn't. The names are the request's
  alternative names, or its CN when it has none; the certificate's subject is
  the first name, whatever the request said. Certificates last 397 days, the
  longest browsers accept, and are for servers and clients, never another CA.
- **Signing is an admin's** (or the server's own, as a playbook's run does);
  everyone sees the CA and what it issued.
- **What it issued is kept:** names, serial, expiry, and the device that asked.
- **Trusting it** on a device is that device's business: compare the
  fingerprint `yggdrasil ca` shows with the one the device shows before
  trusting it.

Its files are in the CA folder (`YGG_CA`, `/var/lib/ratatoskr/ca` on a packaged
server; [data](../data.md)).

**On hosts,** two playbooks ([playbooks](../playbooks.md)), run by operators:

- `get-certificate-from-yggdrasil-ca.yaml` gets one host a certificate: it makes
  a key in the folder you give (or uses the one there), sends Yggdrasil only a
  certificate request for the names you give, has the CA sign it through the
  server's own command line, and installs it beside the key:
  `<first name>.key` and `<first name>.crt` (the certificate, then the CA's,
  as servers send them; `*.` is written `wildcard.`). It can reload a service
  afterwards. Run it again before the 397 days are up for a new certificate
  with the same key.
- `trust-yggdrasil-ca.yaml` makes hosts trust the CA: `yggdrasil-ca.crt` in
  `/etc/pki/ca-trust/source/anchors` with `update-ca-trust` (Fedora, RHEL), or
  in `/usr/local/share/ca-certificates` with `update-ca-certificates` (Debian,
  Ubuntu), then openssl must verify it from the system's store. Programs with
  stores of their own (Firefox, Java) aren't covered.

```sh
yggdrasil run get-certificate-from-yggdrasil-ca -l 192.0.2.10 \
  -e 'cert_names="nas.example.lan, *.nas.example.lan"' -e cert_dir=/etc/ssl/yggdrasil -e cert_reload=nginx
yggdrasil run trust-yggdrasil-ca -l lan
```

In the window, the Certificates tab's **Your CA** section has both (**Get a
certificate…**, **Trust on hosts…**), **Copy its certificate** and the
fingerprint, and **Make a CA…** for admins.

## Renewing

`renew-certificates.yaml` ([playbooks](../playbooks.md)) renews a host's
certificates with the ACME client it already has; it gets no new ones. On each
host it's run on (operators; it refuses to run without `-l`):

- **certbot:** `certbot renew`, which renews what certbot says is due (30 days
  before expiry, for Let's Encrypt's), or with `renew_which=all`
  `certbot renew --force-renewal`, every one. certbot's own hooks run.
- **acme.sh** (root's, in `~/.acme.sh`): `acme.sh --cron`, or with `all`
  `acme.sh --renew-all --force`.
- **Caddy, Traefik, nginx-proxy-manager, Plex Media Server** (running programs
  or containers) renew their own certificates: they're named, never touched.
- **Cockpit** (its socket active, or `cockpit-ws` running) renews the
  self-signed certificate it made, `0-self-signed.cert`, so it's named too. A
  certificate put beside it in `/etc/cockpit/ws-certs.d` is used as it is, and
  Cockpit isn't named then.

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
`playbooks/roles/cert_renew/files/cert-renew.sh` (renewing), `ygg-core/src/ca.rs`
and `ygg-service/src/ca.rs` (your CA), `playbooks/get-certificate-from-yggdrasil-ca.yaml`
and `playbooks/trust-yggdrasil-ca.yaml` (your CA on hosts).
