# Spec: Certificates

## Problem Statement

Yggdrasil sees certificates only one way: each host's security scan opens a TLS connection to the host's own listening ports and lists what it serves, flagging one that has expired or has under 30 days left. It can't watch a name you care about (a public site behind a reverse proxy, a service on a port the scan skips), doesn't say whether a certificate is trusted or matches its name, can't renew anything, and offers nothing for internal services that today use self-signed certificates.

## Solution

Three parts, on a new **Certificates** tab of the Security page:

- **Watch names.** An admin lists names and ports (`plex.example.com:443`). The server checks each one every day, with the vulnerability check, and on Check now: who it's for, who issued it, when it expires, and whether it's trusted and matches the name. The tab lists every certificate, the hosts' own and the watched ones, by days left.
- **Renew.** A playbook renews a host's certificates with the ACME client it already has (certbot, acme.sh), reloads what serves them, and rescans. Clients that renew on their own (Caddy, Traefik, containers like them) are named, not touched. A host's certificate gets **Renew…**.
- **Your own CA.** An admin creates a certificate authority for the internal domains they name. A playbook gets a host a certificate from it (the key is made on the host and never leaves it), and another adds the CA to hosts' trusted certificates.

## User Stories

1. As a homelab owner, I want to list the public names my services answer on and see their expiry, so that I know before a certificate lapses.
2. As a homelab owner, I want to know when a watched certificate isn't trusted or doesn't match its name, so that I find a misconfigured proxy before visitors do.
3. As a homelab owner, I want every certificate, the hosts' own and the watched ones, in one list sorted by days left, so that I see what's next.
4. As an operator, I want to renew a host's certificates from the window, with a dry run first, so that I don't need to sign in to it.
5. As an operator, I want the renewal to tell me which client renews which certificate, including the ones that renew themselves, so that I know what's automatic.
6. As an admin, I want a CA of my own for my internal domains, limited to them, so that my internal services get trusted certificates without a public CA.
7. As an operator, I want to give a host a certificate from that CA with its key made on the host, so that no private key travels.
8. As an operator, I want to make hosts trust that CA, so that they accept each other's certificates.
9. As someone at a terminal, I want the same from the command line.

## Implementation Decisions

**Watching names**

- The watched list is a setting, `cert_watch`: `[{name, port}]`, port 443 by default. Admins add and remove; every role sees it.
- The server checks a name with `openssl s_client -connect <name>:<port> -servername <name> -verify_hostname <name>` (10-second limit) and reads the certificate with `openssl x509`, as the security scan does on hosts. The server package now requires `openssl`.
- Each check keeps: when, who it's for, who issued it, when it expires, and why it isn't trusted when it isn't (openssl's verify result: expired, self-signed, unknown issuer, wrong name), or why it couldn't connect. The latest results are a setting, `cert_watch_results`.
- The checks run at the end of the daily vulnerability check, and on **Check now** (operators) or `yggdrasil certs check`.
- Findings, counted with the security alerts: expired, under 30 days left, not trusted (with why), can't connect.

**The Certificates tab**

- One table: every certificate the latest scans found on hosts' own ports, and every watched name. Columns: where (host and port, or name and port), for, issuer, expires (date and days left), status. Sorted by days left. Watched rows say "watched".
- Admins: **Watch a name…** and **Stop watching**. Operators: **Check now**, and **Renew…** on a host's certificate (opens the renew playbook's form for that host).
- The command line: `yggdrasil certs` (the same list), `certs watch <name[:port]>`, `certs unwatch <name[:port]>`, `certs check`.

**Renewing**

- A built-in playbook, `renew-certificates.yaml` (role `cert_renew`). On each host it looks for certbot and acme.sh. certbot: `certbot renew` (only what's due, as certbot decides) or, when asked, `--force-renewal`; a dry run is `certbot renew --dry-run`. acme.sh: `--cron` or `--renew-all --force`. Caddy, Traefik and nginx-proxy-manager (services or containers) are named as renewing on their own.
- After a renewal it reloads nginx, Apache and HAProxy where they run (certbot's own hooks run too), reports each certificate's new expiry, rescans the host and checks the watched names again.
- It changes things only on the hosts named, and refuses to run without a limit.

**Your own CA**

- `yggdrasil ca create --name <name> --domain <domain>...` (admins): an ECDSA P-256 key and a CA certificate valid for 10 years, with name constraints that permit only the domains given (and their subdomains). Nothing is assumed: at least one domain is required. Its files live in the service's `ca` folder (`YGG_CA`, `/var/lib/ratatoskr/ca` on a packaged server), private to the service account.
- `yggdrasil ca show`: the CA certificate (PEM) and its SHA-256 fingerprint, to trust on devices.
- Signing takes a certificate request only, so keys stay where they're made: `yggdrasil ca sign` reads a CSR on standard input and answers the certificate. Every name in the request must be within the CA's domains, or it's refused. Certificates are valid for 397 days. Each one issued is kept (name, serial, expiry) and listed on the tab.
- Playbooks: `get-certificate-from-yggdrasil-ca.yaml` makes a key and a CSR on the host (where the form says, with the names it gives), has Yggdrasil sign it, and installs the certificate and chain beside the key, then optionally reloads a service. `trust-yggdrasil-ca.yaml` adds the CA to the host's trusted certificates (`update-ca-trust` or `update-ca-certificates`).
- The tab's **Your CA** section: create (admins), the CA's certificate and fingerprint to copy, the certificates it issued, and **Get a certificate…** and **Trust on hosts…** (operators).
- Who may sign: `ca sign` is an admin's request; the playbook signs through the server's own command line during its run, so an operator running it gets a certificate within the CA's domains, no further.

**Docs**

- A workflow page, `docs/workflows/certificates.md`; `docs/window.md`, `docs/protocol.md`, `docs/cli.md`, `docs/data.md`, `docs/playbooks.md`, `docs/trust-boundaries.md`, and the user guide's Security section.

## Testing Decisions

- A good test checks behaviour seen from outside: requests and answers, what the window shows and sends, what a script or playbook prints.
- **Service:** watching names against a local TLS server made by the test with `openssl` (a trusted-looking self-signed one reads "not trusted: self-signed"; a wrong name "doesn't match"; nothing listening "can't connect"); the list's roles.
- **Renew:** the playbook against fake `certbot` and `acme.sh` on this machine (`-c local`), dry run and real.
- **CA:** create, show, sign a CSR made with `openssl`, refuse a name outside the domains, and check with `openssl verify` that what's signed chains to the CA; the playbooks end to end on this machine.
- **Window:** the tab's rows, sort and buttons by role.

## Out of Scope

- Getting new public certificates (only renewing what a client already manages).
- Revocation lists or OCSP for the CA.
- Watching names from anywhere but the server.
- Installing the CA on devices (the command line shows what to trust; how is each device's own).

## Further Notes

- Asked for on 2026-12-08 (all three parts), started on 2026-12-14 at the owner's word. The VPS serves a certificate for plex.example.com that expires in 52 days, issued by Let's Encrypt (YE2), probably renewed automatically by something on it already.
