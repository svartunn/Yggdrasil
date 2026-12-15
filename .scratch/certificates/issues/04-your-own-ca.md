# 04: Your own CA

Part of the certificates spec (`../spec.md`).

**What to build:** A certificate authority on the server for the internal domains an admin names: `yggdrasil ca create --name <name> --domain <domain>...` (an ECDSA P-256 key and a 10-year CA certificate whose name constraints permit only those domains), `ca show` (the certificate and its SHA-256 fingerprint) and `ca sign` (a CSR on standard input; every name in it must be within the domains; 397 days). Its files in the service's `ca` folder (`YGG_CA`), private to the service account. Each certificate issued is kept (names, serial, expiry). Requests: the CA and its issued list (View), create and sign (Admin).

**Blocked by:** 01 (Watch names)

**Status:** done

- [x] A created CA's certificate carries its name constraints; creating needs at least one domain; a second create is refused.
- [x] A CSR within the domains is signed and verifies against the CA with `openssl verify`; one outside is refused, naming the name.
- [x] The issued list grows; roles are held.
- [x] Packaging (the folder, `YGG_CA`); `docs/workflows/certificates.md`, `docs/protocol.md`, `docs/cli.md`, `docs/data.md`, `docs/trust-boundaries.md`.

## Comments

- 2026-12-15: Built with the openssl command line (no new crates). `ygg-core/src/ca.rs` (name, domains, which names a request may get, openssl's settings), `ygg-service/src/ca.rs` (the CA folder: `ca.key` 0600, `ca.crt`, `ca.json`, `issued.json`; one lock for creating and recording), requests `Ca` (everyone), `CreateCa` and `SignCsr` (admins; the issued record keeps the device that asked), CLI `yggdrasil ca [show | cert | create | sign [--chain]]`. `ca show` prints the summary and fingerprint; the PEM is `ca cert`, so it can be redirected to a file cleanly. Name constraints also exclude every IP address; IP alternative names are refused. The subject is set to the first name (`x509 -req -subj`, OpenSSL 3+), and the request's own extensions are never copied. Protocol stays 3 (unreleased on this branch). Tested: unit tests, a service test against openssl (verify, constraints, refusals, the issued list), roles, and end to end with a temporary local service.
