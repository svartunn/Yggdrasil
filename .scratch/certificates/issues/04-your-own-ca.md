# 04: Your own CA

Part of the certificates spec (`../spec.md`).

**What to build:** A certificate authority on the server for the internal domains an admin names: `yggdrasil ca create --name <name> --domain <domain>...` (an ECDSA P-256 key and a 10-year CA certificate whose name constraints permit only those domains), `ca show` (the certificate and its SHA-256 fingerprint) and `ca sign` (a CSR on standard input; every name in it must be within the domains; 397 days). Its files in the service's `ca` folder (`YGG_CA`), private to the service account. Each certificate issued is kept (names, serial, expiry). Requests: the CA and its issued list (View), create and sign (Admin).

**Blocked by:** 01 (Watch names)

**Status:** ready-for-agent

- [ ] A created CA's certificate carries its name constraints; creating needs at least one domain; a second create is refused.
- [ ] A CSR within the domains is signed and verifies against the CA with `openssl verify`; one outside is refused, naming the name.
- [ ] The issued list grows; roles are held.
- [ ] Packaging (the folder, `YGG_CA`); `docs/workflows/certificates.md`, `docs/protocol.md`, `docs/cli.md`, `docs/data.md`, `docs/trust-boundaries.md`.
