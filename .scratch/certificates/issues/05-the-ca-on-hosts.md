# 05: The CA on hosts

Part of the certificates spec (`../spec.md`).

**What to build:** Two built-in playbooks. `get-certificate-from-yggdrasil-ca.yaml`: on the host, a key and CSR for the names the form gives, where the form says (the key stays on the host); Yggdrasil signs the CSR through its own command line; the certificate and chain installed beside the key; optionally a service reloaded. `trust-yggdrasil-ca.yaml`: the CA certificate added to the host's trusted certificates (`update-ca-trust` or `update-ca-certificates`). The Certificates tab's **Your CA** section: create (admins), the CA certificate and fingerprint to copy, what it issued, and **Get a certificate…** and **Trust on hosts…** (operators).

**Blocked by:** 04 (Your own CA), 02 (The Certificates tab)

**Status:** ready-for-agent

- [ ] End to end on this machine: a key and CSR made, signed, installed; the result verifies against the CA; the key never leaves.
- [ ] Trusting adds the CA where the host's system looks.
- [ ] The section by role.
- [ ] `docs/playbooks.md`, `docs/workflows/certificates.md`, `docs/window.md`, the user guide's Security section and its PDF.
