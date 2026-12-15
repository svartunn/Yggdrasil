# 05: The CA on hosts

Part of the certificates spec (`../spec.md`).

**What to build:** Two built-in playbooks. `get-certificate-from-yggdrasil-ca.yaml`: on the host, a key and CSR for the names the form gives, where the form says (the key stays on the host); Yggdrasil signs the CSR through its own command line; the certificate and chain installed beside the key; optionally a service reloaded. `trust-yggdrasil-ca.yaml`: the CA certificate added to the host's trusted certificates (`update-ca-trust` or `update-ca-certificates`). The Certificates tab's **Your CA** section: create (admins), the CA certificate and fingerprint to copy, what it issued, and **Get a certificate…** and **Trust on hosts…** (operators).

**Blocked by:** 04 (Your own CA), 02 (The Certificates tab)

**Status:** done

- [x] End to end on this machine: a key and CSR made, signed, installed; the result verifies against the CA; the key never leaves.
- [x] Trusting adds the CA where the host's system looks.
- [x] The section by role.
- [x] `docs/playbooks.md`, `docs/workflows/certificates.md`, `docs/window.md`, the user guide's Security section and its PDF.

## Comments

- 2026-12-15: Built. `get-certificate-from-yggdrasil-ca.yaml` (fields `cert_names`, `cert_dir`, `cert_reload`; `cert_key_group` in vars_help; one host at a time; names, folder, service and group checked before anything runs; an existing key is reused; a key made for a request the CA refuses is taken back; the files are `<first name>.key` and `<first name>.crt` with the CA's after it). `trust-yggdrasil-ca.yaml` with role `ca_trust` streaming `files/ca-trust.sh` (`yggdrasil-ca.crt` where the system looks, its tool, then `openssl verify` from the system's store; env overrides for tests). The tab's **Your CA** section (`ygg-ui/src/certs.rs`): Make a CA… (admins, checked in the dialog), name, domains, expiry, selectable fingerprint, Copy its certificate, Get a certificate… and Trust on hosts… (operators, the hosts picked in the form), the latest 5 issued. Tests: both playbooks on this machine against a CA made by the service's code and a stand-in CLI (`ygg-service/src/playbooks.rs`), the section and dialog by role (`ygg-ui`); also run end to end against a temporary yggdrasild with the real CLI. The user guide has a Certificates part with a screenshot (made-up data); the PDF was rebuilt with reportlab in a throwaway venv (Python 3.15 has no user install of it). Not run on a real host: trusting needs root.
