# 03: Renew

Part of the certificates spec (`../spec.md`).

**What to build:** A built-in playbook, `renew-certificates.yaml` (role `cert_renew`): on each host named, certbot (`certbot renew`, or `--force-renewal` when asked; `--dry-run` in a dry run) and acme.sh (`--cron`, or `--renew-all --force`); Caddy, Traefik and nginx-proxy-manager named as renewing on their own. After a renewal it reloads nginx, Apache and HAProxy where they run, reports each certificate's expiry, rescans the host and checks the watched names again. On the Certificates tab, a host's certificate gets **Renew…** (operators), opening the playbook's form for that host.

**Blocked by:** 02 (The Certificates tab)

**Status:** ready-for-agent

- [ ] Against fake certbot and acme.sh on this machine: what's due is renewed, a forced run renews all, a dry run changes nothing; self-renewing servers are named.
- [ ] A host with none of them says so and doesn't fail.
- [ ] **Renew…** opens the form for that host, for operators only.
- [ ] `docs/playbooks.md`, `docs/workflows/certificates.md`.
