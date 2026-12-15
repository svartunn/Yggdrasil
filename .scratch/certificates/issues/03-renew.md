# 03: Renew

Part of the certificates spec (`../spec.md`).

**What to build:** A built-in playbook, `renew-certificates.yaml` (role `cert_renew`): on each host named, certbot (`certbot renew`, or `--force-renewal` when asked; `--dry-run` in a dry run) and acme.sh (`--cron`, or `--renew-all --force`); Caddy, Traefik and nginx-proxy-manager named as renewing on their own. After a renewal it reloads nginx, Apache and HAProxy where they run, reports each certificate's expiry, rescans the host and checks the watched names again. On the Certificates tab, a host's certificate gets **Renew…** (operators), opening the playbook's form for that host.

**Blocked by:** 02 (The Certificates tab)

**Status:** done

- [x] Against fake certbot and acme.sh on this machine: what's due is renewed, a forced run renews all, a dry run changes nothing; self-renewing servers are named.
- [x] A host with none of them says so and doesn't fail.
- [x] **Renew…** opens the form for that host, for operators only.
- [x] `docs/playbooks.md`, `docs/workflows/certificates.md`.

## Comments

- 2026-12-15: Built. `playbooks/renew-certificates.yaml` (form field `renew_which`: `due` or `all`; named so `-e` can't collide with the registered `cert_renew`), role `cert_renew` streaming `files/cert-renew.sh`. certbot found on PATH or /snap/bin; acme.sh is root's only (`~/.acme.sh`). "Renewed" means the expiry changed between before and after (certbot's `certificates`, acme.sh's `.cer` files read with openssl); a renewal that didn't happen with no error is reported as not due yet. Self-renewing servers: `caddy`/`traefik` processes, or caddy, traefik or nginx-proxy-manager in `docker ps`/`podman ps`. Reloads nginx, apache2/httpd and haproxy where `systemctl is-active`. The host is failed after the rescan and watched-name check, so a partial renewal still shows. Tests: `ygg-service/src/playbooks.rs` (`renewing_*`, `the_renew_playbook_*`, fakes for certbot, acme.sh and systemctl), `ygg-ui` (`a_hosts_certificate_offers_renew_*`). Not run against a real host.
