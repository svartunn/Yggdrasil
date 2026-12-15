# Playbooks

Part of [How Yggdrasil works](how-it-works.md).

**Writing a new one:** follow `.claude/skills/yggdrasil-playbooks/SKILL.md` (naming,
layout, the run form, reporting, sending data back, safety, testing). Claude Code
loads it automatically when working on playbooks; it reads fine as a plain guide too.

**Adding and deleting your own:** an admin adds one with **New playbook…** on the
Playbooks page or `yggdrasil playbook add "<name>" [file]`: its name becomes the
file name ("Restart Plex server" → `restart-plex-server.yaml`), it goes in the
first of your playbook folders, and it's saved only if it passes the check (the
YAML, then `ansible-playbook --syntax-check`). A name already used by a playbook
in any folder, Yggdrasil's own included, is refused. **Delete…** (or
`yggdrasil playbook remove <name>`) keeps the file as a hidden `.<name>.deleted`
beside it, and is refused while a schedule runs it. Yggdrasil's own playbooks
can't be changed or deleted ([The window](window.md#playbooks)).

| Playbook | Title | Does | Needs |
|---|---|---|---|
| `first-time-server-setup.yaml` | First-time setup | Installs your key using a typed password, confirms key login, runs the init scan | `-l`, `-k` |
| `install-ssh-key-with-password.yaml` | Install an SSH key | Adds one of your keys to an account (or a chosen directory), checks key login | `-l`, `ssh_key`; optional `ansible_user`, `ssh_key_dir`; `-k` |
| `check-for-updates.yaml` | Check for updates | Lists pending updates (apt or dnf) | |
| `install-available-updates.yaml` | Install updates | Checks, installs, says whether a reboot is needed | `-l` |
| `reboot-and-wait-for-hosts.yaml` | Reboot | Reboots and waits for the host to come back. Declares `yggdrasil_reboots`: checks missed meanwhile are maintenance | `-l` |
| `update-and-reboot-if-needed.yaml` | Full update | Check → install if any → reboot if needed or up longer than `reboot_after_days` (14). Declares `yggdrasil_reboots`: checks missed meanwhile are maintenance | `-l` |
| `docker-container-functions.yaml` | Docker Functions | One Docker/Compose action ([Docker actions](workflows/docker.md#docker-actions-docker-page)), on one container or several. From the Playbooks page: an Action dropdown, then Compose project (and Services, for Update services) or Containers | `-l` (one host), `docker_action`, and `compose_project` (its folder and files are looked up with `docker compose ls --all` unless `compose_dir` is given), `container` (commas for several) or `containers`; for `update`, `services` or the Docker page's `compose_updates` |
| `update-running-docker-containers.yaml` | Update Docker containers | Updates every running Compose project ([Docker updates](workflows/docker.md#docker-updates-scheduled)) | `-l` |
| `health-hosts-fallback.yaml` | Host health check (fallback) | The service's health check through Ansible, stored like the service's own ([Health checks](workflows/health-checks.md)) | optional `-l` |
| `turn-off-ssh-password-logins.yaml` | Turn off SSH password logins | Turns `PasswordAuthentication` (and keyboard-interactive) off in Yggdrasil's own sshd file, judged by `sshd -T` (a commented-out line sets nothing; OpenSSH's default is yes). Changes nothing when it would lock someone out: an account with a password and no SSH key (unless `keyless_accounts` is `anyway`), or logins that need a password as well. Checked with `sshd -t`, read back, undone if it doesn't take; a security scan follows. A dry run says what it would do, and whom it would lock out. The Security page's **Turn off…** on a password finding opens it | `-l`; optional `keyless_accounts` (`stop`, `anyway`) |
| `renew-certificates.yaml` | Renew certificates | Renews the host's certificates with the client it has: certbot (`certbot renew`; `--force-renewal` for every one) and root's acme.sh (`--cron`; `--renew-all --force`). Names Caddy, Traefik, nginx-proxy-manager, Plex Media Server and Cockpit (with its self-signed certificate) as renewing their own, never touching them. After a renewal, reloads nginx, Apache and HAProxy where they run, then a security scan of the host and a check of the watched names follow. A dry run is certbot's test renewal (`--dry-run`, nothing saved); acme.sh has none, so it's only listed. A host with neither says so. The Certificates tab's **Renew…** on a host's certificate opens it ([Certificates](workflows/certificates.md)) | `-l`; optional `renew_which` (`due`, `all`) |
| `get-certificate-from-yggdrasil-ca.yaml` | Get a certificate from Yggdrasil's CA | Makes a key on the host (or uses the one there; it never leaves), sends Yggdrasil only a certificate request for the names given, and installs what [your CA](workflows/certificates.md#your-own-ca) signs beside the key: `<first name>.key` (0600, or 0640 for `cert_key_group`) and `<first name>.crt` (the certificate, then the CA's). Optionally reloads a service, then scans the host. A name outside the CA's domains is refused and the key made for it taken back. One host at a time. A dry run says what it would do | `-l` (one host), `cert_names`, `cert_dir`; optional `cert_reload`, `cert_key_group` |
| `trust-yggdrasil-ca.yaml` | Trust Yggdrasil's CA | Adds your CA's certificate to the hosts' trusted certificates as `yggdrasil-ca.crt`: `/etc/pki/ca-trust/source/anchors` and `update-ca-trust` (Fedora, RHEL), or `/usr/local/share/ca-certificates` and `update-ca-certificates` (Debian, Ubuntu); then openssl must verify it from the system's store. A host with neither tool says so. A dry run says where it would add it | `-l` |
| `health-docker-containers.yaml` | Docker container health | Read-only: problem containers (unhealthy, crash-looping, errored, out of memory), self-restarts, newer images on the registry ([Docker health](workflows/docker.md#docker-health-read-only)). Hosts without Docker, or with it turned off, just say so | optional `-l`, `docker_health_check_images` |

Roles: `ssh_access` (install a key and check it), `updates` (apt/dnf list and
install; sudo only for non-root logins), `abom_scan` (ask Yggdrasil to scan this
host), `docker_update` ([Docker updates](workflows/docker.md#docker-updates-scheduled)),
`ssh_passwords` (turn SSH password logins off, with `files/ssh-passwords.sh`
streamed in), `cert_renew` (renew certificates, with `files/cert-renew.sh`
streamed in), `ca_trust` (trust your CA, with `files/ca-trust.sh` streamed in).

**Waits that have limits** (nothing else does; a run can take as long as it takes):

| Wait | Limit | If it's hit |
|---|---|---|
| Opening an SSH connection | 10 s | that host is unreachable |
| apt/dpkg's lock (another apt running) | 60 s | that host fails |
| A host coming back after a reboot | 15 min | that host fails, the rest carry on |
| Renewing a host's certificates | 15 min | that host fails, the rest carry on |
| ABOM scan of one host | 2 min | that host's scan has a problem |
| Health check of one host | 5 s connect + 25 s probe | that host is unreachable / check failed |
