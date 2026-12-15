---
title: Yggdrasil User Guide
subtitle: Setting up, everyday use, and what the Status page and the database hold
version: Version 0.1.0 · November 2026
---

# What Yggdrasil is

Yggdrasil manages the machines in a homelab from one place. It checks every
machine's health every few minutes, runs Ansible playbooks on them (updates,
reboots and your own), records what each one runs and checks that for known
vulnerabilities, follows Docker containers, and does any of this on a schedule
you set. Probes and extensions add figures and pages of your own. You use it
from a desktop window or from the command line, and both do the same things.

![The Hosts page: every host's status and resources, with the selected host's details and actions.](images/hosts.png)

## The three parts

- **The server** runs the service, `yggdrasild`. It holds the database, the
  playbooks and Yggdrasil's own SSH key, and it's the only part that connects to
  your machines. Give it a small, dedicated machine on your internal network.
- **Devices** are the computers you manage it from. Each has the **window**
  (`yggdrasil-gui`) and the **command line** (`yggdrasil`). They reach the server
  over SSH, each with a key of its own; nothing else is opened on the server.
- **Hosts** are the machines Yggdrasil manages. The server signs in to them over
  SSH as root, with its own key.

```diagram
architecture
```

On the server, a device's key can do exactly one thing: run the bridge that
passes its requests to the service. The service looks the key up in its device
list, so it always knows which device is asking and what that device may do.

## Roles

Every device has one of three roles. Each includes the one before it.

| Role | Can |
|---|---|
| Viewer | See everything: hosts, health, runs (live too), Security, Docker, schedules and playbooks. Changes nothing. |
| Operator | Also run the playbooks that are there (setting only what each one's form offers), health checks, security scans and schedules, use an extension's buttons, and cancel or retry runs. |
| Admin | Also change hosts, groups, schedules, playbooks, settings (an extension's too) and accepted risks, manage devices, use an extension's admin buttons, and run ad-hoc commands. |

The window hides what your role doesn't allow, and the server refuses it anyway.

## What is never stored

- **Passwords.** A password you type (to sign in to a new host once, or for sudo)
  is used for that one action and never written anywhere.
- **Secrets** you keep with `yggdrasil secret` are encrypted, each in a file of
  its own; the master key that opens them is a separate file you back up offline.
- **Yggdrasil's own SSH key** never leaves the server.

# Setting up

## What you need

| For | What |
|---|---|
| The server | A dedicated Fedora machine on your internal network, reachable over SSH from your devices. A small virtual machine is enough: 2 CPUs, 2 GB of memory and 20 GB of disk cover a typical homelab. |
| Each device | Fedora, with a desktop for the window (Wayland or X11, and Vulkan). The command line alone needs no desktop. |
| Building the packages | A Fedora machine with Rust (`cargo`) and either `rpmbuild` or Podman. |
| Each host | Linux reachable over SSH from the server, and for the first sign-in either root's password or an account that can use sudo. |

Yggdrasil has been tested only on Fedora (Fedora 44, SELinux enforcing), for the
server and for devices. It's plain Rust on Linux with systemd and OpenSSH, so it
can likely be deployed on other distributions, but none has been tested and the
packages are RPMs only. The hosts it manages can be any Linux reachable over SSH;
updates and vulnerability checks handle Fedora, Debian and Ubuntu.

## 1. Build the packages

On the build machine, from the project folder:

```
contrib/rpm/build-rpm.sh
```

It builds three packages into `target/rpm/`:

| Package | Install on | Contains |
|---|---|---|
| `yggdrasil-cli` | every machine | the command line |
| `yggdrasil-server` | the server | the service, its account, its SSH settings and Yggdrasil's own playbooks |
| `yggdrasil-gui` | your devices | the window, with its menu entry and icon |

## 2. Install the server

Copy the command line and server packages to the server, then install them and
start the service:

```
scp target/rpm/yggdrasil-cli-*.rpm target/rpm/yggdrasil-server-*.rpm <you>@<server>:
# then, on the server:
sudo dnf install ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm
sudo systemctl enable --now yggdrasild
```

The server package creates a system account, `ratatoskr` (home
`/var/lib/ratatoskr`; named after the squirrel who carries messages up and down
Yggdrasil), and lets it sign in over SSH with keys only, and only to
run the bridge. The service runs as that account, locked down by systemd, and
can write only to its own folder.

**On the server itself**, run commands through `yggdrasil-admin`, which runs the
command line as the service's account (plain `yggdrasil` has no service to reach
there):

```
sudo yggdrasil-admin status
```

**Secrets (optional).** If you'll store secrets, create the master key once and
copy it somewhere offline. Without it, no secret can be recovered.

```
sudo yggdrasil-admin init
```

**Firewall.** The packages don't add one. Allow SSH to the server from your own
network only.

## 3. Install on your computer

```
sudo dnf install ./yggdrasil-cli-*.rpm ./yggdrasil-gui-*.rpm
```

Yggdrasil then appears in your desktop's menu, under System.

## 4. Connect your computer to the server

Open Yggdrasil. With no server saved, it opens on the **Servers** page, which
takes you through four steps:

1. **Server address**: a name for the server (for example `lab`), its address,
   and its account, `ratatoskr`.
2. **Verify host key**: press **Fetch host key**. On the server's own console
   (not over SSH), run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` and
   compare. Tick **The fingerprints match** only if they're the same.
3. **Device key**: pick a key in `~/.ssh`, or **Create a new key**. A new key gets
   a passphrase unless you tick **No passphrase**; ssh-agent keeps it unlocked
   until you sign out.
4. **Authorize this device**: give this computer a name and a role. The page
   shows a command; run it on the server, then press **Save and connect**.

![Adding a server: address, host key, device key, then the command that authorizes the device.](images/add-server.png)

The command from step 4 looks like this:

```
sudo yggdrasil-admin devices add laptop --role admin --key 'ssh-ed25519 AAAA…'
```

**From the command line instead:**

```
ssh-keygen -t ed25519 -f ~/.ssh/yggdrasil_device              # this device's key
# on the server:
sudo yggdrasil-admin devices add laptop --role admin --key-file laptop.pub
# back on the device; compare the fingerprint with the server's own first:
ssh-keyscan -t ed25519 <server> | ssh-keygen -lf -
ssh-keyscan -t ed25519 <server> >> ~/.ssh/known_hosts
yggdrasil servers add lab ratatoskr@<server> --identity ~/.ssh/yggdrasil_device
yggdrasil servers test lab
```

The first server you save becomes the default for the window and the command line.

## 5. Choose defaults for new hosts (optional)

`yggdrasil setup` asks for the account, key and groups new hosts usually get, and
your home networks. The window's Add host form and `yggdrasil inventory add` then
suggest them.

```
yggdrasil setup                  # on an admin device
sudo yggdrasil-admin setup       # or on the server
```

## 6. Add your first host

In the window, open **Hosts** and press **+**:

1. Enter the host's **IP address** and press **Fetch host key**. Compare the
   fingerprint with the host's own (on its console:
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then tick **The
   fingerprints match**.
2. Give it a **Name** if you like (for example `nas.example.lan`).
3. Leave **Signs in as** set to `root` and **Signs in with** set to
   **Yggdrasil's key**.
4. With **Add Yggdrasil's key to host** on, choose how to sign in this once: as
   root with root's password, or as an account with sudo and its password.
5. Press **Add host**.

![Add host: the address and its host key first, then how Yggdrasil signs in.](images/add-host.png)

Yggdrasil signs in once with that password, adds its key for root, and makes
sure root can sign in over SSH with a key only (`PermitRootLogin
prohibit-password`). It then checks that its key works and runs a health check.
If anything fails, the change is undone.

**From the command line:**

```
yggdrasil inventory hostkey 192.0.2.60                       # the key it offers
yggdrasil inventory hostkey 192.0.2.60 --trust SHA256:…      # once it matches
yggdrasil inventory add 192.0.2.60 --name nas --user root --group lan
yggdrasil key install 192.0.2.60 --via admin                 # or -k for root's password
```

**Several at once.** In Add host, press **Scan a network…**. Give a range (the
server's own network is suggested, for example `192.0.2.0/24`) and press
**Scan**. Every machine that answers SSH is listed with its name and host key;
the new ones start ticked, and those already added, and the server itself, are
only named. Compare the keys with the hosts' own, tick **The host keys match
what the hosts show**, give one login and groups for all of them, and with **Add
Yggdrasil's key to them** on, the password (the same on each host). **Add N
hosts** adds them and puts Yggdrasil's key on them in one run. A scan connects to
port 22 on every address in the range, which an intrusion detection system may
report.

![Scan a network: what answers SSH, the new hosts ticked with their keys to compare.](images/scan-network.png)

From the command line, `yggdrasil inventory scan 192.0.2.0/24` lists the same,
and `--add` then asks which to add, whether their keys match, and how they sign
in.

## 7. Check that it works

Open the **Status** page (the tree at the top of the sidebar). It should say
**All checks passed**. From the command line: `yggdrasil status`.

## Updating

Build the packages again, then update the server and your devices together; the
window and the service must be the same build. On the server:

```
sudo dnf upgrade ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm
```

On each device:

```
sudo dnf upgrade ./yggdrasil-cli-*.rpm ./yggdrasil-gui-*.rpm
```

**Installed before 30 November 2026?** The service account was called
`yggdrasil` then, and the command line's package too. Update this once with
`dnf install` instead of `dnf upgrade`, and on the server run
`sudo contrib/rpm/move-to-ratatoskr.sh ./yggdrasil-cli-*.rpm ./yggdrasil-server-*.rpm`
instead: it backs up your data, installs the packages and moves the data to the
new account. Then, on each device, add the server again under the same name
with the account `ratatoskr` (**Servers** page); it replaces the old entry.

The service restarts by itself and keeps its data, devices and keys. A run in
progress at that moment is stopped, so update when the Status page shows no
active runs.

# Everyday tasks

Everything the window does, the command line does too. This chapter shows both,
side by side. Hosts can be named by full name (`nas.example.lan`), short name
(`nas`), IP, group, or a pattern with `*`.

## Hosts and health

| Task | In the window | On the command line |
|---|---|---|
| See every host and its health | **Hosts** | `yggdrasil inventory list` |
| Check health now | Host details: **Health check** | `yggdrasil health check [ip]` |
| One host's latest health | Select the host | `yggdrasil health show <ip>` |
| What was missed, and why | Overview's **Health**: click a day, a figure or "Lowest this week" | `yggdrasil health missed [--day <date> \| --since 7d]` |
| Add a host | **+** on Hosts | `yggdrasil inventory add <ip>` |
| Edit a host | Host details: **Edit** | `yggdrasil inventory name <ip> <name>`, `inventory exposure`, `inventory group` |
| Delete a host | Host details: **Delete host** (type DELETE) | `yggdrasil inventory rm <ip>` |
| Put hosts in a group | Select several, then **Add to all…** or type a group | `yggdrasil inventory group lan add nas media` |
| Load many hosts at once | | `yggdrasil inventory import hosts.yaml` |

**Selecting several hosts.** Tick their boxes (or Shift-click a range) and the
panel on the right acts on all of them: health checks, updates, reboots, a
security scan, groups and monitoring. Adding them to a group asks first, listing
each host it adds by name and IP.

**What a button runs.** Under each action is the command it runs on the host,
for that host's package manager: `dnf upgrade -y` on Fedora, `apt-get
dist-upgrade -y` on Debian (both, when the hosts selected use both, or before a
host's first scan). Run forms and confirmations show it too, as "Runs: …".

![Several hosts selected: the same actions, on all of them.](images/hosts-several.png)

**The colour of a host's status:**

| Colour | Means | Examples |
|---|---|---|
| Green | Healthy | Healthy; Healthy, accepted |
| Gold | Needs a look | Low on disk; host key unknown |
| Red | Broken | Unreachable; key refused; host key changed; check failed |
| Blue | Busy | A run or check is working on it |

**Memory on a host that runs VMs.** The host itself counts all the memory its
VMs hold as in use, even when they're idle. Yggdrasil shows what's actually in
use instead: the host's own use plus what each VM uses inside, from that VM's
own health check. For this, add each VM as a host and set its **Runs on** to
the host it runs on. A VM that isn't a host in Yggdrasil counts at what it
holds. The host's details also show what its VMs reserve and what the host
itself reports. The Overview notes the total the VMs reserve, and its "closest
to a limit" readings use what each host reports, since memory a VM holds isn't
free for anything else.

**What was missed.** On the Overview's **Health** tile, click a day in the daily
strip, the 7-day or 24-hour figure, or "Lowest this week". A popup lists the
hosts that missed checks then, with when and why ("03:10–03:20, 3 checks:
Connection timed out"). It also lists the checks missed while one of
Yggdrasil's runs was rebooting a host, and the runs that failed then, each with
its first problem. A run opens on **Runs**; a host opens on **Hosts**. Checks
missed during a Reboot or Full update count as maintenance: they're shown, but
left out of uptime, and the day keeps its colour. Why a check was missed is
kept for 30 days.

![What was missed on a day: hosts and why, maintenance, failed runs.](images/missed-checks.png)

**Monitoring.** Turning **Monitored** off leaves a host out of the Overview's
figures and alerts; it's still checked. When you turn it back on, its uptime
counts from that moment: the time it wasn't being watched (often switched off,
with every check missed) doesn't count against it. Its older checks are kept.

## Updates, reboots and playbooks

| Task | In the window | On the command line |
|---|---|---|
| List pending updates | **Check for updates** | `yggdrasil run check-for-updates -l nas` |
| Install updates | **Install updates** | `yggdrasil run install-available-updates -l nas` |
| Reboot | **Reboot** (asks first) | `yggdrasil run reboot-and-wait-for-hosts -l nas` |
| Run any playbook | **Playbooks**: pick it, fill in the form, **Run** | `yggdrasil run <playbook> -l <hosts>` |
| Dry run (show what would change) | Playbooks: **Dry run** on | `yggdrasil run <playbook> -l <hosts> --check --diff` |
| Run a command on hosts | | `yggdrasil adhoc lan -a 'uptime'` |
| List playbooks | **Playbooks** | `yggdrasil playbook list` |
| Add a playbook | **New playbook…** | `yggdrasil playbook add "Restart Plex server" restart.yaml` |
| Delete a playbook | Playbook: **Delete…** | `yggdrasil playbook remove restart-plex-server` |

**Adding a playbook.** Its name becomes its file name ("Restart Plex server"
becomes `restart-plex-server.yaml`). Paste the YAML and press Save: it's checked
first (the YAML, then `ansible-playbook --syntax-check`) and saved only if it
passes. Deleting one keeps a hidden copy beside it (`.<name>.deleted`).
Yggdrasil's own playbooks can't be changed or deleted.

![New playbook: a name, the YAML, and a check before it's saved.](images/new-playbook.png)

## Probes

A probe is a short script of your own that Yggdrasil streams to hosts over SSH
on its own schedule, leaving nothing behind: failed systemd units, a pool's
health, a disk's temperature. It prints one JSON object of named values, and
Yggdrasil keeps each host's latest reading and the numbers' history. The
health check is the built-in one. Probes run apart from the health checks, so
neither ever waits for the other.

| Task | In the window | On the command line |
|---|---|---|
| See every probe | **Playbooks**: **Probes**, at the top | `yggdrasil probes` |
| See one's readings and script | Its row | `yggdrasil probes show failed-units` |
| Write one | **+** by **Probes** | `yggdrasil probes add failed-units failed-units.sh` |
| Change or delete one | Its row: **Edit**, **Delete…** | `yggdrasil probes update` / `remove` |
| Pick its hosts and how often it runs | **Schedules**: **Probes**, **Change…** | |
| Run it now | Its row: **Check now** | `yggdrasil probes check failed-units` |
| One of its numbers over time | | `yggdrasil probes history failed-units failed` |

**Writing a probe.** It starts with a header (its name, what it's for, how often
it runs, its time limit and its interpreter); a new one in the window starts
from one that passes the check. Save checks the header and the script's syntax
and saves only if both pass. It runs as the host's login, so keep it to reading:
anything that changes a host belongs in a playbook. A new probe has no hosts
until you pick them. [Probes](../workflows/probes.md) has the details.

## Extensions

An extension gives the window a page of its own for something Yggdrasil doesn't
cover, such as a game server's players. It's a folder on the server: a manifest
saying what its page shows, the probes its figures come from, and the playbooks
behind its buttons. Its page comes after the built-in pages, below a line, with
its own icon. The repository has one to start from, for Minecraft: who's online,
the server's milliseconds per tick, a week of players, and buttons for Say,
Kick, the whitelist, Save and an admins-only Console.

| Task | In the window | On the command line |
|---|---|---|
| See the extensions | The sidebar, below the line; one that doesn't load is on **Status**, with why | `yggdrasil extensions` |
| Check one before adding it | | On the server: `sudo yggdrasil-admin extensions check ~/minecraft` |
| Add one, or a newer version | | On the server: `sudo yggdrasil-admin extensions add ~/minecraft` |
| Remove one | | On the server: `sudo yggdrasil-admin extensions remove minecraft` |
| Pick its hosts and settings | Its page: **Settings** (admins) | |
| Use its buttons | Its page | `yggdrasil run say -l media -e '{"message": "Back soon"}'` |

**Its page** shows one host at a time (pick another at the top when it has
several): its figures, tables, a chart of the last week, notices, and any
reading that failed, with why. Each button opens its playbook's form for that
host and starts an ordinary run, which shows on Runs with its log. A button is
for the roles the extension names: Minecraft's Console is for admins.

![An extension's page, with made-up data: its figures, who's online, a week of players, and its buttons.](images/extension.png)

**Setting one up.** A new extension reads nothing until an admin picks its hosts
in **Settings** on its page. Settings suggests what it can: hosts whose latest
scan found the extension's port listening, and values its probes find, such as
the folder a game server runs in. Pick a suggestion or type your own, then
**Save**.

![An extension's Settings: hosts and a folder, suggested from what Yggdrasil found.](images/extension-settings.png)

**Removing one** keeps a copy of its folder on the server and forgets its hosts,
settings, readings and history; its runs stay on Runs. Writing one is in
[Extensions](../workflows/extensions.md).

## Runs

Every playbook, command, scan and check is a **run**, with its full log.

| Task | In the window | On the command line |
|---|---|---|
| List runs | **Runs** | `yggdrasil runs` |
| Read a run's log (live while it runs) | Select the run | `yggdrasil runs log <id>` |
| A run's results by host | Select the run | `yggdrasil runs show <id>` |
| Stop a run | **Cancel run** | `yggdrasil runs cancel <id>` |
| Retry the hosts that failed | **Retry…** | `yggdrasil runs retry <id>` |

**Retry** is offered when a playbook or command run ended Partial, Failed or in
an error. It runs the same thing with the same settings on just the hosts that
failed or were unreachable, and asks again for any password the run used.

![Retrying a partial run: just the hosts that failed, with the same settings.](images/runs-retry.png)

## Schedules

| Task | In the window | On the command line |
|---|---|---|
| See schedules and their next time | **Schedules** | `yggdrasil schedules` |
| Run one now | Schedule: **Run now** | `yggdrasil schedules run <id>` |
| Create or edit one | **Schedules**: **+**, or Edit | |

Two schedules are built in: the health checks (every 5 minutes) and the
vulnerability check (every day at 05:00). You can change their timing.

## Security

The **ABOM** is a host's bill of materials: its system, packages, open ports, SSH
settings, firewall, certificates and Docker. A **vulnerability check** takes an
ABOM scan and checks the packages against OSV.dev and Fedora's advisories.

| Task | In the window | On the command line |
|---|---|---|
| Scan and check hosts | **Security scan** (one host, or a selection) | `yggdrasil vulns check 192.0.2.10 192.0.2.11` |
| Scan and check every host | Security: **Check now** | `yggdrasil vulns check` |
| See vulnerabilities | **Security**, Vulnerabilities tab | `yggdrasil vulns` |
| One vulnerability, everywhere | Select it | `yggdrasil vulns show CVE-2026-1234` |
| A host's ABOM | **Security**, ABOM tab | `yggdrasil abom show <ip>` |
| Accept a risk you'll live with | **Accept…** | `yggdrasil accept add <host> <key> --for 90d --reason "…"` |
| Revoke an accepted risk | Security, Accepted tab: **Revoke** | `yggdrasil accept remove <host> <key>` |

An accepted risk stops alerting until it expires or is revoked. It can cover one
host, every host in a group, or every host.

**SSH password logins.** A host whose SSH server allows password logins gets a
finding that says why: the file and line that allow them, or that no line sets
them, so OpenSSH's default (yes) applies; a commented-out line doesn't count.
**Turn off…** on it (operators and admins) opens Yggdrasil's playbook for it,
for that host. Try it with **Dry run** first: it says what it would change and
whether anyone would lose SSH access, as an account that signs in with a
password and has no key would. It changes nothing in that case unless you
choose to go ahead. Otherwise it turns password logins off in a file of its own
(delete it and reload sshd to undo), checks sshd takes it, and scans the host
again.

### Certificates

The **Certificates** tab lists every certificate Yggdrasil knows of, soonest to
expire first: the ones your hosts serve on their own ports (from their latest
scans), and names you ask the server to watch, such as a public site behind a
reverse proxy. A watched name is checked from the server every day, after the
vulnerability check, as a visitor would: who it's for, who issued it, when it
expires, and whether it's trusted and matches its name. One that has expired,
isn't trusted, has under 30 days left or can't be reached is a security alert. The
**Issuers** section under the table says who issued them, by name ("Let's
Encrypt", "Self-signed", "Your CA"), and where each one's are.

| Task | In the window | On the command line |
|---|---|---|
| See every certificate | **Security**, Certificates tab | `yggdrasil certs` |
| Watch a name (admins) | **Watch a name…** | `yggdrasil certs watch plex.example.com` |
| Check the watched names now | **Check now** | `yggdrasil certs check` |
| Renew a host's certificates | Select it: **Renew…** | `yggdrasil run renew-certificates -l 192.0.2.10` |
| Make your own CA (admins, once) | **Make a CA…** | `yggdrasil ca create --name "Home Lab CA" --domain example.lan` |
| Give a host a certificate from it | **Get a certificate…** | `yggdrasil run get-certificate-from-yggdrasil-ca -l 192.0.2.10 -e cert_names=nas.example.lan -e cert_dir=/etc/ssl/yggdrasil` |
| Make hosts trust it | **Trust on hosts…** | `yggdrasil run trust-yggdrasil-ca -l lan` |

**Renew…** uses the client the host already has (certbot or acme.sh) and renews
only what's due unless you choose every certificate; try it with **Dry run**
first. Caddy, Traefik, nginx-proxy-manager and Plex Media Server renew their
own, as does Cockpit with its self-signed certificate, and are left alone.

**Your own CA** signs certificates for the internal domains you name when you
make it, and nothing else. Its key never leaves the server, and a host's key
never leaves the host: only a certificate request travels. Before trusting it
on a device, compare the fingerprint the tab shows with the one the device
shows (**Copy its certificate** to take it there).

![The Certificates tab: every certificate by days left, with your CA below.](images/certificates.png)

## Docker

**Docker** shows each host's containers and Compose projects, with newer images
when there are any. Tick containers to start, stop, restart or update them.
From the command line, `yggdrasil docker` lists them.

![The Docker page: containers by host and Compose project.](images/docker.png)

## Servers, devices and Yggdrasil's key

| Task | In the window | On the command line |
|---|---|---|
| Switch to another server | **Servers**: **Connect** | `yggdrasil servers default <name>` |
| Add a server | **Servers**: Add a server | `yggdrasil servers add <name> ratatoskr@<server>` |
| See devices | | `yggdrasil devices` |
| Change a device's role | | `yggdrasil devices role laptop viewer` |
| Remove a device | | `yggdrasil devices remove laptop` |
| Add Yggdrasil's key to a host | Host details: **Add Yggdrasil's key to host…** | `yggdrasil key install <hosts…> --via <account>` |
| Replace Yggdrasil's key | Status: **Rotate key…** | `yggdrasil key rotate` |

Removing a device or changing its role takes effect at once, even for a window
that's already connected.

# Reading the Status page

The Status page (the tree at the top of the sidebar) says whether Yggdrasil
itself is in order: which server you're connected to and as whom, the files this
computer needs, Yggdrasil's key, the service, the database, Ansible, and the
server's own files. Its first line sums it up: **All checks passed**, or what
needs attention.

## The connection dot

The dot at the bottom of the sidebar shows the connection. Press it to open the
Servers page.

| Dot | Says | Means |
|---|---|---|
| Green | Connected to lab | Everything is up to date. |
| Grey | Connecting to lab… | Waiting for the server's first answer. |
| Gold | Restart required | The service was updated after this window opened. Restart Yggdrasil. |
| Red | Unable to connect to lab | The server doesn't answer. The Status page shows the error. |
| Red | No server configured / key locked | Open the Servers page to add a server or unlock your key. |

When the Servers page needs you (no server, a locked key, or the server refusing
this computer), the dot pulses red, and the Status page shows the reason with an
**Open Servers** button.

## The dots beside each file

Each file row has a dot, its permissions, and its path:

| Dot | Means |
|---|---|
| Green | The file is there and right. A grey note under it only adds detail ("No passphrase", "Has the server's key"). |
| Gold | Something's wrong. What's wrong is written under it, with the command that fixes it. |
| Grey | Nothing is there, and nothing needs to be (for example, the master key before you set up secrets). |

![Status: the server you're connected to, and the files this computer needs.](images/status-connection.png)

## This computer

What this window needs on the computer it runs on to reach the server. These are
checked every few seconds, and even while the server can't be reached, since one
of them may be why.

| Row | Should be | Why it matters |
|---|---|---|
| Saved servers' folder | `~/.config/yggdrasil`, yours, 700 | Holds where your servers are; others shouldn't read or change it. |
| Saved servers | `servers.json`, yours, 600 | Each saved server's address, account and device key. |
| SSH folder | `~/.ssh`, yours, 700 | ssh refuses to use keys from a folder others can write to. |
| Device key | yours, 600 | The key this computer signs in to the server with; ssh won't use a key others can read. The note says whether it has a passphrase, and whether ssh-agent holds it unlocked. If it's locked, unlock it on the Servers page. |
| Known hosts | `~/.ssh/known_hosts`, 644 at most | Must have the server's host key, or ssh refuses to connect. The note says "Has lab's key"; if it's missing, verify the key on the Servers page. |

A window running on the server itself has no "This computer" section.

## Files and permissions, on the server

The service checks these on the server, as its own account. The window only
shows the results.

![Files and permissions on the server, all in order except secrets, which aren't set up.](images/status-files.png)

| Row | Should be | Why it matters |
|---|---|---|
| Service socket | `/run/ratatoskr/yggdrasil.sock`, 600 | How everything reaches the service. Anyone who could open it could do anything. |
| Database folder | `/var/lib/ratatoskr`, 700 | The service's home: the database, keys and playbooks. |
| Database | `yggdrasil.redb`, 600 | Everything Yggdrasil knows (see the next chapter). |
| Master key | `.treeroot/heartwood.key`, 600 | Opens the encrypted secrets. Grey until you run `sudo yggdrasil-admin init`. Once set up, its folder and the **Secrets folder** are checked too. |
| SSH folder | `/var/lib/ratatoskr/.ssh`, 700 | Yggdrasil's keys and the hosts' keys it trusts. |
| Devices' keys | `.ssh/authorized_keys`, 600 | One line per device. If others can write to it, sshd turns every device away. |
| SSH key, used by N hosts | the private key, 600 | A key the server signs in to hosts with, normally Yggdrasil's own. |
| Known hosts | `.ssh/known_hosts`, 644 at most | The host keys the server trusts. A host not in it can't be reached. |
| Inventory script | `/usr/bin/yggdrasil-inventory`, 755 | How Ansible gets its list of hosts. |
| Service unit | `yggdrasild.service`, root's, 644 at most | How systemd runs the service. Only root may change it, so the service can't loosen its own limits. |

Fixes are written for where they're run: on the server, as root (for example
`sudo chmod 600 /var/lib/ratatoskr/.ssh/authorized_keys`, or
`sudo chown ratatoskr: …` to hand a file back to the service's account).

## The other sections

| Section | Shows |
|---|---|
| Server | The server's name and address, its machine and system, this device and its role, and the device key in use. **Manage servers…** opens the Servers page. |
| Yggdrasil's key | Its name, fingerprint and date, and which hosts use it. **Rotate key…** replaces it. |
| Service | Version, uptime, the account and process it runs as, active runs, when health checks run and when they last did, and its build. |
| Database | Its file and size, schema version, and how many hosts, groups, health records, runs and secrets it holds. |
| Ansible | The versions of `ansible-core` and `ansible.posix`, the inventory script, and the playbook folders. |

# The database

## In short

Yggdrasil keeps what it knows in one file on the server,
`/var/lib/ratatoskr/yggdrasil.redb`. It's a redb database: a single-file,
embedded store that only the service opens. The window, the command line and
playbooks never touch the file. They send requests, and the service checks them
and saves the result. Every record is stored as JSON.

## What it holds

| Area | Tables | Holds | Kept |
|---|---|---|---|
| Inventory | `hosts`, `groups` | Each host's IP (its identity), name, sign-in account, key, groups and Ansible variables; each group's variables. | Until you delete them |
| Health | `health` | Each host's latest health check: status, uptime, load, memory, disks, latency. | Latest only |
| | `health_history` | Every check, reduced to a few numbers, for the Overview's charts (a VM host's memory at what its VMs actually use). | 30 days |
| | `health_hourly` | Older checks summed by host and hour. | 1 year |
| Runs | `runs`, `run_events` | Every run (what ran, on which hosts, who started it, how each host did) and every line of its log. | In full |
| Schedules | `schedules` | Your schedules: name, timing, playbooks in order, hosts and groups, last results. | Until you delete them |
| Security | `abom`, `vulns`, `osv` | Each host's latest ABOM and vulnerability results, and the OSV.dev records already fetched. | Latest only |
| Settings | `settings` | Playbook folders, defaults for new hosts, the built-in jobs' timing, accepted risks, devices and their roles, and which key is Yggdrasil's. | Until changed |
| Housekeeping | `meta` | The schema version and counters for run and schedule numbers. | Always |

## What it doesn't hold

- **Passwords**: never stored anywhere. A run records only that a password was
  used, so a retry knows to ask again.
- **Secrets**: encrypted files of their own, opened by the master key.
- **SSH keys**: files in the service account's `~/.ssh`; the database records
  only which key a host uses.
- **Playbooks**: files in the playbook folders.

## Growth, upgrades and backups

- It stays small: a typical homelab's health history is about 10 MB a month,
  and older history is summarised. Runs and their logs are kept in full.
- The schema has a version (shown on the Status page). A newer build upgrades an
  older database when the service starts, without losing anything. An older
  build refuses a database from a newer one instead of misreading it.
- **To back up**, stop the service and copy `/var/lib/ratatoskr` (the database,
  keys, playbooks and secrets), then start it again. Keep the master key's copy
  offline, separate from the backup.

```
sudo systemctl stop yggdrasild
sudo tar -czf yggdrasil-backup.tar.gz -C /var/lib yggdrasil
sudo systemctl start yggdrasild
```

# When something's wrong

| You see | Do |
|---|---|
| "The window and the service are on different builds" | Install the same build on the server and this computer (see Updating). |
| "Restart required" in the sidebar | Close Yggdrasil and open it again. |
| The device key is locked | Unlock it on the Servers page, or run `ssh-add` with it. |
| The server refuses this computer | Check that the device is in `sudo yggdrasil-admin devices`. After several failed sign-ins, OpenSSH ignores the computer for a short while: wait a minute, then **Retry**. |
| A host's host key is unknown | Host details: **Edit**, then **Fetch host key** and compare it with the host's own. |
| A host's host key changed | Find out why before trusting it: a reinstalled host has a new key, and so does a machine pretending to be your host. |
| A host refuses the key | Add Yggdrasil's key again: host details, **Add Yggdrasil's key to host…**. |
| `yggdrasil` on the server says it can't find the service | Use `sudo yggdrasil-admin <command>` on the server. |
