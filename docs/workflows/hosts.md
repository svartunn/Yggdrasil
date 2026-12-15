# Adding, editing and removing hosts

Part of [How Yggdrasil works](../how-it-works.md).

| Action | Where | Request | Also |
|---|---|---|---|
| Add | "+" on Hosts, `inventory add` | `AddHost` | window runs a health check right away |
| Add many at once | Scan a network… in Add host, `inventory scan <range> --add` | `ScanNetwork`, then `TrustHostKey` and `AddHost` for each picked | what answers SSH in a range, with names and host keys; you pick which, say whether their keys match (only then trusted), and give one login and groups for all |
| Edit (all but the IP) | Edit on Hosts | `UpdateHost` (`TrustHostKey` first, for a host key confirmed in the form) | health check right away; while the host's key isn't trusted, the form shows Fetch host key |
| Rename | `inventory name` | `SetName` | |
| Delete (type DELETE) | Delete host, `inventory rm` | `RemoveHost` | its health, ABOM and Docker data go too |
| Add several to a group | Hosts page: select them, then Add to all…, the box, or a suggested group; `inventory group <name> add <hosts…>` | `UpdateHost` each | the window asks first, listing by name and IP the hosts it adds |
| Import | `inventory import <yaml>` | `ImportSeed` | adds and updates, never deletes |
| Export | `inventory export [file] [--force]` | `ExportSeed` | every host and group as seed YAML, every field spelled out (no `domain`/`defaults`); hosts in no group go under a top-level `hosts:`. Importing it over the database it came from changes nothing |

The IP is the host's identity (and what Ansible connects to); the name is just
how it's shown: `name (ip)`.

**A new machine** gets Yggdrasil's own key ([ADR 0006](../adr/0006-yggdrasils-own-key-and-new-host-keys.md)),
and Yggdrasil signs in to it as root ([ADR 0009](../adr/0009-yggdrasil-signs-in-to-hosts-as-root.md)).
In Add host, "Signs in as" starts as root, and "Signs in with: Yggdrasil's
key" with "Add Yggdrasil's key to host" asks who to sign in as once:

- **root**, with root's password (most systems refuse it over SSH), or
- **an account with sudo**, with that account's password: Yggdrasil signs in
  as it, uses sudo to add its key for root, and switches the host to root.

The password is used once and never stored. Before that, "Fetch host key" shows the
host key the machine offers. Compare it with what the host itself says on its
console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then confirm
they match. Adding then:

1. trusts that host key;
2. adds the host;
3. starts a run that signs in with the password, adds the key, makes sure sshd
   lets root sign in with a key only (`PermitRootLogin prohibit-password`,
   in `/etc/ssh/sshd_config.d/00-yggdrasil-root.conf`), and checks root signs
   in with the key. The run shows on the Runs page.

A host already added gets the same from its details: **Add Yggdrasil's key to
host…**. From the command line: `yggdrasil inventory hostkey <ip> [--trust
SHA256:…]`, `inventory add`, then `yggdrasil key install <ip> -k` (root's
password) or `yggdrasil key install <ip> --via <account>`.

**Nothing else is assumed.** Apart from root as the account, adding a host asks
which key and which groups; nothing else is pre-filled. The window shows suggestions under each
field and `inventory add` prompts with numbered choices: your saved defaults
first (`yggdrasil setup`, none on a fresh install), then what your hosts already
use, then your keys in `~/.ssh`. Enter (or a click) takes one; without a terminal
to ask at, `inventory add` names the option to pass instead of guessing
(`--defaults` takes your saved ones). `yggdrasil setup` also records your home
networks (`Setup` reports the ones the service machine is on), which lock-downs
allow. First-time setup asks which key to install (`ssh_key`), and stops with a
list of your keys when none is given.

**Internet exposure** (Edit host → "Reachable from the internet", or `yggdrasil
inventory exposure`): Internal, Port forwards (the ports), or Public. It ranks
vulnerabilities ([Vulnerability check](../workflows/vulnerability-check.md)) and is stored as the `internet_facing` group plus an
`exposed_ports` variable, so `-l internet_facing` targets every exposed host.

**Monitor** (the Monitored switch in a host's details, which saves at once, or
Edit host → Monitor): on by default. Off, the host is still health-checked and
its history still kept, but it's left out of the Overview's Health and
Performance figures and never alerts: no health or newer-image alerts, no
security alerts (its findings stay on the Security page), no mark on Hosts. Stored as `monitor: false` (nothing
when on).

Runs on **the whole inventory** treat it differently too (`ygg_core::run::whole_inventory`:
no limit, `all` or `*`):

| Run | A host not monitored | Shown as |
|---|---|---|
| ABOM scan of all hosts (Scan all, Docker's Refresh, the vulnerability check's scan) | Still scanned, so its data stays fresh when it's up; if it doesn't answer, its line is "Not monitored, so not counted" (skipped) and it can't make the scan Partial or Failed | "13 hosts, 3 not monitored" |
| Vulnerability check of all hosts | The same: checked, a failure not counted | same |
| Playbook with an empty Limit (or `all`, `*`), ad-hoc on `all` | **Left out**: the limit becomes `all,!<ip>,…` before Ansible runs, so even Install updates or Reboot never touch it | "10 hosts, 3 not monitored left out", and a first log line naming them |

Anything that names its hosts (a typed limit, a group, a pattern, a schedule,
hosts selected on the Hosts page, a host's own buttons) counts every host it
names, monitored or not. The run record keeps who was treated this way in
`not_monitored`.

**Runs on** (Edit host → "Runs on (VMs and containers)"): for a VM or container,
the host it runs on, so the Overview counts the hardware once. Suggestions are
the hosts others already run on and the machines the ABOM scans found physical.
Stored as the `runs_on` variable; a host can't run on itself.

## Inventory files (YAML)

The inventory lives in the database, not in a file (Ansible reads it through
`yggdrasil-inventory`). A YAML file is only a way to load hosts in bulk or edit
them as text:

- `yggdrasil inventory import <file>` reads one: the way to set up a new install.
- `yggdrasil inventory export [file]` writes the current inventory in the same
  format, ready to edit and import back. Use it as a template.

Editing the file does nothing until it's imported. Code:
`ygg-inventory/src/seed.rs`.

**A complete example**, using every feature:

```yaml
# Optional. Added to any name without a dot: `nas` becomes `nas.home.arpa`.
domain: home.arpa

# Optional. Fills in any of these a host doesn't set itself.
defaults:
  ansible_user: root               # the account Ansible and health checks log in as
  ssh_key: ~/.ssh/homelab          # private key path; ~ is your home folder

# Optional. Hosts that aren't in any group.
hosts:
  192.168.1.5: { name: router }

groups:
  lan:
    hosts:
      192.168.1.10: { name: nas, ssh_key: ~/.ssh/nas }
      192.168.1.20:
        name: media.home.arpa      # has a dot: used as written
        ansible_user: admin        # this host logs in as admin, not root
        http_port: 8080            # any other key becomes an Ansible host variable
      192.168.1.30: { name: TODO } # TODO (or no name) = leave the name unset
  media:
    hosts:
      192.168.1.20: {}             # also in this group; its fields come from above
    vars:                          # Ansible group variables
      backup_window: "02:00"
  servers:
    children: [lan]                # Ansible child groups
```

**Fields**

| Where | Key | Meaning |
|---|---|---|
| top level | `domain` | Appended to names without a dot |
| | `defaults` | Host fields (`ansible_user`, `ssh_key`, variables) used for any host that doesn't set them |
| | `hosts` | Hosts in no group: IP → host entry |
| | `groups` | Group name → group entry |
| group | `hosts` | IP → host entry; listing a host adds it to this group |
| | `children` | Names of child groups |
| | `vars` | Group variables (any YAML) |
| host | `name` | Display name, shown as `name (ip)`; Ansible sees it as `ygg_name` |
| | `ansible_user` | Login account |
| | `ssh_key` | Private key file; Ansible gets it as `ansible_ssh_private_key_file` |
| | anything else | A host variable, passed to Ansible as is |

**Rules**

- **Hosts are keyed by IP** (IPv4 or IPv6): that's what Ansible connects to and
  what Yggdrasil identifies a host by. Write the IP, never a hostname.
- **Group names** start with a letter or `_` and contain only letters, digits and
  `_`. `all` and `ungrouped` are Ansible's own and are refused.
- **A typo at the top level or in a group** (`grups:`, `hots:`) is refused. In a
  *host* entry it isn't: any unknown key is a host variable, so `ansible_usr: root`
  quietly becomes a variable. Check spelling there.
- **All or nothing:** every entry is checked first; one bad IP or group name and
  nothing is written.
- **Import adds and updates, never deletes or clears.** A host that's already
  there gets the fields the file sets; fields the file leaves out keep their
  values; groups are added to a host, never taken off; hosts missing from the
  file stay. Remove hosts with `yggdrasil inventory rm <ip>` or in the window.
- **Re-importing the same file changes nothing**, so it's safe to run twice.
- **Precedence:** a host's own fields beat `defaults`; a host listed in several
  groups gets the fields from every listing (they should agree).
- **Exports** write every field on every host and no `domain`/`defaults`, so
  they don't depend on shorthand.
- **No secrets in this file.** It names key *files*, never keys or passwords;
  login passwords are typed at a prompt and never stored ([Trust boundaries](../trust-boundaries.md)).

**Starting a new install:** write a file like the example (or have someone send
you an export to edit), then:

```
yggdrasil inventory import inventory.yaml
yggdrasil inventory list          # check the names and IPs
yggdrasil health check            # see which hosts answer with the key
```

Hosts without your key yet: run `first-time-server-setup` on them with `-k`
([First-time setup](../workflows/first-time-setup.md)).
