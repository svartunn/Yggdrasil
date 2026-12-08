# Yggdrasil's own status

Part of [How Yggdrasil works](../how-it-works.md).

The Status page (click the tree) and `yggdrasil status` show: which server it
is (the page: its name and address, this device and its role; both: the machine's
name and system), the service
(version, uptime, process, runs in progress, health interval, **build ID**), the
database (size, schema, counts), Ansible (`ansible-core` and `ansible.posix`
versions, checked every 10 minutes; inventory script; playbook folders), the
extensions (each one loaded, or why not; the page only) and a
permission check of the files Yggdrasil depends on, with the command to fix any
that's wrong. A window whose data is stale, or built from different code than the
service, says so instead of "All checks passed".

**Files and permissions, on the server** (`ygg-service/src/status.rs`): checked
by the service, on the server, as its own account; the window and the command
line only show them.

| File | Should be |
|---|---|
| Service socket, database (and its folder), SSH folder, the hosts' SSH keys | The service's account's, 0600 (folders 0700) |
| Devices' keys (`~/.ssh/authorized_keys`, on a server only) | The service's account's, 0600: sshd turns every device away if it's open to others |
| Known hosts | The service's account's, 0644 at most |
| Master key (and its folder, and the secrets folder) | The service's account's, 0600 (0700). Until secrets are set up there's nothing to check: one line says "Not configured (required only for secrets)", with the command that sets it up (`sudo yggdrasil-admin init` on a server) |
| Inventory script | Root's or the service's, executable |
| Service unit (`yggdrasild.service`, when it's a system service) | Root's, 0644 at most: the service mustn't be able to change how it's run |

The fixes are written for where they're run: on a server (installed from the
packages) as root, handing a file back to the service's account (`sudo chown
yggdrasil: …`, `sudo chmod 600 …`); run by hand, as yourself.

**This computer** (the window only; `ygg-ui/src/ssh_local.rs`): what the window
needs on the computer it runs on to reach the server, checked there every few
seconds, and also while the server can't be reached, since it may be why:

| Check | Should be |
|---|---|
| Saved servers (`~/.config/yggdrasil/servers.json`) and its folder | Yours, 0600 (0700) |
| SSH folder | Yours, 0700 |
| Device key | Yours, 0600 (ssh won't use a key others can read); with a passphrase, held unlocked by ssh-agent (else: Unlock, on the Servers page) |
| Known hosts | Has the server's key (else: verify it on the Servers page) |

A window on the server itself has no "This computer". Problems here count in
the page's verdict and the dot by the tree, like the server's.

Each row's dot, in both lists: green when the file is there and right (a note
under it only adds detail, like "Has 192.0.2.10's key"), gold when something's
wrong (with the fix under it), and grey when there's nothing there and nothing
needed (the master key before secrets are set up, or no device key picked).
