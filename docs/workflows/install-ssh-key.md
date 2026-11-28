# Install SSH key

Part of [How Yggdrasil works](../how-it-works.md).

For Yggdrasil's own key, you don't need this: Add host puts it on a new host,
and the Status page's "Yggdrasil's key" puts it on the others
([ADR 0006](../adr/0006-yggdrasils-own-key-and-new-host-keys.md)). This form is
for putting another of the server's keys on an account.

Hosts page → select a host → **Install SSH key**, or the Playbooks page with
`install-ssh-key-with-password`, or `yggdrasil run install-ssh-key-with-password …`:

- **Key:** one of the `.pub` files in `~/.ssh` (only file names are listed).
- **Username / password:** who to log in as; that account gets the key. The
  password is sent with the run only.
- **Directory (optional):** puts the key in `<dir>/authorized_keys` instead of the
  account's own `~/.ssh`. Written as the login account: somewhere it can't write
  **fails** unless **Use sudo** is on.
- Afterwards it checks whether logging in with the key works and says so.
- It doesn't change how Yggdrasil itself logs in to the host (that's the host's
  key setting, under Edit).
