---
status: accepted
date: 2026-11-25
---

# The window adds and switches servers itself, with a locked device key

Adding or switching servers was command-line only, and with none saved the
window told you to start a local service that no longer exists. Its Servers
page now does all of it, on this computer, with OpenSSH's own tools:

- **The server's host key is compared before it's trusted**, as for a new
  host (ADR 0006): the page scans it, shows the fingerprint, and asks you to
  compare it with what the server's console shows. Only then is it added to
  `~/.ssh/known_hosts`, and a different key already trusted is never
  replaced.
- **A new device key has a passphrase by default**, with a box for none. The
  window never prompts inside ssh (it can't), so a locked key is unlocked
  into ssh-agent, which holds it until you log out, for the command line
  too. While it's locked the window doesn't try to connect: failed logins get
  this computer shut out by the server's sshd for a while. Without an agent,
  the page says so and suggests a key without a passphrase.
- **A passphrase only goes through a pipe.** ssh-keygen and ssh-add ask a
  small helper (SSH_ASKPASS) for it, and the helper reads it from the pipe the
  window started them with. It's never on a command line, in the
  environment or in a file, and the window forgets it once it's used.
- **Letting the device in stays on the server**, as root (`yggdrasil-admin
  devices add`): the page shows the exact command with the key in it.
- **The server picked becomes the default** for the command line too, so
  there's one current server; `--server` still picks another for one command.
- **The command line may ask for the passphrase** in a terminal. Password
  logins stay off everywhere (`PasswordAuthentication=no`), and an unknown host
  key is still refused rather than asked about.
