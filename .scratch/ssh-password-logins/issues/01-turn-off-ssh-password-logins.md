# 01: Turn off SSH password logins

Asked for by the owner (2026-12-08): a playbook that turns SSH password logins off, judging whether they're on from the whole line, never fooled by a commented-out one (they read `#PasswordAuthentication yes` as "off"; it sets nothing, and OpenSSH's default is yes). Certificates come later.

**What to build:**
- A built-in playbook, `turn-off-ssh-password-logins.yaml` (role `ssh_passwords`, its script streamed in): on by sshd's own answer (`sshd -T`), with the line that sets it or OpenSSH's default named; nothing changed when it would lock someone out (an account with a password and no SSH key, unless asked to go ahead; logins that need a password too); Yggdrasil's own sshd file, checked with `sshd -t`, read back, undone if it doesn't take, then sshd reloaded and the host scanned again; a dry run says what it would do.
- The security finding says where `PasswordAuthentication` comes from: the file and line, or OpenSSH's default.
- **Turn off…** on the password findings (operators and admins), opening the playbook's run form for the host.

**Status:** done

- [x] The script runs against the real `sshd` in tests (a host key of its own lets it run without root): a commented-out line, a drop-in that allows them, an earlier drop-in that overrides Yggdrasil's (undone), no Include, AuthenticationMethods needing a password, an account without a key (stop, then anyway).
- [x] The playbook runs end to end in a test: a dry run reports and changes nothing; a real run turns them off and asks for a scan.
- [x] The scan's `@@sshd-lines` and the finding's wording are tested; so is the button, by role.
- [x] Docs: playbooks, ABOM scans, the window, data, trust boundaries, the user guide.

## Comments

- 2026-12-08: Done on branch `ssh-password-logins` (stacked on `probes-and-extensions`). Not tried on a real host: the owner tests it after the rebuild.
- 2026-12-08, review: with keys from an AuthorizedKeysCommand (LDAP, say) the script can't see who has one, and went ahead silently; now the dry run says so and the change stops unless asked to go ahead anyway. Tested.
- 2026-12-14: Tried by the owner on their VPS (dry run, then for real: the finding cleared). A dry run on eight more hosts found the Yggdrasil server reported as "off already" with no value: OpenSSH 10.6 (Fedora 45) prints `sshd -T` keywords capitalised (`PasswordAuthentication yes`), and the script matched them lowercase. It now matches any case, and stops rather than guess when the value isn't there. The same exact match was in Yggdrasil's root-login script (`fleet.rs`), fixed too; its fake sshd can now answer in either form. The scan already lower-cased.
