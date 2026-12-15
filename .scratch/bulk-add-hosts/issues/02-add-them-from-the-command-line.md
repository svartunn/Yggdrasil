# 02: Add them from the command line

Part of the bulk add hosts spec (`../spec.md`).

**What to build:** `yggdrasil inventory scan <range> --add`: at a terminal, asks which hosts to add (Enter: every new one), whether their fingerprints were compared (trust them), and the login user, key and groups as `inventory add` asks (`--user`, `--key`, `--group`, `--defaults`); then trusts (the shown fingerprints) and adds each, reports failures, and prints the `yggdrasil key install` command for them. Refuses without a terminal.

**Blocked by:** 01

**Status:** open

- [ ] `inventory add` and `scan --add` share the asking.
- [ ] Trust only with a yes, only with the shown fingerprint, only for untrusted keys.
- [ ] Without a terminal, `--add` refuses with what to do instead.
- [ ] Docs: CLI reference, hosts workflow.

## Comments
