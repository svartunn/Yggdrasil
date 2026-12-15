# 02: Add them from the command line

Part of the bulk add hosts spec (`../spec.md`).

**What to build:** `yggdrasil inventory scan <range> --add`: at a terminal, asks which hosts to add (Enter: every new one), whether their fingerprints were compared (trust them), and the login user, key and groups as `inventory add` asks (`--user`, `--key`, `--group`, `--defaults`); then trusts (the shown fingerprints) and adds each, reports failures, and prints the `yggdrasil key install` command for them. Refuses without a terminal.

**Blocked by:** 01

**Status:** done

- [x] `inventory add` and `scan --add` share the asking.
- [x] Trust only with a yes, only with the shown fingerprint, only for untrusted keys.
- [x] Without a terminal, `--add` refuses with what to do instead.
- [x] Docs: CLI reference, hosts workflow.

## Comments

- 2026-12-15: Built. `inventory add`'s questions moved to `new_host_login` (main.rs), shared with `scan --add` (`many` words the user question for several). `crates/yggdrasil/src/scan.rs`: `Login`, `pick` (Enter = every new one; numbers, spans, IPs; refuses rows that can't be added), `can_add`, `add_found` (trusts the strongest key shown only on a yes and only when none is trusted; a refused key leaves that host out; the others still added), the `key install` hint. `--user/--key/--group/--defaults` require `--add`; `--add` without a terminal refuses. Tests: `a_scan_prints_each_host_with_its_key_and_state` (with `pick`), `adding_trusts_the_shown_key_only_when_told_and_skips_a_host_whose_key_changed`. Tried on the throwaway service: no-terminal refusal, flag without `--add`, `inventory add` unchanged. Nothing answers SSH on port 22 here, so the terminal flow end to end wasn't run. Docs: cli-reference, cli, hosts workflow.
