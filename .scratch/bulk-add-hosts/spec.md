# Spec: Bulk add hosts

## Problem Statement

Adding hosts is one at a time: Add host takes one IP, checks its host key, waits for you to compare the fingerprint with the host's own, and saves. A homelab with twenty machines means twenty forms. `yggdrasil inventory import` adds many at once, but only from a YAML file you write first, only from the command line, and every host key is still trusted one host at a time afterwards (`inventory hostkey`, or Edit in the window), and Yggdrasil's key can't go on a host whose key isn't trusted.

## Solution

Scan a range of addresses for SSH, see every machine that answers in one table (its name, its host key's fingerprint, whether it's already added), tick the ones to add, compare their fingerprints in that one table, and add them together with the same login and groups. Then, optionally, put Yggdrasil's key on all of them with one password. Both from the window (Add host → Scan a network…) and from the command line (`yggdrasil inventory scan`).

## User Stories

1. As a homelab owner, I want to scan my network for machines that answer SSH, so that I don't have to list their addresses myself.
2. As a homelab owner, I want the networks the server is on suggested as ranges, so that I don't have to work out the CIDR.
3. As a homelab owner, I want each machine's name (from DNS) and host key fingerprint in one table, so that I can compare all of them in one sitting.
4. As a homelab owner, I want hosts I've already added marked, and left out, so that a second scan only offers what's new.
5. As a homelab owner, I want to tick which hosts to add and give them one login user and groups, so that adding twenty is one step.
6. As a homelab owner, I want their host keys trusted only when I say I've compared them, so that a scan never trusts a key on its own (ADR 0006).
7. As a homelab owner, I want to put Yggdrasil's key on the new hosts at once, signing in once with a password I type, so that they're ready for health checks and runs.
8. As a homelab owner, I want to be warned that a scan connects to every address, so that an intrusion detection system's alert isn't a surprise.
9. As someone at a terminal, I want the same scan and the same adding from the command line.
10. As an operator or viewer, I can't scan: probing the network and adding hosts are an admin's.

## Implementation Decisions

**The scan**

- A request, `ScanNetwork { range }` (admin), answers `NetworkScan { range, addresses, found }`: how many addresses it tried, and each address that answered on port 22, sorted by address: its IP, its name from the server's resolver (reverse lookup: `getent hosts`, so /etc/hosts and DNS), the host keys it offers (strongest first, as `ScanHostKey` lists them), the fingerprints the server already trusts for it, whether it's in the inventory, whether it's the server itself, and a problem when port 22 answered but not as SSH.
- A range is an IPv4 CIDR (`192.0.2.0/24`), a span (`192.0.2.10-192.0.2.60`, or `192.0.2.10-60`) or one address; at most 1024 addresses (a /22). A CIDR from /30 down leaves out its network and broadcast addresses. IPv6 ranges are refused: IPv6 hosts are added one at a time. The parsing lives in `ygg-core` with its tests.
- Each address gets a TCP connect to port 22 (1.5 s limit, 128 at a time); those that connect get `ssh-keyscan` and the reverse lookup (16 at a time). Nothing is stored and no key is trusted: the answer is the result.
- `Setup` already names the networks the server is on; they're the suggestions.

**Adding what was found**

- No new request: for each ticked host, in order, `TrustHostKey` with the fingerprint shown (only when you've said you compared them, and only for hosts whose key isn't trusted yet), then `AddHost` with its DNS name, the login user, key and groups given once for all of them. `TrustHostKey` checks the host again and refuses a key that changed since the scan.
- A host that fails is reported by name with the reason; the others are still added.
- Then, optionally, `InstallFleetKey` for the added hosts whose keys are trusted, with the password typed (and the account to sign in as, with sudo, as Add host's), as one run.

**The command line**

- `yggdrasil inventory scan <range>` prints how many addresses it tried and a table: IP, name, host key (type and fingerprint), and state (new, added, added with its key trusted, this server, or the problem).
- `--add`, at a terminal, then asks which to add (numbers or IPs; Enter for every new one), whether you've compared their fingerprints (trust them, y/N, with the command that shows a host's own), and the login user, key and groups as `inventory add` asks (`--user`, `--key`, `--group`, `--defaults` answer them). It adds them, says which failed, and gives the `yggdrasil key install <ips>` command for Yggdrasil's key. Without a terminal, `--add` refuses: fingerprints need a person.

**The window**

- Add host has **Scan a network…** (admins). Its dialog: a range field with the server's networks as one-click suggestions, the warning, and Scan.
- The results: a row per host that answered, ticked when new, with its name, IP, host key fingerprint and state; already-added hosts and the server itself can't be ticked; a problem shows in the row. Under them: Signs in as (root by default, as Add host), Groups, **Trust their host keys: I've compared each fingerprint with its host's own**, and **Put Yggdrasil's key on them now** with the password (and, optionally, another account with sudo). **Add N hosts** adds them and closes, showing what failed, if anything, and the key run.

**Docs**

- `docs/protocol.md` (the request, protocol 5), `docs/cli-reference.md` and `docs/cli.md` (`inventory scan`), `docs/window.md` (the dialog), `docs/workflows/hosts.md` (adding many hosts), the user guide (Adding hosts), `docs/trust-boundaries.md` (a scan probes; it never trusts).

## Testing Decisions

- Range parsing: CIDRs, spans, single addresses, the cap, network/broadcast, IPv6 and nonsense refused (core unit tests).
- The service's scan: against 127.0.0.1 with a listener on a test port and a fake `ssh-keyscan` on PATH would mean a port setting; instead the scan takes its port and tools from a small struct, so the test points it at a local listener and a stand-in keyscan. Access: only an admin may scan.
- The window: scan results build the table (new ticked, added not tickable), Add sends trust-then-add for the ticked hosts with the shown fingerprints, and nothing is trusted without the box.
- The CLI: table printing from a made-up result; `--add` without a terminal refuses.

## Out of Scope

- Ports other than 22, and IPv6 ranges.
- Scanning on a schedule, or finding hosts that don't answer SSH.
- Editing each host's name or login separately in the table (edit after adding).
- Hosts already added whose key isn't trusted: Edit handles those.
