# 01: Scan a network

Part of the bulk add hosts spec (`../spec.md`).

**What to build:** `ScanNetwork { range }` (admin; protocol 5) answers which addresses in an IPv4 range answer on port 22, each with its name (reverse lookup), offered host keys, trusted fingerprints, whether it's in the inventory or is the server, or a problem. Range parsing in `ygg-core` (CIDR, span, one address; at most 1024; network/broadcast left out; IPv6 refused). `yggdrasil inventory scan <range>` prints the table.

**Blocked by:** none

**Status:** done

- [x] Range parsing with tests.
- [x] The service's scan, tested against a local listener and a stand-in keyscan; admin only.
- [x] `yggdrasil inventory scan <range>` prints how many addresses it tried and the table.
- [x] Docs: protocol, CLI reference, hosts workflow, trust boundaries.

## Comments

- 2026-12-15: Built. `ygg-core/src/hostkey.rs`: `scan_addresses` and `SCAN_MAX` (1024), test `a_scan_tries_the_addresses_a_range_names`. `ygg-ipc`: `Request::ScanNetwork {range}` (Admin), `Response::NetworkScan`, `NetworkScan`/`FoundHost`, `Client::scan_network`, protocol 5. `ygg-service/src/hostkeys.rs`: `scan_network(range, added, own, &Tools)` (TCP connect 1.5 s, 128 at a time; then `ssh-keyscan -p`, `getent hosts` and the known_hosts check, 16 at a time); `Tools` carries the port, keyscan program and known_hosts so the test uses a local listener and a stand-in keyscan (`a_network_scan_lists_what_answers_ssh_and_trusts_nothing`); the viewer test refuses it. CLI `inventory scan <range>` (`crates/yggdrasil/src/scan.rs`, table tested). Tried on a throwaway service: 127.0.0.1-3 (nothing listens on 22 here), a /21 and IPv6 refused. Docs: protocol, cli, cli-reference, hosts workflow, trust boundaries.
