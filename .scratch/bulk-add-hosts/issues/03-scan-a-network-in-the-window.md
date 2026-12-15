# 03: Scan a network… in the window

Part of the bulk add hosts spec (`../spec.md`).

**What to build:** Add host gets **Scan a network…** (admins): a dialog with a range field (the server's networks suggested), the warning and Scan; then a row per host found (new ones ticked, added ones and the server not tickable), Signs in as, Groups, the trust box, Put Yggdrasil's key on them now (password, optional sudo account) and **Add N hosts**, which trusts (when ticked) and adds each, then starts one key run.

**Blocked by:** 01

**Status:** done

- [x] The dialog, its results and its settings; snapshot scene `YGG_SNAP_DIALOG=scan`.
- [x] Add: trust-then-add per ticked host with the shown fingerprints; nothing trusted without the box; failures named; one key run.
- [x] Tests for the above.
- [x] Docs: window.md, user guide (with an image).

## Comments

- 2026-12-15: Built. `crates/ygg-ui/src/scan.rs`: `ScanForm` (new hosts ticked on each answer; `added()` after adding), `can_add`, `plan` (checks, then `Cmd::AddScanned` with each host's key to trust only when "The host keys match" is on and none is trusted yet; Yggdrasil's key needs them compared; without it, the fleet key path and no password), the dialog: range with the server's and your home networks as suggestions, the new hosts as ticked rows with their keys, the rest one line per reason (this server, added already, not SSH), then sign-in, groups, the keys switch, Add Yggdrasil's key (root or an account with sudo, one password). `data.rs`: `Cmd::ScanNetwork`, `Cmd::AddScanned` (trust then add each, then one `install_fleet_key` for those added), `Msg::NetworkScanned`, `Msg::ScannedAdded` (failures keep the dialog open and say which; done: the key run on Runs, or a health check of them). Add host has "Adding several? Scan a network…". Snapshot: `YGG_SNAP_DIALOG=scan` on the hosts scene (`fixture_network_scan`). Tests: `scan_a_network_adds_the_new_hosts_ticked_trusting_only_compared_keys`, `scanned_hosts_without_yggdrasils_key_now_use_it_once_it_exists`. Docs: window.md, hosts workflow, trust boundaries, user guide (section 6, images scan-network.png and a retaken add-host.png), PDF rebuilt.
