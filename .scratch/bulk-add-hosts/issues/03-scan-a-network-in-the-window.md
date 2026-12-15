# 03: Scan a network… in the window

Part of the bulk add hosts spec (`../spec.md`).

**What to build:** Add host gets **Scan a network…** (admins): a dialog with a range field (the server's networks suggested), the warning and Scan; then a row per host found (new ones ticked, added ones and the server not tickable), Signs in as, Groups, the trust box, Put Yggdrasil's key on them now (password, optional sudo account) and **Add N hosts**, which trusts (when ticked) and adds each, then starts one key run.

**Blocked by:** 01

**Status:** open

- [ ] The dialog, its results and its settings; snapshot scene `YGG_SNAP_DIALOG=scan`.
- [ ] Add: trust-then-add per ticked host with the shown fingerprints; nothing trusted without the box; failures named; one key run.
- [ ] Tests for the above.
- [ ] Docs: window.md, user guide (with an image).

## Comments
