# 02: The Probes section, read-only

Part of the probes and extensions spec (`../spec.md`).

**What to build:** A Probes section at the top of the Playbooks page, laid out like "Built in" on the Schedules page, lists every **probe**: the built-in health check (its script readable, not editable), the ABOM scan (built in, marked "recorded on Runs"), and each probe file in the probes folder in the service account's home, with the name, purpose and suggested interval from its header. A probe is one plain script per system sharing a name (Linux shell or Python scripts for now), with a comment header holding its format version (`yggdrasil_probe: 1`), name, purpose, suggested interval, time limit and interpreter (`sh` or `python3`). A file whose header or syntax check fails is listed as broken with the reason. The service reads the folder again when it changes, as it does playbooks. The command line gets `yggdrasil probes list` and `yggdrasil probes show`.

**Blocked by:** None (can start immediately).

**Status:** ready-for-agent

- [ ] Every role sees the section; the health check shows its script, and the ABOM scan says it's recorded on Runs.
- [ ] A probe file with a good header shows its name, purpose and suggested interval; a bad header, or a script failing `sh -n` or Python compilation, shows as broken with the reason.
- [ ] Adding, changing or removing a probe file shows without restarting the service.
- [ ] The server package makes the probes folder, private to the service account.
- [ ] The protocol version goes to 2, and the protocol reference lists the new requests.
- [ ] Tests: the catalogue through the service's requests (seam 1), the section's rows in the window's state tests (seam 2).
