# 07: Probes guide

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Document probes as a building block. A docs page on writing one: the header, the JSON output and its 64 KB limit, exit codes and time limits, settings on standard input, nothing touching the host, and one script per system for later Windows support. An agent guide like the playbook guide (a `yggdrasil-probes` skill), so future probes are written the same way. Probes join the README's feature list and the user guide.

**Blocked by:** 04 (Probes on their own schedule), 06 (Writing your own probes)

**Status:** ready-for-agent

- [ ] The docs page covers writing, testing by hand, adding and scheduling a probe, with an example that uses documentation addresses and example names only.
- [ ] The skill tells an agent how to write, check and test a probe, and when a playbook fits better.
- [ ] The README and the user guide mention probes, and the user guide PDF is rebuilt.
