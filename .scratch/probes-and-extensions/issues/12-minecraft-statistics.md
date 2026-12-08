# 12: Minecraft statistics

Part of the probes and extensions spec (`../spec.md`).

**What to build:** The Minecraft extension, an example in the repository that isn't packaged:
- An RCON client in Python (standard library only), streamed in with each probe, connecting to 127.0.0.1 on the RCON port from the configured server folder's `server.properties`, with the password read from the same file; Yggdrasil never stores it.
- A players-and-tick probe: players online, the maximum and their names from `list`; milliseconds per tick from `/tick query`; whether `broadcast-rcon-to-ops` is on; "not answering" when RCON doesn't answer.
- A find-the-server probe for Settings' suggestions: the running Java server's folder, from its process, and its RCON port.
- The page: tiles (players online out of the maximum, milliseconds per tick), a table of who's online, a 7-day chart of players online, and a notice while `broadcast-rcon-to-ops` is on. One server per host.

**Blocked by:** 10 (Tables and charts on extension pages)

**Status:** ready-for-agent

- [ ] `yggdrasil-admin extensions check` passes on the extension's folder.
- [ ] Tests run the scripts for real against a fake RCON server (seam 3): login with the password from a test `server.properties`, `list`, `/tick query`, the broadcast flag, and "not answering" when nothing listens.
- [ ] Nothing in the extension names anyone's hosts, users or folders; suggestions come from what Yggdrasil finds.
- [ ] Yggdrasil never writes to the game server's files.
- [ ] Checked on the owner's Minecraft server only with their permission.
