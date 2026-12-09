# 12: Minecraft statistics

Part of the probes and extensions spec (`../spec.md`).

**What to build:** The Minecraft extension, an example in the repository that isn't packaged:
- An RCON client in Python (standard library only), streamed in with each probe, connecting to 127.0.0.1 on the RCON port from the configured server folder's `server.properties`, with the password read from the same file; Yggdrasil never stores it.
- A players-and-tick probe: players online, the maximum and their names from `list`; milliseconds per tick from `/tick query`; whether `broadcast-rcon-to-ops` is on; "not answering" when RCON doesn't answer.
- A find-the-server probe for Settings' suggestions: the running Java server's folder, from its process, and its RCON port.
- The page: tiles (players online out of the maximum, milliseconds per tick), a table of who's online, a 7-day chart of players online, and a notice while `broadcast-rcon-to-ops` is on. One server per host.

**Blocked by:** 10 (Tables and charts on extension pages)

**Status:** done

- [x] `yggdrasil-admin extensions check` passes on the extension's folder.
- [x] Tests run the scripts for real against a fake RCON server (seam 3): login with the password from a test `server.properties`, `list`, `/tick query`, the broadcast flag, and "not answering" when nothing listens.
- [x] Nothing in the extension names anyone's hosts, users or folders; suggestions come from what Yggdrasil finds.
- [x] Yggdrasil never writes to the game server's files.
- [x] Checked on the owner's Minecraft server only with their permission.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`, in `examples/extensions/minecraft/` (not packaged; its README says what the game host needs). `probes/players.py` (every 5 minutes) reads `server.properties` as Java does (escapes, continued lines), logs in to RCON on 127.0.0.1 (or its `server-ip` when that's one of the host's own addresses, so RCON never leaves the host) and prints `online`, `max`, `names`, `mspt` (null without `tick query`) and `broadcast`; while the server is stopped its reading fails with "not answering on port N". The RCON client sends one packet at a time, as vanilla needs, and puts a long answer's 4096-byte pieces together (a request the server doesn't know marks the end). `probes/find-server.py` (settings-only) finds Java processes whose working folder holds a `server.properties`, skipping ones in containers, and prints the first one's `folder`, `rcon` and `port`. The names follow the docs' example (`players.online`, `find-server.folder`). Seam 3 is two service tests that add the real folder (the check passes), set its settings and run both probes through the local stand-in against a fake vanilla RCON: login with a Java-escaped password, `list` (today's and the old format, colour codes, 400 players in pieces), `tick query`, broadcast on and off, a refused password, "not answering", RCON off, and the folder left as it was; the fake hangs up on a client that sends two packets at once, as vanilla does. `yggdrasil extensions check` and `add` were also run on a throwaway local service.
- 2026-12-08: Checked on the owner's server (vanilla, hardcore) with their permission, running both scripts once over SSH as the server's own account: find-server found the running server's folder from its process (not the backup copy's) with RCON on at its default port, and players read 0 of 10 online, 0.0 ms per tick (idle) and broadcast on. The server's raw answers matched the parsing; `tick query`'s messages run together over RCON, so the test's stand-in answer now does too.
