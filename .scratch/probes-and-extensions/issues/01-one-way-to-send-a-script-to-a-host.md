# 01: One way to send a script to a host

Part of the probes and extensions spec (`../spec.md`).

**What to build:** The service reaches hosts over its own SSH login in several places (the health check, the ABOM scan, adding Yggdrasil's key), and each sets up its connection itself. Give it one way to stream a script into an interpreter on a host, with the health check's connection options (strict host keys, the host's login user and key, no shared connections, a time limit), and let tests swap in a stand-in that runs the script locally. Move the ABOM scan onto it. Users see no change; probes (ticket 03) build on it.

**Blocked by:** None (can start immediately).

**Status:** ready-for-agent

- [ ] The ABOM scan streams its script the shared way, and its results are unchanged: existing tests pass.
- [ ] Tests can replace SSH with a stand-in that runs a streamed script locally with a given interpreter; a test shows output, exit code and a time-out coming back through it.
- [ ] The script travels on standard input only: nothing is written on the host.
- [ ] Clippy is clean and every test passes.
