# 16: Minecraft: any way a server runs

Part of the probes and extensions spec (`../spec.md`). Asked for by the owner (2026-12-08): the extension mustn't assume how the server is started, as theirs is from `screen`; a systemd service, for one, must work too.

**What to build:** Nothing assumed how a server is started, and a systemd service (`WorkingDirectory=`) was found and read already. Two setups fell short:
- A server whose command a launcher renamed wasn't suggested: find it by its program (`/proc/<pid>/exe`) too.
- A server in a container (Docker, Podman, a panel built on them) wasn't suggested, and its RCON was only reachable if published on the host. Suggest the host's copy of its folder (its bind mount or volume, through the container's mounts), and reach RCON inside the container's own network, still on the host.

**Blocked by:** 13 (Minecraft commands)

**Status:** done

- [x] A server started as a systemd service is suggested and read.
- [x] A renamed server process is suggested.
- [x] A server in a container (its own mounts and network, RCON not published) is suggested by its host folder, read and sent commands.
- [x] Checked again on the owner's server (read-only), with their permission: unchanged.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. A systemd service was checked with a throwaway `systemd-run --user` unit (`WorkingDirectory=` the server folder): find-server suggested it. The code that finds a server is now a second shared block, the same in find-server.py, players.py and rcon.py (the test that keeps shared code the same checks both blocks): `java(pid)` (the command's name, or the program's), `host_folder(pid, inside)` (a container's folder on this host: the mount it's on, from `/proc/<pid>/mountinfo`, mapped through this host's mounts of the same filesystem and checked to be the same folder; nothing for the container's own overlay layer) and `server_process(folder)` (the Java process that works in the folder, in a container or not). The RCON client enters the server's network (`setns`, which takes root) when it's another one, and otherwise, or without root, connects as before. Tests: the suggestion test adds a copy of `sleep` named `java` run as `minecraft-server`; a new test makes a container without root (`unshare -Ur`, then `unshare -m -n` with the server folder bind-mounted elsewhere, its own loopback, and a stand-in RCON listening only there) and runs find-server, players and rcon.py against it for real (skipped where user namespaces or `ip` aren't available). Breaking either fix fails its test. Rerun on the owner's server: the same readings as ticket 12's.
