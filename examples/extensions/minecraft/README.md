# Minecraft extension

An example [extension](../../../docs/workflows/extensions.md): who's playing on
a Minecraft Java server and how it's keeping up, read over RCON on the game
host itself. It isn't packaged. To add it, copy this folder to the Yggdrasil
server (here, to your home folder) and run:

```sh
sudo yggdrasil-admin extensions add ~/minecraft
```

Then an admin opens **Settings** on its page and picks the game host and the
server's folder. Yggdrasil suggests both when it can see them: hosts whose
latest scan found RCON's default port (25575) listening, and the folder of a
running Java server.

## What the game host needs

- Python 3 (the probes use its standard library only).
- RCON turned on in `server.properties` (`enable-rcon=true` and an
  `rcon.password`), then a server restart. Yggdrasil only uses RCON from the
  host itself, so its port can stay closed in the firewall.
- Yggdrasil's login able to read the server's folder and see its process
  (root can).

How the server is started doesn't matter: a systemd service, `screen` or
`tmux`, a panel, a plain shell. Yggdrasil needs only its folder and RCON on the
host. A server in a container (Docker or Podman) needs nothing published:
Yggdrasil reaches its RCON inside the container's own network, still on the
host, which takes root (as Yggdrasil's login usually is). Its folder is then the
host's copy of the server's data folder, its bind mount or volume, which
Settings suggests.

## What it does

- **Players and tick time** (`probes/players.py`, every 5 minutes): reads the
  RCON port and password from `server.properties`, asks the server for `list`
  and `tick query` over RCON on the host (at 127.0.0.1, or at its `server-ip`
  when that's one of the host's own addresses), and reports the players online, the
  most allowed, who they are, the milliseconds per tick (Minecraft 1.20.3 and
  newer) and whether `broadcast-rcon-to-ops` is on. While the server is
  stopped, its reading fails with "not answering".
- **Find the server** (`probes/find-server.py`, when Settings opens): the
  folder of a running Java server that holds a `server.properties` (for one in
  a container, the host's copy of it), and its RCON port. A server's process
  is found by its command or its program being Java, so a launcher that
  renames it doesn't hide it.
- **Its page**: players online out of the most allowed, milliseconds per tick,
  who's online, a 7-day chart of players online, and a notice while
  `broadcast-rcon-to-ops` is on (ops then see the commands Yggdrasil sends in
  their game chat).
- **Its actions**, buttons on its page, each a playbook with its own form:
  **Say**, **Kick**, **Whitelist add**, **Whitelist remove** and **Save** (the
  world, `save-all flush`) for operators, and **Console** (any command, as typed
  in the server console) for admins. Each sends its one command over RCON on
  the host and shows the server's answer on the Runs page; one the server turns
  down (no such player online, an unknown command) fails the run. They can be
  scheduled like any playbook: Say with no message, as a schedule runs it, says
  "The server stops in 5 minutes."

Nothing here writes anything, to the server's files or anywhere else (the
server writes its whitelist and world itself). The password is read on the
host each time and never leaves it; Yggdrasil stores none. The RCON client
(`playbooks/files/rcon.py`, also inside `probes/players.py`) is
streamed in with each probe and playbook and never stored on the host. Player
names and messages reach it as separate arguments, never through a shell, and
never as templates.
