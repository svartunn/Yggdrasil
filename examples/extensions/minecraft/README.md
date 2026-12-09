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

## What it does

- **Players and tick time** (`probes/players.py`, every 5 minutes): reads the
  RCON port and password from `server.properties`, asks the server for `list`
  and `tick query` over RCON on the host (at 127.0.0.1, or at its `server-ip`
  when that's one of the host's own addresses), and reports the players online, the
  most allowed, who they are, the milliseconds per tick (Minecraft 1.20.3 and
  newer) and whether `broadcast-rcon-to-ops` is on. While the server is
  stopped, its reading fails with "not answering".
- **Find the server** (`probes/find-server.py`, when Settings opens): the
  folder of a running Java server that holds a `server.properties`, and its
  RCON port.
- **Its page**: players online out of the most allowed, milliseconds per tick,
  who's online, a 7-day chart of players online, and a notice while
  `broadcast-rcon-to-ops` is on (ops then see the commands Yggdrasil sends in
  their game chat).

Neither probe writes anything, to the server's files or anywhere else. The
password is read on the host for each reading and never leaves it; Yggdrasil
stores none.
