#!/usr/bin/env python3
# ---
# yggdrasil_probe: 1
# name: Players and tick time
# about: Players online out of the most allowed, who they are, and milliseconds per tick, over RCON on the game host itself.
# every: 5m
# timeout: 30s
# interpreter: python3
# ---
#
# Read-only. Takes the RCON port and password from server.properties in the
# server folder (the extension's server_folder setting), asks the server over
# RCON on this host (127.0.0.1, or its server-ip when that's one of this host's
# addresses; a server in a container, inside the container's own network) for
# `list` and `tick query`, and prints:
#
#   {"online": 2, "max": 20, "names": ["Alex", "Sam"], "mspt": 1.4, "broadcast": true}
#
# mspt is null on servers older than 1.20.3, which have no `tick query`;
# broadcast is broadcast-rcon-to-ops in server.properties. While the server is
# stopped, the reading fails with "not answering". It writes nothing, and the
# password never leaves this host.
#
# By hand: python3 players.py <server folder>

import json
import os
import re
import socket
import struct
import sys

YGG = globals().get("YGG") or {"host": "127.0.0.1", "name": "here", "server_folder": (sys.argv[1:] or [""])[0]}


# ---- finding the server: the same in probes/find-server.py, probes/players.py and playbooks/files/rcon.py (a test checks) ----

def java(pid):
    """Whether a process is Java: by its command's name, or by its program's
    (a launcher can rename the command)."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            command = f.read().split(b"\0", 1)[0]
        if os.path.basename(command).startswith(b"java"):
            return True
        return os.path.basename(os.readlink("/proc/%d/exe" % pid)).startswith("java")
    except OSError:
        return False


def same(a, b):
    """Whether two paths are the same folder or file (False if either isn't there)."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def below(path, top):
    """The part of a path below a folder ("" for the folder itself), or None
    when it isn't under it."""
    if path == top:
        return ""
    top = top.rstrip("/") + "/"
    return path[len(top):] if path.startswith(top) else None


def unoctal(path):
    """A path from mountinfo, where spaces and the like are octal escapes."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def mounts(pid):
    """A process's mounts, from /proc's mountinfo: each one's mount point, the
    path of its filesystem it shows, that filesystem's device, and its type."""
    found = []
    with open("/proc/%s/mountinfo" % pid) as f:
        for line in f:
            left, _, right = line.partition(" - ")
            fields = left.split()
            found.append((unoctal(fields[4]), unoctal(fields[3]), fields[2], (right.split() or [""])[0]))
    return found


def host_folder(pid, inside):
    """Where a folder a process sees in a container of its own is on this host:
    through the bind mount or volume it's on, checked to be the same folder.
    None when it has no place here (the container's own layer goes with it)."""
    theirs = [m for m in mounts(pid) if below(inside, m[0]) is not None]
    if not theirs:
        return None
    point, root, device, kind = max(theirs, key=lambda m: len(m[0]))
    if kind == "overlay":
        return None
    source = os.path.normpath(os.path.join(root, below(inside, point)))
    for here, here_root, here_device, _ in mounts("self"):
        rest = below(source, here_root) if here_device == device else None
        if rest is not None:
            folder = os.path.normpath(os.path.join(here, rest))
            if same(folder, "/proc/%d/root%s" % (pid, inside)):
                return folder
    return None


def server_process(folder):
    """The running Java process that works in the server folder, in a container
    or not; None when there's none this login can see."""
    for pid in sorted(int(p) for p in os.listdir("/proc") if p.isdigit()):
        if java(pid) and same("/proc/%d/cwd" % pid, folder):
            return pid
    return None

# ---- end of finding the server ----


# ---- the RCON client: the same in probes/players.py and playbooks/files/rcon.py (a test checks) ----

def fail(why):
    print(why, file=sys.stderr)
    sys.exit(1)


def on(value):
    """A true or false setting, as Java reads it."""
    return value.strip().lower() == "true"


def own(address):
    """Whether every address a name stands for is this host's own (it can be
    bound to here), so RCON there never leaves the host."""
    try:
        for family, kind, proto, _, sockaddr in socket.getaddrinfo(address, 0, type=socket.SOCK_STREAM):
            with socket.socket(family, kind, proto) as s:
                s.bind(sockaddr)
        return True
    except OSError:
        return False


def read_properties(path):
    """A Java properties file, read as the server reads it: key=value, key:value
    or key value lines, # and ! comments, backslash escapes, continued lines."""
    with open(path, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    found, held = {}, None
    for line in re.split(r"\r\n|\r|\n", text):
        line = line.lstrip(" \t\f")
        if held is None and (not line or line[0] in "#!"):
            continue
        # An odd number of backslashes at the end continues the line.
        continued = (len(line) - len(line.rstrip("\\"))) % 2 == 1
        line = (held or "") + (line[:-1] if continued else line)
        if continued:
            held = line
            continue
        held = None
        key, value = split_property(line)
        found[key] = value
    if held:
        key, value = split_property(held)
        found[key] = value
    return found


def split_property(line):
    """A line's key and value, unescaped."""
    i = 0
    while i < len(line) and line[i] not in "=: \t\f":
        i += 2 if line[i] == "\\" else 1
    rest = line[i:].lstrip(" \t\f")
    if rest[:1] in ("=", ":"):
        rest = rest[1:].lstrip(" \t\f")
    return unescape(line[:i]), unescape(rest)


ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f"}


def unescape(text):
    def one(m):
        c = m.group(1)
        return chr(int(c[1:], 16)) if len(c) == 5 else ESCAPES.get(c, c)
    return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", one, text, flags=re.S)


# The packet format the server speaks: a little-endian length, then an id, a
# type and a body ending in two zero bytes. One request at a time: the
# server reads a packet at a time and hangs up on a client that sends two at
# once.

LOGIN, COMMAND = 3, 2
PIECE = 4096          # the server sends a longer answer in pieces of this many bytes
TIMEOUT = 5           # seconds to wait for each answer
COLOUR = re.compile("\u00a7.", re.S)     # the § codes some servers colour answers with


class Refused(Exception):
    """RCON refused the password."""


def network(pid):
    """Which network a process is in, or None when this login can't tell."""
    try:
        st = os.stat("/proc/%s/ns/net" % pid)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def enter_network(pid):
    """Moves this script into a process's network (a container's), so its
    127.0.0.1 is the container's own, still on this host. It takes root."""
    fd = os.open("/proc/%d/ns/net" % pid, os.O_RDONLY)
    try:
        if hasattr(os, "setns"):
            os.setns(fd, os.CLONE_NEWNET)
        else:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.setns(fd, 0x40000000) != 0:
                raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    finally:
        os.close(fd)


class Rcon:
    """A connection to the server's RCON, logged in with its password."""

    def __init__(self, address, port, password):
        self.conn = socket.create_connection((address, port), timeout=TIMEOUT)
        self.last = 1
        self.send(self.last, LOGIN, password)
        while True:
            ident, kind, _ = self.receive()
            if kind == COMMAND:     # the login's answer; skip anything before it
                break
        if ident == -1:
            self.close()
            raise Refused()

    def ask(self, command):
        """The server's answer to a command. A long one comes in pieces: after a
        full piece, a request the server doesn't know, whose answer comes after
        the last piece, marks the end."""
        self.last += 2
        ident = self.last
        self.send(ident, COMMAND, command)
        while True:
            got, _, body = self.receive()
            if got == -1:
                raise Refused()
            if got == ident:
                break
        pieces = [body]
        if len(body) >= PIECE:
            self.send(ident + 1, 0, "")
            while True:
                got, _, body = self.receive()
                if got == ident + 1:
                    break
                if got == ident:
                    pieces.append(body)
        return b"".join(pieces).decode("utf-8", "replace")

    def send(self, ident, kind, body):
        data = struct.pack("<ii", ident, kind) + body.encode("utf-8") + b"\0\0"
        self.conn.sendall(struct.pack("<i", len(data)) + data)

    def receive(self):
        """The next packet: its id, type and body."""
        (size,) = struct.unpack("<i", self.exactly(4))
        if not 10 <= size <= 256 * PIECE:
            raise ConnectionError("RCON sent a packet of %d bytes" % size)
        data = self.exactly(size)
        ident, kind = struct.unpack("<ii", data[:8])
        return ident, kind, data[8:].rstrip(b"\0")

    def exactly(self, size):
        data = b""
        while len(data) < size:
            more = self.conn.recv(size - len(data))
            if not more:
                raise ConnectionError("RCON hung up")
            data += more
        return data

    def close(self):
        self.conn.close()


def answers(folder, commands):
    """server.properties in the server folder, and the server's answer to each
    command over RCON on this host (127.0.0.1, or its server-ip when that's
    one of this host's addresses). Fails, saying why, when it can't."""
    folder = (folder or "").strip()
    if not folder:
        fail("no server folder: an admin sets it in the extension's Settings")
    path = os.path.join(folder, "server.properties")
    try:
        props = read_properties(path)
    except FileNotFoundError:
        fail("there's no server.properties in %s" % folder)
    except OSError as e:
        fail("can't read %s: %s" % (path, e.strerror))
    if not on(props.get("enable-rcon", "false")):
        fail("RCON is off: the server needs enable-rcon=true in server.properties, then a restart")
    password = props.get("rcon.password", "")
    if not password:
        fail("RCON is off: server.properties has no rcon.password")
    number = props.get("rcon.port", "").strip()
    port = int(number) if re.fullmatch(r"[0-9]{1,5}", number) and 0 < int(number) < 65536 else 25575
    # A server in a container listens in the container's own network: reach it
    # there (nothing published), or, without the root that takes, from here.
    server = server_process(folder)
    theirs, ours = (network(server), network("self")) if server is not None else (None, None)
    if None not in (theirs, ours) and theirs != ours:
        try:
            enter_network(server)
        except OSError:
            pass
    # The server listens for RCON on its server-ip when it has one.
    address = props.get("server-ip", "").strip() or "127.0.0.1"
    if not own(address):
        fail("server-ip in server.properties, %s, isn't an address of this host" % address)
    try:
        rcon = Rcon(address, port, password)
        try:
            return props, [COLOUR.sub("", rcon.ask(c)) for c in commands]
        finally:
            rcon.close()
    except Refused:
        fail("RCON refused the password in server.properties (the server reads it when it starts)")
    except OSError:
        fail("not answering on %s" % ("port %d" % port if address == "127.0.0.1" else "%s port %d" % (address, port)))

# ---- end of the RCON client ----


LIST = re.compile(r"There are (\d+)\s*(?:of a max of|out of maximum|/)\s*(\d+) players online:?(.*)", re.S)
TICK = re.compile(r"Average time per tick: ([0-9]+(?:\.[0-9]+)?) ?ms")

props, (players, tick) = answers(YGG.get("server_folder"), ["list", "tick query"])
found = LIST.search(players)
if not found:
    fail("the server's answer to list doesn't read: %s" % " ".join(players.split())[:200])
mspt = TICK.search(tick)
print(json.dumps({
    "online": int(found.group(1)),
    "max": int(found.group(2)),
    "names": [n.strip() for n in found.group(3).split(",") if n.strip()],
    "mspt": float(mspt.group(1)) if mspt else None,
    "broadcast": on(props.get("broadcast-rcon-to-ops", "true")),
}))
