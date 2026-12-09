#!/usr/bin/env python3
# ---
# yggdrasil_probe: 1
# name: Find the server
# about: The folder a running Minecraft Java server runs in, and its RCON port, for the extension's Settings.
# every: 24h
# timeout: 20s
# interpreter: python3
# ---
#
# Read-only. Finds running Java processes whose working folder holds a
# server.properties (the folder the server reads it from) and prints the
# first, in process order. A server in a container (Docker, Podman) gives the
# host's copy of its folder: the bind mount or volume it's on.
#
#   {"folder": "/srv/minecraft", "rcon": true, "port": 25575}
#
# and {"folder": "", "rcon": false, "port": null} when there's none. It runs
# when an admin opens the extension's Settings, not on a schedule. Seeing other
# users' processes takes root, which Yggdrasil's login usually is.

import json
import os
import re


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


def servers():
    """The folders running Java servers work in that hold a server.properties:
    on this host, or a container's copy of it here."""
    found = []
    for pid in sorted(int(p) for p in os.listdir("/proc") if p.isdigit()):
        if not java(pid):
            continue
        cwd = "/proc/%d/cwd" % pid
        try:
            inside = os.readlink(cwd)
            folder = inside if same(cwd, inside) else host_folder(pid, inside)
        except OSError:
            continue
        if folder and os.path.isfile(os.path.join(folder, "server.properties")):
            found.append(folder)
    return found


def setting(text, key):
    """A plain setting's last value in server.properties ("" when it's not there)."""
    pattern = r"^[ \t\f]*" + re.escape(key) + r"[ \t\f]*[=: \t\f][ \t\f]*(.*?)[ \t\f\r]*$"
    values = re.findall(pattern, text, re.M)
    return values[-1] if values else ""


found = servers()
folder, rcon, port = (found[0] if found else ""), False, None
if folder:
    try:
        with open(os.path.join(folder, "server.properties"), encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        text = ""
    rcon = setting(text, "enable-rcon").lower() == "true"
    number = setting(text, "rcon.port")
    port = int(number) if re.fullmatch(r"[0-9]{1,5}", number) and 0 < int(number) < 65536 else 25575
print(json.dumps({"folder": folder, "rcon": rcon, "port": port}))
