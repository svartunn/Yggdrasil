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
# first, in process order:
#
#   {"folder": "/srv/minecraft", "rcon": true, "port": 25575}
#
# and {"folder": "", "rcon": false, "port": null} when there's none. It runs
# when an admin opens the extension's Settings, not on a schedule. Seeing other
# users' processes takes root, which Yggdrasil's login usually is.

import json
import os
import re

YGG = globals().get("YGG") or {"host": "127.0.0.1", "name": "here"}


def java(pid):
    """Whether a process is Java, by its command's name."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            command = f.read().split(b"\0", 1)[0]
    except OSError:
        return False
    return os.path.basename(command).startswith(b"java")


def servers():
    """The folders of running Java processes that hold a server.properties."""
    found = []
    for pid in sorted(int(p) for p in os.listdir("/proc") if p.isdigit()):
        if not java(pid):
            continue
        cwd = "/proc/%d/cwd" % pid
        try:
            folder = os.readlink(cwd)
            # The same folder here, not one inside a container.
            if os.path.isfile(os.path.join(folder, "server.properties")) and os.path.samefile(cwd, folder):
                found.append(folder)
        except OSError:
            continue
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
