---
status: accepted
date: 2026-12-07
---

# Extensions are declarative and live only on the server

Others should be able to add a page of their own to the window (a Minecraft
server's players and commands, for one) without changing Yggdrasil's code. An
extension is a folder on the server, in `/var/lib/ratatoskr/extensions/`, holding
a manifest, an icon, and the scripts and playbooks it runs. An admin adds it with
`yggdrasil-admin extensions add`, which checks it first. The window draws an
extension's page from its manifest, using a fixed set of widgets, and never runs
extension code: devices install nothing, and every window shows what the server
has.

The alternatives were plugins compiled in (everyone using one would build and
ship their own copy of every package, since the window and the service must be
the same build), plugin libraries loaded at runtime (Rust has no stable ABI, and
third-party native code would run on devices, which hold the keys that reach the
server), and WebAssembly (sandboxed, but a heavy runtime that would still need a
way to describe pages). They remain a later escape hatch if the widgets prove too
narrow.

Consequences: an extension can show only what the widgets can (nothing
custom-drawn, such as a world map); any logic lives in its scripts; its figures
are as fresh as its last collection, not live; and it changes only its own page.
Its scripts still run on hosts with Yggdrasil's login, so adding an extension
means trusting it as you would a playbook. The manifest carries a format version
(`yggdrasil_extension: 1`): additions keep the number, a breaking change bumps
it, and the service keeps reading older ones.
