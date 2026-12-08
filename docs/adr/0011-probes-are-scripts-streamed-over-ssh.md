---
status: accepted
date: 2026-12-07
---

# Probes are scripts streamed over SSH, separate from playbooks and health checks

Yggdrasil needed a way to gather figures from hosts every few minutes (a
Minecraft server's players, for one) without a playbook. A probe is a short
script, kept in a folder on the server, that the service streams over its own
SSH login into an interpreter on the host (`sh` or `python3`), the way the ABOM
scan already runs: nothing is stored on the host. It prints one JSON object; the
service keeps each host's latest reading whole and only the numbers as history.
Probes have schedules of their own, apart from the health checks, so a failing
probe never delays or fails a health check, or the reverse, and their rounds
aren't runs. Admins edit their own probes in the window, as they do playbooks;
built-in and extension probes are read-only there.

Playbooks were the obvious alternative. Each takes seconds to start (the Docker
health check took 8 s on one host), and one every 5 minutes would add 288 runs a
day per host to the Runs page. Commands that change things stay playbooks, with
their run forms and logs, and so does bigger, slower gathering.

A probe names its interpreter, and can have one script per system under the same
name (`players.py`, later `players.ps1` for Windows); the service runs the one
that matches the host, and the output is the same JSON either way. Version 1
runs Linux scripts only.
