# Yggdrasil

A homelab manager: one service that knows your hosts, checks them, scans them
and runs Ansible on them, with a window and a command line to drive it.

## The programs

**Service** (`yggdrasild`):
The one long-running program that owns the database and does the work; everything else asks it.
_Avoid_: daemon, backend, server (the server is the machine it runs on)

**Server**:
The machine the service runs on. Its own processes talk to the service directly.
_Avoid_: host (a host is something Yggdrasil manages)

**Window** (`yggdrasil-gui`):
The desktop app (the `yggdrasil-gui` package). Its Servers page adds, picks and unlocks the server it manages.
_Avoid_: GUI in prose, dashboard (the Overview is one page of it)

**Device**:
A computer allowed to manage Yggdrasil from elsewhere, with its own SSH key and a role.
_Avoid_: client (any program that asks the service is a client), user

**Role**:
What a device may do: **viewer** (see everything), **operator** (also run what's there), **admin** (also change things).
_Avoid_: permission level, access level (access is what a request needs)

**Bridge** (`yggdrasil bridge`):
What a device's key runs on the server: it says which key sshd accepted and relays the device's requests.
_Avoid_: proxy, tunnel

**Server-only request**:
A request no device may send: Ansible's inventory lookups, playbook callbacks, adding a device.

## Keys and secrets

**Heartwood**:
The master key (an age identity) that encrypts every secret; it never leaves the server.
_Avoid_: master password, root key

**Sapling**:
One encrypted secret (`<name>.age`).

**Treeroot**:
The folder that holds the heartwood key (`~/.treeroot`).

**Fleet key** ("Yggdrasil's key" in the window):
The SSH key the service logs in to hosts with. Yggdrasil makes it on the server,
puts it on hosts and rotates it; it never leaves the server.
_Avoid_: admin key

**Device key**:
A device's SSH key; on the server it may only run the bridge. With a passphrase, it's unlocked into ssh-agent before anything connects.

## Hosts and their state

**Host**:
A machine Yggdrasil manages, known by its IP.
_Avoid_: node, server (unless it is the server), machine (for VMs and containers too)

**Guest**:
A host that's a VM or container on another host here (its **runs on**); the Overview counts its hardware once.

**Monitored**:
A host whose health counts in the Overview's figures and raises alerts; an unmonitored host is still checked.
_Avoid_: enabled, active

**Health check**:
The short SSH check of one host (reachable, disks, memory, load, login). A **round** checks every host.

**Needs you**:
An alert: something on a monitored host to look at now.
_Avoid_: warning, notification

**Accepted risk**:
An alert you've decided to live with, on one host, every host in a group or every host (internet-facing ones only if you say so), for a while or until revoked.
_Avoid_: ignored, suppressed, muted

## Runs and scans

**Run**:
One thing done on hosts, recorded with its log: a playbook, an ad-hoc command, a scan, a vulnerability check.
_Avoid_: job (a job is one of the built-in schedules), task (Ansible's word, inside a playbook)

**Whole-inventory run**:
A run with no limit (or `all`): unmonitored hosts are left out of playbooks, and tried but not counted by scans.

**Playbook callback**:
A playbook reporting back to the service on the server (a health report, an image check, a scan it asks for).

**ABOM**:
A host's bill of materials: system, packages, ports, SSH settings, firewall, certificates, Docker.
_Avoid_: SBOM (that's software only), inventory (that's the list of hosts)

**Finding**:
Something an ABOM scan turned up to look at (password logins allowed, no firewall).

**Vulnerability**:
A Critical or High CVE in an installed package. It **counts** when a fix exists, and **alerts** when it counts and is Critical, exposed, or a week old.

**Exposure**:
How a host can be reached from the internet: nothing, every open port, or forwarded ports only.

## Probes and extensions

**Probe**:
A short script the **service** sends to a **host** over SSH and runs there, leaving nothing behind, that reports back named values. The **health check** is the built-in one.
_Avoid_: check (a health check or a Status page check), collector, SSH script

**Reading**:
What one **probe** reported from one **host** at one time.
_Avoid_: sample, result

**Extension**:
An add-on installed on the server that gives the window a page of its own, built from what it gathers from **hosts** and the commands it offers (a Minecraft server's players and commands, for one).
_Avoid_: plugin, module (both are Ansible words here)
