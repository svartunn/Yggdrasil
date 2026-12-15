# How Yggdrasil works

What every part of Yggdrasil does and how information moves between the parts:
the programs, the service in the middle, the database, Ansible and SSH, each
workflow step by step, each page of the window, and the rules that keep it safe.
The diagrams are Mermaid; VS Code's Markdown preview and GitHub draw them.

## Start here

| Page | What it covers |
|---|---|
| [User guide (PDF)](guide/Yggdrasil-User-Guide.pdf) | For people using Yggdrasil: setting up, everyday tasks in the window and on the command line, the Status page, the database ([source](guide/user-guide.md)) |
| [Overview](overview.md) | The big picture, the programs and crates, where every file lives |
| [Remote access](remote-access.md) | The service on its own server; devices, roles and the SSH bridge |
| [Trust boundaries](trust-boundaries.md) | Every way in, who can reach it, what checks it; the rules that apply everywhere |
| [Talking to the service](protocol.md) | The socket, the protocol, every request |
| [What the database holds](data.md) | Tables, settings and the format of each record |
| [The window, page by page](window.md) | Each page, what it shows, where it comes from, how fresh it is |
| [Playbooks](playbooks.md) | The playbooks that come with Yggdrasil and how they report back |
| [Command line](cli.md) | Every `yggdrasil` command and the requests behind it |
| [Command-line reference](cli-reference.md) | Every command and subcommand with its options, examples and what they print, who may run it, and what its errors mean |

## Workflows

| Workflow | |
|---|---|
| [Health checks](workflows/health-checks.md) | The five-minute check of every host, and its history |
| [Running a playbook](workflows/playbook-runs.md) | From Run to Ansible to the log, ad-hoc commands too |
| [Schedules](workflows/schedules.md) | Playbooks on a timer, and the built-in jobs |
| [Probes](workflows/probes.md) | Short scripts of your own, streamed to hosts over SSH on their own schedule |
| [Certificates](workflows/certificates.md) | The hosts' own certificates and the names the server watches, by days left |
| [Extensions](workflows/extensions.md) | A folder on the server that adds a page: its manifest, icon, probes and playbooks |
| [ABOM scans](workflows/abom-scans.md) | What's on each host: packages, ports, SSH, firewall, certificates |
| [Vulnerability check](workflows/vulnerability-check.md) | Fedora advisories and OSV.dev against what's installed |
| [Docker](workflows/docker.md) | Container actions, scheduled updates, read-only health |
| [First-time setup](workflows/first-time-setup.md) | Bringing a new server under Yggdrasil |
| [Install SSH key](workflows/install-ssh-key.md) | Putting a key on a host with a typed password |
| [Hosts](workflows/hosts.md) | Adding, editing, removing, importing and exporting hosts |
| [Secrets](workflows/secrets.md) | The heartwood key and the saplings |
| [Yggdrasil's own status](workflows/status.md) | The Status page and `yggdrasil status` |
| [Accepted risks](workflows/accepted-risks.md) | Living with an alert on purpose, for a while |

## Also

- [GLOSSARY.md](../GLOSSARY.md): the words Yggdrasil uses, and the ones it avoids.
- [Decisions](adr/): why things are the way they are, one record per decision.
- [Code map](code-map.md): the crates and their main types, generated from the code.

Some of these pages are checked by tests, so they can't fall behind the code:
every request is in [Talking to the service](protocol.md), every command in
[Command line](cli.md), every stored setting in [What the database holds](data.md),
and the inventory example in [Hosts](workflows/hosts.md) imports as described.
