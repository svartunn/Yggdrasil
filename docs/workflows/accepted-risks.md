# Accepted risks

Part of [How Yggdrasil works](../how-it-works.md).

An alert you've looked at and decided to live with (proxmox's `/` at 100%, a
container pinned on purpose), with an optional reason and a length: 30 days,
90 days, a year or until revoked (`ygg-core/src/accept.rs`). It covers one
host, every host in a group, or every host ([ADR 0007](../adr/0007-accepting-for-a-group-or-every-host.md)).

| Key | What | Accepted from |
|---|---|---|
| `disk:<mount>` | A full disk. Another disk filling still alerts | Hosts → details, beside "…'s / is 100% full" |
| `health:<problem>` | `unreachable`, `auth-failed`, `host-key-unknown` or `error`, as a whole. **Never** a changed host key (someone may be in the middle): refused | Hosts → details |
| `finding:<name>` | An ABOM finding: `ssh-passwords`, `ssh-root-password`, `ssh-empty-passwords`, `no-firewall`, `kernel-reboot`, `cert-expired-<port>`, `cert-expiring-<port>` (an expiring certificate that then expires is a new finding) | Security → ABOM → details |
| `vuln:<id>` | A vulnerability on that host (every package it's in there). The same id on another host still alerts | Security → Vulnerabilities → details, per host |
| `image:<container>` | A newer image for that container | Docker → container |

**How it applies.** The list is kept in `settings` (`accepted_risks`); nothing
else is changed. The service applies the ones still holding to everything it
hands out, however it was asked for (`server.rs` `with_accepted`): health
(a host whose every problem is accepted reads `ok`, with what it was in
`accepted`: "Healthy, accepted" in the window, or "Unreachable, accepted"),
vulnerabilities (`accepted: true`, so they don't count or alert), ABOM summaries
(left out of `open` and `warnings`, counted in `accepted`) and Docker image checks
(`accepted: true`, so not outdated). The vulnerability check's run log counts the
same way. So taking one back, or its end date passing, brings the alert back on
the next refresh. Uptime and the history are untouched: an accepted problem still
counts as whatever the check found. Removing a host removes its own accepted risks.

**For a group or every host.** The Accept… dialog asks what it covers: the
host (or, from a vulnerability on several hosts, "Accept on all 6…", each listed
host), every host in one of their groups, or every host. One
acceptance then covers them all, hosts put in the group (or added) later
too, with one reason and one end date. Each host shows it as "Accepted for
every host in lan". Rules:

- **Internet-facing hosts are left out** unless you tick "Include
  internet-facing hosts" (the dialog names them), so a new exposed machine
  joining the group never inherits an acceptance without anyone deciding.
- **Host problems** (`health:…`) are accepted one host at a time: the
  Monitored switch covers hosts that are often off, and a refused key or an
  unknown host key deserves a look on each host.
- **A host's own acceptance comes first**, then a group's, then every host's:
  that's the reason and end date shown.
- **The group must exist** (some host is in it), so a typo can't accept nothing
  quietly. The `internet_facing` mark isn't a group to accept for.
- Removing a host takes its own acceptances with it; a group's stay.

From the command line: `yggdrasil accept add --group appliances` lists what's
alerting on those hosts (with how many have it), `yggdrasil accept add --group
appliances finding:no-firewall --reason "…"` accepts it, `--all` for every
host, `--internet-facing` to take those in, and `yggdrasil accept remove
--group appliances finding:no-firewall` takes it back.
