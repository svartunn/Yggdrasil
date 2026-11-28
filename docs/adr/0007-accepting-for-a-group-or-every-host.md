---
status: accepted
date: 2026-11-25
---

# Accepting a risk for a group, or for every host

Accepting one host at a time (ADR 0002) meant the same CVE on 100 hosts was
100 acceptances, and a host added later alerted again. So an acceptance now
covers one host, every host in a group, or every host:

- **One acceptance, one reason, one end date** for the whole group, and it
  covers hosts put in the group (or added) later. Each host shows it as
  "Accepted for every host in lan"; taking it back takes it back everywhere.
- **Internet-facing hosts are left out unless you say so.** The risk with a
  group-wide acceptance is a new exposed machine joining the group and
  quietly inheriting it. So a group's or every host's acceptance doesn't
  cover a host marked internet-facing unless "Include internet-facing hosts"
  is ticked, and the dialog names the hosts it leaves out.
- **Host problems stay per host.** Unreachable, key refused, unknown host key
  and check failed can't be accepted for a group: the Monitored switch is the
  tool for hosts that are often off, and a refused key deserves a look on
  each host. A changed host key still can't be accepted at all.
- **The host's own acceptance wins**, then a group's, then every host's.
- **Nothing underneath changes** (ADR 0002 still holds): the service matches
  acceptances against the inventory as it answers, so a host leaving the
  group starts alerting at once.

Stored acceptances keep their shape: one of `ip`, `group` or `all`, so the
ones made before this read as they were.
