# Schedules

Part of [How Yggdrasil works](../how-it-works.md).

**When:** the scheduler (`ygg-service/src/schedules.rs`) wakes at least once a
minute (and whenever a schedule is saved), and fires every enabled schedule whose
cron time has come. **Run now** fires one immediately. Times missed while the
service was stopped are **not** caught up. A schedule never overlaps itself.
Probes have their own scheduler, not this one: see [Probes](probes.md).

```mermaid
flowchart TD
    A[Cron time reached, or Run now] --> B[Hosts = schedule's hosts + members of its groups]
    B --> C{Each host unattended?<br/>health Ok/Degraded AND<br/>root login or passwordless sudo}
    C -- no --> X[Skipped, with the reason, on the schedule]
    C -- yes --> D[Step 1: StartRun playbook,<br/>limit = those hosts, forks = count]
    D --> E{Run result}
    E -- Succeeded --> F[Next step, same hosts]
    E -- Partial --> G[Next step with only<br/>the hosts that succeeded]
    E -- Failed / Error / Cancelled --> H[Stop the schedule]
    F --> I{More steps?}
    G --> I
    I -- yes --> D
    I -- no --> J[Record last status and runs]
```

- Steps run in order; each step is a normal run ([Running a playbook](../workflows/playbook-runs.md)), recorded with the
  schedule's id, so it shows in Runs as "scheduled: <name>".
- Nobody's there to type a password, so only hosts that pass the *unattended*
  rule (`ygg-core/src/schedule.rs`, `unattended`) take part.
- A schedule step can't pass extra variables, so only playbooks that need none
  fit (Docker Functions and Install an SSH key don't; Update Docker containers does).
