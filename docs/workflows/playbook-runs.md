# Running a playbook

Part of [How Yggdrasil works](../how-it-works.md).

**From:** the Playbooks page, host actions (Check for updates, Install updates,
Reboot), the same on several selected hosts, Docker actions, Install SSH key, schedules, `yggdrasil run`.

```mermaid
sequenceDiagram
    participant C as Window / CLI
    participant S as yggdrasild (runner)
    participant A as ansible-playbook
    participant I as yggdrasil-inventory
    participant H as Hosts
    participant D as Database
    C->>S: StartRun {kind: Playbook{path}, options, ssh_password?, become_password?}
    S->>S: validate (absolute path, file exists, no leading "-")
    S->>D: new RunRecord (Running)
    S->>A: spawn with argv options + env (see below)
    A->>I: --list
    I->>S: AnsibleList
    S-->>I: inventory JSON
    A->>H: ssh (key first; password if given)
    loop as Ansible works
        A-->>S: one JSON line per event (ansible.posix.jsonl)
        S->>S: parse, redact passwords, tally per host
        S-->>C: events (FollowRun stream)
        S->>D: events, flushed every 2 s
    end
    A-->>S: exit + stats
    S->>S: status: Succeeded / Partial / Failed / Cancelled / Error
    S->>D: final RunRecord
    S-->>C: Finished {record}
```

**How a run is started** (`ygg-service/src/runner.rs`, `command`):

| Input | Becomes |
|---|---|
| `limit` | `--limit=…` (which hosts) |
| `tags`, `skip_tags` | `--tags=…`, `--skip-tags=…` |
| `extra_vars` (each `key=value` or JSON) | `--extra-vars=…` |
| `check`, `diff`, `become` | `--check`, `--diff`, `--become` |
| `forks` | `--forks=N` (bulk actions and schedules set it to the host count so all go at once) |
| typed SSH password | env `YGG_SSH_PASSWORD` + `--extra-vars=ansible_password={{ lookup('env', …) }}` |
| typed sudo password | env `YGG_BECOME_PASSWORD` + the same for `ansible_become_password` |
| always | env `ANSIBLE_STDOUT_CALLBACK=ansible.posix.jsonl`, `ANSIBLE_INVENTORY=<yggdrasil-inventory>`, `ANSIBLE_HOST_KEY_CHECKING=True`, `YGG_CLI=<yggdrasil>`, `YGG_RUN_ID=<run number>` |

Passwords only ever exist in the child's environment; the command line holds just
the lookup template, and every event is scrubbed of them before it's shown or
stored.

**Statuses:** `Succeeded`; `Partial` (gold: some hosts failed, some didn't);
`Failed`; `Cancelled` (Cancel sends Ctrl-C, then TERM, then KILL to the whole
process group); `Error` (couldn't start, or the service stopped mid-run).

**Password retry:** if hosts refused the key and no password was given, the Runs
page (and `yggdrasil run`) offers to re-run just those hosts with a typed password.

**Retry:** a playbook or ad-hoc command run that ended `Partial`, `Failed` or in an
`Error` has **Retry…** on the Runs page and `yggdrasil runs retry <id>`. It runs
the same thing with the same settings on the hosts that failed or were
unreachable, or on everything the run was for when it stopped before saying
which (an `Error`, such as the service restarting). Hosts whose host key isn't
trusted are left out (verify it first), and so are hosts that refused the key
when the run used no password (the password retry is for those). It asks again
for the SSH or sudo password the run used (`used_password`,
`used_become_password`); the new run says "retry of #N". Operators can retry
playbooks; ad-hoc commands, like running them, need an admin.

**Limits:** none on the run or on any task. See [Playbooks](../playbooks.md) for the few
waits that do have limits.


**Targeting by name.** The limit (`-l`, the Playbooks page's "Limit to") and an
ad-hoc pattern can use display names: the full name (`media.example.lan`) or the
part before its first dot (`plex`), any case, `*` wildcards over names
(`*.example.lan`), and `!`/`&` in front. The inventory knows hosts by IP, so the
service (`runner::by_name` → `ygg_core::resolve_pattern`) turns names into IPs
just before starting Ansible; groups, IPs, IP wildcards and `all` pass through
unchanged, and an unknown word is left for Ansible to report. A short name two
hosts share (`vps`) is refused with both full names. The run record keeps what
was typed; its log starts with "Targeting by name: plex → 192.0.2.10".

## Ad-hoc commands

`yggdrasil adhoc <pattern> -m <module> [-a args]` is the same flow with
`RunKind::AdHoc`: `ansible <pattern> --module-name=… --args=…`. The pattern
must not start with `-`; the module name must be letters, digits, `_` and `.`.
