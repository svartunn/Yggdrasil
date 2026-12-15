---
name: yggdrasil-playbooks
description: How to write, change, rename or review Ansible playbooks and roles for Yggdrasil (playbooks/*.yaml, playbooks/roles/), including their run form (yggdrasil_form), how they report results and send data back to Yggdrasil, naming, and how to test them. Load before creating or editing any playbook or role in this project, before adding a yggdrasil_form, and before renaming or moving a playbook.
---

# Writing playbooks for Yggdrasil

Yggdrasil runs ansible-core playbooks from `playbooks/`. The service lists them
on every request (no rebuild needed for a playbook change), the window's
Playbooks page builds a run form from each one, schedules run them unattended,
and some report data back into Yggdrasil's database. Follow this so a new
playbook fits all of that. `docs/how-it-works.md` is the reference (section 7
"Playbooks" for the form, 5.1 for data formats, 9 for the playbook table).

## 0. Nothing tailored to one setup

Yggdrasil is meant to be shareable. Never hardcode an IP, network, user name,
key name, host name or path from anyone's setup, in a playbook, role default,
script, help text, error message or example.

- **Ask, with suggestions.** Anything setup-specific is a required field or
  variable (`ssh_key`, a login user, a network). Forms suggest what's known
  (the user's saved defaults from `yggdrasil setup`, values their hosts already
  use, their keys in `~/.ssh`, networks the service machine is on), but never
  fill one in silently. A role without the value stops and lists the choices
  (see `roles/ssh_access/tasks/main.yml`).
- **Scripts take parameters** (PowerShell `param(...)` with `Mandatory`, shell
  arguments) and, run without them, print what they find (accounts, networks,
  keys) and ask.
- **Examples** use documentation addresses (`192.0.2.x`, `198.51.100.x`,
  `203.0.113.x`, `2001:db8::/32`), `*.example.lan` names, and placeholders
  (`<ip or name>`, `<key name>`). Failure messages say what to give, not an
  example from someone's network.

## 1. Before writing

- **Reuse first.** Check `playbooks/` and `playbooks/roles/` (`updates`,
  `docker_update`, `ssh_access`, `abom_scan`). Extend a role rather than copy it.
- **Read-only or does it change things?** That decides the name, the limit
  rule, check mode and whether it can run on a schedule without asking.
- **Does Yggdrasil already do it without Ansible?** Health checks and ABOM
  scans are the service's own (fast, plain SSH). A playbook version is a
  fallback that reports into the same place (see `health-hosts-fallback.yaml`).

## 2. Name and file

- `playbooks/<3-5-words>.yaml`, lowercase, hyphens, `.yaml`. Descriptive:
  `update-and-reboot-if-needed.yaml`, `install-ssh-key-with-password.yaml`.
- **"update" only for playbooks that change things.** Read-only checks start
  with `health-` (`health-docker-containers.yaml`, `health-hosts-fallback.yaml`).
- The first play's `name` is the title the window shows ("Full update").
- **Renaming or moving an existing playbook breaks things unless you also:**
  - re-save every schedule that uses it: schedules store full paths
    (`steps`), so they fail when they fire. Re-save each through the service
    (`save_schedule` over the socket, keeping everything but the path);
  - update code that finds built-in playbooks by file name:
    `crates/ygg-ui/src/hosts.rs` (host actions, bulk actions),
    `crates/ygg-ui/src/docker.rs` (`PLAYBOOK`), `crates/ygg-core/src/run.rs`
    (`ScanParent::is_init`: keep the old name too, for old runs);
  - update tests, `--help` text, comments and the docs;
  - reinstall service, CLI and window together (build IDs).

## 3. Layout

```yaml
---
# One or two lines: what it does, and what it changes (or "Read-only").
#
#   yggdrasil run <name> -l 192.0.2.10
#   yggdrasil run <name> -l lan --check            # what it would do
#   yggdrasil run <name> -l <ip> -e some_setting=30
#
# What it leaves alone / when it does nothing. Limits (waits, timeouts).

- name: Title shown in the window
  hosts: all
  gather_facts: false                               # true + gather_subset: [min] only if facts are needed
  # Root logins don't need sudo (and a bare container may not have it).
  become: "{{ (ansible_user | default('root')) != 'root' }}"
  vars:
    some_setting: 14                                # defaults the user can override with -e
    yggdrasil_form: { ... }                         # section 4

  pre_tasks:
    - name: Refuse to run without an explicit host limit   # only for playbooks that change things
      ansible.builtin.assert:
        that: ansible_limit is defined
        fail_msg: "Pick the host(s) with -l, e.g. -l 192.0.2.50"
        quiet: true
      run_once: true

  tasks:
    - ...
    - name: Report                                  # one line per host, see section 5
      ansible.builtin.debug:
        msg: "..."
```

- Header examples use `yggdrasil run <name>` (no extension needed).
- FQCN modules (`ansible.builtin.command`), `argv:` lists instead of shell
  strings wherever possible. `shell` only when a pipe is really needed.
- Read-only commands: `changed_when: false` and `check_mode: false`, so
  `--check` runs them and reports what *would* happen.
- Changes: report `changed` honestly (`changed_when` from the output), so the
  Runs page's tally means something.
- Commands that could hang: `timeout` (the shell tool) or the task `timeout:`
  keyword. Nothing in Yggdrasil limits a whole run.
- Hosts without the thing (no Docker, no apt): say so in a debug and
  `ansible.builtin.meta: end_host`, don't fail. Check for it *without* sudo
  first (`become: false`), so a host that needs a sudo password but lacks the
  thing doesn't fail (proxmox).
- Respect the user's rules: stopped containers stay stopped; never reboot
  unless that's the playbook's job; no passwords stored anywhere.

## 4. The run form: `yggdrasil_form`

Every variable a person would set when running it by hand gets a field or a
`vars_help` line. Full reference: docs section 7, "Playbooks".

```yaml
  vars:
    yggdrasil_form:
      runs:                     # the commands it runs on a host; or one line: runs: shutdown -r 0
        dnf: dnf upgrade -y
        apt: apt-get dist-upgrade -y
      password: true            # only if it logs in with a typed password (first-time setup)
      fields:
        - name: docker_action   # sets -e docker_action=<value>; plain name only
          label: Action
          type: choice          # text (default) | ssh_key | choice
          required: true
          choices:
            - { value: pull-up, label: Pull and up, help: docker compose up -d --pull always }
            - prune             # a bare value is its own label
        - name: compose_project
          label: Compose project
          required: true        # only enforced while shown
          help: One line under the field: what to type and where to find it.
          show_if: { field: docker_action, values: [up, down, pull-up, rebuild] }
      vars_help:                # settings with defaults; listed under Extra variables
        - { name: reboot_after_days, help: "Also reboot hosts up longer than this many days (14)." }
```

- **Say what it runs: `runs`.** The real commands, short, as you'd type them
  (`dnf check-update --refresh`), not a description. The window shows it as
  "Runs: …" in the form and under every button that starts the playbook. When
  the command depends on the package manager, give `dnf:` and `apt:` lines;
  the window picks the host's. A test fails for a built-in without one, unless
  every choice's `help` says what it runs instead.
- **Fields for what the playbook needs; `vars_help` for settings with
  defaults.** Put the default in the help text, in brackets: `(14)`.
- **Every variable a run can set is in the form.** From an operator device the
  service takes only the variables the form names (`fields` and `vars_help`),
  so a button that sends one (the Docker page's `containers`) must document it.
- **A fixed set of options is a `choice`**, never free text. Give each choice a
  `help` saying what it runs; the form shows it as "Runs: …".
- **Fields only some options need get `show_if`.** Hidden fields are neither
  checked nor sent.
- **Ask for what a person knows, look the rest up on the host.** Docker
  Functions takes a project name and finds its folder with
  `docker compose ls --all`; don't make people type paths.
- **Lists, numbers and booleans**: the form sends fields as text. If the
  playbook needs a list, accept a string too
  (`[x] if x is string else x`), and show the JSON form in `vars_help`
  (`'... as JSON: {"docker_update_skip": ["docker"]}'`).
- Field names in YAML help with `:` need quoting.
- It's read every time the playbooks are listed: no rebuild, an open window
  shows it within 5 seconds.
- **A playbook that reboots its hosts** (or only might) also sets
  `yggdrasil_reboots: true` beside `yggdrasil_form`, in the first play's
  `vars`. Health checks its hosts miss while it runs are then maintenance, not
  downtime (`docs/workflows/health-checks.md`).
- People can edit playbooks in the window (Playbooks → Edit). Save runs the YAML
  and `--syntax-check` checks and keeps the old version as `.<name>.previous`
  (hidden files aren't listed). Before changing a playbook, look for a newer
  hand edit than you expect; don't delete the `.previous` backups.
- They can also add one (Playbooks → New playbook…, or `yggdrasil playbook add
  "<name>" [file]`): the name becomes the file name (`restart-plex-server.yaml`),
  and it's saved only if it passes the same checks, with no forcing. Delete…
  (`yggdrasil playbook remove`) keeps it as a hidden `.<name>.deleted`; don't
  delete those either. A playbook a schedule runs can't be deleted.

## 5. Reporting results

- **One `Report` debug per host**, a plain sentence, the important part first:
  `"5 running, all healthy. Newer image on the registry: sabnzbd."` Build it
  from a list joined with spaces: `[...] | select | join(' ')`. The Runs page
  shows debug messages as the host's result line.
- **Problems fail the host after the report**: a final
  `ansible.builtin.fail` with what's wrong, so the run shows as Partial/Failed.
  Read-only checks that find nothing wrong succeed.
- Plain language (no `rc=1`), no all-caps, no `·` separators.

## 6. Sending data back to Yggdrasil

Never write to the database. Pipe JSON to a CLI command, which hands it to the
service (it validates, locks, stores):

```yaml
    - name: Tell Yggdrasil about ...
      ansible.builtin.command:
        argv: ["{{ _cli }}", <command>, report-..., "{{ inventory_hostname }}"]
        stdin: "{{ some_dict | to_json }}"         # always to_json, never a bare dict
      delegate_to: localhost
      connection: local  # this machine, even when the inventory lists it as 127.0.0.1
      become: false
      changed_when: false
      check_mode: false
```

with `_cli: "{{ lookup('ansible.builtin.env', 'YGG_CLI') | default('yggdrasil', true) }}"`
(the runner sets `YGG_CLI`). Existing ones: `yggdrasil health report <ip>`
(ProbeReport), `yggdrasil docker report-images <ip>`, `yggdrasil abom scan <ip>`
(role `abom_scan`: run it after anything that changes what the ABOM/Docker page
shows). A new kind of data needs a new request, CLI command, store field
(`#[serde(default)]`), protocol bump and docs section 5.1. Formats: docs 5.1.

**Under `delegate_to: localhost`, `ansible_host`/`ansible_port` are
localhost's.** Use `hostvars[inventory_hostname].ansible_host | default(inventory_hostname)`.
(This once marked every host unreachable.)

**Every `delegate_to: localhost` task also gets `connection: local`.** Ansible
treats 127.0.0.1 as localhost, so once the service's own machine is a host in the
inventory (as 127.0.0.1), a delegated task takes that host's login and SSHes
into it, failing with "Host key verification failed". It made every Docker
update fail at its final ABOM scan (2026-11-30).

## 7. Safety

- **Host data is never templated.** Anything read from a host (container
  names, file contents) that ends up in a task argument goes through `argv`,
  never into a `{{ }}` string that's evaluated again. Shell scripts with `{{`
  for Go templates go in a `!unsafe` var.
- **Extra vars from the Docker page and elsewhere are built in Rust**
  (`ygg-core/src/docker.rs` `extra_vars`) and reject `{`/`}`. Keep that for any
  new code that builds `-e` from host data.
- **Typed form values are values.** The window sends a field's typed text
  marked unsafe (`{"__ansible_unsafe": …}`), so a `{{` in it is never
  evaluated. Pass it on as it is (an `argv` item, `stdin`), never into a shell.
  An extension's playbooks get its settings the same way, as extra variables
  of their names.
- **Passwords only via prompt** (`-k`/`-K`, the form's password fields), passed
  through the environment and redacted from logs. Never a variable, never a file.
- **Schedules run unattended**: a playbook meant for schedules must work with
  key login and root or passwordless sudo, and must not prompt.

## 8. Test before saying it's done

All live commands run on the host: `flatpak-spawn --host bash -c 'export PATH=$HOME/.cargo/bin:$PATH; cd ~/Programming/Yggdrasil && ...'`, wrapped in `timeout`.

1. `ansible-playbook --syntax-check playbooks/<name>.yaml`
2. `yggdrasil playbook list`: it's there, with its title.
3. `yggdrasil run <name> -l <one host> --check`, then a real run on one host
   if it's safe (read-only, or the user agreed). Read the Report lines.
4. Edge hosts: no Docker / no apt, sudo-password host (proxmox), unreachable.
5. The form: snapshot it from the debug build and look at it:
   `YGG_SNAP_PLAYBOOK=<stem> YGG_SNAP_FIELDS="a=b c=d" YGG_SNAP_CHOICE=<field> YGG_SNAP_EXTRA="x=1" target/debug/yggdrasil-gui --snap target/snap.png --scene playbooks`
   (write snapshots under the project: the host's /tmp isn't visible here).
6. If Rust changed: `cargo clippy --workspace --all-targets`, `cargo test --workspace`,
   reinstall all three (`for c in ygg-service yggdrasil ygg-ui; do cargo install --path crates/$c; done`)
   and `systemctl --user restart yggdrasil`.

## 9. Docs

Update `docs/how-it-works.md` in the same change: the playbook table
(section 9), its workflow section if it has one, and section 5.1 if it sends
data. Keep the examples there real; a test imports the inventory example.
