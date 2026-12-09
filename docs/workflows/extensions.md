# Extensions

Part of [How Yggdrasil works](../how-it-works.md). Why they work this way:
[ADR 0010](../adr/0010-extensions-are-declarative-and-live-on-the-server.md).

An **extension** is a folder on the server that gives the window a page of its
own (a Minecraft server's players and commands, for one): a manifest saying
what the page shows, an icon, the probes that gather its figures and the
playbooks behind its buttons. The window draws the page from the manifest with a
fixed set of widgets and never runs an extension's code. Its probes and
playbooks run like your own, with Yggdrasil's login on your hosts, so adding an
extension means trusting it as you would a playbook. Every window shows the
extensions the server has: devices install nothing.

The repository has a complete one, not packaged:
[`examples/extensions/minecraft`](../../examples/extensions/minecraft/README.md),
which reads a Minecraft Java server's players and tick time and sends its
everyday commands, over RCON on the game host itself. It's the worked example
below.

## Writing one, step by step

Write it anywhere, check it on the server, then add it. The Minecraft
extension's files show each step.

1. **Split what it reads from what it changes.** Reading is for probes: quick,
   read-only scripts on a schedule, whose figures the page shows
   ([Probes](probes.md#probe-or-playbook)). Changing anything is for playbooks,
   behind its buttons. Minecraft reads who's online and the tick time over RCON,
   and sends its commands over RCON too, always from the game host itself.
2. **Start the folder**, named for its id, with a manifest
   (`yggdrasil_extension: 1`, the id, a name, a version and what it's for) and a
   16×16 icon of plain shapes in `currentColor` (Minecraft's is a cube: two
   paths).
3. **Write its probes.** Each prints one JSON object, and the page names its
   values as `<probe>.<value>`. Put the numbers you want charted at the top
   level (`"online": 3`), lists where a table goes (`"names": ["alex", "sam"]`),
   and true or false where a notice goes (`"broadcast": true`). The
   extension's settings arrive before the script (`YGG["server_folder"]`),
   never on a command line. When it can't read, it exits with the reason as the
   last line of its standard error, and the page shows it ("not answering on
   port 25575" while the server is stopped). Run each by hand first:
   `python3 probes/players.py /srv/minecraft` takes the folder as its argument
   when it's run that way.
4. **Lay out the page** with [widgets](#widgets): tiles for players online
   and milliseconds per tick, a table of who's online, a week's chart of
   players, and a notice while `broadcast-rcon-to-ops` is on.
5. **Ask for what it needs to know**, with suggestions: `server_folder` is a
   required setting, suggested by `find-server`, a probe the page doesn't name,
   so it runs only when an admin opens Settings. `hosts.listening: [25575]`
   marks the hosts whose latest scan found RCON's port listening.
6. **Write its actions' playbooks** ([Its actions](#its-actions)): one per
   button, each with its own form and its command written out in its task.
   Console's line in the manifest says `role: admin`.
7. **Check it on the server**:
   `sudo yggdrasil-admin extensions check ~/minecraft` makes every check a load
   makes, plus `ansible-playbook --syntax-check` on each playbook, and says what
   to fix ([The checks](#the-checks)).
8. **Add it and set it up**: `sudo yggdrasil-admin extensions add ~/minecraft`,
   and its page shows in every window. In its Settings, tick its host and pick
   the folder (both suggested); its probes then run on their own schedule. Try
   **Check now** on its probes (Playbooks page) and an action with **Dry run**.
9. **Change it** in your copy, check it, and add it again: the new version
   replaces the one there, and its hosts, settings and history stay.

## The folder

```text
minecraft/                  its id: the folder's name
├── extension.yaml          the manifest
├── icon.svg                16×16, plain shapes in currentColor
├── README.md               anything else is yours: copied in, never read
├── probes/                 its probes: <name>.sh or <name>.py, each with its header
│   ├── players.py
│   └── find-server.py
└── playbooks/              its playbooks, for its actions
    ├── say.yaml            kick.yaml, whitelist-add.yaml, …
    ├── files/rcon.py       a file its playbooks stream to hosts
    └── roles/rcon_answer/  a role they share
```

On a packaged server, extensions live in `/var/lib/ratatoskr/extensions`
(`YGG_EXTENSIONS`), one folder each, private to the service account. Folders
whose names start with `.` aren't extensions: removed and replaced versions are
kept there as `.<id>.removed` and `.<id>.replaced`.

## The manifest

`extension.yaml`, the Minecraft extension's:

```yaml
yggdrasil_extension: 1          # the format it's written in
id: minecraft                   # the folder's name: lowercase letters, digits, - and _
name: Minecraft
version: 0.1.0
author: Yggdrasil
about: Who's playing on a Minecraft Java server and how it's keeping up, read over RCON on the game host itself.
icon: icon.svg                  # icon.svg when left out
hosts:                          # its hosts, which every extension has: suggest those
  listening: [25575]            # whose latest scan found one of these TCP ports listening
settings:                       # values an admin sets, besides its hosts
  - name: server_folder
    label: Server folder
    help: "The folder the server runs in, with its server.properties. …"
    required: true
    suggest: find-server.folder # what the find-server probe reports as "folder"
page:                           # what its page shows, top to bottom
  - notice: { when: players.broadcast, text: "Ops see Yggdrasil's commands in their game chat: …" }
  - tiles:
      - { label: Players online, value: players.online, of: players.max }
      - { label: Milliseconds per tick, value: players.mspt }
  - table: { label: Who's online, rows: players.names }
  - chart: { label: Players online, value: players.online, days: 7 }
actions:                        # buttons, each one of its playbooks
  - { label: Say, playbook: say.yaml }
  - { label: Kick, playbook: kick.yaml }
  - { label: Whitelist add, playbook: whitelist-add.yaml }
  - { label: Whitelist remove, playbook: whitelist-remove.yaml }
  - { label: Save, playbook: save.yaml }
  - { label: Console, playbook: console.yaml, role: admin }
```

| Field | |
|---|---|
| `yggdrasil_extension` | The format version, `1`. Additions to the format keep the number; a change that would break older extensions raises it, and Yggdrasil keeps reading the older ones |
| `id`, `name`, `version`, `author`, `about` | Who it is. `id` is its folder's name, and its probes are listed as `<id>/<probe>` |
| `icon` | Its icon's file in the folder |
| `hosts` | `{listening?: [port]}`: Settings suggests the hosts whose latest scan found one of these TCP ports listening |
| `settings` | Each `{name, label, help?, required?, choices?, suggest?}`: text, or one of `choices`. `name` is lowercase letters, digits and `_`; `host` and `name` are every probe's own. `suggest` names a value one of its probes reports ([Its hosts and settings](#its-hosts-and-settings)) |
| `page` | [Widgets](#widgets), top to bottom: `tiles`, `details`, `notice`, `table` and `chart` |
| `actions` | Buttons: `{label, playbook, role?}`, with `playbook` a file in its `playbooks` folder and `role` the least role that may use it (`operator`, the default, or `admin`): [Its actions](#its-actions) |

A value is named `<probe>.<value>`: one of its probes, and one of the names in
what that probe prints (`players.online` for `{"online": 3}` from
`probes/players.py`). Values are always shown as plain text.

## Widgets

Each widget shows values from its probes' latest readings on the host the page
shows, as plain text: numbers to two decimals at most, true and false as Yes and
No, a list's items joined with commas. A value no reading has yet shows "—"; one
from a reading that failed shows "Failed", with why at the top of the page.

| Widget | In the manifest | What it shows |
|---|---|---|
| Tiles | `- tiles: [{label, value, of?}]` | Figures side by side, large, each over its label: "3 of 20" with `of` |
| Details | `- details: {probe, values?}` | One probe's values as a list of names and values, under the probe's name: those named, or all of them |
| Notice | `- notice: {when, text}` | `text` in a gold banner while `when` is true, a number other than 0, or text or a list that isn't empty |
| Table | `- table: {label, rows, columns?: [{label, key}]}` | The list `rows` names, a row each (the first 100, then how many more). A list of objects gets a column for each key `columns` names, or for each key when it names none; a list of plain values gets one column, headed by the first column's label if there is one |
| Chart | `- chart: {label, value, days?}` | A number's history over `days` (7 when left out, at most 365): each hour's average (a longer step for a longer span, or for a probe that runs less often than every half hour), with a gap where no reading had it, and its latest value |

## Its actions

Each action is a button on its page that runs one of its playbooks, with that
playbook's own run form (its `yggdrasil_form`), on the host the page shows. It's
an ordinary run: on the Runs page with its log, retried and scheduled like any
other.

- **Who:** `role: operator` (the default) or `admin`. The service holds every
  run of that playbook to the action's role, wherever it's started from.
- **What a run gets:** the form's fields; the extension's settings, as extra
  variables of their names (`{{ server_folder }}`); and the host, as its limit.
  Typed text and settings arrive marked unsafe, so Ansible never evaluates
  `{{ }}` in them.
- **Write its command out in the task.** An extra variable overrides any
  variable a playbook sets, so a button's command goes in the task itself, with
  only the form's values as variables:
  `argv: [python3, "-", "{{ server_folder }}", say, "{{ message }}"]`. An
  operator can set nothing but a playbook's own variables (its form's fields
  and `vars_help`), so nothing passed to a run changes which command it sends.
- **Leave nothing on the host.** Stream a helper in from `playbooks/files/`
  (`stdin: "{{ lookup('ansible.builtin.file', 'rcon.py') }}"`). Roles in
  `playbooks/roles/` are shared as any playbook's are.
- **Report as Yggdrasil's own playbooks do:** one line per host, the important
  part first, and a host that didn't get what was asked fails after it
  ([Writing playbooks](../../.claude/skills/yggdrasil-playbooks/SKILL.md)).

## The checks

Every time the service lists extensions (every few seconds while a window is
open), it checks each one. One that fails is listed on the Status page and by
`yggdrasil extensions` with the reason, and nothing of it is used: no probes, no
playbooks, no page.

- The manifest reads, in a format this Yggdrasil knows (one written for a newer
  Yggdrasil says so), with no fields it doesn't know, and its `id` is its
  folder's name.
- The icon, if it has one, is a 16×16 SVG (`viewBox="0 0 16 16"`, at most
  16 KB) of plain shapes (`path`, `circle`, `ellipse`, `line`, `polyline`,
  `polygon` and `rect`, grouped in `g`), filled and stroked with
  `currentColor` or `none`, so the window draws it in the theme's colours.
  Nothing in it can run, load or link: no scripts, styles, images, links, text
  or other elements and attributes. Without one, the sidebar shows a plain
  puzzle piece.
- Its probes pass their own checks (header and syntax, as in
  [Probes](probes.md)), and every probe its page and settings name is in
  `probes/`.
- Every action's playbook is a playbook in `playbooks/`, and actions are for
  operators or admins.
- Every chart covers 1 to 365 days (history is kept for a year).
- Adding or checking a folder also runs `ansible-playbook --syntax-check` on
  each of its playbooks (too slow to run on every listing).

## Adding, checking and removing

On the server:

```sh
sudo yggdrasil-admin extensions check ~/minecraft    # check it without adding it
sudo yggdrasil-admin extensions add ~/minecraft      # add it, or a newer version of it
sudo yggdrasil-admin extensions remove minecraft
yggdrasil extensions                                 # every extension, loaded or not
```

- `yggdrasil-admin` first copies the folder, as root, into the extensions
  folder (hidden), so the service account can read it wherever it was.
- The service then makes a copy of its own, checks the copy, and moves it in as
  `<id>` only if it passes, so what was checked is what's added. A newer version
  replaces the one there, which is kept as `.<id>.replaced`; its probes keep
  their hosts and history.
- A folder holding a link, or anything other than plain files and folders, isn't
  copied; nor is one of more than 1000 files or 16 MB.
- Removing one keeps its folder as `.<id>.removed` and forgets its hosts and
  settings, and its probes' hosts, readings and history. Its runs stay on the
  Runs page.
- Only the server itself adds, checks and removes extensions (the requests are
  refused from devices); every role sees the list.

## What it brings

- **Its page**, after the built-in pages in the navigation, below a line, in
  name order, with its icon ([The window](../window.md#extension-pages-below-the-line)).
  It shows its [widgets](#widgets) for one of its hosts at a time, from its
  probes' latest readings there; a failed reading shows as "Failed", with why at
  the top.
- **Its probes** join the Probes section of the Playbooks page as
  `<id>/<probe>`, marked "From the Minecraft extension.". They run on the
  extension's hosts, or on hosts of their own when an admin picks some for one
  on the Schedules page, and operators can Check now. They can be read, not
  edited or deleted: change the extension and add it again.
- **Its playbooks** are listed on the Playbooks page, read-only, their file name
  followed by the extension's name (`say.yaml (Minecraft extension)`). They run
  like any other playbook: on Runs with their logs, and in schedules (admins
  make those).
- **Its actions**, buttons on its page for those whose role allows them, each
  opening its playbook's run form ([Its actions](#its-actions)). Nothing of an
  extension that doesn't load runs, for anyone.

## Its hosts and settings

Admins set them in **Settings** on its page; nothing is assumed, so a new
extension has no hosts and its probes don't run until it has some.

- **Its hosts**, groups and single hosts as on the Schedules page. Those whose
  latest ABOM scan found one of the ports in its manifest's `hosts.listening`
  listening are marked as suggestions, with the port and the process.
- **Its settings**, one field each: text, or a choice of its `choices`. A
  required one can't be saved empty.
- **Suggestions.** A setting with `suggest: <probe>.<value>` gets the values
  that probe reads on the extension's hosts, as buttons under its field. The
  probe runs when Settings opens (and on **Suggest again**, on the hosts ticked
  then). A probe named only by `suggest`, not by the page, runs only then, never
  on a schedule (`settings_only`).

Every probe of the extension gets every setting, after its own `host` and
`name`, as `YGG_<NAME>` in shell (`$YGG_SERVER_FOLDER`) and
`YGG["<name>"]` in Python, empty when it isn't set. They travel on standard
input like the rest of a probe's settings, never on a command line
([Probes](probes.md#what-it-gets-and-what-it-prints)). They're stored in the setting
`extension_settings` ([data](../data.md)); removing the extension removes them.

Every run of one of its playbooks gets them too, wherever it starts (an action,
the Playbooks page, a schedule, a retry, `yggdrasil run`): as extra variables of
the same names (`{{ server_folder }}`), each marked unsafe so Ansible never
evaluates `{{ }}` in one, ahead of the run's own `-e`, which can override one.

## Format versions

`yggdrasil_extension: 1` is the format an extension is written in. Additions
(a new widget, a new field) keep the number: an extension that uses one doesn't
load on an older server, which names what it doesn't know. A change that would
break older extensions raises the number, and Yggdrasil keeps reading the older
formats; one written for a newer Yggdrasil says so and doesn't load until the
server is updated.

Code: `ygg-core/src/extension.rs` (the manifest and its settings),
`ygg-service/src/extensions.rs` (loading, the checks, adding and removing, the
page, settings and suggestions), `ygg-ui/src/extensions.rs` (the page and
Settings), `contrib/rpm/yggdrasil-admin` (the copy made as root).
