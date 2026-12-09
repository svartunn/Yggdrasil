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
everyday commands, over RCON on the game host itself.

## The folder

```text
minecraft/                  its id: the folder's name
├── extension.yaml          the manifest
├── icon.svg                16×16, plain shapes in currentColor
├── probes/                 its probes: <name>.sh or <name>.py, each with its header
│   └── players.py
└── playbooks/              its playbooks, for its actions
    └── say.yaml
```

On a packaged server, extensions live in `/var/lib/ratatoskr/extensions`
(`YGG_EXTENSIONS`), one folder each, private to the service account. Folders
whose names start with `.` aren't extensions: removed and replaced versions are
kept there as `.<id>.removed` and `.<id>.replaced`.

## The manifest

`extension.yaml`:

```yaml
yggdrasil_extension: 1          # the format it's written in
id: minecraft                   # the folder's name: lowercase letters, digits, - and _
name: Minecraft
version: 0.1.0
author: Someone
about: Players, tick time and everyday commands for a Minecraft server.
icon: icon.svg                  # icon.svg when left out
hosts:                          # its hosts, which every extension has: suggest those
  listening: [25575]            # whose latest scan found one of these TCP ports listening
settings:                       # values an admin sets, besides its hosts
  - { name: server_folder, label: Server folder, required: true, suggest: find-server.folder }
  - { name: announce, label: Announce restarts, choices: [1 minute before, 5 minutes before] }
page:                           # what its page shows, top to bottom
  - tiles: [{ label: Players online, value: players.online, of: players.max }]
  - notice: { when: players.broadcast, text: Operators see every RCON command in chat. }
actions:                        # buttons, each one of its playbooks
  - { label: Say, playbook: say.yaml, role: operator }
```

| Field | |
|---|---|
| `yggdrasil_extension` | The format version, `1`. Additions to the format keep the number; a change that would break older extensions raises it, and Yggdrasil keeps reading the older ones |
| `id`, `name`, `version`, `author`, `about` | Who it is. `id` is its folder's name, and its probes are listed as `<id>/<probe>` |
| `icon` | Its icon's file in the folder |
| `hosts` | `{listening?: [port]}`: Settings suggests the hosts whose latest scan found one of these TCP ports listening |
| `settings` | Each `{name, label, help?, required?, choices?, suggest?}`: text, or one of `choices`. `name` is lowercase letters, digits and `_`; `host` and `name` are every probe's own. `suggest` names a value one of its probes reports ([Its hosts and settings](#its-hosts-and-settings)) |
| `page` | Widgets, top to bottom: `tiles` (figures side by side, each `{label, value, of?}`), `details` (one probe's values as a list: `{probe, values?}`), `notice` (a line shown while a value is true or not 0: `{when, text}`), `table` (rows from a list in a reading: `{label, rows, columns?: [{label, key}]}`; a list of objects gets a column for each named key, or for each key when none are named, and a list of plain values one column) and `chart` (a number's history: `{label, value, days?}`, over 7 days when left out, at most 365) |
| `actions` | Buttons: `{label, playbook, role?}`, with `playbook` a file in its `playbooks` folder and `role` the least role that may use it (`operator`, the default, or `admin`) |

A value is named `<probe>.<value>`: one of its probes, and one of the names in
what that probe prints (`players.online` for `{"online": 3}` from
`probes/players.py`). Values are always shown as plain text.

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
  It shows its widgets for one of its hosts at a time, from its probes' latest
  readings there; a failed reading shows as "Failed", with why at the top.
  Charts draw a number's history there like the Overview's: each hour's average
  (longer steps for a longer span, or a probe that runs less often than every
  half hour), with a gap where no reading had the number.
- **Its probes** join the Probes section of the Playbooks page as
  `<id>/<probe>`, marked "From the Minecraft extension.". They run on the
  extension's hosts, or on hosts of their own when an admin picks some for one
  on the Schedules page, and operators can Check now. They can be read, not
  edited or deleted: change the extension and add it again.
- **Its playbooks** are listed on the Playbooks page, read-only, their file name
  followed by the extension's name (`say.yaml (Minecraft extension)`). They run
  like any other playbook: on Runs with their logs, and in schedules (admins
  make those).
- **Its actions**, buttons on its page for those whose role allows them. Each
  opens its playbook's run form (the playbook's own `yggdrasil_form`, as on the
  Playbooks page) for the host the page shows, and starts an ordinary run. The
  service holds every run of that playbook to the action's role, wherever it's
  started from (the Playbooks page, a retry), so an admin's action stays an
  admin's. Nothing of an extension that doesn't load runs, for anyone.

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

Code: `ygg-core/src/extension.rs` (the manifest and its settings),
`ygg-service/src/extensions.rs` (loading, the checks, adding and removing, the
page, settings and suggestions), `ygg-ui/src/extensions.rs` (the page and
Settings), `contrib/rpm/yggdrasil-admin` (the copy made as root).
