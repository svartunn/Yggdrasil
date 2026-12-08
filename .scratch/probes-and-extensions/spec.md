# Spec: Probes and extensions

Status: ready-for-agent

## Problem Statement

Yggdrasil only knows what its built-in work tells it: health checks, ABOM scans, vulnerability checks and the playbooks people run. Anything else a homelab owner wants to watch (a game server's players, a ZFS pool, a disk's temperature) needs a playbook, which takes seconds to start, fills the Runs page if run often, and has nowhere to show its figures except a run log. The SSH-only checks Yggdrasil does run are invisible: nobody can see what runs on their hosts every few minutes, and nobody can add one of their own.

People also want pages of their own for things that don't belong in the default app. The first is a Minecraft server: who's playing, how the server is coping, and the everyday commands (announcements, kicks, the whitelist), without opening the server console. Building that into Yggdrasil itself would bloat it for everyone who doesn't run Minecraft, and compiling plugins in would mean everyone using one maintains their own build.

## Solution

Two features, built in this order.

**Probes**: short scripts the service streams over its own SSH login into an interpreter on a host, leaving nothing behind, which report back named values as one JSON object. They're a visible, documented feature: a **Probes** section at the top of the Playbooks page lists every probe (the built-in health check, the ABOM scan marked "recorded on Runs", an extension's probes, and your own), with its hosts, how often it runs and how its last round went; opening one shows its script and the latest reading from each host. Admins write and edit their own probes in the window like playbooks; hosts and timing are set on the Schedules page. Probes run on their own schedules, apart from health checks, so one failing never affects the other, and their rounds aren't runs.

**Extensions**: folders an admin adds on the server, each giving the window a page of its own, drawn from a manifest with a fixed set of widgets. An extension brings its own probes (for figures) and playbooks (for commands, as actions on its page). Nothing is installed on devices; every window shows what the server has.

The first extension, Minecraft, lives in the repository as an example and isn't packaged: players online out of the maximum and who they are, milliseconds per tick, a 7-day chart of players, and Say, Kick, Whitelist and Save for operators, plus a free-text Console for admins. RCON is only ever used from the game host itself, with its password read there.

## User Stories

1. As a homelab owner, I want to see every SSH-only check Yggdrasil runs on my hosts in one place on the Playbooks page, so that nothing runs in the background without my knowing.
2. As a homelab owner, I want the built-in health check listed among the probes with its script readable, so that I can see exactly what Yggdrasil runs on my hosts every few minutes.
3. As a homelab owner, I want the ABOM scan listed as built in and marked as recorded on Runs, so that I know it exists and where its log is.
4. As an admin, I want to write a probe of my own in the window, so that I can gather a figure Yggdrasil doesn't know about without writing a playbook.
5. As an admin, I want to start a new probe with + on the Probes section, so that creating one works like creating a playbook.
6. As an admin, I want saving a probe to check its header and its script's syntax on the server, so that a typo never gets scheduled.
7. As an admin, I want the previous version of a probe kept when I save, so that I can go back if an edit was wrong.
8. As an admin, I want to delete a probe of my own, so that I can tidy up ones I no longer need.
9. As an admin, I want built-in and extension probes readable but not editable in the window, so that I can't break health checks by accident and an extension update never silently overwrites my edit.
10. As an admin, I want to pick which hosts a probe runs on, with suggestions and nothing assumed, so that probes only touch the machines they're for.
11. As an admin, I want to set how often each probe runs, or turn it off, on the Schedules page, so that all timing lives in one place.
12. As an admin, I want a probe's suggested timing to come from its header, so that it starts with a sensible interval.
13. As an operator, I want to press Check now on a probe, so that I can see fresh readings after a change.
14. As a viewer, I want to see each probe's latest reading from every host, so that I can look without being able to change anything.
15. As a homelab owner, I want each probe's row to say how many hosts answered and when, so that I notice when a probe stops working.
16. As a homelab owner, I want a failed reading's reason (its exit code, a time-out, output that isn't JSON or is too big) shown with the probe, so that I can fix the script.
17. As a homelab owner, I want probes to run on schedules of their own, apart from health checks, so that a failing probe never delays or fails a health check, or the reverse.
18. As a homelab owner, I want nothing written to my hosts when a probe runs, so that my machines stay exactly as they are.
19. As a homelab owner, I want probe rounds kept off the Runs page, so that it isn't flooded every few minutes.
20. As a homelab owner, I want only the numbers from readings kept as history, with the latest reading kept whole, so that the database stays small however big readings get.
21. As a homelab owner, I want probe history kept like health history (every reading for 30 days, then one summary per hour for a year), so that charts cover the same spans as the Overview.
22. As a probe author, I want a probe to be a plain shell or Python script I can also run by hand, so that I can test it on a host directly.
23. As a probe author, I want my probe's settings to reach it as named values, never pasted into a command line, so that a value can't change what runs.
24. As a probe author, I want a clear contract (one JSON object of named values, at most 64 KB, exit code 0 when it answered), so that I know what counts as working.
25. As a probe author, I want to add a Windows script beside a Linux one later, under the same name, so that one probe can serve both systems.
26. As a probe author, I want a docs page and an agent guide for writing probes, so that probes are always written the same way.
27. As a homelab owner, I want to add an extension by putting its folder on the server with one admin command that checks it first, so that nothing half-broken gets in.
28. As a homelab owner, I want to check an extension folder without adding it, so that I can try one out safely.
29. As a homelab owner, I want a broken extension, or one written for a newer Yggdrasil, listed on the Status page with the reason and given no page, so that I know why its page is missing.
30. As a homelab owner, I want extensions to live only on the server, so that every window sees them and devices install nothing.
31. As a homelab owner, I want to remove an extension with one admin command, so that its page, probes, schedules and settings go cleanly while past runs stay on Runs.
32. As a user of the window, I want each extension's page in the sidebar after the built-in pages, below a divider, in name order and with its own icon, so that I can tell extensions from Yggdrasil's own pages.
33. As an admin, I want to set an extension's hosts and settings on its page, with suggestions, so that it never guesses my setup.
34. As an extension author, I want to describe my page in a manifest (tiles, a table, a chart, details, a notice, buttons) instead of writing UI code, so that my extension keeps working across Yggdrasil updates.
35. As an extension author, I want my manifest's format version checked, so that an older Yggdrasil says it needs a newer one instead of drawing a broken page.
36. As an extension author, I want my actions to be playbooks with run forms, so that they get logs, roles and schedules like any other run.
37. As an extension author, I want my extension's playbooks listed on the Playbooks page read-only and marked with its name, so that people can see what it runs.
38. As an operator, I want to send a message to everyone on my Minecraft server, so that I can warn players before a restart.
39. As an operator, I want to kick a player, add someone to or remove them from the whitelist, and save the world from the Minecraft page, so that I don't need the server console.
40. As an admin, I want a free-text console action for any Minecraft command, while operators can't use it, so that I can do what the fixed buttons don't without handing out full game control.
41. As a viewer, I want to see how many players are online out of the maximum, and who they are, so that I know whether anyone's playing before maintenance.
42. As a homelab owner, I want the server's milliseconds per tick shown, so that I can see when the server is struggling.
43. As a homelab owner, I want a 7-day chart of players online, so that I know when people play.
44. As a homelab owner, I want the Minecraft page to warn me while `broadcast-rcon-to-ops` is on, so that I know why operators see Yggdrasil's commands in chat.
45. As a homelab owner, I want "not answering" shown on the Minecraft page while the server is stopped (the nightly stop, for one), without an alert, so that routine restarts don't alarm anyone.
46. As a homelab owner, I want RCON used only from the game host itself, with its password read there, so that RCON never crosses my network and Yggdrasil stores no password.
47. As a homelab owner, I want Yggdrasil never to edit my game server's files, so that my server's configuration stays mine.
48. As an admin, I want the Minecraft settings suggested from what Yggdrasil can see (hosts whose scans found the RCON port, the folder of the running server), so that setting it up is quick and correct.
49. As an operator, I want to schedule a Minecraft playbook (an announcement before the nightly stop), so that routine messages happen on their own.

## Implementation Decisions

**Probes in the service**

- The service keeps a catalogue of probes from three sources: built in (the health check, which stays in the service's code and is listed read-only with its script; the ABOM scan, listed as built in and marked "recorded on Runs", staying a run), extensions (their probes, read-only in the window), and yours (a probes folder in the service account's home, made by the server package, editable). The folders are read again whenever they change, as playbooks are; no restart.
- A probe is one plain script per system, sharing one name: a shell or Python script for Linux now, a PowerShell script for Windows later. A comment header holds its format version (`yggdrasil_probe: 1`), name, what it's for, suggested interval, time limit and interpreter (`sh` or `python3` in version 1). A script whose header or syntax check fails (`sh -n`, compiling the Python, both run on the server) is listed as broken with the reason and never scheduled.
- Running a probe: the service streams the script over its own SSH login to the host (the host's login user and key, strict host keys, the same connection options as health checks) into the interpreter there, so nothing is written on the host. Its settings travel as named values on standard input behind a fixed bootstrap, never in the remote command line.
- A reading counts as answered when the script exits 0 within its time limit and prints exactly one JSON object of at most 64 KB. Anything else is a failed reading that keeps the reason. A host whose system has no script for the probe reads "not for this system", which isn't a failure. Version 1 treats every host as Linux.
- Each probe has its own schedule task, independent of health rounds and of every other probe. A round checks its hosts in parallel (bounded), never overlaps the same probe's previous round, and isn't a run. Check now starts a round at once.
- A probe's hosts, interval and on/off are settings. It starts with no hosts (nothing assumed), and its interval is suggested by its header.
- The latest reading per probe and host is kept whole (when, how long it took, failure reason). History keeps only the top-level numeric values: every reading for 30 days, then one summary per hour for a year, as health history does (ADR 0004).

**Extensions in the service**

- An extension is a folder in an extensions folder in the service account's home (made by the server package), holding a manifest, an icon, its probes and its playbooks (ADR 0010).
- The manifest holds:
  - its format version (`yggdrasil_extension: 1`), id, name, version, author and what it's for;
  - its settings: fields using the playbook run form's field kinds, where hosts are always a setting and any field can be suggested by one of its probes;
  - its page: an ordered list of widgets, each bound to its probes' readings or history;
  - its actions: a label, a playbook, the least role allowed, and the form fields.
- Widgets in version 1:
  - stat tiles (a value from a reading, optionally "of" another);
  - a table (rows from a list in a reading);
  - a line chart (a numeric value's history over 7 days);
  - details (named values from a reading);
  - a notice (a line shown while a reading's value says so).
  Every value is shown as plain text.
- An extension is checked on add and on every load:
  - the manifest parses, and its format version is one the service reads;
  - the icon is a 16×16 SVG of plain shapes drawn in the theme's colours;
  - every probe and playbook it names exists and passes its own checks.
  A broken extension, or one too new for this service, is listed on the Status page with the reason and gets no page.
- Admin commands on the server: add (check a folder, copy it in and hand it to the service account), check (validate a folder without adding it), list, and remove. Removing one takes away its page, probes, schedules, settings and readings; its runs stay on Runs.
- An extension's probes join the probe catalogue (rows marked with its name; hosts and timing set on Schedules as for any probe; their hosts default to the extension's hosts setting). Its playbooks are listed on the Playbooks page read-only, marked with its name. Its actions start them as ordinary runs, with forms, roles and logs, and they can be scheduled like any playbook.

**The window**

- Playbooks page: a Probes section at the top, laid out like "Built in" on the Schedules page.
  - Each row shows the probe's name, its source (built in, an extension, or yours), its hosts, how often it runs, and its last round ("12 of 13 hosts answered, 2 min ago").
  - Opening a row shows its script and the latest reading from each host, with any failure's reason.
  - By role: admins get Edit and Delete (on their own probes) and + (new probe); operators get Check now; viewers see only.
- The probe editor works like the playbook editor: saving checks the header and syntax on the server and keeps the previous version.
- Schedules page: a Probes section after "Built in", where an admin sets each probe's hosts (a picker with suggestions), how often it runs, and whether it's on.
- Sidebar: extension pages come after the built-in pages, below a divider, in name order, each with its icon. A missing or invalid icon gets a plain fallback.
- An extension's page is drawn from its manifest. Its action buttons open run forms, and admins also get Settings, with suggestions. Buttons are hidden by role, as elsewhere.

**Protocol, data and command line**

- New requests:
  - the probe list, with schedules and last rounds;
  - one probe's script and latest readings;
  - Check now;
  - create, save and delete your probe;
  - set a probe's hosts, interval and on/off;
  - a value's history;
  - the extension list, with status;
  - one extension's page data (manifest, settings, readings, history);
  - set an extension's settings;
  - run an extension action.
  Each request requires the same role as its button. The protocol version goes to 2; server and devices update together, as now.
- Store: the latest readings, numeric history with its hourly roll-up, and probe schedules and extension settings as settings. The store's schema version goes up, with a migration from 1.
- The command line gets the same abilities: `yggdrasil probes` (list, show, check now, history), and the admin's extension commands through `yggdrasil-admin`.
- The server package makes the probes and extensions folders, private to the service account, like its playbooks folder.

**The Minecraft extension** (an example in the repository, not packaged)

- An RCON client in Python, standard library only, streamed in with each probe and playbook and never stored. It connects to 127.0.0.1 on the port from the configured server folder's `server.properties`, with the password read from the same file, so Yggdrasil never stores it.
- Probes:
  - **players and tick:** from `list`, the players online, the maximum and their names; from `/tick query`, the milliseconds per tick; from `server.properties`, whether `broadcast-rcon-to-ops` is on. When RCON doesn't answer, the reading fails with "not answering".
  - **find the server:** suggests the running Java server's folder (from its process) and its RCON port. It runs when an admin opens Settings, not on a schedule.
- Playbooks: Say, Kick, Whitelist add, Whitelist remove and Save for operators, and Console (free text) for admins. Each streams the RCON client through standard input.
- The page:
  - tiles: players online out of the maximum, and milliseconds per tick;
  - a table of who's online;
  - a 7-day chart of players online;
  - the action buttons;
  - a notice while `broadcast-rcon-to-ops` is on.
- One server per host in version 1.

**Docs**

- A probes guide: the header, the output contract, the limits, nothing touching the host, and scripts per system.
- An extensions guide: the folder, the manifest reference, widgets, settings, actions, and adding and removing.
- Protocol and data reference updates, user guide sections, and the README's feature list.
- An agent guide (a `yggdrasil-probes` skill) covering probes and extension authoring, like the playbook guide.

## Testing Decisions

- A good test checks behaviour seen from outside: requests and their responses, what the window shows and which requests it sends, what a script prints. It never tests internal structures, so the code can change underneath.
- **Seam 1, the service's requests.** These tests use the existing harness that builds a whole service in a temporary folder, plus a stand-in for SSH that runs streamed scripts locally with the probe's interpreter. Prior art: the Yggdrasil key scripts, which already run for real against a throwaway home. This seam covers:
  - the catalogue: its sources, broken files and folder changes;
  - running probes: the JSON contract, the 64 KB cap, exit codes and time limits;
  - rounds: isolation (a probe that hangs never delays a health round) and no overlap;
  - readings and history, including the hourly roll-up;
  - schedules, and the role each request requires;
  - extension checks (good, broken, too new), add and remove, and settings;
  - actions starting runs.
- **Seam 2, the window's state tests.** These use the existing harness that draws the window, clicks by key and checks state and the requests sent. Prior art: the role-hidden button and Servers page tests. This seam covers:
  - the Probes section's rows, and its buttons for each role;
  - the probe editor;
  - the Schedules section;
  - the sidebar's extension entries and fallback icon;
  - each widget on an extension page;
  - the settings form with its suggestions.
- **Seam 3, the Minecraft scripts run for real.** They run against a fake RCON server started by the test (a local listener that speaks the RCON packet format). This seam covers:
  - logging in with the password from a test `server.properties`;
  - reading `list` and `/tick query`;
  - the broadcast flag;
  - "not answering" when nothing listens.
- Beyond the seams: the extension's playbooks pass the syntax check, as every playbook does. Snapshot scenes with made-up data cover the new sections and the extension page for visual review. A manual check on the owner's Minecraft server happens only with their permission.

## Out of Scope

- Windows hosts: probes are ready for scripts per system, but there's no PowerShell runner yet, and the health check, ABOM scan, Yggdrasil's key and playbooks have no Windows versions.
- Alerts (Needs you) raised by probes or extensions.
- A live, type-and-see console.
- Custom widgets, or any extension code running in the window.
- Downloading or sharing extensions; there's no registry.
- Extensions changing built-in pages, such as adding columns to Hosts.
- Editing built-in or extension probes in the window.
- Several Minecraft servers on one host.
- RCON over the network, or storing RCON passwords.
- Yggdrasil editing a game server's files.
- Closing the RCON port in a host's firewall (a separate task).
- Turning on Ansible pipelining, which would stop playbooks' temporary module copies on hosts.
- Tick figures for Minecraft versions without `/tick query` (before 1.20.3).

## Further Notes

- Build order: probes, then extension pages, then the Minecraft extension (ADR 0011, then ADR 0010).
- The owner's server, at planning time:
  - vanilla Minecraft 26.3 (hardcore), run as its own user in a `screen` session from a folder in that user's home;
  - a backup copy holds a second `server.properties`, which is why the server folder comes from the running process and is never found by searching for files;
  - cron stops it nightly before 05:00, and a watchdog restarts it every 15 minutes, so failed readings around then are expected and must stay quiet;
  - RCON is on, at its default port 25575;
  - `broadcast-rcon-to-ops=true`;
  - Python 3.14 is installed, and no RCON tool is.
- The planning decisions were taken in a grilling session (33 questions). The words are in `GLOSSARY.md` (Probe, Reading, Extension); the decisions with lasting reasons are in ADR 0010 and ADR 0011.
