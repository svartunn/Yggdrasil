# 09: Extension pages: tiles, details, notice and settings

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Each extension gets a sidebar entry after the built-in pages, below a divider, in name order, with its icon (a plain fallback when it's missing or invalid). Its page is drawn from its manifest with the simpler widgets: stat tiles (a value from a reading, optionally "of" another), details (named values from a reading) and a notice (a line shown while a reading's value says so), every value as plain text. Admins get Settings on the page: the extension's hosts and its settings fields (the playbook run form's field kinds), with suggestions from its probes (run when Settings opens) and from scan data. The extension's probes use its hosts unless an admin sets their own on Schedules.

**Blocked by:** 03 (Check now: a probe runs and reports), 08 (Adding extensions)

**Status:** ready-for-agent

- [ ] Extension entries show after a divider, in name order, with their icons or the fallback.
- [ ] Tiles, details and a notice show the latest readings, and a failed reading shows as failed.
- [ ] Admins can open Settings, see suggestions, and save hosts and values; others can't, and the service refuses their requests.
- [ ] Values that came from hosts are always shown as plain text.
- [ ] Tests at seam 1 (page data, settings, roles) and seam 2 (sidebar, each widget, the settings form), with the made-up test extension.
