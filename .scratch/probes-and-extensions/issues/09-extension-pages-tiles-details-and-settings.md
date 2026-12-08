# 09: Extension pages: tiles, details, notice and settings

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Each extension gets a sidebar entry after the built-in pages, below a divider, in name order, with its icon (a plain fallback when it's missing or invalid). Its page is drawn from its manifest with the simpler widgets: stat tiles (a value from a reading, optionally "of" another), details (named values from a reading) and a notice (a line shown while a reading's value says so), every value as plain text. Admins get Settings on the page: the extension's hosts and its settings fields (the playbook run form's field kinds), with suggestions from its probes (run when Settings opens) and from scan data. The extension's probes use its hosts unless an admin sets their own on Schedules.

**Blocked by:** 03 (Check now: a probe runs and reports), 08 (Adding extensions)

**Status:** done

- [x] Extension entries show after a divider, in name order, with their icons or the fallback.
- [x] Tiles, details and a notice show the latest readings, and a failed reading shows as failed.
- [x] Admins can open Settings, see suggestions, and save hosts and values; others can't, and the service refuses their requests.
- [x] Values that came from hosts are always shown as plain text.
- [x] Tests at seam 1 (page data, settings, roles) and seam 2 (sidebar, each widget, the settings form), with the made-up test extension.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. The service serves each loaded extension's page (`ExtensionPage`: manifest, settings, the latest readings of its probes) and takes its settings from admins (`SetExtensionSettings`: only its own settings, required ones filled, choices from its list), stored in the `extension_settings` setting and cleared on remove. `ExtensionSuggestions` (admins) suggests hosts whose latest scan found a port from the manifest's `hosts.listening`, and runs its suggesting probes on the hosts asked about; a probe named only by `suggest` never runs on a schedule (`settings_only`). Its probes run on the extension's hosts unless one has hosts of its own on Schedules (`extension_hosts`), and get every setting as `YGG_<NAME>` / `YGG["<name>"]`. The window (`ygg-ui/src/extensions.rs`) adds the sidebar rows below a line (icons made once per body; a puzzle piece without one), the page for one host at a time (a list when it has several), and Settings. A missing icon file now loads with the plain icon (the spec's sidebar rule); an icon that isn't plain shapes still stops the extension loading (ticket 08). Tables and charts render nothing until ticket 10. Screenshots: `YGG_SNAP_FIXTURE=1 target/debug/yggdrasil-gui --snap x.png --scene extension` (`YGG_SNAP_HOST=192.0.2.11`, `YGG_SNAP_DIALOG=settings`).
