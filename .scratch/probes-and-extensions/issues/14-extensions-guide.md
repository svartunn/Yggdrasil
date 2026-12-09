# 14: Extensions guide

Part of the probes and extensions spec (`../spec.md`).

**What to build:** Document extensions as a building block: a docs page (the folder, the manifest reference with every widget, settings and suggestions, actions, adding, checking and removing, format versions), the extension part of the `yggdrasil-probes` agent skill, user guide sections with screenshots from made-up data, and the README's feature list. The Minecraft extension is the worked example.

**Blocked by:** 13 (Minecraft commands), 15 (Operators set only a playbook's own variables)

**Status:** done

- [x] The docs page covers writing an extension from scratch, with the Minecraft extension as the example.
- [x] The skill tells an agent how to write, check and test an extension.
- [x] The user guide shows an extension page with made-up data, the PDF is rebuilt, and the README lists extensions.

## Comments

- 2026-12-08: Done on branch `probes-and-extensions`. `docs/workflows/extensions.md` now opens with "Writing one, step by step" (nine steps through the Minecraft extension's files), shows its real folder and manifest, and gained Widgets (each widget, what it shows, how values read), Its actions (who, what a run gets, writing the command out, streaming helpers, reporting) and Format versions; What it brings points to them rather than repeating them. The `yggdrasil-probes` skill covers probes and extensions now (its description too): a section on the folder, icon, an extension's probes, its actions' playbooks (settings as unsafe extra variables, commands written out, every variable in the form, admin for free text, shared code kept the same by a test) and how to check and test one. The user guide gained an Extensions section after Probes (what one is, a task table, its page, setting one up, removing one) with two screenshots from the made-up "Game server" extension (`--scene extension`, and `YGG_SNAP_DIALOG=settings`), scaled to 1400 pixels like the others; its Roles table and opening paragraph mention them, its README lists the scene and how the images are scaled, and the PDF is rebuilt (25 pages). The README lists Extensions among the features and links the docs page and the skill.
