//! Playbooks: the ones found in the playbook directories, and a form to run one.

use std::borrow::Cow;

use rune::{El, ScrollSpec, col, row, text};
use rune::TextEdit;
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, IconButton, IconButtonVariant, Kit, Select, SelectAppearance, Switch, Table, TableColumn, TextArea, TextInput};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::run::{RunKind, RunOptions};
use ygg_core::schedule::{SystemJob, describe};
use ygg_ipc::{Password, PlaybookInfo, ProbeDetail, ProbeInfo, ProbeSource, StartRun};

use crate::data::Cmd;
use crate::{PageView, RunForm, State, rows, theme};

fn name(p: &PlaybookInfo) -> String {
    p.path.file_stem().map_or_else(|| p.path.display().to_string(), |s| s.to_string_lossy().into_owned())
}

/// The playbook editor: the file's text, and how saving went. Also writes a
/// new playbook, which has a name instead of a file until it's created.
pub struct Editor {
    pub path: std::path::PathBuf,
    /// A new playbook: what to call it (its file name comes from it).
    pub name: Option<TextEdit>,
    pub text: TextEdit,
    /// As opened, to know whether anything changed.
    pub original: String,
    /// Waiting for the check (and save).
    pub saving: bool,
    /// The check found these and nothing was saved: keep editing or save anyway.
    pub problems: Option<Vec<String>>,
    /// Cancel was pressed with changes: press again to throw them away.
    pub confirm_discard: bool,
    /// Which opening this is (`crate::opening`): keys the text's scroll area.
    pub opened: u64,
}

impl Editor {
    /// Opens at the top with the dialog itself focused, not the text: with
    /// the caret in it (at the end), the input method's reports would scroll
    /// the text to the caret and keep it there.
    pub fn new(path: std::path::PathBuf, text: String) -> Self {
        Editor { path, name: None, text: TextEdit::new(text.clone()), original: text, saving: false, problems: None, confirm_discard: false, opened: crate::opening() }
    }

    /// A new playbook: a name and its text, both empty. The name has the
    /// caret: it isn't in a scroll area, so nothing gets pulled back to it.
    pub fn create() -> Self {
        let mut name = TextEdit::new("");
        name.focused = true;
        Editor {
            path: std::path::PathBuf::new(),
            name: Some(name),
            text: TextEdit::new(""),
            original: String::new(),
            saving: false,
            problems: None,
            confirm_discard: false,
            opened: crate::opening(),
        }
    }

    fn changed(&self) -> bool {
        self.text.text != self.original || self.name.as_ref().is_some_and(|n| !n.text.trim().is_empty())
    }

    /// A new one has a name that makes a file name, and some text.
    fn ready(&self) -> bool {
        self.name.as_ref().is_none_or(|n| ygg_core::playbook_file_name(&n.text).is_ok() && !self.text.text.trim().is_empty())
    }
}

fn editor(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(ed) = &s.playbook_editor else { return };
    let mut body = col().w_full().px(16.0).pb(16.0).gap(10.0);
    body = match &ed.name {
        // A new one: its name, and the file that makes.
        Some(name) => {
            let folder = s
                .app_status
                .as_ref()
                .and_then(|st| st.ansible.playbook_dirs.iter().find(|d| !d.builtin))
                .map_or_else(|| "your playbook folder".to_owned(), |d| d.path.display().to_string());
            let (line, ink) = match ygg_core::playbook_file_name(&name.text) {
                Ok(file) => (format!("Saved as {file} in {folder}."), theme::muted()),
                Err(_) if name.text.trim().is_empty() => {
                    ("Its words become the file name: \"Restart Plex server\" is saved as restart-plex-server.yaml.".to_owned(), theme::muted())
                }
                Err(e) => (e, theme::color(theme::EMBER)),
            };
            body.child(labeled(
                k,
                "Name",
                TextInput::new(name)
                    .label("Name")
                    .placeholder("What it does, e.g. Restart Plex server")
                    .on_edit(|s: &mut State| match s.playbook_editor.as_mut().and_then(|e| e.name.as_mut()) {
                        Some(n) => n,
                        None => &mut s.spare_edit,
                    })
                    .on_change(|s: &mut State, _| {
                        if let Some(e) = s.playbook_editor.as_mut() {
                            e.confirm_discard = false;
                        }
                    })
                    .build(k)
                    .w_full()
                    .key("playbook-name"),
            ))
            .child(text(line).font(k.ty.text_small).color(ink).wrap_anywhere().key("playbook-file"))
        }
        None => body.child(text(ed.path.display().to_string()).font(k.ty.mono).color(theme::muted()).wrap_anywhere()),
    };
    body = body
        .child(
            TextArea::new(&ed.text)
                .label("Playbook")
                .placeholder(if ed.name.is_some() { "Paste the playbook's YAML here" } else { "" })
                .rows(26)
                .max_height(560.0)
                .on_edit(|s: &mut State| match s.playbook_editor.as_mut() {
                    Some(e) => &mut e.text,
                    None => &mut s.spare_edit,
                })
                .on_change(|s: &mut State, _| {
                    if let Some(e) = s.playbook_editor.as_mut() {
                        e.problems = None;
                        e.confirm_discard = false;
                    }
                })
                .build(k)
                .w_full()
                .key(format!("playbook-text-{}", ed.opened)),
        )
        .child(
            text(if ed.name.is_some() {
                "YAML: indent with spaces. Save checks it first (the YAML, then ansible-playbook --syntax-check) and saves it only if it passes."
            } else {
                "YAML: indent with spaces. Save checks it first (the YAML, then ansible-playbook --syntax-check) and keeps the previous version."
            })
            .font(k.ty.text_xsmall)
            .color(theme::muted())
            .wrap(),
        );
    if let Some(problems) = &ed.problems {
        let ember = theme::color(theme::EMBER);
        let mut box_ = col()
            .key("playbook-problems")
            .w_full()
            .gap(6.0)
            .padding(12.0)
            .radius(k.radius.md)
            .fill(theme::panel())
            .child(text("It doesn't pass the check, so it wasn't saved:").font(k.ty.ui_medium).color(ember));
        for p in problems {
            box_ = box_.child(text(p.clone()).font(k.ty.mono).color(k.c.text_base).wrap_anywhere());
        }
        let mut choices = row().w_full().gap(8.0).justify_end().child(
            Button::new("Keep editing")
                .variant(ButtonVariant::Ghost)
                .on_press(|s: &mut State| {
                    if let Some(e) = s.playbook_editor.as_mut() {
                        e.problems = None;
                    }
                })
                .build(k)
                .key("playbook-keep-editing"),
        );
        // A new playbook is saved only once it passes.
        if ed.name.is_none() {
            choices = choices.child(
                Button::new("Save anyway").variant(ButtonVariant::Danger).on_press(|s: &mut State| save(s, true)).build(k).key("playbook-force"),
            );
        }
        box_ = box_.child(choices);
        body = body.child(box_);
    }
    let changed = ed.changed();
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .center_y()
            .child(if ed.confirm_discard {
                text("Throw away your changes?").font(k.ty.ui).color(theme::color(theme::GOLD))
            } else {
                text(String::new())
            })
            .child(
                Button::new(if ed.confirm_discard { "Discard changes" } else { "Cancel" })
                    .variant(if ed.confirm_discard { ButtonVariant::Danger } else { ButtonVariant::Ghost })
                    .on_press(|s: &mut State| {
                        let close = match s.playbook_editor.as_mut() {
                            Some(e) if e.changed() && !e.confirm_discard => {
                                e.confirm_discard = true;
                                false
                            }
                            _ => true,
                        };
                        if close {
                            s.playbook_editor = None;
                        }
                    })
                    .build(k)
                    .key("playbook-cancel"),
            )
            .child(
                Button::new(if ed.saving { "Checking…" } else { "Save" })
                    .variant(if ed.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                    .disabled(ed.saving || !changed || ed.problems.is_some() || !ed.ready())
                    .on_press(|s: &mut State| save(s, false))
                    .build(k)
                    .key("playbook-save"),
            ),
    );
    let title = match &ed.name {
        Some(_) => "New playbook".to_owned(),
        None => format!("Edit {}", ed.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
    };
    Dialog::new("playbook-editor", title)
        .open(true)
        .fit()
        .width(960.0)
        // Closing it with the ✕ or Escape works like Cancel: changes ask first.
        .on_close(|s: &mut State| match s.playbook_editor.as_mut() {
            Some(e) if e.changed() && !e.confirm_discard => e.confirm_discard = true,
            _ => s.playbook_editor = None,
        })
        .child(body)
        .build(k, layer);
}

fn save(s: &mut State, force: bool) {
    let Some(e) = s.playbook_editor.as_mut() else { return };
    if !e.ready() {
        return;
    }
    e.saving = true;
    if force {
        e.problems = None;
    }
    let text = e.text.text.clone();
    let cmd = match &e.name {
        Some(name) => Cmd::CreatePlaybook { name: name.text.trim().to_owned(), text },
        None => Cmd::SavePlaybook { path: e.path.clone(), text, force },
    };
    s.send(cmd);
}

/// "Delete <playbook>?": what goes, and where its copy is kept.
fn delete_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(path) = &s.playbook_delete else { return };
    let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let title = s.playbooks.iter().find(|p| &p.path == path).and_then(|p| p.title.clone()).unwrap_or_else(|| file.clone());
    let dir = path.parent().map(|d| d.display().to_string()).unwrap_or_default();
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text(format!("Deletes {file} from {dir}. A copy is kept there as .{file}.deleted, so it can be restored."))
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap_anywhere(),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .pt(4.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|s: &mut State| s.playbook_delete = None)
                        .build(k)
                        .key("playbook-delete-cancel"),
                )
                .child(crate::hosts::red_button(k, "Delete playbook", "playbook-delete-confirm", false, true, |s: &mut State| {
                    if let Some(p) = s.playbook_delete.clone() {
                        s.send(Cmd::DeletePlaybook(p));
                    }
                })),
        );
    Dialog::new("playbook-delete", format!("Delete {title}?"))
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.playbook_delete = None)
        .child(body)
        .build(k, layer);
}

/// The `i`th playbook the table shows (after the search).
fn shown(s: &State, i: usize) -> Option<&PlaybookInfo> {
    s.playbooks_shown.get(i).and_then(|&j| s.playbooks.get(j))
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let kit = k.clone();
    let table = Table::new(
        |s: &State| &s.playbooks_table,
        |s: &mut State| &mut s.playbooks_table,
        |s: &State| s.playbooks_shown.len(),
        |s: &State, i| Cow::Owned(shown(s, i).map(|p| p.path.display().to_string()).unwrap_or_default()),
    )
    .name("Playbooks")
    .style(theme::table_style(k))
    // What it does, then its file (the folder is on the Status page).
    .column(TableColumn::new("title", "Playbook").flex(1.0).min(140.0))
    .column(TableColumn::new("file", "File").flex(1.0).min(140.0))
    .cell(move |s: &State, i, col| {
        let Some(p) = shown(s, i) else { return rows::text(&kit, "") };
        match col {
            "title" => rows::text(&kit, p.title.clone().unwrap_or_else(|| name(p))),
            _ => {
                let file = p.path.file_name().map_or_else(|| p.path.display().to_string(), |f| f.to_string_lossy().into_owned());
                // An extension's: read-only, and whose it is.
                rows::muted(&kit, match &p.extension {
                    Some(from) => format!("{file} ({from} extension)"),
                    None => file,
                })
            }
        }
    })
    .on_select(|s: &mut State, id, _| {
        // A playbook that logs in with a typed password turns the password field on.
        s.form.error = None;
        // Extra variables were meant for the playbook that was selected.
        s.form.extra.clear();
        s.form.open_choice = None;
        if s.playbooks.iter().any(|p| p.path.display().to_string() == id && p.asks_password) {
            s.form.ask_pass = true;
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);

    let table_frame = col()
        .key("playbooks-frame")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(table);

    let mut overlays = Vec::new();
    editor(s, k, &mut overlays);
    delete_dialog(s, k, &mut overlays);
    probe_editor(s, k, &mut overlays);
    probe_delete_dialog(s, k, &mut overlays);
    let actions = s.can_admin().then(|| {
        Button::new("New playbook…")
            .on_press(|s: &mut State| {
                s.playbook_notice = None;
                s.playbook_editor = Some(Editor::create());
            })
            .build(k)
            .key("playbook-new")
    });
    if s.playbooks.is_empty() && s.loaded {
        let main = col().w_full().gap(18.0).child(probes_section(s, k)).child(
            text(if s.can_admin() {
                "No playbooks yet. Create one with New playbook…, or add a folder of them with: yggdrasil playbook dirs add <path>"
            } else {
                "No playbooks yet. Add a folder of them with: yggdrasil playbook dirs add <path>"
            })
            .font(k.ty.ui)
            .color(theme::muted()),
        );
        return PageView { main, actions, inspector: None, overlays };
    }
    let main = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(12.0)
        .child(probes_section(s, k))
        .child(crate::search_box(k, &s.playbooks_search, "Search playbooks by name", "playbooks-search", |s| &mut s.playbooks_search, State::refilter))
        .child(match &s.playbook_notice {
            Some(n) => text(n.clone()).font(k.ty.ui).color(theme::color(theme::MINT)).wrap().key("playbook-notice"),
            None => text(String::new()),
        })
        .child(table_frame);
    // The run form on the right: its fields scroll (a playbook with many is taller
    // than the window) and Run stays at the bottom, always in view.
    let mut inspector = col().key("run-panel").w_full().h_full().min_h(0.0).child(
        col()
            .key("run-form-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec { stick_bottom: false })
            .child(form(s, k, &mut overlays)),
    );
    if let Some(path) = selected(s).filter(|p| s.can(crate::extensions::run_access(s, &p.path))).map(|p| p.path.clone()) {
        inspector = inspector.child(
            col().key("run-zone").w_full().px(18.0).py(14.0).child(
                Button::new("Run")
                    .variant(ButtonVariant::Contrast)
                    .on_press(move |s: &mut State| run(s, path.clone()))
                    .build(k)
                    .w_full()
                    .key("run"),
            ),
        );
    }
    PageView { main, actions, inspector: Some(inspector), overlays }
}

/// The Probes section: every short script Yggdrasil streams to hosts over SSH
/// (ADR 0011), laid out like the built-in jobs on the Schedules page.
fn probes_section(s: &State, k: &Kit) -> El {
    let mut heading = row().w_full().gap(8.0).center_y().child(text("Probes").font(crate::theme::heading()).color(k.c.text_base));
    if s.can_admin() {
        heading = heading.child(
            IconButton::new(&crate::hosts::PLUS)
                .variant(IconButtonVariant::Ghost)
                .label("New probe")
                .help("New probe")
                .on_press(|s: &mut State| s.probe_editor = Some(ProbeEditor::create()))
                .build(k)
                .key("probe-new"),
        );
    }
    let mut list = col().key("probes").w_full().gap(10.0).child(heading);
    for p in &s.probes {
        list = list.child(probe_row(s, k, p));
    }
    list
}

fn probe_row(s: &State, k: &Kit, p: &ProbeInfo) -> El {
    let open = s.probe_open.as_deref() == Some(p.id.as_str());
    let mut about = col()
        .grow(1.0)
        .shrink()
        .gap(3.0)
        .child(text(p.name.clone()).font(k.ty.ui_medium).color(k.c.text_base))
        .child(text(p.about.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap())
        .child(text(timing(s, p)).font(k.ty.ui).color(k.c.text_base).wrap());
    if p.on_runs {
        about = about.child(text("Recorded on Runs, with its log.").font(k.ty.ui).color(theme::muted()).key(format!("probe-{}-runs", p.id)));
    }
    if p.source != ProbeSource::BuiltIn {
        let last = match p.last_round {
            Some(r) => format!("{} of {} answered, {} ago.", r.answered, crate::theme::count(r.of as usize, "host", "hosts"), short_duration(now_unix().saturating_sub(r.at))),
            None => "No rounds yet.".to_owned(),
        };
        about = about.child(text(last).font(k.ty.ui).color(theme::muted()).key(format!("probe-{}-last", p.id)));
    }
    if let Some(problem) = &p.problem {
        about = about.child(
            text(format!("Can't run: {problem}"))
                .font(k.ty.ui)
                .color(theme::color(theme::EMBER))
                .wrap()
                .key(format!("probe-{}-problem", p.id)),
        );
    }
    let id = p.id.clone();
    let header = row()
        .key(format!("probe-{}", p.id))
        .role("button")
        .label(p.name.clone())
        .focusable(true)
        .w_full()
        .gap(16.0)
        .center_y()
        .on_press(move |s: &mut State| toggle_probe(s, &id))
        .child(about)
        .child(text(if open { "Hide script" } else { "Show script" }).font(k.ty.ui).color(theme::muted()));
    let mut card = col()
        .w_full()
        .gap(10.0)
        .padding(14.0)
        .radius(k.radius.md)
        // An outline on the page, like the Schedules page's built-in jobs.
        .border(1.0, theme::color(theme::LINE))
        .child(k.interactive(header));
    if open {
        if let Some(Ok(probe)) = &s.probe_script {
            card = card.child(readings_list(s, k, probe));
        }
        let mut actions = row().gap(8.0);
        // Check now: operators and admins, on a probe of theirs that can run.
        if p.source != ProbeSource::BuiltIn && p.problem.is_none() && s.can_operate() {
            let id = p.id.clone();
            let checking = s.probe_checking.as_deref() == Some(p.id.as_str());
            actions = actions.child(
                Button::new(if checking { "Checking…" } else { "Check now" })
                    .disabled(checking)
                    .on_press(move |s: &mut State| {
                        s.probe_checking = Some(id.clone());
                        s.probe_check_error = None;
                        s.send(Cmd::CheckProbe(id.clone()));
                    })
                    .build(k)
                    .key("probe-check"),
            );
        }
        // Edit and Delete: admins, on their own probes.
        if p.source == ProbeSource::Yours && s.can_admin() {
            if let Some(Ok(probe)) = &s.probe_script {
                let (id, script) = (p.id.clone(), probe.script.clone());
                actions = actions.child(
                    Button::new("Edit")
                        .on_press(move |s: &mut State| s.probe_editor = Some(ProbeEditor::edit(&id, &script)))
                        .build(k)
                        .key("probe-edit"),
                );
            }
            let (id, name) = (p.id.clone(), p.name.clone());
            actions = actions.child(crate::hosts::red_button(k, "Delete…", "probe-delete", false, true, move |s: &mut State| {
                s.probe_delete = Some((id.clone(), name.clone()));
            }));
        }
        card = card.child(actions);
        if let Some(e) = &s.probe_check_error {
            card = card.child(text(format!("Couldn't check it: {e}")).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("probe-check-error"));
        }
        card = card.child(match &s.probe_script {
            Some(Ok(probe)) => col()
                .key("probe-script")
                .w_full()
                .max_h(320.0)
                .scroll(ScrollSpec { stick_bottom: false })
                .child(text(probe.script.clone()).font(k.ty.mono).color(k.c.text_base).wrap_anywhere()),
            Some(Err(e)) => text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap(),
            None => text("Reading it…").font(k.ty.ui).color(theme::muted()),
        });
    }
    card
}

/// Writing or editing one of your probes.
pub struct ProbeEditor {
    /// The probe being edited; `None` for a new one, named in `name`.
    pub id: Option<String>,
    pub name: TextEdit,
    pub text: TextEdit,
    /// What the check found, when Save didn't save.
    pub problems: Vec<String>,
    pub saving: bool,
    /// Which opening this is (`crate::opening`): keys the text's scroll area.
    pub opened: u64,
}

/// What a new probe starts from: a header that passes the check, to fill in.
const NEW_PROBE: &str = "#!/bin/sh
# ---
# yggdrasil_probe: 1
# name: New probe
# about: What it reports, in a sentence.
# every: 15m
# timeout: 20s
# interpreter: sh
# ---
# Print one JSON object of named values, like {\"temp\": 31}. It runs as the
# host's login; its host and name are in $YGG_HOST and $YGG_NAME.
echo '{}'
";

impl ProbeEditor {
    pub fn create() -> Self {
        let mut name = TextEdit::new("");
        name.focused = true;
        ProbeEditor { id: None, name, text: TextEdit::new(NEW_PROBE), problems: Vec::new(), saving: false, opened: crate::opening() }
    }

    pub fn edit(id: &str, script: &str) -> Self {
        ProbeEditor { id: Some(id.to_owned()), name: TextEdit::new(id), text: TextEdit::new(script), problems: Vec::new(), saving: false, opened: crate::opening() }
    }
}

fn probe_editor(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(ed) = &s.probe_editor else { return };
    let mut body = col().w_full().px(16.0).pb(16.0).gap(10.0);
    if ed.id.is_none() {
        body = body.child(labeled(
            k,
            "Name",
            TextInput::new(&ed.name)
                .label("Name")
                .placeholder("Its file's name: lowercase letters, digits, - and _, like disk-temp")
                .on_edit(|s: &mut State| match s.probe_editor.as_mut() {
                    Some(e) => &mut e.name,
                    None => &mut s.spare_edit,
                })
                .build(k)
                .w_full()
                .key("probe-editor-name"),
        ));
    }
    body = body
        .child(
            TextArea::new(&ed.text)
                .label("Probe")
                .rows(22)
                .max_height(520.0)
                .on_edit(|s: &mut State| match s.probe_editor.as_mut() {
                    Some(e) => &mut e.text,
                    None => &mut s.spare_edit,
                })
                .on_change(|s: &mut State, _| {
                    if let Some(e) = s.probe_editor.as_mut() {
                        e.problems.clear();
                    }
                })
                .build(k)
                .w_full()
                .key(format!("probe-editor-text-{}", ed.opened)),
        )
        .child(
            text("Save checks its header and its syntax first, and saves only if both pass. The version before is kept.")
                .font(k.ty.text_small)
                .color(theme::muted())
                .wrap(),
        );
    if !ed.problems.is_empty() {
        let mut problems = col().key("probe-editor-problems").w_full().gap(4.0);
        for problem in &ed.problems {
            problems = problems.child(text(problem.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap_anywhere());
        }
        body = body.child(problems);
    }
    let unnamed = ed.id.is_none() && ed.name.text.trim().is_empty();
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.probe_editor = None).build(k).key("probe-editor-cancel"))
            .child(
                Button::new(if ed.saving { "Checking…" } else { "Save" })
                    .variant(ButtonVariant::Contrast)
                    .disabled(ed.saving || unnamed)
                    .on_press(|s: &mut State| {
                        let Some(e) = s.probe_editor.as_mut() else { return };
                        e.saving = true;
                        e.problems.clear();
                        let (id, create) = match &e.id {
                            Some(id) => (id.clone(), false),
                            None => (e.name.text.trim().to_owned(), true),
                        };
                        let text = e.text.text.clone();
                        s.send(Cmd::SaveProbe { id, text, create });
                    })
                    .build(k)
                    .key("probe-editor-save"),
            ),
    );
    let title = match &ed.id {
        Some(id) => format!("Edit {id}"),
        None => "New probe".to_owned(),
    };
    Dialog::new("probe-editor", title).open(true).fit().width(720.0).on_close(|s: &mut State| s.probe_editor = None).child(body).build(k, layer);
}

fn probe_delete_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some((_, name)) = &s.probe_delete else { return };
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text("Its script is kept, hidden, beside your probes, so it can be restored. Where it runs, its readings and its history go.")
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .pt(4.0)
                .justify_end()
                .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.probe_delete = None).build(k).key("probe-delete-cancel"))
                .child(crate::hosts::red_button(k, "Delete probe", "probe-delete-confirm", false, true, |s: &mut State| {
                    if let Some((id, _)) = s.probe_delete.take() {
                        if s.probe_open.as_deref() == Some(id.as_str()) {
                            s.probe_open = None;
                            s.probe_script = None;
                        }
                        s.send(Cmd::DeleteProbe(id));
                    }
                })),
        );
    Dialog::new("probe-delete", format!("Delete {name}?")).open(true).fit().width(460.0).on_close(|s: &mut State| s.probe_delete = None).child(body).build(k, layer);
}

/// Each host's latest reading: its values, or why it failed.
fn readings_list(s: &State, k: &Kit, probe: &ProbeDetail) -> El {
    let mut list = col().key("probe-readings").w_full().gap(6.0);
    if probe.readings.is_empty() {
        let none = if probe.info.source == ProbeSource::BuiltIn { "Its results are on the Hosts and Security pages." } else { "No readings yet." };
        return list.child(text(none).font(k.ty.ui).color(theme::muted()));
    }
    let now = now_unix();
    for r in &probe.readings {
        let host = s.hosts.iter().find(|h| h.ip == r.ip).map_or_else(|| r.ip.to_string(), ToString::to_string);
        let (what, color) = match (&r.values, &r.error) {
            (Some(values), _) => (values_text(values), k.c.text_base),
            (None, Some(e)) => (format!("Failed: {e}"), theme::color(theme::EMBER)),
            (None, None) => ("Nothing to report".to_owned(), theme::muted()),
        };
        list = list.child(
            row()
                .key(format!("reading-{}", r.ip))
                .w_full()
                .gap(12.0)
                .child(text(host).font(k.ty.ui_medium).color(k.c.text_base))
                .child(col().grow(1.0).shrink().child(text(what).font(k.ty.ui).color(color).wrap()))
                .child(text(format!("{} ago", short_duration(now.saturating_sub(r.at)))).font(k.ty.text_xsmall).color(theme::muted())),
        );
    }
    list
}

/// `{"sda": 31, "model": "WD"}` → `sda 31, model WD`.
fn values_text(values: &serde_json::Map<String, serde_json::Value>) -> String {
    if values.is_empty() {
        return "Nothing to report".into();
    }
    let value = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    values.iter().map(|(name, v)| format!("{name} {}", value(v))).collect::<Vec<_>>().join(", ")
}

/// Opens a probe's script, or closes it when it's the one open.
fn toggle_probe(s: &mut State, id: &str) {
    s.probe_script = None;
    s.probe_check_error = None;
    if s.probe_open.as_deref() == Some(id) {
        s.probe_open = None;
    } else {
        s.probe_open = Some(id.to_owned());
        s.send(Cmd::OpenProbe(id.to_owned()));
    }
}

/// Where a probe comes from and how often it runs: a built-in runs with its
/// job, at the job's timing; yours, as its header suggests.
fn timing(s: &State, p: &ProbeInfo) -> String {
    match (p.source, p.job) {
        (_, Some(job)) => {
            let when = s.system_schedules.iter().find(|v| v.job == job).map_or_else(
                || "Its timing is on the Schedules page".to_owned(),
                |v| if v.timing.enabled { describe(&v.timing.cron).unwrap_or_else(|_| v.timing.cron.clone()) } else { "Off".into() },
            );
            match job {
                SystemJob::Health => format!("Built in. {when}."),
                SystemJob::Vulns => format!("Built in, with the vulnerability check. {when}."),
            }
        }
        (ProbeSource::BuiltIn, None) => "Built in.".into(),
        (_, None) => {
            let whose = match &p.extension {
                Some(name) => format!("From the {name} extension"),
                None => "Yours".to_owned(),
            };
            let none = p.schedule.hosts.is_empty() && p.schedule.groups.is_empty();
            match &p.extension {
                _ if p.settings_only || !none => format!("{whose}. {}", crate::schedules::probe_timing(p)),
                Some(name) => format!("{whose}. No hosts yet, so it doesn't run: pick them in Settings on the {name} page."),
                None => format!("{whose}. No hosts yet, so it doesn't run: pick them on the Schedules page."),
            }
        }
    }
}

/// The playbook picked in the table.
fn selected(s: &State) -> Option<&PlaybookInfo> {
    s.playbooks_table.selected().next().and_then(|id| s.playbooks.iter().find(|p| p.path.display().to_string() == id))
}

/// A visible label above a field (`TextInput::label` only names it for screen readers).
fn labeled(k: &Kit, label: &str, input: El) -> El {
    col().w_full().gap(4.0).child(text(label.to_owned()).font(k.ty.ui_medium).color(theme::muted())).child(input)
}

/// A setting's name on the left and its switch on the right, like the host details.
fn switch(k: &Kit, label: &str, on: bool, key: &str, toggle: fn(&mut State)) -> El {
    row()
        .w_full()
        .center_y()
        .child(text(label.to_owned()).font(k.ty.ui).color(k.c.text_base).grow(1.0).a11y_hidden())
        .child(Switch::new(on).label(label).hide_label().on_toggle(toggle).build(k).key(key.to_owned()))
}

/// A field's current value, trimmed; `None` when empty.
fn value_of(s: &State, name: &str) -> Option<String> {
    s.form.fields.get(name).map(|e| e.text.trim().to_owned()).filter(|v| !v.is_empty())
}

fn form(s: &State, k: &Kit, layer: &mut Vec<El>) -> El {
    let card = col().key("run-form").w_full().gap(14.0).padding(18.0);
    let Some(p) = selected(s) else {
        return card.child(text("Pick a playbook to run it.").font(k.ty.ui).color(theme::muted()));
    };
    // A viewer sees which playbook it is, and nothing to run it with; so does
    // an operator, for an extension's admin action.
    if !s.can(crate::extensions::run_access(s, &p.path)) {
        let why = match &p.extension {
            Some(from) if s.can_operate() => format!("Running this playbook needs an admin: it's an admin's action on the {from} page."),
            _ => "Running playbooks needs an operator or an admin.".to_owned(),
        };
        return card.child(text(name(p)).font(k.ty.body_medium).color(k.c.text_base).wrap()).child(text(why).font(k.ty.ui).color(theme::muted()).wrap().key("cannot-run"));
    }

    let mut head = row()
        .w_full()
        .center_y()
        .gap(12.0)
        .child(text(format!("Run {}", name(p))).font(k.ty.body_medium).color(k.c.text_base).grow(1.0));
    if s.can_admin() {
        let path = p.path.clone();
        head = head.child(
            Button::new("Edit")
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| s.send(Cmd::OpenPlaybook(path.clone())))
                .build(k)
                .key("playbook-edit"),
        );
        // Yggdrasil's own playbooks can't be deleted.
        if !p.builtin {
            let path = p.path.clone();
            head = head.child(
                Button::new("Delete…")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| s.playbook_delete = Some(path.clone()))
                    .build(k)
                    .key("playbook-delete"),
            );
        }
    }
    fields(card.child(head), s, k, p, layer)
}

/// The run form for `p` (on the Playbooks page, and an extension's action):
/// where it runs, its own fields, extra variables, the switches and the
/// passwords asked for, and why Run didn't start.
pub fn fields(card: El, s: &State, k: &Kit, p: &PlaybookInfo, layer: &mut Vec<El>) -> El {
    let f = &s.form;
    // What it runs: for the hosts the limit names, when it names them all by
    // IP; otherwise for any host.
    let parts: Vec<&str> = f.limit.text.split(',').map(str::trim).filter(|t| !t.is_empty()).collect();
    let ips: Vec<std::net::IpAddr> = parts.iter().filter_map(|t| t.parse().ok()).collect();
    let runs = if !ips.is_empty() && ips.len() == parts.len() { p.runs_for(ips.iter().map(|ip| s.updates_with(*ip))) } else { p.runs_for([None]) };
    let mut card = card;
    if let Some(runs) = runs {
        card = card.child(crate::hosts::runs_note(k, &runs).key("playbook-runs"));
    }
    let mut card = card
        .child(labeled(
            k,
            "Limit to",
            TextInput::new(&f.limit)
                .label("Limit to")
                .placeholder("all hosts, or names, groups, IPs (e.g. web1, lan, !db2, *.example.lan)")
                .on_edit(|s: &mut State| &mut s.form.limit)
                .build(k)
                .w_full()
                .key("limit"),
        ));

    // The playbook's own fields (its `yggdrasil_form`), each passed as `-e name=value`.
    for field in p.fields.iter().filter(|field| field.shown(|n| value_of(s, n))) {
        let label = if field.required { field.label.clone() } else { format!("{} (optional)", field.label) };
        let input = if field.kind == "choice" {
            let labels: Vec<&str> = field.choices.iter().map(|c| c.label.as_str()).collect();
            let helps: Vec<Option<&str>> = field.choices.iter().map(|c| (!c.help.is_empty()).then_some(c.help.as_str())).collect();
            let current = value_of(s, &field.name).and_then(|v| field.choices.iter().find(|c| c.value == v)).map(|c| c.label.as_str());
            let (open, toggle, choose) = (field.name.clone(), field.name.clone(), field.name.clone());
            let choices = field.choices.clone();
            Select::new(format!("field-{}", field.name), &labels)
                .details(&helps)
                .current(current)
                .placeholder("Pick one")
                .appearance(SelectAppearance::Field)
                .width(250.0)
                .open(f.open_choice.as_deref() == Some(open.as_str()))
                .on_toggle(move |s: &mut State| {
                    s.form.open_choice = if s.form.open_choice.as_deref() == Some(toggle.as_str()) { None } else { Some(toggle.clone()) };
                })
                .on_close(|s: &mut State| s.form.open_choice = None)
                .on_choose(move |s: &mut State, label: &str, _| {
                    if let Some(c) = choices.iter().find(|c| c.label == label) {
                        s.form.fields.insert(choose.clone(), TextEdit::new(c.value.clone()));
                    }
                    s.form.open_choice = None;
                    s.form.error = None;
                })
                .build(k, layer)
        } else if field.kind == "ssh_key" {
            let chosen = f.fields.get(&field.name).map(|e| e.text.clone()).unwrap_or_default();
            let keys = s.ssh_keys.clone();
            let mut choices = row().w_full().gap(8.0).wrap();
            for key in &keys {
                let (name, key_name) = (field.name.clone(), key.clone());
                choices = choices.child(
                    Button::new(key.clone())
                        .variant(if *key == chosen { ButtonVariant::Contrast } else { ButtonVariant::Outline })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| {
                            s.form.fields.insert(name.clone(), TextEdit::new(key_name.clone()));
                        })
                        .build(k)
                        .key(format!("field-{}-{key}", field.name)),
                );
            }
            if keys.is_empty() {
                choices = choices.child(text("No public keys (.pub files) in ~/.ssh.").font(k.ty.ui).color(theme::color(theme::GOLD)));
            }
            choices
        } else {
            let name = field.name.clone();
            let empty = TextEdit::new("");
            TextInput::new(f.fields.get(&field.name).unwrap_or(&empty))
                .label(field.label.clone())
                .placeholder(field.name.clone())
                .on_edit(move |s: &mut State| s.form.fields.entry(name.clone()).or_insert_with(|| TextEdit::new("")))
                .build(k)
                .w_full()
                .key(format!("field-{}", field.name))
        };
        let mut block = col().w_full().gap(4.0).child(labeled(k, &label, input));
        // A dropdown says what the chosen option does ("Runs: docker compose up -d").
        if let Some(c) = value_of(s, &field.name).and_then(|v| field.choices.iter().find(|c| c.value == v)).filter(|c| !c.help.is_empty()) {
            block = block.child(text(format!("Runs: {}", c.help)).font(k.ty.text_xsmall).color(theme::muted()).wrap());
        }
        if !field.help.is_empty() {
            block = block.child(text(field.help.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap());
        }
        card = card.child(block);
    }

    // Anything else, as `-e` takes it; the playbook says which variables it reads.
    let mut extra = col().w_full().gap(4.0).child(labeled(
        k,
        "Extra variables (optional)",
        TextInput::new(&f.extra)
            .label("Extra variables")
            .placeholder("key=value key2=value2, or JSON")
            .on_edit(|s: &mut State| &mut s.form.extra)
            .build(k)
            .w_full()
            .key("extra-vars"),
    ));
    let small = |t: String| text(t).font(k.ty.text_xsmall).color(theme::muted()).wrap();
    extra = extra.child(
        text("Same as -e; these win over the fields above.")
            .font(k.ty.text_xsmall)
            .color(k.c.text_faint)
            .wrap()
            .help("Same as -e: key=value pairs separated by spaces, or JSON for values with spaces or lists. These win over the fields above."),
    );
    if !p.vars_help.is_empty() {
        extra = extra.child(small("This playbook also reads:".into()));
        for v in &p.vars_help {
            extra = extra.child(
                row()
                    .w_full()
                    .gap(10.0)
                    .child(text(v.name.clone()).font(k.ty.mono).color(k.c.text_base))
                    .child(small(v.help.clone()).grow(1.0)),
            );
        }
    }
    card = card.child(extra);

    card = card
        .child(
            col()
                .w_full()
                .gap(10.0)
                .child(switch(k, "Dry run (check)", f.check, "check", |s| s.form.check ^= true))
                .child(switch(k, "Show diffs", f.diff, "diff", |s| s.form.diff ^= true))
                .child(switch(k, "Use sudo", f.become_, "become", |s| s.form.become_ ^= true))
                .child(switch(k, "Ask SSH password", f.ask_pass, "ask-pass", |s| s.form.ask_pass ^= true))
                .child(switch(k, "Ask sudo password", f.ask_become_pass, "ask-become", |s| s.form.ask_become_pass ^= true)),
        );

    if f.ask_pass {
        card = card.child(labeled(
            k,
            "SSH password",
            TextInput::new(&f.ssh_password)
                .secure()
                .label("SSH password")
                .placeholder(if p.asks_password {
                    "The password for the account it signs in as; never stored"
                } else {
                    "Used only if a host refuses the key; never stored"
                })
                .on_edit(|s: &mut State| &mut s.form.ssh_password)
                .build(k)
                .w_full()
                .key("ssh-password"),
        ));
    }
    if f.ask_become_pass {
        card = card.child(labeled(
            k,
            "Sudo password",
            TextInput::new(&f.become_password)
                .secure()
                .label("Sudo password")
                .placeholder(if f.ask_pass { "Leave empty to use the SSH password" } else { "Never stored" })
                .on_edit(|s: &mut State| &mut s.form.become_password)
                .build(k)
                .w_full()
                .key("become-password"),
        ));
    }

    if let Some(e) = &f.error {
        card = card.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("run-error"));
    }
    card
}

/// A playbook's run form in a dialog of its own, for one host (an
/// extension's action, a finding's fix): its values are `State::form`, as on
/// the Playbooks page.
pub struct RunDialog {
    pub label: String,
    pub path: std::path::PathBuf,
    /// Which opening this is (it keys the scroll area, so each starts at the top).
    pub opened: u64,
}

/// Opens a playbook's run form in a dialog, with its limit set to one host.
pub fn open_run_dialog(s: &mut State, label: String, path: std::path::PathBuf, ip: std::net::IpAddr) {
    open_run_dialog_on(s, label, path, &ip.to_string());
}

/// The same, limited to `limit` (empty: the hosts are picked in the form).
pub fn open_run_dialog_on(s: &mut State, label: String, path: std::path::PathBuf, limit: &str) {
    let asks = s.playbooks.iter().find(|p| p.path == path).is_some_and(|p| p.asks_password);
    s.form = RunForm { limit: TextEdit::new(limit), ask_pass: asks, ..RunForm::default() };
    s.run_dialog = Some(RunDialog { label, path, opened: crate::opening() });
}

/// The run dialog, when one is open: the playbook's form as on the Playbooks
/// page, and Run.
pub fn run_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(RunDialog { label, path, opened }) = &s.run_dialog else { return };
    let Some(p) = s.playbooks.iter().find(|p| &p.path == path) else { return };
    // Its lists open above the dialog.
    let mut lists = Vec::new();
    let form = fields(col().w_full().gap(14.0), s, k, p, &mut lists);
    let path = path.clone();
    let buttons = row()
        .w_full()
        .gap(8.0)
        .justify_end()
        .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.run_dialog = None).build(k).key("run-dialog-cancel"))
        .child(
            Button::new("Run")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut State| {
                    run(s, path.clone());
                    if s.form.error.is_none() {
                        s.run_dialog = None;
                    }
                })
                .build(k)
                .key("run-dialog-run"),
        );
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(14.0)
        .child(col().key(format!("run-dialog-fields-{opened}")).w_full().max_h(480.0).scroll(ScrollSpec { stick_bottom: false }).child(form))
        .child(buttons);
    Dialog::new("run-dialog", label.clone()).open(true).fit().width(560.0).on_close(|s: &mut State| s.run_dialog = None).child(body).build(k, layer);
    layer.extend(lists);
}

pub fn run(s: &mut State, path: std::path::PathBuf) {
    // The playbook's own fields, as one JSON `-e` (so values need no quoting).
    // Hidden ones (their `show_if` isn't met) are neither checked nor sent.
    // Typed text is marked unsafe, so Ansible passes it on as it is and never
    // reads `{{ }}` in it as a template; picked values (a key, one of the
    // playbook's choices) go as they are. A choice with no choices is a text box.
    let fields = s.playbooks.iter().find(|p| p.path == path).map(|p| p.fields.clone()).unwrap_or_default();
    let mut vars = serde_json::Map::new();
    for field in fields.iter().filter(|field| field.shown(|n| value_of(s, n))) {
        let Some(value) = value_of(s, &field.name) else {
            if field.required {
                s.form.error = Some(format!("{} is needed to run this.", field.label));
                return;
            }
            continue;
        };
        let picked = field.kind == "ssh_key" || (field.kind == "choice" && !field.choices.is_empty());
        let value = if picked { value.into() } else { serde_json::json!({ "__ansible_unsafe": value }) };
        vars.insert(field.name.clone(), value);
    }
    let mut extra_vars = if vars.is_empty() { Vec::new() } else { vec![serde_json::Value::Object(vars).to_string()] };
    // Typed extra variables go last, so they win (later -e beats earlier).
    match parse_extra(&s.form.extra.text) {
        Ok(Some(json)) => extra_vars.push(json),
        Ok(None) => {}
        Err(e) => {
            s.form.error = Some(e);
            return;
        }
    }

    let f = &mut s.form;
    f.error = None;
    let limit = f.limit.text.trim().to_owned();
    let ssh = (f.ask_pass && !f.ssh_password.text.is_empty()).then(|| Password::new(f.ssh_password.text.clone()));
    let become_ = if f.ask_become_pass {
        if f.become_password.text.is_empty() { ssh.clone() } else { Some(Password::new(f.become_password.text.clone())) }
    } else {
        None
    };
    // Passwords leave the form as soon as they're handed to the run.
    f.ssh_password.clear();
    f.become_password.clear();
    let start = StartRun {
        kind: RunKind::Playbook { path },
        options: RunOptions {
            limit: (!limit.is_empty()).then_some(limit),
            check: f.check,
            diff: f.diff,
            become_: f.become_,
            extra_vars,
            ..Default::default()
        },
        ssh_password: ssh,
        become_password: become_,
        retry_of: None,
    };
    s.start(start);
}

/// The Extra variables line as one `-e` JSON object: `{…}` as given, or
/// `key=value` pairs separated by spaces (values are text, as with `-e`).
pub fn parse_extra(line: &str) -> Result<Option<String>, String> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    if line.starts_with('{') {
        return match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v @ serde_json::Value::Object(_)) => Ok(Some(v.to_string())),
            Ok(_) => Err("Extra variables: JSON has to be an object, like {\"key\": \"value\"}.".into()),
            Err(e) => Err(format!("Extra variables aren't valid JSON: {e}.")),
        };
    }
    let mut vars = serde_json::Map::new();
    for pair in line.split_whitespace() {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(format!("Extra variables: `{pair}` isn't key=value. For values with spaces, use JSON."));
        };
        let plain = key.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !plain {
            return Err(format!("Extra variables: `{key}` isn't a variable name (letters, digits and _)."));
        }
        vars.insert(key.to_owned(), value.into());
    }
    Ok(Some(serde_json::Value::Object(vars).to_string()))
}
