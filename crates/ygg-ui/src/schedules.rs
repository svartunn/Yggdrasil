//! Schedules: playbooks Yggdrasil runs by itself, at set times, on hosts it can
//! reach without anyone typing a password.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;

use rune::{El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, IconButton, IconButtonVariant, Kit, Switch, Table, TableColumn, TextInput};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::schedule::{Schedule, ScheduleId, SystemJob, SystemTiming, describe, local_time, members, next_fire, unattended};
use ygg_core::probe::{EVERY_RANGE, ProbeSchedule, parse_duration};
use ygg_ipc::{ProbeInfo, ProbeSource, ScheduleView};

use crate::data::Cmd;
use crate::{Page, PageView, State, status_text, field, section, theme};
use crate::rows;

/// The new/edit popup.
pub struct ScheduleForm {
    /// 0 when creating.
    pub id: ScheduleId,
    pub name: TextEdit,
    pub description: TextEdit,
    pub cron: TextEdit,
    pub enabled: bool,
    /// Playbooks in the order they run (the order they were ticked).
    pub steps: Vec<PathBuf>,
    pub hosts: BTreeSet<IpAddr>,
    pub groups: BTreeSet<String>,
    pub error: Option<String>,
    pub saving: bool,
    /// Which opening this is (`crate::opening`): keys its scroll area.
    pub opened: u64,
}

impl ScheduleForm {
    /// Empty. Like `ScheduleForm::edit`, it opens with the dialog itself
    /// focused, not a field: a field with the caret gets scrolled back into
    /// view whenever the input method reports on it (IBus does as the caret
    /// moves on screen), so the form couldn't be scrolled away from it.
    pub fn new() -> Self {
        Self {
            id: 0,
            name: TextEdit::new(""),
            description: TextEdit::new(""),
            cron: TextEdit::new("0 4 * * 0"),
            enabled: true,
            steps: Vec::new(),
            hosts: BTreeSet::new(),
            groups: BTreeSet::new(),
            error: None,
            saving: false,
            opened: crate::opening(),
        }
    }

    pub fn edit(s: &Schedule) -> Self {
        Self {
            id: s.id,
            name: TextEdit::new(s.name.clone()),
            description: TextEdit::new(s.description.clone()),
            cron: TextEdit::new(s.cron.clone()),
            enabled: s.enabled,
            steps: s.steps.clone(),
            hosts: s.hosts.clone(),
            groups: s.groups.clone(),
            error: None,
            saving: false,
            opened: crate::opening(),
        }
    }

    fn to_schedule(&self) -> Schedule {
        Schedule {
            id: self.id,
            name: self.name.text.trim().to_owned(),
            description: self.description.text.trim().to_owned(),
            cron: self.cron.text.trim().to_owned(),
            enabled: self.enabled,
            steps: self.steps.clone(),
            hosts: self.hosts.clone(),
            groups: self.groups.clone(),
            last_fired: None,
            last_runs: Vec::new(),
            last_status: None,
            last_skipped: Vec::new(),
        }
    }
}

impl Default for ScheduleForm {
    fn default() -> Self {
        Self::new()
    }
}

/// A playbook's title ("Install updates"), else its file name.
fn step_title(s: &State, path: &std::path::Path) -> String {
    s.playbooks
        .iter()
        .find(|p| p.path == path)
        .and_then(|p| p.title.clone())
        .unwrap_or_else(|| path.file_stem().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()))
}

fn steps_text(s: &State, steps: &[PathBuf]) -> String {
    match steps {
        [] => "Nothing".into(),
        [one] => step_title(s, one),
        many => many.iter().map(|p| step_title(s, p)).collect::<Vec<_>>().join(", then "),
    }
}

fn targets_text(sched: &Schedule) -> String {
    let mut parts: Vec<String> = sched.groups.iter().map(|g| format!("group {g}")).collect();
    if !sched.hosts.is_empty() {
        parts.push(theme::count(sched.hosts.len(), "host", "hosts"));
    }
    if parts.is_empty() { "Nobody".into() } else { parts.join(", ") }
}

fn when_text(v: &ScheduleView) -> String {
    let what = describe(&v.schedule.cron).unwrap_or_else(|_| v.schedule.cron.clone());
    match v.next_fire {
        _ if v.running => format!("{what}. Running now"),
        Some(t) => format!("{what}. Next {}", local_time(t)),
        None => what,
    }
}

pub fn selected(s: &State) -> Option<&ScheduleView> {
    let id = s.schedules_table.selected().next()?;
    s.schedules.iter().find(|v| v.schedule.id.to_string() == id)
}

/// The "Change timing" dialog for a built-in job.
pub struct SystemForm {
    pub job: SystemJob,
    pub cron: TextEdit,
    pub enabled: bool,
}

/// Built-in jobs, above your schedules: their timing, next and last time,
/// an on/off switch and Change.
fn built_in(s: &State, k: &Kit) -> El {
    let mut list = col()
        .key("built-in")
        .w_full()
        .gap(10.0)
        .child(text("Built in").font(crate::theme::heading()).color(k.c.text_base));
    for v in &s.system_schedules {
        let job = v.job;
        let when = if v.timing.enabled { describe(&v.timing.cron).unwrap_or_else(|_| v.timing.cron.clone()) } else { "Off".into() };
        let now = now_unix();
        let mut times = Vec::new();
        if v.running {
            times.push("Running now".to_owned());
        } else if let Some(t) = v.next_fire {
            times.push(format!("Next {}", local_time(t)));
        }
        times.push(v.last_ran.map_or("never run yet".into(), |t| format!("last ran {} ago", short_duration(now.saturating_sub(t)))));
        let timing = v.timing.clone();
        let flip = SystemTiming { enabled: !timing.enabled, cron: timing.cron.clone() };
        list = list.child(
            row()
                .key(format!("built-in-{}", job.key()))
                .w_full()
                .gap(16.0)
                .padding(14.0)
                .radius(k.radius.md)
                // An outline on the page rather than a lighter box.
                .border(1.0, theme::color(theme::LINE))
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(3.0)
                        .child(text(job.label()).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(text(job.about()).font(k.ty.text_xsmall).color(theme::muted()).wrap())
                        .child(
                            text(format!("{when}. {}.", times.join("; ")))
                                .font(k.ty.ui)
                                .color(if v.timing.enabled { k.c.text_base } else { theme::muted() })
                                .wrap(),
                        ),
                )
                .child(if s.can_admin() {
                    row()
                        .gap(16.0)
                        .center_y()
                        .child(
                            Switch::new(v.timing.enabled)
                                .label(if v.timing.enabled { "On" } else { "Off" })
                                .on_toggle(move |s: &mut State| s.send(Cmd::SaveSystemSchedule(job, flip.clone())))
                                .build(k)
                                .key(format!("built-in-{}-on", job.key())),
                        )
                        .child(
                            Button::new("Change")
                                .variant(ButtonVariant::Neutral)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut State| {
                                    s.system_form = Some(SystemForm { job, cron: TextEdit::new(timing.cron.clone()), enabled: timing.enabled });
                                })
                                .build(k)
                                .key(format!("built-in-{}-change", job.key())),
                        )
                } else {
                    rune::el()
                }),
        );
    }
    list
}

/// Quick timings offered in the Change dialog.
fn presets(job: SystemJob) -> &'static [(&'static str, &'static str)] {
    match job {
        SystemJob::Health => &[("Every 5 minutes", "*/5 * * * *"), ("Every 15 minutes", "*/15 * * * *"), ("Every hour", "0 * * * *")],
        SystemJob::Vulns => &[("Daily at 05:00", "0 5 * * *"), ("Every 12 hours", "0 */12 * * *"), ("Sundays at 05:00", "0 5 * * 0")],
    }
}

fn system_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.system_form else { return };
    let job = f.job;
    let reading = match describe(&f.cron.text) {
        Ok(d) => (k.c.text_base, format!("{d}.")),
        Err(e) => (theme::color(theme::EMBER), e),
    };
    let mut quick = row().w_full().gap(6.0).wrap();
    for (i, (label, cron)) in presets(job).iter().enumerate() {
        quick = quick.child(
            Button::new(*label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| {
                    if let Some(f) = s.system_form.as_mut() {
                        f.cron = TextEdit::new(*cron);
                    }
                })
                .build(k)
                .key(format!("system-preset-{i}")),
        );
    }
    let ok = describe(&f.cron.text).is_ok();
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(10.0)
        .child(text(job.about()).font(k.ty.ui).color(theme::muted()).wrap())
        .child(
            TextInput::new(&f.cron)
                .label("When (cron)")
                .placeholder("minute hour day-of-month month day-of-week")
                .on_edit(|s: &mut State| match s.system_form.as_mut() {
                    Some(f) => &mut f.cron,
                    None => &mut s.spare_edit,
                })
                .build(k)
                .w_full()
                .key("system-cron"),
        )
        .child(text(reading.1).font(k.ty.ui).color(reading.0).wrap().key("system-reading"))
        .child(quick)
        .child(
            Switch::new(f.enabled)
                .label("On")
                .on_toggle(|s: &mut State| {
                    if let Some(f) = s.system_form.as_mut() {
                        f.enabled ^= true;
                    }
                })
                .build(k)
                .key("system-enabled"),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .pt(4.0)
                .justify_end()
                .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.system_form = None).build(k).key("system-cancel"))
                .child(
                    Button::new("Save")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!ok)
                        .on_press(|s: &mut State| {
                            if let Some(f) = s.system_form.take() {
                                let cron = f.cron.text.split_whitespace().collect::<Vec<_>>().join(" ");
                                s.send(Cmd::SaveSystemSchedule(f.job, SystemTiming { enabled: f.enabled, cron }));
                            }
                        })
                        .build(k)
                        .key("system-save"),
                ),
        );
    Dialog::new("system-form", format!("Change: {}", job.label()))
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.system_form = None)
        .child(body)
        .build(k, layer);
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let mut overlays = Vec::new();
    system_dialog(s, k, &mut overlays);
    probe_hosts_dialog(s, k, &mut overlays);
    let mut page = schedules_view(s, k);
    let mut main = col().w_full().grow(1.0).min_h(0.0).gap(18.0).child(built_in(s, k));
    if let Some(probes) = probes_section(s, k) {
        main = main.child(probes);
    }
    page.main = main.child(text("Yours").font(crate::theme::heading()).color(k.c.text_base)).child(page.main);
    page.overlays.extend(overlays);
    page
}

/// Picking where and how often one of your probes runs.
#[derive(Clone)]
pub struct ProbeHostsForm {
    pub id: String,
    pub name: String,
    /// The extension it comes with, whose hosts it runs on while none are ticked.
    pub extension: Option<String>,
    pub hosts: BTreeSet<IpAddr>,
    pub groups: BTreeSet<String>,
    /// How often, as typed (`5m`); empty: as its header suggests.
    pub every: TextEdit,
    pub off: bool,
    /// What its header suggests, and the longest it may take on a host.
    pub suggested: Option<u64>,
    pub limit: Option<u64>,
}

impl ProbeHostsForm {
    fn of(p: &ProbeInfo) -> Self {
        let s = own_schedule(p);
        ProbeHostsForm {
            id: p.id.clone(),
            name: p.name.clone(),
            extension: p.extension.clone(),
            hosts: s.hosts.clone(),
            groups: s.groups.clone(),
            every: TextEdit::new(s.every_secs.map(short_duration).unwrap_or_default()),
            off: s.off,
            suggested: p.every_secs,
            limit: p.timeout_secs,
        }
    }

    /// How often it'll run (`None`: as its header suggests), or what's wrong with what was typed.
    fn every_secs(&self) -> Result<Option<u64>, String> {
        let typed = self.every.text.trim();
        if typed.is_empty() {
            return Ok(None);
        }
        let secs = parse_duration(typed).filter(|s| EVERY_RANGE.contains(s)).ok_or("Between 1m and 24h, like 5m or 1h.")?;
        match self.limit {
            Some(limit) if limit > secs => Err(format!("It may take up to {} on a host, so at least that.", short_duration(limit))),
            _ => Ok(Some(secs)),
        }
    }
}

/// 900 → "15 minutes", 3600 → "hour", 90 → "90 seconds".
pub fn every_words(secs: u64) -> String {
    let (n, unit) = if secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else if secs.is_multiple_of(60) {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    if n == 1 { unit.to_owned() } else { format!("{n} {unit}s") }
}

/// A probe's own schedule: an extension's probe on the extension's hosts
/// (having none of its own) keeps none, so it stays on them as they change.
fn own_schedule(p: &ProbeInfo) -> ProbeSchedule {
    let mut own = p.schedule.clone();
    if p.extension_hosts {
        own.hosts.clear();
        own.groups.clear();
    }
    own
}

/// How often one of your probes runs, in words: "Every 15 minutes." or "Off."
pub fn probe_timing(p: &ProbeInfo) -> String {
    if p.settings_only {
        return format!("It runs only when Settings opens on the {} page, to suggest values.", p.extension.as_deref().unwrap_or_default());
    }
    if p.schedule.off {
        return "Off: it runs only with Check now.".into();
    }
    match p.schedule.every_secs.or(p.every_secs) {
        Some(secs) => format!("Every {}.", every_words(secs)),
        None => String::new(),
    }
}

/// Where each of your probes runs (ADR 0011); admins pick its hosts. Built-in
/// probes run with their job, above.
fn probes_section(s: &State, k: &Kit) -> Option<El> {
    let probes: Vec<&ProbeInfo> = s.probes.iter().filter(|p| p.source != ProbeSource::BuiltIn).collect();
    if probes.is_empty() {
        return None;
    }
    let mut list = col().key("probe-schedules").w_full().gap(10.0).child(text("Probes").font(crate::theme::heading()).color(k.c.text_base));
    for p in probes {
        let none = p.schedule.hosts.is_empty() && p.schedule.groups.is_empty();
        let mut about = col()
            .grow(1.0)
            .shrink()
            .gap(3.0)
            .child(text(p.name.clone()).font(k.ty.ui_medium).color(k.c.text_base))
            .child(text(probe_timing(p)).font(k.ty.ui).color(if p.schedule.off || p.settings_only { theme::muted() } else { k.c.text_base }).wrap());
        // One that only suggests settings has no hosts or timing to set.
        if !p.settings_only {
            about = about.child(text(where_it_runs(s, p)).font(k.ty.ui).color(if none { theme::muted() } else { k.c.text_base }).wrap());
        }
        let mut r = row()
            .key(format!("probe-schedule-{}", p.id))
            .w_full()
            .gap(16.0)
            .padding(14.0)
            .radius(k.radius.md)
            .border(1.0, theme::color(theme::LINE))
            .center_y()
            .child(about);
        if s.can_admin() && !p.settings_only {
            let (id, flip) = (p.id.clone(), ProbeSchedule { off: !p.schedule.off, ..own_schedule(p) });
            let form = ProbeHostsForm::of(p);
            r = r
                .child(
                    Switch::new(!p.schedule.off)
                        .label(if p.schedule.off { "Off" } else { "On" })
                        .on_toggle(move |s: &mut State| s.send(Cmd::SaveProbeSchedule(id.clone(), flip.clone())))
                        .build(k)
                        .key(format!("probe-onoff-{}", p.id)),
                )
                .child(
                    Button::new("Change…")
                        .on_press(move |s: &mut State| s.probe_hosts_form = Some(form.clone()))
                        .build(k)
                        .key(format!("probe-hosts-{}", p.id)),
                );
        }
        list = list.child(r);
    }
    Some(list)
}

/// "On the lan group, nas (192.0.2.10)." or that it has none; for an
/// extension's probe, whether those are the extension's hosts.
fn where_it_runs(s: &State, p: &ProbeInfo) -> String {
    let schedule = &p.schedule;
    if schedule.hosts.is_empty() && schedule.groups.is_empty() {
        return match &p.extension {
            Some(name) => format!("No hosts yet, so it doesn't run: pick them in Settings on the {name} page."),
            None => "No hosts yet, so it doesn't run.".into(),
        };
    }
    let mut on: Vec<String> = schedule.groups.iter().map(|g| format!("the {g} group")).collect();
    on.extend(schedule.hosts.iter().map(|ip| s.hosts.iter().find(|h| h.ip == *ip).map_or_else(|| ip.to_string(), ToString::to_string)));
    let on = on.join(", ");
    match &p.extension {
        Some(name) if p.extension_hosts => format!("On the {name} extension's hosts: {on}."),
        Some(name) => format!("On {on}, instead of the {name} extension's hosts."),
        None => format!("On {on}."),
    }
}

/// Groups first, then (below a divider) single hosts, as in the schedule form.
fn probe_hosts_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.probe_hosts_form else { return };
    let heading = |t: &str| text(t.to_owned()).font(k.ty.ui_medium).color(k.c.text_base);
    let every = f.every_secs();
    let mut how_often = col().w_full().gap(4.0).child(heading("How often")).child(
        TextInput::new(&f.every)
            .placeholder(f.suggested.map_or_else(|| "Like 15m".to_owned(), |s| format!("{} (its header's suggestion)", short_duration(s))))
            .on_edit(|s: &mut State| &mut s.probe_hosts_form.as_mut().expect("the dialog is open").every)
            .build(k)
            .key("probe-every"),
    );
    if let Err(why) = &every {
        how_often = how_often.child(text(why.clone()).font(k.ty.text_xsmall).color(theme::color(theme::EMBER)).key("probe-every-error"));
    }
    let mut groups_list = col().w_full().gap(6.0).child(heading("Groups"));
    if let Some(name) = &f.extension {
        groups_list = groups_list.child(
            text(format!("With none ticked, it runs on the {name} extension's hosts."))
                .font(k.ty.text_xsmall)
                .color(theme::muted())
                .wrap()
                .key("probe-hosts-extension"),
        );
    }
    let groups: BTreeSet<String> = s.hosts.iter().flat_map(|h| h.groups.iter().cloned()).collect();
    if groups.is_empty() {
        groups_list = groups_list.child(text("No groups yet.").font(k.ty.ui).color(theme::muted()));
    }
    for g in groups {
        let (name, size) = (g.clone(), s.hosts.iter().filter(|h| h.groups.contains(&g)).count());
        groups_list = groups_list.child(
            Checkbox::new(f.groups.contains(&g))
                .label(format!("{g} ({})", theme::count(size, "host", "hosts")))
                .on_toggle(move |s: &mut State| {
                    if let Some(f) = s.probe_hosts_form.as_mut()
                        && !f.groups.remove(&name)
                    {
                        f.groups.insert(name.clone());
                    }
                })
                .build(k)
                .key(format!("probe-group-{g}")),
        );
    }
    let mut hosts_list = col().w_full().gap(6.0).child(heading("Hosts"));
    for h in &s.hosts {
        let ip = h.ip;
        hosts_list = hosts_list.child(
            Checkbox::new(f.hosts.contains(&ip))
                .label(h.to_string())
                .on_toggle(move |s: &mut State| {
                    if let Some(f) = s.probe_hosts_form.as_mut()
                        && !f.hosts.remove(&ip)
                    {
                        f.hosts.insert(ip);
                    }
                })
                .build(k)
                .key(format!("probe-host-{ip}")),
        );
    }
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(16.0)
        .child(how_often)
        .child(
            col()
                .w_full()
                .max_h(420.0)
                .scroll(ScrollSpec { stick_bottom: false })
                .gap(12.0)
                .child(groups_list)
                .child(rune::el().w_full().h(1.0).fill(theme::color(theme::LINE)))
                .child(hosts_list),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .justify_end()
                .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.probe_hosts_form = None).build(k).key("probe-hosts-cancel"))
                .child(
                    Button::new("Save")
                        .variant(ButtonVariant::Contrast)
                        .disabled(every.is_err())
                        .on_press(|s: &mut State| {
                            if let Some(f) = s.probe_hosts_form.take()
                                && let Ok(every_secs) = f.every_secs()
                            {
                                s.send(Cmd::SaveProbeSchedule(f.id, ProbeSchedule { hosts: f.hosts, groups: f.groups, every_secs, off: f.off }));
                            }
                        })
                        .build(k)
                        .key("probe-hosts-save"),
                ),
        );
    Dialog::new("probe-hosts", format!("When and where {} runs", f.name))
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.probe_hosts_form = None)
        .child(body)
        .build(k, layer);
}

fn schedules_view(s: &State, k: &Kit) -> PageView {
    let add = s.can_admin().then(|| {
        IconButton::new(&crate::hosts::PLUS)
            .variant(IconButtonVariant::Ghost)
            .label("New schedule")
            .help("New schedule")
            .on_press(|s: &mut State| s.schedule_form = Some(ScheduleForm::new()))
            .build(k)
            .key("new-schedule")
    });

    if s.schedules.is_empty() {
        let mut empty = col()
            .key("schedules-empty")
            .w_full()
            .max_w(560.0)
            .gap(12.0)
            .pt(8.0)
            .child(text("No schedules yet.").font(theme::attention()).color(k.c.text_base))
            .child(
                text(
                    "A schedule runs playbooks by itself at set times, such as installing updates and \
                     rebooting a few servers together every Sunday night. Only hosts Yggdrasil can reach \
                     without a password can be on one.",
                )
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap(),
            );
        if s.can_admin() {
            empty = empty.child(
                row().child(
                    Button::new("New schedule")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut State| s.schedule_form = Some(ScheduleForm::new()))
                        .build(k)
                        .key("new-schedule-empty"),
                ),
            );
        }
        return PageView { main: empty, actions: add, inspector: None, overlays: Vec::new() };
    }

    let kit = k.clone();
    let table = Table::new(
        |s: &State| &s.schedules_table,
        |s: &mut State| &mut s.schedules_table,
        |s: &State| s.schedules.len(),
        |s: &State, i| Cow::Owned(s.schedules[i].schedule.id.to_string()),
    )
    .name("Schedules")
    .style(theme::table_style(k))
    .column(TableColumn::new("name", "Name").flex(2.0).min(120.0))
    .column(TableColumn::new("when", "When").flex(3.0).min(160.0))
    .column(TableColumn::new("steps", "Runs").flex(2.0).min(100.0))
    .column(TableColumn::new("on", "On").flex(1.0).min(64.0))
    .column(TableColumn::new("last", "Last time").width(150.0))
    .column(TableColumn::new("enabled", "Enabled").width(104.0))
    .cell(move |s: &State, i, col| {
        let v = &s.schedules[i];
        match col {
            "name" => rows::text(&kit, v.schedule.name.clone()),
            "when" => {
                if v.schedule.enabled || v.running {
                    rows::text(&kit, when_text(v))
                } else {
                    rows::muted(&kit, when_text(v))
                }
            }
            "steps" => rows::muted(&kit, steps_text(s, &v.schedule.steps)),
            "enabled" => rows::el(if v.schedule.enabled {
                status_text(&kit, theme::color(theme::MINT), "Enabled")
            } else {
                status_text(&kit, theme::color(theme::EMBER), "Disabled")
            }),
            "on" => rows::muted(&kit, targets_text(&v.schedule)),
            _ => match (v.running, v.schedule.last_status, v.schedule.last_fired) {
                (true, _, _) => rows::el(status_text(&kit, theme::color(theme::GLACIER), "Running")),
                (_, Some(st), Some(t)) => rows::el(status_text(
                    &kit,
                    theme::run_status_color(st),
                    &format!("{}, {} ago", theme::run_status_label(st), short_duration(now_unix().saturating_sub(t))),
                )),
                _ => rows::muted(&kit, "Never run"),
            },
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);

    let frame = col()
        .key("schedules-frame")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(table);

    PageView { main: frame, actions: add, inspector: Some(details(s, k)), overlays: Vec::new() }
}

fn details(s: &State, k: &Kit) -> El {
    let panel = col().key("schedule-panel").w_full().h_full().min_h(0.0);
    let Some(v) = selected(s) else {
        return panel.child(
            col().padding(18.0).child(text("Pick a schedule to see it and run it.").font(k.ty.ui).color(theme::muted()).wrap()),
        );
    };
    let sched = &v.schedule;
    let id = sched.id;

    let enabled = sched.enabled;
    let toggle = {
        let sched = sched.clone();
        Switch::new(enabled)
            .label("Enabled")
            .on_toggle(move |s: &mut State| {
                let mut changed = sched.clone();
                changed.enabled = !changed.enabled;
                s.send(Cmd::SaveSchedule(Box::new(changed)));
            })
            .build(k)
            .key("schedule-enabled")
    };
    let mut head = col()
        .w_full()
        .gap(6.0)
        .child(text(sched.name.clone()).font(k.ty.body_medium).color(k.c.text_base).wrap());
    if !sched.description.is_empty() {
        head = head.child(text(sched.description.clone()).font(k.ty.ui).color(theme::muted()).wrap());
    }
    if s.can_admin() {
        head = head.child(row().pt(6.0).child(toggle));
    } else {
        head = head.child(status_text(k, theme::color(if enabled { theme::MINT } else { theme::EMBER }), if enabled { "Enabled" } else { "Disabled" }).pt(6.0));
    }

    let run_now = Button::new(if v.running { "Running…" } else { "Run now" })
        .variant(if v.running { ButtonVariant::Loading } else { ButtonVariant::Outline })
        .control_size(ControlSize::Small)
        .disabled(v.running)
        .on_press(move |s: &mut State| s.send(Cmd::RunScheduleNow(id)))
        .build(k)
        .key("run-schedule-now");
    let edit = {
        let sched = sched.clone();
        Button::new("Edit")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| s.schedule_form = Some(ScheduleForm::edit(&sched)))
            .build(k)
            .key("edit-schedule")
    };

    let mut when = section(k, "schedule-when", "When")
        .child(text(describe(&sched.cron).map_or_else(|e| e, |d| format!("{d}."))).font(k.ty.ui).color(k.c.text_base).wrap())
        .child(field(k, "Cron", sched.cron.clone()));
    if let Some(t) = v.next_fire {
        when = when.child(field(k, "Next", local_time(t)));
    }

    let mut steps = section(k, "schedule-steps", "Runs, in order");
    for (i, p) in sched.steps.iter().enumerate() {
        steps = steps.child(text(format!("{}. {}", i + 1, step_title(s, p))).font(k.ty.ui).color(k.c.text_base));
    }

    let mut on = section(k, "schedule-on", "On");
    for g in &sched.groups {
        on = on.child(text(format!("Everything in group {g}")).font(k.ty.ui).color(k.c.text_base));
    }
    for h in members(sched, &s.hosts) {
        let ready = unattended(h, s.health.get(&h.ip));
        let mut r = row().w_full().gap(8.0).child(text(h.to_string()).font(k.ty.ui).color(k.c.text_base).wrap_anywhere().shrink());
        if let Err(why) = ready {
            r = r.child(text(format!("skipped: {why}")).font(k.ty.text_xsmall).color(theme::color(theme::GOLD)));
        }
        on = on.child(r);
    }

    let mut last = section(k, "schedule-last", "Last time");
    match (sched.last_fired, sched.last_status) {
        (Some(t), Some(st)) => {
            last = last.child(status_text(
                k,
                theme::run_status_color(st),
                &format!("{}, {} ago", theme::run_status_label(st), short_duration(now_unix().saturating_sub(t))),
            ));
            for note in &sched.last_skipped {
                last = last.child(text(format!("Skipped {note}")).font(k.ty.text_xsmall).color(theme::color(theme::GOLD)).wrap());
            }
            for run_id in &sched.last_runs {
                let run_id = *run_id;
                last = last.child(
                    Button::new(format!("Open run #{run_id}"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| {
                            s.page = Page::Runs;
                            s.select_run(run_id);
                        })
                        .build(k)
                        .key(format!("open-run-{run_id}")),
                );
            }
        }
        _ => last = last.child(text("Hasn't run yet.").font(k.ty.ui).color(theme::muted())),
    }

    // Run now for operators; Edit and Delete for admins.
    let mut buttons = row().w_full().gap(8.0);
    if s.can_operate() {
        buttons = buttons.child(run_now.grow(1.0));
    }
    if s.can_admin() {
        buttons = buttons.child(edit.grow(1.0));
    }
    let body = col()
        .w_full()
        .padding(18.0)
        .gap(20.0)
        .child(head)
        .child(buttons)
        .child(when)
        .child(steps)
        .child(on)
        .child(last);

    let panel = panel.child(col().key("schedule-scroll").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(body));
    if !s.can_admin() {
        return panel;
    }
    panel.child(col().key("schedule-delete-zone").w_full().px(18.0).py(14.0).child(crate::hosts::red_button(
        k,
        "Delete schedule",
        "delete-schedule",
        true,
        true,
        move |s: &mut State| s.delete_schedule = Some(id),
    )))
}

/// The popups: new/edit, and "delete this schedule?".
pub fn dialogs(s: &State, k: &Kit, layer: &mut Vec<El>) {
    if let Some(f) = &s.schedule_form {
        form_dialog(s, f, k, layer);
    }
    if let Some(id) = s.delete_schedule {
        let name = s.schedules.iter().find(|v| v.schedule.id == id).map_or_else(|| "this schedule".to_owned(), |v| v.schedule.name.clone());
        let body = col()
            .w_full()
            .px(16.0)
            .pb(16.0)
            .gap(12.0)
            .child(
                text("It won't run again. Runs it already made stay in Runs.")
                    .font(k.ty.ui)
                    .color(theme::muted())
                    .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .justify_end()
                    .child(
                        Button::new("Cancel")
                            .variant(ButtonVariant::Ghost)
                            .on_press(|s: &mut State| s.delete_schedule = None)
                            .build(k)
                            .key("delete-schedule-cancel"),
                    )
                    .child(crate::hosts::red_button(k, "Delete schedule", "delete-schedule-confirm", false, true, move |s: &mut State| {
                        s.delete_schedule = None;
                        s.schedules_table = rune_kit::TableState::new();
                        s.send(Cmd::DeleteSchedule(id));
                    })),
            );
        Dialog::new("delete-schedule", format!("Delete {name}?"))
            .open(true)
            .fit()
            .width(420.0)
            .on_close(|s: &mut State| s.delete_schedule = None)
            .child(body)
            .build(k, layer);
    }
}

fn labeled(k: &Kit, label: &str, input: El) -> El {
    col().w_full().gap(5.0).child(text(label.to_owned()).font(k.ty.ui).color(theme::muted())).child(input)
}

fn form_mut(s: &mut State) -> Option<&mut ScheduleForm> {
    s.schedule_form.as_mut()
}

fn form_dialog(s: &State, f: &ScheduleForm, k: &Kit, layer: &mut Vec<El>) {
    let input = |edit: &TextEdit, label: &str, placeholder: &str, key: &str, get: fn(&mut State) -> &mut TextEdit| {
        labeled(
            k,
            label,
            TextInput::new(edit).label(label).placeholder(placeholder).on_edit(get).build(k).w_full().key(key.to_owned()),
        )
    };

    // When: the expression, what it means, and the next time it fires.
    let preview = match (describe(&f.cron.text), next_fire(&f.cron.text, now_unix())) {
        (Ok(d), Ok(Some(t))) => text(format!("{d}. Next {}.", local_time(t))).font(k.ty.text_xsmall).color(theme::muted()).wrap(),
        (Ok(d), _) => text(format!("{d}.")).font(k.ty.text_xsmall).color(theme::muted()).wrap(),
        (Err(e), _) => text(e).font(k.ty.text_xsmall).color(theme::color(theme::EMBER)).wrap(),
    };
    let preset = |label: &str, expr: &'static str, key: &str| {
        Button::new(label)
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| {
                if let Some(f) = form_mut(s) {
                    f.cron = TextEdit::new(expr);
                }
            })
            .build(k)
            .key(key.to_owned())
    };
    let when = col()
        .w_full()
        .gap(5.0)
        .child(input(&f.cron, "When (cron: minute hour day month weekday)", "0 4 * * 0", "schedule-cron", |s| match s.schedule_form {
            Some(ref mut f) => &mut f.cron,
            None => &mut s.spare_edit,
        }))
        .child(preview.key("cron-preview"))
        .child(
            row()
                .gap(4.0)
                .wrap()
                .child(preset("Every day at 04:00", "0 4 * * *", "preset-daily"))
                .child(preset("Sundays at 04:00", "0 4 * * 0", "preset-weekly"))
                .child(preset("1st of the month at 04:00", "0 4 1 * *", "preset-monthly")),
        );

    // Steps: tick playbooks; they run in the order ticked.
    let mut steps = col().key("schedule-form-steps").w_full().gap(6.0).child(
        text("Playbooks, run in the order you tick them").font(k.ty.ui).color(theme::muted()),
    );
    for p in &s.playbooks {
        let path = p.path.clone();
        let position = f.steps.iter().position(|x| x == &p.path);
        let label = match position {
            Some(i) => format!("{}. {}", i + 1, step_title(s, &p.path)),
            None => step_title(s, &p.path),
        };
        steps = steps.child(
            Checkbox::new(position.is_some())
                .label(label)
                .on_toggle(move |s: &mut State| {
                    if let Some(f) = form_mut(s) {
                        match f.steps.iter().position(|x| x == &path) {
                            Some(i) => {
                                f.steps.remove(i);
                            }
                            None => f.steps.push(path.clone()),
                        }
                    }
                })
                .build(k)
                .key(format!("step-{}", p.path.file_stem().unwrap_or_default().to_string_lossy())),
        );
    }

    // On: groups first, then (below a divider) individual hosts. Hosts that
    // can't run unattended can't be ticked; group members like that are skipped.
    let heading = |t: &str| text(t.to_owned()).font(k.ty.ui_medium).color(k.c.text_base);
    let mut groups_list = col().key("schedule-form-groups").w_full().gap(6.0).child(heading("Groups"));
    let groups: BTreeSet<String> = s.hosts.iter().flat_map(|h| h.groups.iter().cloned()).collect();
    if groups.is_empty() {
        groups_list = groups_list.child(text("No groups yet.").font(k.ty.ui).color(theme::muted()));
    }
    for g in groups {
        let name = g.clone();
        let size = s.hosts.iter().filter(|h| h.groups.contains(&g)).count();
        groups_list = groups_list.child(
            Checkbox::new(f.groups.contains(&g))
                .label(format!("{g} ({})", theme::count(size, "host", "hosts")))
                .on_toggle(move |s: &mut State| {
                    if let Some(f) = form_mut(s)
                        && !f.groups.remove(&name)
                    {
                        f.groups.insert(name.clone());
                    }
                })
                .build(k)
                .key(format!("group-{g}")),
        );
    }
    groups_list = groups_list.child(
        text("Members that can't be reached without a password are skipped when it runs.")
            .font(k.ty.text_xsmall)
            .color(theme::muted())
            .wrap(),
    );

    let mut hosts_list = col().key("schedule-form-hosts").w_full().gap(6.0).child(heading("Hosts"));
    for h in &s.hosts {
        let ip = h.ip;
        let ready = unattended(h, s.health.get(&ip));
        let mut r = row().w_full().gap(8.0).center_y().child(
            Checkbox::new(f.hosts.contains(&ip))
                .label(h.to_string())
                .disabled(ready.is_err() && !f.hosts.contains(&ip))
                .on_toggle(move |s: &mut State| {
                    if let Some(f) = form_mut(s)
                        && !f.hosts.remove(&ip)
                    {
                        f.hosts.insert(ip);
                    }
                })
                .build(k)
                .key(format!("host-{ip}")),
        );
        if let Err(why) = ready {
            r = r.child(text(why).font(k.ty.text_xsmall).color(theme::color(theme::GOLD)));
        }
        hosts_list = hosts_list.child(r);
    }

    let on = col()
        .key("schedule-form-on")
        .w_full()
        .gap(12.0)
        .child(groups_list)
        .child(rune::el().key("on-divider").w_full().h(1.0).fill(theme::color(theme::LINE)))
        .child(hosts_list);

    let enabled = Switch::new(f.enabled)
        .label("Enabled")
        .on_toggle(|s: &mut State| {
            if let Some(f) = form_mut(s) {
                f.enabled = !f.enabled;
            }
        })
        .build(k)
        .key("schedule-form-enabled");

    let mut fields = col()
        .w_full()
        .gap(16.0)
        .child(input(&f.name, "Name", "Sunday updates", "schedule-name", |s| match s.schedule_form {
            Some(ref mut f) => &mut f.name,
            None => &mut s.spare_edit,
        }))
        .child(input(&f.description, "Description (optional)", "Update and reboot the media servers together", "schedule-description", |s| {
            match s.schedule_form {
                Some(ref mut f) => &mut f.description,
                None => &mut s.spare_edit,
            }
        }))
        .child(enabled)
        .child(when)
        .child(steps)
        .child(on);
    if let Some(e) = &f.error {
        fields = fields.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("schedule-error"));
    }

    let body = col()
        .w_full()
        .child(col().key(format!("schedule-form-scroll-{}", f.opened)).w_full().h(460.0).px(16.0).scroll(ScrollSpec { stick_bottom: false }).child(fields))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .padding(16.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|s: &mut State| s.schedule_form = None)
                        .build(k)
                        .key("schedule-cancel"),
                )
                .child(
                    Button::new(if f.saving { "Saving…" } else { "Save schedule" })
                        .variant(if f.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                        .disabled(f.saving)
                        .on_press(submit)
                        .build(k)
                        .key("schedule-save"),
                ),
        );
    Dialog::new("schedule-form", if f.id == 0 { "New schedule".to_owned() } else { format!("Edit {}", f.name.text) })
        .open(true)
        .fit()
        .width(560.0)
        .on_close(|s: &mut State| s.schedule_form = None)
        .child(body)
        .build(k, layer);
}

/// Checks what the window can, then sends it; the service checks the rest.
fn submit(s: &mut State) {
    let Some(f) = &s.schedule_form else { return };
    if f.saving {
        return;
    }
    let sched = f.to_schedule();
    let problem = if sched.name.is_empty() {
        Some("Enter a name for this schedule.".to_owned())
    } else if let Err(e) = describe(&sched.cron) {
        Some(e)
    } else if sched.steps.is_empty() {
        Some("Pick at least one playbook to run.".to_owned())
    } else if sched.hosts.is_empty() && sched.groups.is_empty() {
        Some("Pick at least one host or group.".to_owned())
    } else {
        None
    };
    let f = s.schedule_form.as_mut().unwrap();
    match problem {
        Some(p) => f.error = Some(p),
        None => {
            f.error = None;
            f.saving = true;
            s.send(Cmd::SaveSchedule(Box::new(sched)));
        }
    }
}
