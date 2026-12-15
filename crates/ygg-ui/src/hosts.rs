//! Hosts: inventory plus each host's latest health check. The page opens with
//! one sentence saying which hosts need you and why.

use std::borrow::Cow;

use rune::{Align, El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Dialog, IconButton, IconButtonVariant, Kit, Table,
    TableColumn, TextInput,
};
use ygg_core::Host;
use ygg_core::health::{DISK_WARN_PERCENT, HostHealth, Status, is_mnt, long_duration, now_unix, short_duration};
use ygg_core::run::{RunKind, RunOptions};
use ygg_ipc::{Password, StartRun};

use crate::data::Cmd;
use crate::rows;
use crate::{BulkAction, BulkConfirm, DeleteConfirm, HostForm, KeyForm, PageView, State, status_text, field, section, theme};

/// Orders `s.hosts` by the table's current sort.
/// The `i`th host the table shows (after the search).
fn shown(s: &State, i: usize) -> Option<&Host> {
    s.hosts_shown.get(i).and_then(|&j| s.hosts.get(j))
}

/// The Hosts page's selection, kept here rather than in the table (which can
/// only select one row from code): a click picks one host, Ctrl/Cmd-click or its
/// checkbox adds or removes one, Shift-click picks a range, "Select all" every
/// host the search shows. One host selected shows its details; several, the
/// panel that acts on them all.
impl State {
    /// Selects this host alone.
    pub fn pick_host(&mut self, id: &str) {
        self.host_picks = std::iter::once(id.to_owned()).collect();
        self.host_anchor = Some(id.to_owned());
        self.sync_hosts_table();
    }

    /// Adds this host to the selection, or takes it out.
    pub fn toggle_host(&mut self, id: &str) {
        if !self.host_picks.remove(id) {
            self.host_picks.insert(id.to_owned());
        }
        self.host_anchor = Some(id.to_owned());
        self.sync_hosts_table();
    }

    /// Selects every host shown from the last one picked to this one.
    pub fn pick_range(&mut self, id: &str) {
        let ids: Vec<String> = (0..self.hosts_shown.len()).filter_map(|i| shown(self, i).map(Host::inventory_name)).collect();
        let to = ids.iter().position(|x| x == id);
        let from = self.host_anchor.as_ref().and_then(|a| ids.iter().position(|x| x == a)).or(to);
        if let (Some(a), Some(b)) = (from, to) {
            self.host_picks = ids[a.min(b)..=a.max(b)].iter().cloned().collect();
        }
        self.sync_hosts_table();
    }

    /// Every host the search shows, or none when they're all selected already.
    pub fn pick_all_shown(&mut self) {
        let ids: Vec<String> = (0..self.hosts_shown.len()).filter_map(|i| shown(self, i).map(Host::inventory_name)).collect();
        if ids.iter().all(|id| self.host_picks.contains(id)) {
            self.host_picks.clear();
        } else {
            self.host_picks.extend(ids);
        }
        self.sync_hosts_table();
    }

    pub fn clear_hosts(&mut self) {
        self.host_picks.clear();
        self.sync_hosts_table();
    }

    /// The table highlights a host selected alone; several show by their ticks.
    fn sync_hosts_table(&mut self) {
        match self.host_picks.iter().next().cloned() {
            Some(id) if self.host_picks.len() == 1 => self.hosts_table.select(id),
            _ => self.hosts_table.clear_selection(),
        }
    }

    /// The selected hosts, in the table's order.
    pub fn picked_hosts(&self) -> Vec<&Host> {
        self.hosts.iter().filter(|h| self.host_picks.contains(&h.inventory_name())).collect()
    }
}

pub fn sort(s: &mut State) {
    let (col, dir) = (s.host_sort.0.clone(), s.host_sort.1);
    let health = &s.health;
    let rank = |h: &Host| match health.get(&h.ip).map(|r| r.status) {
        Some(Status::HostKeyChanged) => 0,
        Some(Status::Unreachable | Status::AuthFailed | Status::HostKeyUnknown | Status::Error) => 1,
        Some(Status::Degraded) => 2,
        None => 3,
        Some(Status::Ok) => 4,
    };
    s.hosts.sort_by(|a, b| {
        let o = match col.as_str() {
            "status" => rank(a).cmp(&rank(b)),
            "user" => a.ansible_user.cmp(&b.ansible_user),
            "memory" => mem(health.get(&a.ip)).cmp(&mem(health.get(&b.ip))),
            "load" => load_pct(health.get(&a.ip)).cmp(&load_pct(health.get(&b.ip))),
            "disk" => fullest(health.get(&a.ip)).map(|f| f.1).cmp(&fullest(health.get(&b.ip)).map(|f| f.1)),
            _ => a.ip.cmp(&b.ip),
        };
        dir.apply(o.then(a.ip.cmp(&b.ip)))
    });
    s.refilter();
}

fn load_pct(h: Option<&HostHealth>) -> Option<u32> {
    h?.load_percent().map(|[one, ..]| one)
}

/// `13% (4)` under the "Load (CPUs)" header; raw load for results saved before
/// CPUs were counted.
fn load_text(r: &HostHealth) -> Option<String> {
    match (r.load_percent(), r.cpus) {
        (Some([pct, ..]), Some(n)) => Some(format!("{pct}% ({n})")),
        _ => r.load.map(|l| format!("{:.2}", l[0])),
    }
}

/// Sorts by memory in use.
fn mem(h: Option<&HostHealth>) -> Option<u64> {
    h?.memory.map(|m| m.load_kb())
}

/// The fullest filesystem that counts (not under /mnt): (mount, percent).
fn fullest(h: Option<&HostHealth>) -> Option<(&str, u8)> {
    h?.filesystems
        .iter()
        .filter(|f| !is_mnt(&f.mount))
        .max_by_key(|f| f.use_percent)
        .map(|f| (f.mount.as_str(), f.use_percent))
}

/// "web1" for web1.example.lan; the IP when unnamed.
pub(crate) fn short_name(h: &Host) -> String {
    h.name
        .as_deref()
        .and_then(|n| n.split('.').next())
        .map_or_else(|| h.ip.to_string(), str::to_owned)
}

/// Why a host needs you, as the end of a sentence (accepted full disks left out).
fn reason(s: &State, h: &Host, r: &HostHealth) -> String {
    let who = short_name(h);
    match r.status {
        Status::Degraded => {
            let full: Vec<String> = r
                .filesystems
                .iter()
                .filter(|f| !is_mnt(&f.mount) && f.use_percent >= DISK_WARN_PERCENT)
                .filter(|f| s.acceptance(h.ip, &ygg_core::accept::disk(&f.mount)).is_none())
                .map(|f| format!("{} is {}% full", f.mount, f.use_percent))
                .collect();
            if full.is_empty() { format!("{who} needs a look") } else { format!("{who}'s {}", join(&full, "and")) }
        }
        Status::Unreachable => format!("{who} isn't answering"),
        Status::AuthFailed => format!("{who} refused the SSH key"),
        Status::HostKeyChanged => format!("{who}'s host key changed; verify it before connecting"),
        Status::HostKeyUnknown => format!("{who}'s host key is not trusted yet. Verify it from Edit"),
        Status::Error => format!("{who}'s health check failed"),
        Status::Ok => format!("{who} is healthy"),
    }
}

/// "a", "a and b", "a, b, and c".
fn join(items: &[String], word: &str) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} {word} {b}"),
        [rest @ .., last] => format!("{}, {word} {last}", rest.join(", ")),
    }
}

pub(crate) fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// What needs you: one sentence per host ("Proxmox's / is 100% full.").
/// Busy hosts are left out until whatever's running on them finishes, and
/// hosts not monitored never alert (they're still checked).
pub fn alerts(s: &State) -> Vec<Alert> {
    let mut out: Vec<Alert> = s
        .hosts
        .iter()
        .filter(|h| h.monitored() && s.busy(h).is_none())
        .filter_map(|h| {
            s.health.get(&h.ip).filter(|r| r.status != Status::Ok).map(|r| Alert {
                ip: h.ip,
                msg: format!("{}.", capitalise(&reason(s, h, r))),
                docker_row: None,
            })
        })
        .collect();
    // Newer images found by health-docker-containers.yaml, one alert per host.
    for d in &s.docker {
        if s.hosts.iter().any(|h| h.ip == d.ip && !h.monitored()) {
            continue;
        }
        let outdated = d.docker.outdated();
        let Some((first, _)) = outdated.first() else { continue };
        let names: Vec<String> = outdated.iter().map(|(c, _)| c.name.clone()).collect();
        let who = s.hosts.iter().find(|h| h.ip == d.ip).map_or_else(|| d.ip.to_string(), short_name);
        out.push(Alert {
            ip: d.ip,
            msg: format!(
                "Newer {} for {} on {who}.",
                if names.len() == 1 { "image" } else { "images" },
                join(&names, "and")
            ),
            docker_row: Some(crate::docker::Row::Container(d.ip, first.name.clone()).id()),
        });
    }
    out
}

/// Something that needs you, and where picking it goes.
pub struct Alert {
    pub ip: std::net::IpAddr,
    pub msg: String,
    /// Opens this row on the Docker page instead of the host on Hosts.
    pub docker_row: Option<String>,
}

/// The account most hosts log in as, when more than one host uses it.
fn usual_user(s: &State) -> Option<String> {
    let mut n: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for u in s.hosts.iter().filter_map(|h| h.ansible_user.as_deref()) {
        *n.entry(u).or_default() += 1;
    }
    n.into_iter().filter(|(_, c)| *c > 1).max_by_key(|(_, c)| *c).map(|(u, _)| u.to_owned())
}

/// When nothing needs you: how things stand.
pub fn all_clear(s: &State) -> String {
    let last = s.health.values().map(|r| r.checked_at).max();
    match last {
        _ if s.hosts.is_empty() => "No hosts yet. Add one with: yggdrasil inventory add <ip>".to_owned(),
        None => "Not checked yet.".to_owned(),
        Some(t) => {
            // Hosts not monitored don't alert, so this speaks for the monitored ones.
            let n = s.hosts.iter().filter(|h| h.monitored()).count();
            let who = if n == s.hosts.len() { theme::count(n, "host", "hosts") } else { theme::count(n, "monitored host", "monitored hosts") };
            format!("All {who} healthy, last checked {} ago.", long_duration(now_unix().saturating_sub(t)))
        }
    }
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let kit = k.clone();
    let table = Table::new(
        |s: &State| &s.hosts_table,
        |s: &mut State| &mut s.hosts_table,
        |s: &State| s.hosts_shown.len(),
        |s: &State, i| Cow::Owned(shown(s, i).map(Host::inventory_name).unwrap_or_default()),
    )
    .name("Hosts")
    .style(theme::table_style(k))
    .column(TableColumn::new("pick", "").width(PICK_COLUMN).resizable(false))
    .column(TableColumn::new("host", "Host").flex(2.0).min(130.0).sortable())
    .column(TableColumn::new("ip", "IP").width(122.0).min(110.0))
    .column(TableColumn::new("status", "Status").width(122.0).min(92.0).sortable())
    .column(TableColumn::new("user", "User").width(50.0).min(44.0).sortable())
    .column(TableColumn::new("uptime", "Uptime").width(64.0).align(Align::End))
    .column(TableColumn::new("load", "Load (CPUs)").width(92.0).align(Align::End).sortable())
    .column(TableColumn::new("memory", "Memory").width(106.0).align(Align::End).sortable())
    .column(TableColumn::new("disk", "Fullest disk").width(92.0).min(84.0).sortable())
    .cell(move |s: &State, i, col| {
        let Some(h) = shown(s, i) else { return rows::text(&kit, "") };
        let r = s.health.get(&h.ip);
        match col {
            "pick" => {
                let id = h.inventory_name();
                rows::el(
                    Checkbox::new(s.host_picks.contains(&id))
                        .label(format!("Select {}", short_name(h)))
                        .hide_label()
                        .on_toggle({
                            let id = id.clone();
                            move |s: &mut State| s.toggle_host(&id)
                        })
                        .build(&kit)
                        .key(format!("pick-{id}")),
                )
            }
            // The name, with the IP in its own column (just the IP when it has no name).
            "host" => rows::text(&kit, h.name.clone().unwrap_or_else(|| h.ip.to_string())),
            "ip" => rows::muted(&kit, if h.name.is_some() { h.ip.to_string() } else { String::new() }),
            "status" => match r {
                _ if s.busy(h).is_some() => rows::el(crate::status_dot(&kit, theme::color(theme::GLACIER), "Busy")),
                Some(r) => {
                    let (ink, word) = theme::health_status(r);
                    rows::el(crate::status_dot(&kit, ink, &word))
                }
                None => rows::muted(&kit, "Not checked"),
            },
            // Every host's account; one that isn't the account most hosts use stands out.
            "user" => {
                let user = h.ansible_user.clone().unwrap_or_default();
                if Some(&user) == usual_user(s).as_ref() { rows::muted(&kit, user) } else { rows::text(&kit, user) }
            }
            "uptime" => rows::text_end(&kit, r.and_then(|r| r.uptime_secs).map(short_duration).unwrap_or_default()),
            "load" => match r {
                Some(r) if r.container.is_some() => rows::muted_end(&kit, "Container"),
                _ => rows::text_end(&kit, r.and_then(load_text).unwrap_or_default()),
            },
            "memory" => rows::text_end(&kit, r.and_then(|r| r.memory).map(|m| m.display_gb()).unwrap_or_default()),
            _ => match fullest(r) {
                Some((m, p)) if p >= DISK_WARN_PERCENT && s.acceptance(h.ip, &ygg_core::accept::disk(m)).is_none() => {
                    rows::el(text(format!("{m} {p}%")).font(kit.ty.ui).color(theme::color(theme::GOLD)))
                }
                Some((m, p)) => rows::text(&kit, format!("{m} {p}%")),
                None => rows::text(&kit, ""),
            },
        }
    })
    .on_sort(|s: &mut State, col, dir, _| {
        s.host_sort = (col.to_owned(), dir);
        sort(s);
    })
    .on_select(|s: &mut State, id, tx| {
        let m = tx.mods();
        if m.shift {
            s.pick_range(id);
        } else if m.cmd {
            s.toggle_host(id);
        } else {
            s.pick_host(id);
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);

    let frame = col()
        .key("hosts-frame")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(table)
        // Select all, in the checkbox column's header (header cells only take text,
        // so it sits over the empty one), lined up with the row checkboxes.
        .child(row().key("select-all-cell").absolute(0.0, 0.0).w(PICK_COLUMN).h(30.0).px(10.0).center_y().child(select_all(s, k)));

    let overlays = Vec::new();
    let add = IconButton::new(&PLUS)
        .variant(IconButtonVariant::Ghost)
        .label("Add a host")
        .help("Add a host")
        .on_press(|s: &mut State| open_host_form(s, HostForm::default()))
        .build(k)
        .key("add-host");

    // The details scroll; "Delete host" is pinned to the panel's bottom edge.
    // Several hosts selected: the panel that acts on them all instead.
    let mut inspector = col().key("details-panel").w_full().h_full().min_h(0.0).child(
        col()
            .key("details-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec { stick_bottom: false })
            .child(if s.host_picks.len() > 1 { several(s, k) } else { details(s, k) }),
    );
    if let Some(host) = s.selected_host().filter(|_| s.can_admin()) {
        let ip = host.ip;
        inspector = inspector.child(col().key("delete-zone").w_full().px(18.0).py(14.0).child(red_button(
            k,
            "Delete host",
            "delete-host",
            true,
            true,
            move |s: &mut State| s.delete_host = Some(DeleteConfirm::new(ip)),
        )));
    }

    PageView {
        main: col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .gap(14.0)
            .child(crate::search_box(k, &s.hosts_search, "Search hosts by name or IP", "hosts-search", |s| &mut s.hosts_search, State::refilter))
            .child(frame),
        actions: Some(crate::with_last_ran(
            k,
            "Last health check",
            s.health.values().map(|r| r.checked_at).max(),
            if s.can_admin() { row().gap(8.0).center_y().child(add) } else { row() },
        )),
        inspector: Some(inspector),
        overlays,
    }
}

/// The checkbox column's width.
const PICK_COLUMN: f32 = 34.0;

/// "Select all": every host the search shows (a dash when some are).
fn select_all(s: &State, k: &Kit) -> El {
    let shown: Vec<String> = (0..s.hosts_shown.len()).filter_map(|i| shown(s, i).map(Host::inventory_name)).collect();
    let picked = shown.iter().filter(|id| s.host_picks.contains(*id)).count();
    let some = picked > 0 && picked < shown.len();
    let mut b = Checkbox::new(!shown.is_empty() && picked == shown.len()).indeterminate(some);
    // Some, not all: a dash (the kit draws its tick unless told otherwise).
    if some {
        b = b.icon(&rune_kit::glyphs::DASH);
    }
    b.label("Select all")
        .hide_label()
        .on_toggle(State::pick_all_shown)
        .build(k)
        .key("hosts-select-all")
}

/// Several hosts selected: who they are, what to do to them all, and their
/// groups and monitoring, changed together.
fn several(s: &State, k: &Kit) -> El {
    let picked = s.picked_hosts();
    let ips: Vec<std::net::IpAddr> = picked.iter().map(|h| h.ip).collect();
    let n = picked.len();
    let hidden = picked.iter().filter(|h| !s.hosts_shown.iter().any(|&j| s.hosts.get(j).is_some_and(|x| x.ip == h.ip))).count();

    let mut head = col()
        .key("several-head")
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(text(format!("{n} hosts selected")).font(k.ty.body_medium).color(k.c.text_base).grow(1.0))
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(State::clear_hosts)
                        .build(k)
                        .key("clear-selection"),
                ),
        )
        .child(text(picked.iter().map(|h| short_name(h)).collect::<Vec<_>>().join(", ")).font(k.ty.text_small).color(theme::muted()).wrap());
    if hidden > 0 {
        head = head.child(
            text(format!("{hidden} of them {} hidden by the search.", if hidden == 1 { "is" } else { "are" }))
                .font(k.ty.text_small)
                .color(theme::color(theme::GOLD))
                .wrap(),
        );
    }

    // Groups and monitoring, as they are, for those who may not change them.
    if !s.can_admin() {
        let mut groups: Vec<String> = picked.iter().flat_map(|h| h.groups.iter()).filter(|g| *g != ygg_core::vuln::INTERNET_FACING).cloned().collect();
        groups.sort();
        groups.dedup();
        let on = picked.iter().filter(|h| h.monitored()).count();
        let mut panel = col().key("several").w_full().padding(18.0).gap(20.0).child(head);
        if s.can_operate() {
            panel = panel.child(several_actions(s, &ips, k));
        }
        return panel.child(
            section(k, "several-groups", "Groups")
                .child(field(k, "Groups", if groups.is_empty() { "None".to_owned() } else { groups.join(", ") }))
                .child(field(k, "Monitored", if on == n { "All".to_owned() } else { format!("{on} of {n}") })),
        );
    }
    let actions = several_actions(s, &ips, k);
    let button = |label: &str, variant: ButtonVariant| Button::new(label).variant(variant).control_size(ControlSize::Small);

    // Groups: each one any of them is in, on how many, and add or take off for all.
    let mut groups = section(k, "several-groups", "Groups");
    let mut seen: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for h in &picked {
        for g in h.groups.iter().filter(|g| *g != ygg_core::vuln::INTERNET_FACING) {
            *seen.entry(g.as_str()).or_default() += 1;
        }
    }
    if seen.is_empty() {
        groups = groups.child(text("In no group.").font(k.ty.ui).color(theme::muted()));
    }
    for (g, on) in &seen {
        let (add, take) = (g.to_string(), g.to_string());
        let mut line = row()
            .key(format!("group-{g}"))
            .w_full()
            .gap(8.0)
            .center_y()
            .child(text(g.to_string()).font(k.ty.ui).color(k.c.text_base))
            .child(text(if *on == n { "all".to_owned() } else { format!("{on} of {n}") }).font(k.ty.text_small).color(theme::muted()).grow(1.0));
        if *on < n {
            line = line.child(
                button("Add to all…", ButtonVariant::Ghost)
                    .on_press(move |s: &mut State| confirm_group(s, add.clone(), false))
                    .build(k)
                    .key("group-add-all"),
            );
        }
        line = line.child(
            button("Remove", ButtonVariant::Ghost)
                .on_press(move |s: &mut State| change_hosts(s, |h| { h.groups.remove(&take); }))
                .build(k)
                .help(format!("Take {g} off the {n} selected hosts"))
                .key("group-remove"),
        );
        groups = groups.child(line);
    }
    groups = groups.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .center_y()
            .child(
                TextInput::new(&s.bulk_group)
                    .label("Add a group")
                    .placeholder("Add a group, e.g. appliances")
                    .on_edit(|s: &mut State| &mut s.bulk_group)
                    .on_submit(|s: &mut State, _| add_typed_group(s))
                    .build(k)
                    .grow(1.0)
                    .key("bulk-group"),
            )
            .child(
                button("Add", ButtonVariant::Outline)
                    .disabled(s.bulk_group.text.trim().is_empty())
                    .on_press(add_typed_group)
                    .build(k)
                    .key("bulk-group-add"),
            ),
    );
    // Groups in use elsewhere that these aren't all in, one click away.
    let mut others: Vec<&str> = s
        .hosts
        .iter()
        .flat_map(|h| h.groups.iter())
        .map(String::as_str)
        .filter(|g| *g != ygg_core::vuln::INTERNET_FACING && !seen.contains_key(g))
        .collect();
    others.sort_unstable();
    others.dedup();
    if !others.is_empty() {
        let mut chips = row().w_full().gap(6.0).flex_wrap();
        for g in others {
            let add = g.to_owned();
            chips = chips.child(
                button(&format!("+ {g}"), ButtonVariant::Ghost)
                    .on_press(move |s: &mut State| confirm_group(s, add.clone(), false))
                    .build(k)
                    .key(format!("group-suggest-{g}")),
            );
        }
        groups = groups.child(chips);
    }

    // Monitoring, for them all.
    let on = picked.iter().filter(|h| h.monitored()).count();
    let monitoring = section(k, "several-monitoring", "Monitoring").child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(text(format!("Monitored: {}", if on == n { "all".to_owned() } else { format!("{on} of {n}") })).font(k.ty.ui).color(k.c.text_base).grow(1.0))
            .child(
                button("Monitor all", ButtonVariant::Ghost)
                    .disabled(on == n)
                    .on_press(|s: &mut State| change_hosts(s, |h| h.set_monitored(true)))
                    .build(k)
                    .key("bulk-monitor"),
            )
            .child(
                button("Stop monitoring", ButtonVariant::Ghost)
                    .disabled(on == 0)
                    .on_press(|s: &mut State| change_hosts(s, |h| h.set_monitored(false)))
                    .build(k)
                    .key("bulk-unmonitor"),
            ),
    );

    let mut panel = col().key("several").w_full().padding(18.0).gap(20.0).child(head);
    if s.can_operate() {
        panel = panel.child(actions);
    }
    panel.child(groups).child(monitoring)
}

/// The same actions as one host's, on them all; installs and reboots confirm first.
fn several_actions(s: &State, ips: &[std::net::IpAddr], k: &Kit) -> El {
    let button = |label: &str, variant: ButtonVariant| Button::new(label).variant(variant).control_size(ControlSize::Small);
    let (a, b, c, d) = (ips.to_vec(), ips.to_vec(), ips.to_vec(), ips.to_vec());
    let scan = with_command(k, security_scan(s, k, ips.to_vec(), "bulk-security-scan"), Some(s.scan_runs(ips)));
    // Each with the commands it runs under it, for their package managers,
    // one under another.
    col()
        .key("several-actions")
        .w_full()
        .gap(10.0)
        .children([
            with_command(
                k,
                button(if s.checking { "Checking…" } else { "Health check" }, ButtonVariant::Outline)
                    .disabled(s.checking)
                    .on_press(move |s: &mut State| s.check_hosts(a.clone()))
                    .build(k)
                    .key("bulk-health")
                    .help("yggdrasil health probe prints the whole command"),
                Some(ygg_core::health::PROBE_RUNS.into()),
            ),
            with_command(
                k,
                button("Check for updates", ButtonVariant::Outline)
                    .on_press(move |s: &mut State| run_playbook(s, "check-for-updates.yaml", &b, None))
                    .build(k)
                    .key("bulk-check-updates"),
                s.playbook_runs("check-for-updates.yaml", ips),
            ),
            with_command(
                k,
                button("Install updates…", ButtonVariant::Outline)
                    .on_press(move |s: &mut State| s.bulk = Some(BulkConfirm::new(s, BulkAction::Install, c.clone())))
                    .build(k)
                    .key("bulk-install"),
                s.playbook_runs("install-available-updates.yaml", ips),
            ),
            with_command(
                k,
                button("Reboot…", ButtonVariant::Danger)
                    .on_press(move |s: &mut State| s.bulk = Some(BulkConfirm::new(s, BulkAction::Reboot, d.clone())))
                    .build(k)
                    .key("bulk-reboot"),
                s.playbook_runs("reboot-and-wait-for-hosts.yaml", ips),
            ),
            scan,
        ])
}

/// "Security scan": an ABOM scan of the hosts, then a check of what it found
/// for known vulnerabilities (a vulnerability check, recorded as a run).
fn security_scan(s: &State, k: &Kit, ips: Vec<std::net::IpAddr>, key: &str) -> El {
    Button::new(if s.vuln_checking { "Scanning…" } else { "Security scan" })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(s.vuln_checking || s.abom_scanning.is_some())
        .on_press(move |s: &mut State| {
            s.vuln_checking = true;
            s.send(Cmd::VulnCheck(ips.clone()));
        })
        .build(k)
        .help("Runs an ABOM scan (packages, ports, settings) and checks the results for known vulnerabilities")
        .w_full()
        .key(key.to_owned())
}

/// Changes every selected host the same way: shown at once, then saved together
/// (the refresh after saving confirms it).
fn change_hosts(s: &mut State, f: impl Fn(&mut Host)) {
    let mut changed = Vec::new();
    for h in s.hosts.iter_mut().filter(|h| s.host_picks.contains(&h.inventory_name())) {
        let before = h.clone();
        f(h);
        if *h != before {
            changed.push(h.clone());
        }
    }
    if !changed.is_empty() {
        s.send(Cmd::UpdateHosts(changed));
    }
}

/// The typed group, onto every selected host (once confirmed).
fn add_typed_group(s: &mut State) {
    let g = s.bulk_group.text.trim().to_owned();
    if g.is_empty() {
        return;
    }
    if let Err(e) = ygg_core::validate_group_name(&g) {
        s.error = Some(e);
        return;
    }
    confirm_group(s, g, true);
}

/// Asks before adding the selected hosts to `group`, listing the ones it adds.
fn confirm_group(s: &mut State, group: String, typed: bool) {
    let picked: Vec<&Host> = s.hosts.iter().filter(|h| s.host_picks.contains(&h.inventory_name())).collect();
    let hosts: Vec<std::net::IpAddr> = picked.iter().filter(|h| !h.groups.contains(&group)).map(|h| h.ip).collect();
    let already = picked.len() - hosts.len();
    if hosts.is_empty() {
        // They're all in it already: nothing to add.
        if typed {
            s.bulk_group.clear();
        }
        return;
    }
    s.group_confirm = Some(crate::GroupConfirm { group, hosts, already, typed, opened: crate::opening() });
}

/// Confirmed: the group onto the hosts the dialog listed, even if the
/// selection changed while it was open.
fn add_to_group(s: &mut State) {
    let Some(c) = s.group_confirm.take() else { return };
    let mut changed = Vec::new();
    for h in s.hosts.iter_mut().filter(|h| c.hosts.contains(&h.ip)) {
        if h.groups.insert(c.group.clone()) {
            changed.push(h.clone());
        }
    }
    if !changed.is_empty() {
        s.send(Cmd::UpdateHosts(changed));
    }
    if c.typed {
        s.bulk_group.clear();
    }
}

/// "Add N hosts to <group>?": the hosts it adds, by name and IP.
fn group_dialog(s: &State, c: &crate::GroupConfirm, k: &Kit, layer: &mut Vec<El>) {
    let n = c.hosts.len();
    let mut list = col().key("group-hosts").w_full().gap(6.0);
    for h in s.hosts.iter().filter(|h| c.hosts.contains(&h.ip)) {
        list = list.child(
            row()
                .key(format!("group-host-{}", h.ip))
                .w_full()
                .gap(12.0)
                .child(text(h.name.clone().unwrap_or_else(|| h.ip.to_string())).font(k.ty.ui).color(k.c.text_base).grow(1.0).shrink().min_w(0.0))
                .child(text(h.ip.to_string()).font(k.ty.ui).color(theme::muted())),
        );
    }
    let mut body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text(if n == 1 { format!("Adds this host to {}:", c.group) } else { format!("Adds these {n} hosts to {}:", c.group) })
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap(),
        )
        // A scroll area needs a definite height to scroll: fit the hosts, up to 260.
        .child(col().key(format!("group-scroll-{}", c.opened)).w_full().h((n as f32 * 26.0).clamp(26.0, 260.0)).scroll(ScrollSpec { stick_bottom: false }).child(list));
    if c.already > 0 {
        body = body.child(
            text(format!(
                "{} of the selected hosts {} already in {}.",
                c.already,
                if c.already == 1 { "is" } else { "are" },
                c.group
            ))
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
        );
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Ghost)
                    .on_press(|s: &mut State| s.group_confirm = None)
                    .build(k)
                    .key("group-confirm-cancel"),
            )
            .child(Button::new(format!("Add to {}", c.group)).variant(ButtonVariant::Contrast).on_press(add_to_group).build(k).key("group-confirm")),
    );
    Dialog::new("group-confirm", format!("Add {} to {}?", theme::count(n, "host", "hosts"), c.group))
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.group_confirm = None)
        .child(body)
        .build(k, layer);
}

/// The confirmation for a bulk install or reboot: which hosts, and a sudo
/// password if any of them log in as a normal user.
fn bulk_dialog(s: &State, b: &BulkConfirm, k: &Kit, layer: &mut Vec<El>) {
    let n = b.selected.len();
    let (title, confirm) = match b.action {
        BulkAction::Install => (
            format!("Install updates on {}", theme::count(n, "host", "hosts")),
            format!("Install on {}", theme::count(n, "host", "hosts")),
        ),
        BulkAction::Reboot => (format!("Reboot {}", theme::count(n, "host", "hosts")), format!("Reboot {}", theme::count(n, "host", "hosts"))),
    };
    let mut list = col().key("bulk-hosts").w_full().gap(6.0);
    for h in s.hosts.iter().filter(|h| b.hosts.contains(&h.ip)) {
        let ip = h.ip;
        let mut item = row().w_full().gap(8.0).center_y().child(
            Checkbox::new(b.selected.contains(&ip))
                .label(h.to_string())
                .on_toggle(move |s: &mut State| {
                    if let Some(b) = &mut s.bulk
                        && !b.selected.remove(&ip)
                    {
                        b.selected.insert(ip);
                    }
                })
                .build(k)
                .key(format!("bulk-{ip}")),
        );
        let note = if let Some(what) = s.busy(h) {
            Some(format!("Busy: {what}"))
        } else {
            s.health.get(&ip).filter(|r| r.status != Status::Ok).map(|r| theme::status_label(r.status).to_owned())
        };
        if let Some(note) = note {
            item = item.child(text(note).font(k.ty.text_xsmall).color(theme::color(theme::GOLD)));
        }
        list = list.child(item);
    }

    let mut body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text(match b.action {
                BulkAction::Install => "Uncheck any host to leave it out. Hosts that aren't healthy start unchecked.",
                BulkAction::Reboot => {
                    "They all reboot at the same time, and anything running on them stops until they're back. \
                     Uncheck any host to leave it out."
                }
            })
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
        );
    // The commands, for the package managers of the hosts still ticked.
    let selected: Vec<std::net::IpAddr> = b.selected.iter().copied().collect();
    if let Some(command) = s.playbook_runs(b.action.playbook(), &selected) {
        body = body.child(runs_note(k, &command));
    }
    body = body
        // A scroll area needs a definite height to scroll: fit the hosts, up to 300.
        .child(
            col()
                .key(format!("bulk-scroll-{}", b.opened))
                .w_full()
                .h((b.hosts.len() as f32 * 30.0).clamp(30.0, 300.0))
                .scroll(ScrollSpec { stick_bottom: false })
                .child(list),
        );

    // Hosts you log into as a normal user need sudo for this.
    let sudo_hosts: Vec<String> = s
        .hosts
        .iter()
        .filter(|h| b.selected.contains(&h.ip) && h.ansible_user.as_deref().unwrap_or("root") != "root")
        .map(short_name)
        .collect();
    if !sudo_hosts.is_empty() {
        body = body.child(labeled(
            k,
            &format!("Sudo password (for {})", sudo_hosts.join(", ")),
            TextInput::new(&b.sudo)
                .secure()
                .label("Sudo password")
                .placeholder("Never stored")
                .on_edit(|s: &mut State| match s.bulk {
                    Some(ref mut b) => &mut b.sudo,
                    None => &mut s.spare_edit,
                })
                .build(k)
                .w_full()
                .key("bulk-sudo"),
        ));
    }

    let go = move |s: &mut State| {
        let Some(b) = s.bulk.take() else { return };
        if b.selected.is_empty() {
            s.bulk = Some(b);
            return;
        }
        let hosts: Vec<_> = b.selected.iter().copied().collect();
        let sudo = (!b.sudo.text.is_empty()).then(|| Password::new(b.sudo.text.clone()));
        run_playbook(s, b.action.playbook(), &hosts, sudo);
    };
    let confirm_button = match b.action {
        BulkAction::Install => Button::new(confirm)
            .variant(ButtonVariant::Contrast)
            .disabled(n == 0)
            .on_press(go)
            .build(k)
            .key("bulk-confirm"),
        BulkAction::Reboot => red_button(k, &confirm, "bulk-confirm", false, n > 0, go),
    };
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Ghost)
                    .on_press(|s: &mut State| s.bulk = None)
                    .build(k)
                    .key("bulk-cancel"),
            )
            .child(confirm_button),
    );
    Dialog::new("bulk", title)
        .open(true)
        .fit()
        .width(500.0)
        .on_close(|s: &mut State| s.bulk = None)
        .child(body)
        .build(k, layer);
}

pub static PLUS: rune::Icon = rune::Icon {
    name: "ygg-plus",
    view: 16.0,
    body: r#"<path d="M8 3V13M3 8H13" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

/// A red button for destroying things. Full width (the Delete pinned under a
/// details pane) it's an outline, since deleting isn't the pane's one job; a
/// dialog's confirm is solid. Disabled, it fades and ignores presses.
pub fn red_button(k: &Kit, label: &str, key: &str, full: bool, enabled: bool, on_press: impl Fn(&mut State) + 'static) -> El {
    let mut b = row().key(key.to_owned());
    if full {
        b = b.w_full();
    }
    let quiet = full;
    // Beside a kit button, the kit's own push-button height and padding
    // (ControlSize::Regular), so the two line up.
    let (h, px) = if full { (34.0, 16.0) } else { (24.0, 12.0) };
    let mut b = b.h(h).px(px).center().radius(k.radius.md).role("button").label(label.to_owned());
    b = if quiet {
        b.border(1.0, theme::color(theme::EMBER)).child(text(label.to_owned()).font(k.ty.ui_medium).color(theme::color(theme::EMBER)))
    } else {
        b.fill(theme::color(theme::BLOOD)).child(text(label.to_owned()).font(k.ty.ui_medium).color(rune::Color::WHITE))
    };
    if enabled {
        b = b.focusable(true).on_press(on_press);
    } else {
        b = b.opacity(0.4);
    }
    b
}

/// Opens the host form at its top: each opening gets a scroll area of its
/// own (`HostForm::opened`), so none starts where an earlier one was left.
fn open_host_form(s: &mut State, mut form: HostForm) {
    form.opened = crate::opening();
    s.host_form = Some(form);
}

/// The two host popups: "Add a host" and "Delete host".
pub fn dialogs(s: &State, k: &Kit, layer: &mut Vec<El>) {
    if let Some(f) = &s.host_form {
        host_dialog(s, f, k, layer);
    }
    if let Some(d) = &s.delete_host {
        delete_dialog(s, d, k, layer);
    }
    if let Some(b) = &s.bulk {
        bulk_dialog(s, b, k, layer);
    }
    if let Some(c) = &s.group_confirm {
        group_dialog(s, c, k, layer);
    }
    if let Some(f) = &s.key_form {
        key_dialog(s, f, k, layer);
    }
    if let Some(f) = &s.fleet_form {
        fleet_dialog(s, f, k, layer);
    }
}

/// A user or key name that's safe to hand to Ansible: letters, digits, `. _ -`,
/// not starting with `-` (and so no `{`, which Ansible would treat as a template).
pub fn plain_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('-') && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// "Install SSH key": pick one of your keys, say who to log in as and type
/// their password; install-ssh-key-with-password.yaml puts the key in that account and checks it works.
fn key_dialog(s: &State, f: &KeyForm, k: &Kit, layer: &mut Vec<El>) {
    let host = s.hosts.iter().find(|h| h.ip == f.ip);
    let who = host.map_or_else(|| f.ip.to_string(), short_name);
    let mut body = col().w_full().px(16.0).pb(16.0).gap(12.0).child(
        text("Signs in with the username and password below (the password is never stored), adds the key to that account, then checks that signing in with the key works.")
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
    );
    if let Some(command) = s.playbook_runs("install-ssh-key-with-password.yaml", &[f.ip]) {
        body = body.child(runs_note(k, &command));
    }

    // Your keys, one button each; the chosen one is filled.
    let mut keys = row().key("key-choices").w_full().gap(8.0).wrap();
    for name in &f.keys {
        let chosen = f.key.as_deref() == Some(name);
        let n = name.clone();
        keys = keys.child(
            Button::new(name.clone())
                .variant(if chosen { ButtonVariant::Contrast } else { ButtonVariant::Outline })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| {
                    if let Some(f) = &mut s.key_form {
                        f.key = Some(n.clone());
                    }
                })
                .build(k)
                .key(format!("key-{name}")),
        );
    }
    if f.keys.is_empty() {
        keys = keys.child(text("No public keys (.pub files) in ~/.ssh.").font(k.ty.ui).color(theme::color(theme::GOLD)));
    }
    body = body.child(labeled(k, "Key (from ~/.ssh)", keys));

    body = body
        .child(labeled(
            k,
            "Username",
            TextInput::new(&f.user)
                .label("Username")
                .placeholder("root")
                .on_edit(|s: &mut State| match s.key_form {
                    Some(ref mut f) => &mut f.user,
                    None => &mut s.spare_edit,
                })
                .on_submit(|s: &mut State, _| submit_key(s))
                .build(k)
                .w_full()
                .key("key-user"),
        ))
        .child(labeled(
            k,
            "Password",
            TextInput::new(&f.password)
                .secure()
                .label("Password")
                .placeholder("Never stored")
                .on_edit(|s: &mut State| match s.key_form {
                    Some(ref mut f) => &mut f.password,
                    None => &mut s.spare_edit,
                })
                .on_submit(|s: &mut State, _| submit_key(s))
                .build(k)
                .w_full()
                .key("key-password"),
        ))
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(labeled(
                    k,
                    "Directory on the server (optional)",
                    TextInput::new(&f.dir)
                        .label("Directory on the server")
                        .placeholder("The account's own ~/.ssh")
                        .on_edit(|s: &mut State| match s.key_form {
                            Some(ref mut f) => &mut f.dir,
                            None => &mut s.spare_edit,
                        })
                        .on_submit(|s: &mut State, _| submit_key(s))
                        .build(k)
                        .w_full()
                        .key("key-dir"),
                ))
                .child(
                    text("The key goes in an authorized_keys file there. Written as the account above, so somewhere it can't write fails unless sudo is on.")
                        .font(k.ty.text_xsmall)
                        .color(theme::muted())
                        .wrap(),
                ),
        )
        .child(
            rune_kit::Switch::new(f.sudo)
                .label("Use sudo (with the same password)")
                .on_toggle(|s: &mut State| {
                    if let Some(f) = &mut s.key_form {
                        f.sudo ^= true;
                    }
                })
                .build(k)
                .key("key-sudo"),
        );

    // Strict host key checking stays on, so a host whose key isn't known can't be reached.
    if s.health.get(&f.ip).is_some_and(|r| matches!(r.status, Status::HostKeyUnknown | Status::HostKeyChanged)) {
        body = body.child(
            text(format!("{who}'s host key is not trusted yet, so this will fail. Verify it from Edit first."))
                .font(k.ty.ui)
                .color(theme::color(theme::GOLD))
                .wrap()
                .key("key-hostkey"),
        );
    }
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("key-error"));
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Ghost)
                    .on_press(|s: &mut State| s.key_form = None)
                    .build(k)
                    .key("key-cancel"),
            )
            .child(
                Button::new("Install key")
                    .variant(ButtonVariant::Contrast)
                    .disabled(f.key.is_none() || f.user.text.trim().is_empty() || f.password.text.is_empty())
                    .on_press(submit_key)
                    .build(k)
                    .key("key-submit"),
            ),
    );
    Dialog::new("key-form", format!("Install an SSH key on {who}"))
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.key_form = None)
        .child(body)
        .build(k, layer);
}

/// Starts install-ssh-key-with-password.yaml with the form's choices; the password goes only to the run.
fn submit_key(s: &mut State) {
    let Some(f) = &mut s.key_form else { return };
    let user = f.user.text.trim().to_owned();
    let Some(key) = f.key.clone() else { return };
    if f.password.text.is_empty() {
        f.error = Some("Type the password for that account.".into());
        return;
    }
    if !plain_name(&user) {
        f.error = Some("Usernames are letters, digits, dots, dashes and underscores.".into());
        return;
    }
    let Some(path) = s.playbooks.iter().map(|p| p.path.clone()).find(|p| p.file_name().is_some_and(|n| n == "install-ssh-key-with-password.yaml")) else {
        f.error = Some("install-ssh-key-with-password.yaml isn't in your playbook folders.".into());
        return;
    };
    let dir = f.dir.text.trim().to_owned();
    if !dir.is_empty() && !dir.starts_with('/') {
        f.error = Some("The directory has to be a full path, like /etc/ssh/keys.".into());
        return;
    }
    let password = Password::new(f.password.text.clone());
    f.password.clear();
    let (ip, sudo) = (f.ip, f.sudo);
    s.key_form = None;
    let mut vars = serde_json::Map::new();
    vars.insert("ssh_key".into(), key.into());
    vars.insert("ansible_user".into(), user.into());
    if !dir.is_empty() {
        vars.insert("ssh_key_dir".into(), dir.into());
    }
    s.start(StartRun {
        kind: RunKind::Playbook { path },
        options: RunOptions {
            limit: Some(ip.to_string()),
            extra_vars: vec![serde_json::Value::Object(vars).to_string()],
            become_: sudo,
            ..Default::default()
        },
        become_password: sudo.then(|| password.clone()),
        ssh_password: Some(password),
        retry_of: None,
    });
}

/// A label above a field.
pub(crate) fn labeled(k: &Kit, label: &str, input: El) -> El {
    col().w_full().gap(5.0).child(text(label.to_owned()).font(k.ty.ui).color(theme::muted())).child(input)
}

/// "Add a host", or "Edit <host>" when `f.editing` is set (the IP then can't change).
fn host_dialog(s: &State, f: &HostForm, k: &Kit, layer: &mut Vec<El>) {
    let input = |edit: &TextEdit, label: &str, placeholder: &str, key: &str, get: fn(&mut State) -> &mut TextEdit| {
        labeled(
            k,
            label,
            TextInput::new(edit)
                .label(label)
                .placeholder(placeholder)
                .on_edit(get)
                .on_submit(|s: &mut State, _| submit_host(s))
                .build(k)
                .w_full()
                .key(key.to_owned()),
        )
    };
    let mut body = col().w_full().px(16.0).pb(4.0).gap(12.0);
    let title = match f.editing {
        None => {
            body = body
                .child(
                    text("Yggdrasil signs in to the host with its own key. To add the key, it signs in once with a password you enter below; the password is never stored.")
                        .font(k.ty.ui)
                        .color(theme::muted())
                        .wrap(),
                )
                // Several at once: find them on the network instead.
                .child(
                    row().w_full().gap(8.0).center_y().child(text("Adding several?").font(k.ty.text_xsmall).color(theme::muted())).child(
                        Button::new("Scan a network…")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut State| {
                                s.host_form = None;
                                s.scan_form = Some(crate::scan::ScanForm::new());
                            })
                            .build(k)
                            .key("add-scan"),
                    ),
                )
                .child(input(&f.ip, "IP address", "192.0.2.60", "add-ip", |s| match s.host_form {
                    Some(ref mut f) => &mut f.ip,
                    None => &mut s.spare_edit,
                }))
                // Right under the address it's for: the first thing to settle.
                .child(host_key_check(f, k));
            "Add a host".to_owned()
        }
        Some(ip) => {
            // The IP is the host's identity: shown, not editable.
            body = body.child(
                col()
                    .key("edit-ip")
                    .w_full()
                    .gap(4.0)
                    .child(text("IP address").font(k.ty.ui).color(theme::muted()))
                    .child(text(ip.to_string()).font(k.ty.ui).color(k.c.text_base))
                    .child(
                        text("To change the IP, add it as a new host and delete this one.")
                            .font(k.ty.text_xsmall)
                            .color(theme::muted())
                            .wrap(),
                    ),
            );
            // A host whose key the server doesn't trust yet can't be reached:
            // the same check as Add, and Save trusts the key once it's confirmed.
            if host_key_untrusted(s, ip) || f.scan.is_some() {
                body = body.child(host_key_check(f, k));
            }
            let who = s.hosts.iter().find(|h| h.ip == ip).map_or_else(|| ip.to_string(), short_name);
            format!("Edit {who}")
        }
    };
    body = body
        .child(input(&f.name, "Name (optional)", "nas.example.lan", "add-name", |s| match s.host_form {
            Some(ref mut f) => &mut f.name,
            None => &mut s.spare_edit,
        }))
        .child(input(&f.user, "Signs in as", "the account Yggdrasil uses on the host", "add-user", |s| match s.host_form {
            Some(ref mut f) => &mut f.user,
            None => &mut s.spare_edit,
        }))
        .child(suggestions(k, "user", user_suggestions(s), |f, v| f.user = TextEdit::new(v)));

    // How it logs in: Yggdrasil's own key (docs/adr/0006), or one you name.
    let fleet = s.fleet.as_ref().and_then(|fl| fl.path.clone());
    let login = login_choice(f, fleet.as_deref());
    body = body.child(labeled(
        k,
        "Signs in with",
        rune_kit::SegmentedControl::new(&["Yggdrasil's key", "Another key"], Some(login))
            .fit()
            .label("Signs in with")
            .on_pick(|s: &mut State, i, _| {
                if let Some(f) = s.host_form.as_mut() {
                    f.login = Some(i);
                }
            })
            .build(k)
            .key("add-login"),
    ));
    if login == 1 {
        body = body
            .child(input(&f.key, "SSH key (private key path)", "~/.ssh/<key>", "add-key", |s| match s.host_form {
                Some(ref mut f) => &mut f.key,
                None => &mut s.spare_edit,
            }))
            .child(suggestions(k, "key", key_suggestions(s), |f, v| f.key = TextEdit::new(v)));
    } else {
        let about = match s.fleet.as_ref().and_then(|fl| fl.key.as_ref()) {
            Some(key) => format!("{}: created on the server; it never leaves it.", key.name),
            None => "Not created yet: it's created the first time it's added to a host.".to_owned(),
        };
        body = body.child(text(about).font(k.ty.text_xsmall).color(theme::muted()).wrap().key("add-fleet-about"));
        if f.editing.is_none() {
            body = body.child(
                rune_kit::Switch::new(f.install)
                    .label("Add Yggdrasil's key to host")
                    .on_toggle(|s: &mut State| {
                        if let Some(f) = s.host_form.as_mut() {
                            f.install ^= true;
                        }
                    })
                    .build(k)
                    .key("add-install"),
            );
            if f.install {
                body = body.child(first_sign_in(s, f, k));
            }
        }
    }
    body = body
        .child(input(&f.groups, "Groups, separated by commas", "optional", "add-groups", |s| match s.host_form {
            Some(ref mut f) => &mut f.groups,
            None => &mut s.spare_edit,
        }))
        .child(suggestions(k, "groups", group_suggestions(s), |f, v| {
            // Adds the group to the list (once).
            let mut gs: Vec<String> = f.groups.text.split(',').map(|g| g.trim().to_owned()).filter(|g| !g.is_empty()).collect();
            if !gs.iter().any(|g| g == v) {
                gs.push(v.to_owned());
            }
            f.groups = TextEdit::new(gs.join(", "));
        }))
        .child(labeled(
            k,
            "Reachable from the internet",
            rune_kit::SegmentedControl::new(&["Internal", "Port forwards", "Public"], Some(f.exposure))
                .fit()
                .label("Reachable from the internet")
                .on_pick(|s: &mut State, i, _| {
                    if let Some(f) = s.host_form.as_mut() {
                        f.exposure = i;
                    }
                })
                .build(k)
                .key("add-exposure"),
        ))
        .child(
            text(match f.exposure {
                0 => "Nothing on it can be reached from the internet (it only connects out).",
                1 => "Only the ports your router forwards to it can be reached from the internet.",
                _ => "Every port it has open can be reached from the internet: a VPS, or a host in a DMZ.",
            })
            .font(k.ty.text_xsmall)
            .color(theme::muted())
            .wrap(),
        );
    if f.exposure == 1 {
        body = body.child(input(&f.exposed_ports, "Forwarded ports", "32400, 443", "add-ports", |s| match s.host_form {
            Some(ref mut f) => &mut f.exposed_ports,
            None => &mut s.spare_edit,
        }));
    }
    body = body
        .child(input(&f.runs_on, "Runs on (VMs and containers)", "its own hardware", "add-runs-on", |s| match s.host_form {
            Some(ref mut f) => &mut f.runs_on,
            None => &mut s.spare_edit,
        }))
        .child(suggestions(k, "runs-on", runs_on_suggestions(s, f.editing), |f, v| f.runs_on = TextEdit::new(v)))
        .child(
            text("Empty for a machine of its own.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .help("For a VM or container, the host it runs on, so the Overview doesn't count its CPU and memory twice. Leave it empty for a machine of its own; a place outside Yggdrasil (a hosting provider) works too."),
        )
        .child(
            rune_kit::Switch::new(f.monitor)
                .label("Monitor")
                .on_toggle(|s: &mut State| {
                    if let Some(f) = s.host_form.as_mut() {
                        f.monitor ^= true;
                    }
                })
                .build(k)
                .key("add-monitor"),
        )
        .child(
            text("Off: still checked, but left out of the Overview and never alerts.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .help("Monitored hosts count in the Overview's figures and raise alerts. Off, it's still health-checked and its details still show, but it's left out of the figures and never alerts."),
        );
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("add-error"));
    }
    let (label, busy_label) = if f.editing.is_some() { ("Save changes", "Saving…") } else { ("Add host", "Adding…") };
    // The fields scroll and the buttons stay put: the form is taller than a short window.
    let fields = col().key(format!("host-form-fields-{}", f.opened)).w_full().max_h(520.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(body);
    let footer = row()
            .w_full()
            .gap(8.0)
            .px(16.0)
            .pt(12.0)
            .pb(16.0)
            .justify_end()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Ghost)
                    .on_press(|s: &mut State| s.host_form = None)
                    .build(k)
                    .key("add-cancel"),
            )
            .child(
                Button::new(if f.saving { busy_label } else { label })
                    .variant(if f.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                    .disabled(f.saving || (f.editing.is_none() && f.ip.text.trim().is_empty()))
                    .on_press(submit_host)
                    .build(k)
                    .key("add-submit"),
            );
    Dialog::new("host-form", title)
        .open(true)
        .fit()
        .width(440.0)
        .on_close(|s: &mut State| s.host_form = None)
        .child(col().w_full().child(fields).child(footer))
        .build(k, layer);
}

/// "admin (default)", "root (9 hosts)": your default first, then what's in use.
pub(crate) fn user_suggestions(s: &State) -> Vec<(String, String)> {
    let d = &s.setup.defaults;
    let mut out: Vec<(String, String)> = d.login_user.iter().map(|u| (u.clone(), format!("{u} (default)"))).collect();
    for (u, n) in ygg_core::setup::users_in_use(&s.hosts) {
        if !out.iter().any(|(v, _)| *v == u) {
            out.push((u.clone(), format!("{u} ({})", theme::count(n, "host", "hosts"))));
        }
    }
    out
}

/// Your default key, keys in use, then your keys in ~/.ssh.
fn key_suggestions(s: &State) -> Vec<(String, String)> {
    let d = &s.setup.defaults;
    let mut out: Vec<(String, String)> =
        d.ssh_key.iter().map(|k| (k.display().to_string(), format!("{} (default)", k.display()))).collect();
    for (k, n) in ygg_core::setup::keys_in_use(&s.hosts) {
        if !out.iter().any(|(v, _)| *v == k) {
            out.push((k.clone(), format!("{k} ({})", theme::count(n, "host", "hosts"))));
        }
    }
    for k in s.ssh_keys.clone() {
        let p = format!("~/.ssh/{k}");
        if !out.iter().any(|(v, _)| *v == p) {
            out.push((p.clone(), p));
        }
    }
    out
}

pub(crate) fn group_suggestions(s: &State) -> Vec<(String, String)> {
    let d = &s.setup.defaults;
    let mut out: Vec<(String, String)> = d.groups.iter().map(|g| (g.clone(), format!("{g} (default)"))).collect();
    for (g, n) in ygg_core::setup::groups_in_use(&s.hosts) {
        if !out.iter().any(|(v, _)| *v == g) {
            out.push((g.clone(), format!("{g} ({})", theme::count(n, "host", "hosts"))));
        }
    }
    out
}

/// Hosts already named as what others run on, then the physical machines the
/// ABOM scans found; never the host being edited.
fn runs_on_suggestions(s: &State, editing: Option<std::net::IpAddr>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |h: &Host, label: String| {
        let v = h.name.clone().unwrap_or_else(|| h.ip.to_string());
        if Some(h.ip) != editing && !out.iter().any(|(o, _)| *o == v) {
            out.push((v, label));
        }
    };
    for h in &s.hosts {
        let n = s.hosts.iter().filter(|g| g.runs_on().and_then(|on| ygg_core::find_host(&s.hosts, on)).is_some_and(|p| p.ip == h.ip)).count();
        if n > 0 {
            add(h, format!("{} ({})", short_name(h), theme::count(n, "guest", "guests")));
        }
    }
    for h in &s.hosts {
        let physical = s.abom.iter().any(|a| a.ip == h.ip && a.virtualization.as_deref().is_none_or(|v| v == "none"));
        if physical {
            add(h, format!("{} (physical)", short_name(h)));
        }
    }
    out
}

/// Small buttons under a field that fill it in: suggestions, never defaults.
fn suggestions(k: &Kit, key: &str, options: Vec<(String, String)>, set: fn(&mut HostForm, &str)) -> El {
    let mut r = row().w_full().gap(6.0).flex_wrap().key(format!("suggest-{key}"));
    for (i, (value, label)) in options.into_iter().take(8).enumerate() {
        r = r.child(
            Button::new(label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| {
                    if let Some(f) = s.host_form.as_mut() {
                        set(f, &value);
                    }
                })
                .build(k)
                .key(format!("suggest-{key}-{i}")),
        );
    }
    r
}

/// Checks the form and, if it holds up, sends it to the service.
fn submit_host(s: &mut State) {
    let Some(f) = &s.host_form else { return };
    if f.saving {
        return;
    }
    let editing = f.editing;
    let fleet = s.fleet.as_ref().and_then(|fl| fl.path.clone());
    let ready = host_from_form(f, &s.hosts, fleet.as_deref()).and_then(|host| match editing {
        Some(_) => edit_trust(f).map(|trust| Cmd::SaveHost { host: Box::new(host), trust }),
        None => first_login(f, fleet.as_deref()).map(|(trust, password, via)| Cmd::AddHostWithKey { host: Box::new(host), trust, password, via }),
    });
    let f = s.host_form.as_mut().unwrap();
    match ready {
        Ok(cmd) => {
            f.error = None;
            f.saving = true;
            f.password.clear();
            s.send(cmd);
        }
        Err(e) => f.error = Some(e),
    }
}

/// How it logs in: 0 Yggdrasil's key, 1 another key. Until picked: a new host,
/// Yggdrasil's key; an existing one, whatever it uses now.
fn login_choice(f: &HostForm, fleet: Option<&std::path::Path>) -> usize {
    f.login.unwrap_or_else(|| match (f.editing, fleet) {
        (None, _) => 0,
        (Some(_), Some(path)) if path.display().to_string() == f.key.text.trim() => 0,
        (Some(_), _) => 1,
    })
}

/// Adding: the host key to trust (one you compared), the password for the
/// first sign-in, and the account with sudo to sign in as, or what's missing.
type FirstSignIn = (Option<String>, Option<Password>, Option<String>);

/// The server doesn't trust this host's key yet (its last check says so).
fn host_key_untrusted(s: &State, ip: std::net::IpAddr) -> bool {
    s.health.get(&ip).is_some_and(|r| r.status == Status::HostKeyUnknown)
}

/// Editing: the host key to trust, when one was fetched in the form and isn't
/// trusted yet. Fetched but not confirmed stops the save; not fetched saves the
/// other changes as they are.
fn edit_trust(f: &HostForm) -> Result<Option<String>, String> {
    match f.scan.as_ref().map(|(_, scan)| scan) {
        Some(Ok(scan)) => match scan.offered.first() {
            Some(o) if !scan.trusted.contains(&o.fingerprint) && !scan.trusted.is_empty() => {
                Err("The server already trusts a different key for this host; a changed key is never replaced from here.".into())
            }
            Some(o) if !scan.trusted.contains(&o.fingerprint) => {
                if f.host_key_ok { Ok(Some(o.fingerprint.clone())) } else { Err("Compare the host key with the one the host shows, then confirm they match.".into()) }
            }
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn first_login(f: &HostForm, fleet: Option<&std::path::Path>) -> Result<FirstSignIn, String> {
    let ip: Option<std::net::IpAddr> = f.ip.text.trim().parse().ok();
    // The strongest key the host offered, and whether the server trusts it already.
    let offered = match f.scan.as_ref().filter(|(scanned, _)| Some(*scanned) == ip) {
        Some((_, Ok(scan))) => scan.offered.first().map(|o| (o.fingerprint.clone(), scan.trusted.contains(&o.fingerprint))),
        _ => None,
    };
    let trust = match &offered {
        Some((fp, false)) if f.host_key_ok => Some(fp.clone()),
        _ => None,
    };
    let yggdrasils = login_choice(f, fleet) == 0;
    if !(yggdrasils && f.install) {
        if yggdrasils && fleet.is_none() {
            return Err("Yggdrasil has no key yet: turn on Add Yggdrasil's key to host, or choose Another key.".into());
        }
        return Ok((trust, None, None));
    }
    if !matches!(offered, Some((_, true))) && trust.is_none() {
        return Err(match offered {
            Some(_) => "Compare the host key with the one the host shows, then confirm they match.".into(),
            None => "Fetch the host key first: the server only signs in to hosts whose key it trusts.".into(),
        });
    }
    let via = if sign_in_user(f) == "root" && f.via {
        let account = f.via_user.text.trim().to_owned();
        if account.is_empty() {
            return Err("Enter the account with sudo to sign in as.".into());
        }
        ygg_core::fleet::valid_account(&account)?;
        Some(account)
    } else {
        None
    };
    if f.password.text.is_empty() {
        return Err("Enter the password for the account Yggdrasil signs in as once.".into());
    }
    Ok((trust, Some(Password::new(f.password.text.clone())), via))
}

/// Who the account is that Yggdrasil signs in as: the form's, trimmed.
fn sign_in_user(f: &HostForm) -> &str {
    f.user.text.trim()
}

/// Adding with Yggdrasil's key: who to sign in as once (root, or an account
/// with sudo when Yggdrasil signs in as root), and that account's password.
fn first_sign_in(s: &State, f: &HostForm, k: &Kit) -> El {
    let user = sign_in_user(f);
    let root = user == "root";
    let mut out = col().key("add-first-sign-in").w_full().gap(10.0);
    if root {
        out = out.child(labeled(
            k,
            "Sign in once as",
            rune_kit::SegmentedControl::new(&["root", "An account with sudo"], Some(usize::from(f.via)))
                .fit()
                .label("Sign in once as")
                .on_pick(|s: &mut State, i, _| {
                    if let Some(f) = s.host_form.as_mut() {
                        f.via = i == 1;
                    }
                })
                .build(k)
                .key("add-via"),
        ));
    }
    let via = root && f.via;
    if via {
        out = out
            .child(labeled(
                k,
                "Account with sudo",
                TextInput::new(&f.via_user)
                    .label("Account with sudo")
                    .placeholder("an account on the host that can use sudo")
                    .on_edit(|s: &mut State| match s.host_form {
                        Some(ref mut f) => &mut f.via_user,
                        None => &mut s.spare_edit,
                    })
                    .build(k)
                    .w_full()
                    .key("add-via-user"),
            ))
            .child(suggestions(
                k,
                "via-user",
                user_suggestions(s).into_iter().filter(|(u, _)| u != "root").collect(),
                |f, v| f.via_user = TextEdit::new(v),
            ));
    }
    let who = if via { f.via_user.text.trim() } else { user };
    let who = if who.is_empty() { "the account" } else { who };
    out = out.child(labeled(
        k,
        &format!("Password for {who}"),
        TextInput::new(&f.password)
            .secure()
            .label("Password")
            .placeholder(if via { "Used once to sign in and for sudo; never stored" } else { "Used once to sign in; never stored" })
            .on_edit(|s: &mut State| match s.host_form {
                Some(ref mut f) => &mut f.password,
                None => &mut s.spare_edit,
            })
            .on_submit(|s: &mut State, _| submit_host(s))
            .build(k)
            .w_full()
            .key("add-password"),
    ));
    let explain = if via {
        format!(
            "Yggdrasil signs in as {who}, uses sudo to add its key for root, and confirms root can sign in with the key. \
             sshd is set to accept only keys for root (PermitRootLogin prohibit-password). Progress appears on the Runs page."
        )
    } else if root {
        "Yggdrasil signs in as root with this password, adds its key, and confirms the key works. sshd is then set to accept only keys for root. \
         Most systems don't accept root's password over SSH; if this one doesn't, choose An account with sudo. Progress appears on the Runs page."
            .to_owned()
    } else {
        format!("Yggdrasil signs in as {who} with this password, adds its key, and confirms the key works. Progress appears on the Runs page.")
    };
    out.child(text(explain).font(k.ty.text_xsmall).color(theme::muted()).wrap())
}

/// "Add Yggdrasil's key to host" for a host already added.
fn fleet_dialog(s: &State, f: &crate::FleetForm, k: &Kit, layer: &mut Vec<El>) {
    let who = s.hosts.iter().find(|h| h.ip == f.ip).map_or_else(|| f.ip.to_string(), short_name);
    let mut body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text(format!(
                "Yggdrasil signs in to {who} once with a password, adds its key for root, and confirms root can sign in with it. \
                 From then on it signs in as root with its key. The password is never stored."
            ))
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
        )
        .child(labeled(
            k,
            "Sign in once as",
            rune_kit::SegmentedControl::new(&["root", "An account with sudo"], Some(usize::from(f.via)))
                .fit()
                .label("Sign in once as")
                .on_pick(|s: &mut State, i, _| {
                    if let Some(f) = s.fleet_form.as_mut() {
                        f.via = i == 1;
                    }
                })
                .build(k)
                .key("fleet-via"),
        ));
    if f.via {
        body = body.child(labeled(
            k,
            "Account with sudo",
            TextInput::new(&f.account)
                .label("Account with sudo")
                .placeholder("an account on the host that can use sudo")
                .on_edit(|s: &mut State| match s.fleet_form {
                    Some(ref mut f) => &mut f.account,
                    None => &mut s.spare_edit,
                })
                .build(k)
                .w_full()
                .key("fleet-account"),
        ));
    }
    let account = if f.via { f.account.text.trim() } else { "root" };
    let account = if account.is_empty() { "the account" } else { account };
    body = body.child(labeled(
        k,
        &format!("Password for {account}"),
        TextInput::new(&f.password)
            .secure()
            .label("Password")
            .placeholder(if f.via { "Used once to sign in and for sudo; never stored" } else { "Used once to sign in; never stored" })
            .on_edit(|s: &mut State| match s.fleet_form {
                Some(ref mut f) => &mut f.password,
                None => &mut s.spare_edit,
            })
            .on_submit(|s: &mut State, _| submit_fleet(s))
            .build(k)
            .w_full()
            .key("fleet-password"),
    ));
    body = body.child(
        text("If sshd doesn't accept keys for root, or accepts root's password, it's set to accept only keys for root (PermitRootLogin prohibit-password).")
            .font(k.ty.text_xsmall)
            .color(theme::muted())
            .wrap(),
    );
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("fleet-error"));
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.fleet_form = None).build(k).key("fleet-cancel"))
            .child(Button::new("Add key").variant(ButtonVariant::Contrast).on_press(submit_fleet).build(k).key("fleet-submit")),
    );
    Dialog::new("fleet-form", format!("Add Yggdrasil's key to {who}"))
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.fleet_form = None)
        .child(body)
        .build(k, layer);
}

fn submit_fleet(s: &mut State) {
    let Some(f) = s.fleet_form.as_mut() else { return };
    let via = if f.via {
        let account = f.account.text.trim().to_owned();
        if let Err(e) = ygg_core::fleet::valid_account(&account) {
            f.error = Some(if account.is_empty() { "Enter the account with sudo.".to_owned() } else { e });
            return;
        }
        Some(account)
    } else {
        None
    };
    if f.password.text.is_empty() {
        f.error = Some("Enter the password.".into());
        return;
    }
    let cmd = Cmd::InstallFleetKey { ips: vec![f.ip], password: Some(Password::new(f.password.text.clone())), via };
    f.password.clear();
    s.fleet_form = None;
    s.send(cmd);
}

/// Adding: the host key the new host offers, to compare with the host's own
/// before the server trusts it (docs/adr/0006).
fn host_key_check(f: &HostForm, k: &Kit) -> El {
    let ip: Option<std::net::IpAddr> = f.ip.text.trim().parse().ok();
    let check = Button::new(if f.scanning { "Fetching…" } else if f.scan.is_some() { "Fetch again" } else { "Fetch host key" })
        .variant(if f.scanning { ButtonVariant::Loading } else { ButtonVariant::Outline })
        .control_size(ControlSize::Small)
        .disabled(ip.is_none() || f.scanning)
        .on_press(|s: &mut State| {
            let Some(ip) = s.host_form.as_ref().and_then(|f| f.ip.text.trim().parse::<std::net::IpAddr>().ok()) else { return };
            if let Some(f) = &mut s.host_form {
                f.scanning = true;
                f.scan = None;
                f.host_key_ok = false;
            }
            s.send(Cmd::ScanHostKey(ip));
        })
        .build(k)
        .key("add-hostkey-check");
    let mut out = col()
        .key("add-hostkey")
        .w_full()
        .gap(6.0)
        .child(row().w_full().gap(8.0).center_y().child(text("Host key").font(k.ty.ui).color(theme::muted()).grow(1.0)).child(check));
    let note = |t: String, c: rune::Color| text(t).font(k.ty.text_xsmall).color(c).wrap();
    out = match f.scan.as_ref() {
        None => out.child(note(
            "The server only signs in to hosts whose key it trusts. Fetch it, then compare it with what the host itself shows.".into(),
            theme::muted(),
        )),
        Some((scanned, _)) if Some(*scanned) != ip => out.child(note("The address changed since the host key was fetched: fetch it again.".into(), theme::muted())),
        Some((_, Err(e))) => out.child(note(e.clone(), theme::color(theme::EMBER)).key("add-hostkey-error")),
        Some((_, Ok(scan))) => match scan.offered.first() {
            None => out.child(note("It offered no key the server can use.".into(), theme::color(theme::EMBER))),
            Some(best) if scan.trusted.contains(&best.fingerprint) => {
                out.child(note(format!("Trusted already: {} {}", best.kind, best.fingerprint), theme::color(theme::MINT)).key("add-hostkey-trusted"))
            }
            Some(_) if !scan.trusted.is_empty() => out.child(
                note(
                    format!("The server already trusts a different key for this address ({}). A changed key is never replaced from here.", scan.trusted.join(", ")),
                    theme::color(theme::EMBER),
                )
                .key("add-hostkey-changed"),
            ),
            Some(best) => {
                let file = match best.kind.as_str() {
                    "ssh-ed25519" => "ssh_host_ed25519_key.pub",
                    "ssh-rsa" => "ssh_host_rsa_key.pub",
                    _ => "ssh_host_ecdsa_key.pub",
                };
                out.child(
                    text(format!("{}  {}", best.kind, best.fingerprint))
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .selectable(true)
                        .selection_color(k.selection())
                        .wrap_anywhere()
                        .key("add-hostkey-offered"),
                )
                .child(note(
                    format!("On the host's console (not over SSH), run ssh-keygen -lf /etc/ssh/{file}. The fingerprint must match."),
                    theme::muted(),
                ))
                .child(
                    rune_kit::Switch::new(f.host_key_ok)
                        .label("The fingerprints match")
                        .on_toggle(|s: &mut State| {
                            if let Some(f) = s.host_form.as_mut() {
                                f.host_key_ok ^= true;
                            }
                        })
                        .build(k)
                        .key("add-hostkey-ok"),
                )
            }
        },
    };
    out
}

/// The form as a host, or what to fix. Editing starts from the existing host,
/// so anything the form doesn't show (variables from the seed file) is kept.
fn host_from_form(f: &HostForm, existing: &[Host], fleet: Option<&std::path::Path>) -> Result<Host, String> {
    let mut host = match f.editing {
        Some(ip) => existing.iter().find(|h| h.ip == ip).cloned().ok_or_else(|| format!("{ip} isn't in the inventory any more."))?,
        None => {
            let ip_text = f.ip.text.trim();
            let ip: std::net::IpAddr = ip_text.parse().map_err(|_| format!("\"{ip_text}\" isn't an IP address."))?;
            if existing.iter().any(|h| h.ip == ip) {
                return Err(format!("{ip} is already in the inventory."));
            }
            Host::new(ip)
        }
    };
    host.name = Some(f.name.text.trim().to_owned()).filter(|n| !n.is_empty());
    let user = f.user.text.trim();
    if user.is_empty() {
        return Err("Enter the account Yggdrasil signs in as, or choose a suggestion.".into());
    }
    host.ansible_user = Some(user.to_owned());
    host.ssh_key = match login_choice(f, fleet) {
        // Being put on now: the run sets it once the key logs in.
        0 if f.editing.is_none() && f.install => None,
        0 => fleet.map(std::path::Path::to_path_buf),
        _ => Some(f.key.text.trim()).filter(|k| !k.is_empty()).map(Into::into),
    };
    host.groups.clear();
    for g in f.groups.text.split(',').map(str::trim).filter(|g| !g.is_empty()) {
        ygg_core::validate_group_name(g).map_err(|e| format!("{}.", capitalise(&e)))?;
        host.groups.insert(g.to_owned());
    }
    use ygg_core::vuln::Exposure;
    let exposure = match f.exposure {
        0 => Exposure::Internal,
        1 => {
            let mut ports = Vec::new();
            for p in f.exposed_ports.text.split([',', ' ']).map(str::trim).filter(|p| !p.is_empty()) {
                ports.push(p.parse::<u16>().map_err(|_| format!("\"{p}\" isn't a port number."))?);
            }
            if ports.is_empty() {
                return Err("List the forwarded ports, or pick Public.".into());
            }
            Exposure::Ports(ports)
        }
        _ => Exposure::Public,
    };
    exposure.apply(&mut host);
    host.set_monitored(f.monitor);
    match f.runs_on.text.trim() {
        "" => {
            host.vars.remove(ygg_core::RUNS_ON);
        }
        on => {
            if ygg_core::find_host(existing, on).is_some_and(|p| p.ip == host.ip) {
                return Err("A host can't run on itself: leave Runs on empty for a machine of its own.".into());
            }
            host.vars.insert(ygg_core::RUNS_ON.to_owned(), on.into());
        }
    }
    Ok(host)
}

fn delete_dialog(s: &State, d: &DeleteConfirm, k: &Kit, layer: &mut Vec<El>) {
    let who = s.hosts.iter().find(|h| h.ip == d.ip).map_or_else(|| d.ip.to_string(), short_name);
    let ip = d.ip;
    let confirmed = d.confirmed();
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text(
                "This removes it from Yggdrasil's inventory and health history. \
                 The host itself is not changed. You can add it again at any time.",
            )
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
        )
        .child(labeled(
            k,
            &format!("Type {} to confirm", DeleteConfirm::WORD),
            TextInput::new(&d.typed)
                .label(format!("Type {} to confirm", DeleteConfirm::WORD))
                .placeholder(DeleteConfirm::WORD)
                .on_edit(|s: &mut State| match s.delete_host { Some(ref mut d) => &mut d.typed, None => &mut s.spare_edit })
                .on_submit(move |s: &mut State, _| {
                    if s.delete_host.as_ref().is_some_and(DeleteConfirm::confirmed) {
                        s.send(Cmd::DeleteHost(ip));
                    }
                })
                .build(k)
                .w_full()
                .key("delete-typed"),
        ))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .pt(4.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|s: &mut State| s.delete_host = None)
                        .build(k)
                        .key("delete-cancel"),
                )
                .child(red_button(k, "Delete host", "delete-confirm", false, confirmed, move |s: &mut State| {
                    if s.delete_host.as_ref().is_some_and(DeleteConfirm::confirmed) {
                        s.send(Cmd::DeleteHost(ip));
                    }
                })),
        );
    Dialog::new("delete-host", format!("Delete {who}?"))
        .open(true)
        .fit()
        .width(420.0)
        .on_close(|s: &mut State| s.delete_host = None)
        .child(body)
        .build(k, layer);
}

fn details(s: &State, k: &Kit) -> El {
    let mut panel = col().key("host-details").w_full().padding(18.0).gap(20.0);
    let Some(host) = s.selected_host() else {
        return panel.child(text("Pick a host to see its details and act on it.").font(k.ty.ui).color(theme::muted()).wrap());
    };

    // Who it is, and how it's doing right now.
    let edit = {
        let h = host.clone();
        Button::new("Edit")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| open_host_form(s, HostForm::edit(&h)))
            .build(k)
            .key("edit-host")
    };
    let mut title = row().w_full().gap(8.0).items_start().child(
        text(host.name.clone().unwrap_or_else(|| host.ip.to_string()))
            .font(k.ty.body_medium)
            .color(k.c.text_base)
            .wrap_anywhere()
            .grow(1.0)
            .shrink(),
    );
    if s.can_admin() {
        title = title.child(edit);
    }
    let mut head = col()
        .key("host-head")
        .w_full()
        .gap(4.0)
        .child(title)
        .child(text(host.ip.to_string()).font(k.ty.ui).color(theme::muted()));
    let r = s.health.get(&host.ip);
    if let Some(what) = s.busy(host) {
        head = head.child(
            col()
                .key("busy")
                .w_full()
                .gap(2.0)
                .pt(6.0)
                .child(status_text(k, theme::color(theme::GLACIER), "Busy"))
                .child(text(what).font(k.ty.text_xsmall).color(theme::muted()).wrap_anywhere()),
        );
    } else if let Some(r) = r {
        let (ink, word) = theme::health_status(r);
        head = head.child(status_text(k, ink, &word).pt(6.0));
        if r.status != Status::Ok {
            head = head.child(text(capitalise(&reason(s, host, r)) + ".").font(k.ty.text_xsmall).color(theme::muted()).wrap());
            // A host-wide problem is accepted as a whole; full disks one by one.
            if let Some(key) = ygg_core::accept::health(r.status) {
                head = head.child(crate::accepted::button(s, k, "accept-health".into(), host.ip, key, theme::status_label(r.status).to_owned()));
            }
            let open: Vec<_> = r
                .filesystems
                .iter()
                .filter(|f| !is_mnt(&f.mount) && f.use_percent >= DISK_WARN_PERCENT)
                .filter(|f| s.acceptance(host.ip, &ygg_core::accept::disk(&f.mount)).is_none())
                .collect();
            for f in &open {
                let label = if open.len() == 1 { "Accept…".to_owned() } else { format!("Accept {}…", f.mount) };
                head = head.child(crate::accepted::button_labeled(
                    s,
                    k,
                    &label,
                    format!("accept-disk-{}", f.mount),
                    host.ip,
                    ygg_core::accept::disk(&f.mount),
                    format!("{} {}% full", f.mount, f.use_percent),
                ));
            }
        }
        // An accepted host-wide problem: what, until when, why.
        if let Some(a) = r.accepted.as_ref().and_then(|p| ygg_core::accept::health(p.status)).and_then(|key| s.acceptance(host.ip, &key)) {
            head = head.child(crate::accepted::note(s, k, a, "accepted-health".into()).pt(4.0));
        }
    }
    panel = panel.child(head).child(actions(s, host, k));

    let Some(r) = r else {
        return panel.child(text("Not checked yet. Health check checks it now.").font(k.ty.ui).color(theme::muted()).wrap());
    };
    let now = now_unix();
    let ago = |t: u64| format!("{} ago", short_duration(now.saturating_sub(t)));

    let mut health = section(k, "health", "Health")
        .child(field(k, "Checked", ago(r.checked_at)))
        .child(field(k, "Last healthy", r.last_seen.map_or("Never".into(), ago)));
    if let Some(up) = r.uptime_secs {
        health = health.child(field(k, "Uptime", short_duration(up)));
    }
    if let Some(kind) = &r.container {
        health = health.child(field(k, "Type", format!("{kind} container")));
    }
    match (r.load_percent(), r.cpus, r.load) {
        _ if r.container.is_some() => {
            health = health.child(field(k, "Load", "Not shown"));
            if let Some(n) = r.cpus {
                health = health.child(field(k, "CPUs", n.to_string()));
            }
            health = health.child(
                text("A container sees its host's load average, so its own isn't known.")
                    .font(k.ty.text_xsmall)
                    .color(theme::muted())
                    .wrap(),
            );
        }
        (Some([a, b, c]), Some(n), _) => {
            health = health
                .child(field(k, "Load (1, 5, 15 min)", format!("{a}%, {b}%, {c}%")))
                .child(field(k, "CPUs", n.to_string()));
        }
        (_, _, Some([a, b, c])) => {
            health = health.child(field(k, "Load (1, 5, 15 min)", format!("{a:.2}, {b:.2}, {c:.2}")));
        }
        _ => {}
    }
    if let Some(m) = r.memory {
        health = health.child(field(k, "Memory", m.display_gb()));
        // A VM host: what its VMs reserve, what they use, and what it reports.
        if let Some(note) = m.vm_note() {
            health = health.child(text(note).font(k.ty.text_small).color(theme::muted()).wrap().key("details-vm-memory"));
        }
        // Installed vs what Linux can hand out (the firmware and kernel keep the rest).
        if let Some(installed) = m.installed_kb {
            let (a, b) = (ygg_core::health::gb(installed), ygg_core::health::gb(m.total_kb));
            // "128 GB (126 usable)"; with a decimal when they'd round the same ("31.4 GB (30.7 usable)").
            let (a, b) = if a == b { (format!("{:.1}", installed as f64 / 1_048_576.0), format!("{:.1}", m.total_kb as f64 / 1_048_576.0)) } else { (a, b) };
            health = health.child(field(k, "Installed", format!("{a} GB ({b} usable)")));
        }
        if let Some(zfs) = m.zfs_cache_kb {
            health = health.child(field(k, "ZFS cache", format!("{} GB, counted as free", ygg_core::health::gb(zfs))));
        }
    }
    if let Some(ms) = r.latency_ms {
        // Under a millisecond (a LAN) rounds to 0.
        health = health.child(field(k, "Latency", if ms == 0 { "<1 ms".to_owned() } else { format!("{ms} ms") }));
    }
    health = health
        .child(field(k, "Signs in as", host.ansible_user.clone().unwrap_or_default()))
        .child(field(k, "Groups", host.groups.iter().filter(|g| *g != ygg_core::vuln::INTERNET_FACING).cloned().collect::<Vec<_>>().join(", ")))
        .child(field(k, "From the internet", ygg_core::vuln::Exposure::of(host).describe()));
    if let Some(on) = host.runs_on() {
        let label = ygg_core::find_host(&s.hosts, on).map_or_else(|| on.to_owned(), short_name);
        health = health.child(field(k, "Runs on", label));
    }
    // Flipped here, it saves at once (by those who may change hosts).
    let ip = host.ip;
    if !s.can_admin() {
        health = health.child(field(k, "Monitored", if host.monitored() { "Yes" } else { "No" }));
    } else {
        health = health.child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(text("Monitored").font(k.ty.ui).color(theme::muted()))
                .child(rune::el().grow(1.0))
                .child(
                    rune_kit::Switch::new(host.monitored())
                        .label("Monitored")
                        .hide_label()
                        .on_toggle(move |s: &mut State| {
                            if let Some(mut h) = s.hosts.iter().find(|h| h.ip == ip).cloned() {
                                h.set_monitored(!h.monitored());
                                // Shown at once; the refresh after saving confirms it.
                                if let Some(shown) = s.hosts.iter_mut().find(|x| x.ip == ip) {
                                    *shown = h.clone();
                                }
                                s.send(Cmd::UpdateHost(Box::new(h)));
                            }
                        })
                        .build(k)
                        .key("details-monitored"),
                )
                .help("Counts in the Overview's figures and raises alerts. Off: still health-checked, but no figures and no alerts."),
        );
    }
    panel = panel.child(health);

    if !r.filesystems.is_empty() {
        let mut disks = section(k, "disks", "Disks");
        for f in &r.filesystems {
            let mnt = is_mnt(&f.mount);
            // A full disk that's accepted reads like any other: its note says so.
            let accepted = s.acceptance(host.ip, &ygg_core::accept::disk(&f.mount));
            let full = !mnt && f.use_percent >= DISK_WARN_PERCENT && accepted.is_none();
            let ink = if full {
                theme::color(theme::GOLD)
            } else if mnt {
                theme::muted()
            } else {
                k.c.text_base
            };
            let bar = if full { theme::color(theme::GOLD) } else { theme::color(theme::MOSS) };
            let pct = f32::from(f.use_percent.min(100)) / 100.0;
            disks = disks.child(
                col()
                    .w_full()
                    .gap(4.0)
                    .key(format!("fs-{}", f.mount))
                    .child(
                        row()
                            .w_full()
                            .justify_between()
                            .child(text(f.mount.clone()).font(k.ty.ui).color(ink))
                            .child(
                                text(format!("{}% used, {} free", f.use_percent, human_kb(f.avail_kb)))
                                    .font(k.ty.text_xsmall)
                                    .color(ink),
                            ),
                    )
                    .child(
                        row()
                            .w_full()
                            .h(4.0)
                            .radius(2.0)
                            // The details pane is the panel colour, so the track steps up to a line.
                            .fill(theme::color(theme::LINE))
                            .child(rune::el().h(4.0).radius(2.0).w_frac(pct).fill(bar)),
                    )
                    .child(match accepted {
                        Some(a) if !mnt && f.use_percent >= DISK_WARN_PERCENT => crate::accepted::note(s, k, a, "accepted-disk".into()),
                        _ => rune::el(),
                    }),
            );
        }
        if r.filesystems.iter().any(|f| is_mnt(&f.mount)) {
            disks = disks.child(
                text("Mounts under /mnt are listed but never count against a host.")
                    .font(k.ty.text_xsmall)
                    .color(theme::muted())
                    .wrap(),
            );
        }
        panel = panel.child(disks);
    }
    panel
}

/// Health check, update and reboot buttons for the selected host (none for a viewer).
fn actions(s: &State, host: &Host, k: &Kit) -> El {
    let ip = host.ip;
    let mut box_ = col().key("actions").w_full().gap(8.0);
    if !s.can_operate() {
        return box_;
    }

    // Updates and reboot need root. Root logins don't need sudo; others do.
    let user = host.ansible_user.clone().unwrap_or_else(|| "its login user".into());
    if host.ansible_user.as_deref() != Some("root") {
        box_ = box_.child(
            col()
                .w_full()
                .gap(4.0)
                .pb(2.0)
                .child(text(format!("Sudo password for {user}")).font(k.ty.text_xsmall).color(theme::muted()))
                .child(
                    TextInput::new(&s.host_sudo)
                        .secure()
                        .label(format!("Sudo password for {user}"))
                        .placeholder("For updates and reboots; never stored")
                        .on_edit(|s: &mut State| &mut s.host_sudo)
                        .build(k)
                        .w_full()
                        .key("host-sudo"),
                ),
        );
    }

    let button = |label: &str, variant: ButtonVariant| Button::new(label).variant(variant).control_size(ControlSize::Small);
    let health = button("Health check", ButtonVariant::Outline)
        .on_press(move |s: &mut State| s.check_health(Some(ip)))
        .build(k)
        .key("health-check");
    let check_updates = button("Check for updates", ButtonVariant::Outline)
        .on_press(move |s: &mut State| run_action(s, ip, "check-for-updates.yaml"))
        .build(k)
        .key("check-updates");
    let install = button("Install updates", ButtonVariant::Outline)
        .on_press(move |s: &mut State| run_action(s, ip, "install-available-updates.yaml"))
        .build(k)
        .key("install-updates");
    let reboot = button("Reboot", ButtonVariant::Danger)
        .on_press(move |s: &mut State| s.confirm_reboot = Some(ip))
        .build(k)
        .key("reboot");

    let install_key = {
        let h = host.clone();
        button("Install SSH key", ButtonVariant::Outline)
            .on_press(move |s: &mut State| s.key_form = Some(KeyForm::new(&h, &s.ssh_keys)))
            .build(k)
            .key("install-key")
    };

    // Each with the command it runs under it, for this host's package manager.
    let ips = [ip];
    let health = with_command(k, health.help("yggdrasil health probe prints the whole command"), Some(ygg_core::health::PROBE_RUNS.into()));
    let check_updates = with_command(k, check_updates, s.playbook_runs("check-for-updates.yaml", &ips));
    let install = with_command(k, install, s.playbook_runs("install-available-updates.yaml", &ips));
    let reboot = with_command(k, reboot, s.playbook_runs("reboot-and-wait-for-hosts.yaml", &ips));
    let scan = with_command(k, security_scan(s, k, vec![ip], "security-scan"), Some(s.scan_runs(&ips)));

    // One under another, as the Docker page's: a command needs the width.
    box_ = box_.gap(10.0).child(health).child(check_updates).child(install).child(reboot).child(scan).child(install_key.w_full());
    // Not on Yggdrasil's key yet: add it, signing in once with a password.
    let on_key = s.fleet.as_ref().is_some_and(|fl| fl.on_key.contains(&ip));
    if s.can_admin() && !on_key {
        box_ = box_.child(
            button("Add Yggdrasil's key to host…", ButtonVariant::Outline)
                .on_press(move |s: &mut State| s.fleet_form = Some(crate::FleetForm::new(ip)))
                .build(k)
                .w_full()
                .key("add-fleet-key"),
        );
    }

    if s.confirm_reboot == Some(ip) {
        box_ = box_.child(
            col()
                .key("confirm-reboot")
                .w_full()
                .gap(10.0)
                .padding(12.0)
                .radius(k.radius.md)
                .fill(theme::panel())
                .border(1.0, theme::color(theme::EMBER))
                .child(
                    text(format!("Reboot {} now? Anything running on it stops until it's back.", short_name(host)))
                        .font(k.ty.ui)
                        .color(k.c.text_base)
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
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut State| s.confirm_reboot = None)
                                .build(k)
                                .key("reboot-cancel"),
                        )
                        .child(
                            Button::new("Reboot now")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut State| {
                                    s.confirm_reboot = None;
                                    run_action(s, ip, "reboot-and-wait-for-hosts.yaml");
                                })
                                .build(k)
                                .key("reboot-confirm"),
                        ),
                ),
        );
    }
    box_
}

impl State {
    /// What this playbook (a file in the playbook folders) runs on these
    /// hosts: its `runs` line, by each host's package manager.
    pub fn playbook_runs(&self, playbook: &str, ips: &[std::net::IpAddr]) -> Option<String> {
        let p = self.playbooks.iter().find(|p| p.path.file_name().is_some_and(|n| n == playbook))?;
        p.runs_for(ips.iter().map(|ip| self.updates_with(*ip)))
    }

    /// "dnf" or "apt", from the host's latest ABOM scan.
    pub fn updates_with(&self, ip: std::net::IpAddr) -> Option<&'static str> {
        self.abom.iter().find(|a| a.ip == ip).and_then(|a| a.updates_with())
    }

    /// What a security scan runs on these hosts, by their package managers.
    fn scan_runs(&self, ips: &[std::net::IpAddr]) -> String {
        ygg_core::abom::scan_runs(ips.iter().map(|ip| self.abom.iter().find(|a| a.ip == *ip).and_then(|a| a.package_manager.as_deref())))
    }
}

/// A button with the command it runs under it, as the Docker page shows them.
pub fn with_command(k: &Kit, button: El, command: Option<String>) -> El {
    let mut c = col().w_full().gap(3.0).child(button.w_full());
    if let Some(command) = command {
        c = c.child(text(command).font(k.ty.mono).color(theme::muted()).wrap());
    }
    c
}

/// "Runs: …", as a run form says what a choice does.
pub fn runs_note(k: &Kit, command: &str) -> El {
    note(k, format!("Runs: {command}"))
}

/// "Runs on <host>: …", for one of several hosts.
pub fn runs_on_note(k: &Kit, host: &str, command: &str) -> El {
    note(k, format!("Runs on {host}: {command}"))
}

fn note(k: &Kit, line: String) -> El {
    text(line).font(k.ty.text_xsmall).color(theme::muted()).wrap()
}

/// Runs one of the bundled playbooks (found in the playbook directories) on one host.
fn run_action(s: &mut State, ip: std::net::IpAddr, playbook: &str) {
    let sudo = (!s.host_sudo.text.is_empty()).then(|| Password::new(s.host_sudo.text.clone()));
    s.host_sudo.clear();
    run_playbook(s, playbook, &[ip], sudo);
}

/// Runs one of the bundled playbooks on these hosts, all at the same time.
pub fn run_playbook(s: &mut State, playbook: &str, hosts: &[std::net::IpAddr], sudo: Option<Password>) {
    let Some(path) = s.playbooks.iter().map(|p| p.path.clone()).find(|p| p.file_name().is_some_and(|n| n == playbook)) else {
        s.error = Some(format!(
            "{playbook} isn't in your playbook folders. Add the folder with Yggdrasil's playbooks: yggdrasil playbook dirs add <folder>"
        ));
        return;
    };
    if hosts.is_empty() {
        return;
    }
    let limit = hosts.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    s.start(StartRun {
        kind: RunKind::Playbook { path },
        options: RunOptions {
            limit: Some(limit),
            // Ansible otherwise works on 5 hosts at a time.
            forks: (hosts.len() > 5).then_some(hosts.len() as u32),
            ..Default::default()
        },
        ssh_password: None,
        become_password: sudo,
        retry_of: None,
    });
}

fn human_kb(kb: u64) -> String {
    const UNITS: [&str; 4] = ["K", "M", "G", "T"];
    let mut v = kb as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if v < 10.0 && u > 0 { format!("{v:.1}{}", UNITS[u]) } else { format!("{v:.0}{}", UNITS[u]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(join(&s(&["a"]), "and"), "a");
        assert_eq!(join(&s(&["a", "b"]), "and"), "a and b");
        assert_eq!(join(&s(&["a", "b", "c"]), "and"), "a, b, and c");
        assert_eq!(capitalise("proxmox's / is full"), "Proxmox's / is full");

        let mut h = Host::new("198.51.100.200".parse().unwrap());
        h.name = Some("proxmox.example.net".into());
        assert_eq!(short_name(&h), "proxmox");
    }
}
