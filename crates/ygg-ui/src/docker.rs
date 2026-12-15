//! Docker: every container on every host the ABOM scan found Docker on,
//! grouped by host and Compose project, stopped ones included. Actions run
//! `playbooks/docker-container-functions.yaml` on that host, which re-scans it when it's done.
//!
//! Containers can be ticked, like hosts: a Compose project's box ticks all its
//! containers. With several ticked, the panel on the right starts, stops,
//! restarts or updates them all, one run per host; stopping, restarting and
//! updating ask first, with the list.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;

use rune::{Color, El, ScrollSpec, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, Kit, Table, TableColumn};
use ygg_core::docker::{Action, ComposeProject, Container, DockerHost, ImageVerdict, Target, extra_vars};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::run::{RunId, RunKind, RunOptions, RunRecord, RunStatus};
use ygg_ipc::StartRun;

use crate::data::Cmd;
use crate::rows;
use crate::{Page, PageView, State, status_text, field, section, theme};

pub const PLAYBOOK: &str = "docker-container-functions.yaml";

/// One line of the Docker table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Host(IpAddr),
    /// A Compose project (with or without containers).
    Project(IpAddr, String),
    Container(IpAddr, String),
}

impl Row {
    pub fn id(&self) -> String {
        match self {
            Row::Host(ip) => format!("h/{ip}"),
            Row::Project(ip, p) => format!("p/{ip}/{p}"),
            Row::Container(ip, c) => format!("c/{ip}/{c}"),
        }
    }

    pub fn ip(&self) -> IpAddr {
        match self {
            Row::Host(ip) | Row::Project(ip, _) | Row::Container(ip, _) => *ip,
        }
    }
}

/// Host, then each Compose project with its containers under it, then the
/// containers no project owns.
pub fn rows(hosts: &[DockerHost]) -> Vec<Row> {
    let mut out = Vec::new();
    for h in hosts {
        out.push(Row::Host(h.ip));
        for p in &h.docker.projects {
            out.push(Row::Project(h.ip, p.name.clone()));
            out.extend(h.docker.containers_of(&p.name).map(|c| Row::Container(h.ip, c.name.clone())));
        }
        // A container whose project isn't known (no working-dir label) still shows.
        out.extend(
            h.docker
                .containers
                .iter()
                .filter(|c| c.project.as_deref().is_none_or(|p| h.docker.project(p).is_none()))
                .map(|c| Row::Container(h.ip, c.name.clone())),
        );
    }
    out
}

/// `rows`, narrowed to a search (lower-case): a matching host (name or IP)
/// shows everything on it; a matching project, its containers; a matching
/// container (name or image), with its project and host above it.
pub fn rows_matching(hosts: &[DockerHost], needle: &str, labels: &std::collections::HashMap<IpAddr, String>) -> Vec<Row> {
    if needle.is_empty() {
        return rows(hosts);
    }
    let has = |t: &str| t.to_lowercase().contains(needle);
    let hit = |c: &Container| has(&c.name) || has(&c.image);
    let mut out = Vec::new();
    for h in hosts {
        let label = labels.get(&h.ip).cloned().unwrap_or_else(|| h.ip.to_string());
        if has(&label) || h.ip.to_string().contains(needle) {
            out.extend(rows(std::slice::from_ref(h)));
            continue;
        }
        let mut mine = Vec::new();
        for p in &h.docker.projects {
            let inside: Vec<&Container> = h.docker.containers_of(&p.name).collect();
            if has(&p.name) {
                mine.push(Row::Project(h.ip, p.name.clone()));
                mine.extend(inside.iter().map(|c| Row::Container(h.ip, c.name.clone())));
            } else if inside.iter().any(|c| hit(c)) {
                mine.push(Row::Project(h.ip, p.name.clone()));
                mine.extend(inside.iter().filter(|c| hit(c)).map(|c| Row::Container(h.ip, c.name.clone())));
            }
        }
        mine.extend(
            h.docker
                .containers
                .iter()
                .filter(|c| c.project.as_deref().is_none_or(|p| h.docker.project(p).is_none()) && hit(c))
                .map(|c| Row::Container(h.ip, c.name.clone())),
        );
        if !mine.is_empty() {
            out.push(Row::Host(h.ip));
            out.extend(mine);
        }
    }
    out
}

/// A Compose project and the services in it to update.
type Services = (ComposeProject, Vec<String>);

/// The confirmation for stopping, restarting or updating ticked containers.
pub struct DockerConfirm {
    pub action: Action,
    /// The containers it's for, as (host, name), in the table's order.
    pub items: Vec<(IpAddr, String)>,
    /// The ones still ticked.
    pub selected: BTreeSet<(IpAddr, String)>,
    /// Which opening this is (`crate::opening`): keys its scroll area.
    pub opened: u64,
}

impl DockerConfirm {
    /// Every container ticked, except (for Update) those outside Compose,
    /// which it can't update.
    pub fn new(s: &State, action: Action, items: Vec<(IpAddr, String)>) -> Self {
        let selected = items.iter().filter(|(ip, name)| action != Action::Update || in_compose(s, *ip, name)).cloned().collect();
        DockerConfirm { action, items, selected, opened: crate::opening() }
    }
}

/// Whether Compose runs this container (so Update can work on its service).
fn in_compose(s: &State, ip: IpAddr, name: &str) -> bool {
    s.docker_host(ip).and_then(|h| h.docker.container(name).map(|c| (h, c))).is_some_and(|(h, c)| c.service.is_some() && c.project.as_deref().is_some_and(|p| h.docker.project(p).is_some()))
}

impl State {
    pub fn docker_host(&self, ip: IpAddr) -> Option<&DockerHost> {
        self.docker.iter().find(|h| h.ip == ip)
    }

    pub fn docker_selected(&self) -> Option<&Row> {
        let id = self.docker_table.selected().next()?;
        self.docker_rows.iter().find(|r| r.id() == id)
    }

    /// The container rows on a project row (its containers on that host).
    fn project_containers(&self, ip: IpAddr, project: &str) -> Vec<String> {
        self.docker_host(ip).map_or_else(Vec::new, |h| h.docker.containers_of(project).map(|c| Row::Container(ip, c.name.clone()).id()).collect())
    }

    /// A row picked alone: its details; a container, ticked alone.
    pub fn pick_docker_row(&mut self, id: &str) {
        self.docker_picks.clear();
        if id.starts_with("c/") {
            self.docker_picks.insert(id.to_owned());
        }
        self.docker_anchor = Some(id.to_owned());
        self.docker_confirm_down = None;
        self.docker_table.select(id.to_owned());
    }

    /// Ticks a container, or every container of a project, or unticks them.
    pub fn toggle_docker(&mut self, id: &str) {
        let ids = match self.docker_rows.iter().find(|r| r.id() == id) {
            Some(Row::Project(ip, p)) => self.project_containers(*ip, p),
            Some(Row::Container(..)) => vec![id.to_owned()],
            _ => Vec::new(),
        };
        if !ids.is_empty() && ids.iter().all(|i| self.docker_picks.contains(i)) {
            for i in &ids {
                self.docker_picks.remove(i);
            }
        } else {
            self.docker_picks.extend(ids);
        }
        self.docker_anchor = Some(id.to_owned());
        self.sync_docker_table();
    }

    /// Ticks every container shown from the last one picked to this row.
    pub fn pick_docker_range(&mut self, id: &str) {
        let ids: Vec<String> = self.docker_rows.iter().map(Row::id).collect();
        let to = ids.iter().position(|x| x == id);
        let from = self.docker_anchor.as_ref().and_then(|a| ids.iter().position(|x| x == a)).or(to);
        if let (Some(a), Some(b)) = (from, to) {
            self.docker_picks = ids[a.min(b)..=a.max(b)].iter().filter(|i| i.starts_with("c/")).cloned().collect();
        }
        self.sync_docker_table();
    }

    /// Every container the search shows, or none when they're all ticked already.
    pub fn pick_all_docker(&mut self) {
        let shown: Vec<String> = self.docker_rows.iter().map(Row::id).filter(|i| i.starts_with("c/")).collect();
        if !shown.is_empty() && shown.iter().all(|i| self.docker_picks.contains(i)) {
            self.docker_picks.clear();
        } else {
            self.docker_picks.extend(shown);
        }
        self.sync_docker_table();
    }

    pub fn clear_docker(&mut self) {
        self.docker_picks.clear();
        self.sync_docker_table();
    }

    /// One container ticked: it's the row shown. Several: no row is.
    fn sync_docker_table(&mut self) {
        self.docker_confirm_down = None;
        match self.docker_picks.iter().next().cloned() {
            Some(id) if self.docker_picks.len() == 1 => self.docker_table.select(id),
            Some(_) => self.docker_table.clear_selection(),
            None => {}
        }
    }

    /// The ticked containers, as (host, container), in the table's order.
    pub fn picked_containers(&self) -> Vec<(IpAddr, &Container)> {
        let mut out = Vec::new();
        for h in &self.docker {
            for c in &h.docker.containers {
                if self.docker_picks.contains(&Row::Container(h.ip, c.name.clone()).id()) {
                    out.push((h.ip, c));
                }
            }
        }
        out
    }

    /// The docker-container-functions.yaml run going on this host right now, if any.
    fn docker_run(&self, ip: IpAddr) -> Option<&RunRecord> {
        let ip = ip.to_string();
        self.runs.iter().find(|r| r.status == RunStatus::Running && is_docker_run(r) && r.options.limit.as_deref() == Some(&ip))
    }

    /// Starts docker-container-functions.yaml on one host. Stays on this page; the inspector shows
    /// the run until it ends.
    pub fn docker_action(&mut self, ip: IpAddr, action: Action, target: &Target) {
        self.docker_actions(action, vec![(ip, target.clone())]);
    }

    /// Starts docker-container-functions.yaml once per host, all together.
    fn docker_actions(&mut self, action: Action, per_host: Vec<(IpAddr, Target)>) {
        let Some(path) = self.playbooks.iter().map(|p| p.path.clone()).find(|p| p.file_name().is_some_and(|n| n == PLAYBOOK)) else {
            self.error = Some(format!(
                "{PLAYBOOK} isn't in your playbook folders. Add the folder with Yggdrasil's playbooks: yggdrasil playbook dirs add <folder>"
            ));
            return;
        };
        let mut starts = Vec::new();
        for (ip, target) in &per_host {
            match extra_vars(action, target) {
                Ok(vars) => starts.push(StartRun {
                    kind: RunKind::Playbook { path: path.clone() },
                    options: RunOptions { limit: Some(ip.to_string()), extra_vars: vec![vars], ..Default::default() },
                    ssh_password: None,
                    become_password: None,
                    retry_of: None,
                }),
                Err(e) => {
                    self.error = Some(format!("not running {}: {e}", action.command()));
                    return;
                }
            }
        }
        if starts.is_empty() {
            return;
        }
        self.docker_confirm_down = None;
        self.docker_waiting = true;
        self.send(Cmd::StartDocker(starts));
    }

    /// Runs `action` on these containers: one run per host. Update works on
    /// their Compose services, so containers outside Compose are left out.
    pub fn run_on_containers(&mut self, action: Action, items: &[(IpAddr, String)]) {
        let mut hosts: Vec<IpAddr> = items.iter().map(|(ip, _)| *ip).collect();
        hosts.dedup();
        // Each host's containers, and (for Update) their Compose services.
        let names: Vec<(IpAddr, Vec<String>)> = hosts.iter().map(|ip| (*ip, items.iter().filter(|(i, _)| i == ip).map(|(_, n)| n.clone()).collect())).collect();
        let services: Vec<(IpAddr, Vec<Services>)> = names.iter().map(|(ip, n)| (*ip, self.compose_services(*ip, n))).collect();
        let per_host: Vec<(IpAddr, Target)> = if action == Action::Update {
            services.iter().filter(|(_, list)| !list.is_empty()).map(|(ip, list)| (*ip, Target::Services(list))).collect()
        } else {
            names.iter().map(|(ip, n)| (*ip, Target::Containers(n))).collect()
        };
        self.docker_actions(action, per_host);
    }

    /// These containers' Compose projects on one host, with the services to
    /// update in each (containers outside Compose aren't in it).
    fn compose_services(&self, ip: IpAddr, names: &[String]) -> Vec<Services> {
        let Some(h) = self.docker_host(ip) else { return Vec::new() };
        let mut out: Vec<Services> = Vec::new();
        for c in names.iter().filter_map(|n| h.docker.container(n)) {
            let (Some(p), Some(svc)) = (c.project.as_deref().and_then(|p| h.docker.project(p)), c.service.clone()) else { continue };
            match out.iter_mut().find(|(x, _)| x.name == p.name) {
                Some((_, list)) if !list.contains(&svc) => list.push(svc),
                Some(_) => {}
                None => out.push((p.clone(), vec![svc])),
            }
        }
        out
    }
}

fn is_docker_run(r: &RunRecord) -> bool {
    matches!(&r.kind, RunKind::Playbook { path } if path.file_name().is_some_and(|n| n == PLAYBOOK))
}

/// What a docker-container-functions.yaml run works on: "up dockarr_configs", "restart sonarr", "prune".
fn run_target(r: &RunRecord) -> String {
    r.options.extra_vars.first().map(|v| ygg_core::docker::describe(v)).unwrap_or_default()
}

/// Dot colour and word for a container.
fn container_state(c: &Container) -> (Color, String) {
    match c.state.as_str() {
        "running" if c.unhealthy() => (theme::color(theme::GOLD), "Unhealthy".into()),
        "running" => (theme::color(theme::MINT), "Running".into()),
        "exited" => (theme::color(theme::MOSS), "Stopped".into()),
        "created" => (theme::color(theme::MOSS), "Created".into()),
        "restarting" => (theme::color(theme::GOLD), "Restarting".into()),
        "paused" => (theme::color(theme::GOLD), "Paused".into()),
        "dead" => (theme::color(theme::EMBER), "Dead".into()),
        other => (theme::color(theme::MOSS), other.to_owned()),
    }
}

fn project_state(h: &DockerHost, p: &ComposeProject) -> (Color, String) {
    let n = h.docker.containers_of(&p.name).count();
    let up = h.docker.containers_of(&p.name).filter(|c| c.running()).count();
    match (up, n) {
        (_, 0) => (theme::color(theme::MOSS), "Down".into()),
        (u, n) if u == n => (theme::color(theme::MINT), "Running".into()),
        (0, _) => (theme::color(theme::MOSS), "Stopped".into()),
        (u, n) => (theme::color(theme::GOLD), format!("{u} of {n} running")),
    }
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let scanning = s.abom_scanning.is_some();
    let refresh = Button::new(if scanning { "Refreshing…" } else { "Refresh" })
        .variant(if scanning { ButtonVariant::Loading } else { ButtonVariant::Neutral })
        .disabled(scanning)
        .on_press(|s: &mut State| s.scan_abom(None))
        .build(k)
        .key("docker-refresh");

    let containers: usize = s.docker.iter().map(|h| h.docker.containers.len()).sum();
    let running: usize = s.docker.iter().map(|h| h.docker.running()).sum();
    let summary = if s.docker.is_empty() {
        "No Docker found. The ABOM scan looks for it on every host; Refresh scans them now.".to_owned()
    } else {
        format!(
            "{} {} Docker: {}, {running} running.",
            theme::count(s.docker.len(), "host", "hosts"),
            if s.docker.len() == 1 { "runs" } else { "run" },
            theme::count(containers, "container", "containers"),
        )
    };

    let mut main = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(14.0)
        .child(text(summary).font(k.ty.body).color(theme::muted()).wrap().key("docker-summary"));
    if !s.docker.is_empty() {
        main = main
            .child(crate::search_box(
                k,
                &s.docker_search,
                "Search by host, project, container or image",
                "docker-search",
                |s| &mut s.docker_search,
                State::refilter,
            ))
            .child(table(s, k));
    }

    let inspector = col()
        .key("docker-panel")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(details(s, k)));

    let last = s.docker.iter().map(|h| h.scanned_at).max();
    let actions = crate::with_last_ran(k, "Last scanned", last, if s.can_operate() { refresh } else { rune::el() });
    PageView { main, actions: Some(actions), inspector: Some(inspector), overlays: Vec::new() }
}

fn table(s: &State, k: &Kit) -> El {
    let kit = k.clone();
    let t = Table::new(
        |s: &State| &s.docker_table,
        |s: &mut State| &mut s.docker_table,
        |s: &State| s.docker_rows.len(),
        |s: &State, i| Cow::Owned(s.docker_rows[i].id()),
    )
    .name("Docker")
    // Fits a 1320-point window with the sidebar and details open; wider
    // windows give the extra to status, image and ports.
    .style(theme::table_style(k))
    .column(TableColumn::new("pick", "").width(PICK_COLUMN).resizable(false))
    .column(TableColumn::new("name", "Name").width(260.0))
    .column(TableColumn::new("state", "State").width(116.0))
    .column(TableColumn::new("status", "Status").flex(1.2).min(100.0))
    .column(TableColumn::new("image", "Image").flex(1.3).min(100.0))
    .column(TableColumn::new("ports", "Ports").flex(1.0).min(110.0))
    .cell(move |s: &State, i, col| {
        let k = &kit;
        let row = &s.docker_rows[i];
        let Some(h) = s.docker_host(row.ip()) else { return rows::text(k, "") };
        if col == "pick" {
            return pick_cell(s, k, row);
        }
        let indent = |t: String, level: f32, ink: Color| rows::el(text(t).font(k.ty.ui).color(ink).pl(level * 18.0).truncate());
        match row {
            Row::Host(ip) => match col {
                "name" => rows::el(text(s.host_label(&ip.to_string())).font(k.ty.ui_medium).color(k.c.text_base).truncate()),
                "state" if s.docker_run(*ip).is_some() => rows::el(crate::status_dot(k, theme::color(theme::GLACIER), "Busy")),
                "state" => rows::muted(k, format!("{} of {} running", h.docker.running(), h.docker.containers.len())),
                "status" => rows::muted(k, h.docker.version.as_deref().map(|v| format!("Docker {v}")).unwrap_or_default()),
                _ => rows::text(k, ""),
            },
            Row::Project(_, name) => {
                let Some(p) = h.docker.project(name) else { return rows::text(k, "") };
                match col {
                    "name" => indent(p.name.clone(), 1.0, k.c.text_base),
                    "state" => {
                        let (dot, word) = project_state(h, p);
                        rows::el(crate::status_dot(k, dot, &word))
                    }
                    "status" => rows::muted(k, p.working_dir.clone()),
                    _ => rows::text(k, ""),
                }
            }
            Row::Container(_, name) => {
                let Some(c) = h.docker.container(name) else { return rows::text(k, "") };
                let level = if c.project.as_deref().is_some_and(|p| h.docker.project(p).is_some()) { 2.0 } else { 1.0 };
                match col {
                    "name" => indent(c.name.clone(), level, k.c.text_base),
                    "state" => {
                        let (dot, word) = container_state(c);
                        rows::el(crate::status_dot(k, dot, &word))
                    }
                    "status" => rows::muted(k, c.status.clone()),
                    "image" => match h.docker.image_check(c).filter(|i| c.running() && i.verdict.outdated()) {
                        Some(i) if i.accepted => rows::muted(k, format!("{} (newer one accepted)", c.image)),
                        Some(i) => rows::el(status_text(
                            k,
                            theme::color(theme::GOLD),
                            if i.verdict == ImageVerdict::Pulled { "Newer image pulled" } else { "Newer image available" },
                        )),
                        None => rows::muted(k, c.image.clone()),
                    },
                    _ => rows::muted(k, c.published()),
                }
            }
        }
    })
    .on_select(|s: &mut State, id, tx| {
        let m = tx.mods();
        if m.shift {
            s.pick_docker_range(id);
        } else if m.cmd {
            s.toggle_docker(id);
        } else {
            s.pick_docker_row(id);
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);

    col()
        .key("docker-frame")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(t)
        // Select all, in the checkbox column's header (as on Hosts).
        .child(row().key("docker-select-all-cell").absolute(0.0, 0.0).w(PICK_COLUMN).h(30.0).px(10.0).center_y().child(select_all(s, k)))
}

/// The checkbox column's width.
const PICK_COLUMN: f32 = 34.0;

/// A container's tick; a project's, for all its containers (a dash when some
/// are). Hosts have none.
fn pick_cell(s: &State, k: &Kit, row: &Row) -> rune_kit::Cell {
    let (on, some, label) = match row {
        Row::Container(_, name) => (s.docker_picks.contains(&row.id()), false, format!("Select {name}")),
        Row::Project(ip, p) => {
            let ids = s.project_containers(*ip, p);
            let n = ids.iter().filter(|i| s.docker_picks.contains(*i)).count();
            if ids.is_empty() {
                return rows::text(k, "");
            }
            (n == ids.len(), n > 0 && n < ids.len(), format!("Select {p}'s containers"))
        }
        Row::Host(_) => return rows::text(k, ""),
    };
    let id = row.id();
    let mut b = Checkbox::new(on).indeterminate(some);
    if some {
        b = b.icon(&rune_kit::glyphs::DASH);
    }
    rows::el(b.label(label).hide_label().on_toggle(move |s: &mut State| s.toggle_docker(&id)).build(k).key(format!("pick-{}", row.id())))
}

/// "Select all": every container the search shows (a dash when some are).
fn select_all(s: &State, k: &Kit) -> El {
    let shown: Vec<String> = s.docker_rows.iter().map(Row::id).filter(|i| i.starts_with("c/")).collect();
    let picked = shown.iter().filter(|id| s.docker_picks.contains(*id)).count();
    let some = picked > 0 && picked < shown.len();
    let mut b = Checkbox::new(!shown.is_empty() && picked == shown.len()).indeterminate(some);
    if some {
        b = b.icon(&rune_kit::glyphs::DASH);
    }
    b.label("Select all containers").hide_label().on_toggle(State::pick_all_docker).build(k).key("docker-select-all")
}

/// A label with a path under it, wrapping anywhere: paths are long and have no spaces.
fn path_field(k: &Kit, label: &str, path: String) -> El {
    col()
        .w_full()
        .gap(2.0)
        .child(text(label.to_owned()).font(k.ty.ui).color(theme::muted()))
        .child(text(path).font(k.ty.mono).color(k.c.text_base).wrap_anywhere())
}

/// What a button acts on, owned so its callback can keep it.
#[derive(Debug, Clone)]
enum What {
    Host,
    Project(ComposeProject),
    Container(String),
}

impl What {
    fn target(&self) -> Target<'_> {
        match self {
            What::Host => Target::Host,
            What::Project(p) => Target::Project(p),
            What::Container(c) => Target::Container(c),
        }
    }
}

/// A button with the exact command it runs under it.
#[allow(clippy::too_many_arguments)]
fn action(k: &Kit, s: &State, ip: IpAddr, a: Action, what: What, label: &str, key: &str, enabled: bool) -> El {
    let command = command_text(a, &what.target());
    let busy = s.docker_run(ip).is_some() || s.docker_waiting;
    col()
        .w_full()
        .gap(3.0)
        .child(
            Button::new(label)
                .variant(if a == Action::Down { ButtonVariant::Danger } else { ButtonVariant::Outline })
                .control_size(ControlSize::Small)
                .disabled(busy || !enabled)
                .on_press(move |s: &mut State| match (&what, a) {
                    (What::Project(p), Action::Down) => s.docker_confirm_down = Some(Row::Project(ip, p.name.clone()).id()),
                    _ => s.docker_action(ip, a, &what.target()),
                })
                .build(k)
                .w_full()
                .key(key.to_owned()),
        )
        .child(text(command).font(k.ty.mono).color(theme::muted()).wrap_anywhere())
}

fn command_text(a: Action, target: &Target) -> String {
    match target {
        Target::Container(c) => format!("{} {c}", a.command()),
        _ => a.command().to_owned(),
    }
}

/// While an action runs on this host (or the last one failed): which, and its log.
fn run_status(s: &State, ip: IpAddr, k: &Kit) -> Option<El> {
    let (r, color, word) = if let Some(r) = s.docker_run(ip) {
        (r, theme::color(theme::GLACIER), "Running")
    } else {
        let r = s.runs.iter().find(|r| s.docker_last_runs.contains(&r.id) && r.options.limit.as_deref() == Some(&ip.to_string()))?;
        match r.status {
            RunStatus::Succeeded | RunStatus::Running => return None,
            _ => (r, theme::color(theme::EMBER), "Failed"),
        }
    };
    let id: RunId = r.id;
    Some(
        row()
            .key("docker-run")
            .w_full()
            .gap(8.0)
            .center_y()
            .child(status_text(k, color, &format!("{word}: {}", run_target(r))))
            .child(row().grow(1.0))
            .child(
                Button::new("Show log")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| {
                        s.page = Page::Runs;
                        s.select_run(id);
                    })
                    .build(k)
                    .key("docker-show-log"),
            ),
    )
}

fn details(s: &State, k: &Kit) -> El {
    if s.docker_picks.len() > 1 {
        return several(s, k);
    }
    let mut panel = col().key("docker-details").w_full().padding(18.0).gap(20.0);
    let Some(row) = s.docker_selected().cloned() else {
        return panel.child(
            text("Pick a host, Compose project or container to act on it.").font(k.ty.ui).color(theme::muted()).wrap(),
        );
    };
    let ip = row.ip();
    let Some(h) = s.docker_host(ip) else { return panel };
    let host_label = s.host_label(&ip.to_string());

    let heading = |title: String, sub: String| {
        col()
            .key("docker-head")
            .w_full()
            .gap(4.0)
            .child(text(title).font(k.ty.body_medium).color(k.c.text_base).wrap_anywhere())
            .child(text(sub).font(k.ty.ui).color(theme::muted()).wrap_anywhere())
    };

    match &row {
        Row::Host(_) => {
            panel = panel.child(heading(host_label, "Docker host".into()));
            if let Some(st) = run_status(s, ip, k) {
                panel = panel.child(st);
            }
            let mut info = section(k, "docker-info", "Docker")
                .child(field(k, "Docker", h.docker.version.clone().unwrap_or_else(|| "unknown".into())))
                .child(field(k, "Compose", h.docker.compose_version.clone().unwrap_or_else(|| "not installed".into())))
                .child(field(k, "Containers", format!("{} running of {}", h.docker.running(), h.docker.containers.len())))
                .child(field(k, "Compose projects", h.docker.projects.len().to_string()))
                .child(field(k, "Scanned", format!("{} ago", short_duration(now_unix().saturating_sub(h.scanned_at)))));
            if let Some(e) = h.scan_error.as_ref().or(h.docker.error.as_ref()) {
                info = info.child(text(e.clone()).font(k.ty.text_xsmall).color(theme::color(theme::GOLD)).wrap());
            }
            panel = panel.child(info);
            if s.can_operate() {
                panel = panel.child(section(k, "docker-host-actions", "Actions").child(action(
                    k,
                    s,
                    ip,
                    Action::PruneImages,
                    What::Host,
                    "Prune images",
                    "docker-prune",
                    true,
                )));
            }
        }
        Row::Project(_, name) => {
            let Some(p) = h.docker.project(name) else { return panel };
            let n = h.docker.containers_of(name).count();
            let (dot, word) = project_state(h, p);
            panel = panel.child(heading(p.name.clone(), format!("Compose project on {host_label}")));
            panel = panel.child(status_text(k, dot, &word));
            if let Some(st) = run_status(s, ip, k) {
                panel = panel.child(st);
            }
            let mut info = section(k, "docker-project", "Project")
                .child(path_field(k, "Directory", p.working_dir.clone()))
                .child(path_field(k, "Compose files", p.config_files.join("\n")))
                .child(field(k, "Containers", n.to_string()));
            if n == 0 {
                info = info.child(
                    text(format!(
                        "Down: no containers. Last seen running {} ago.",
                        short_duration(now_unix().saturating_sub(p.last_seen))
                    ))
                    .font(k.ty.text_xsmall)
                    .color(theme::muted())
                    .wrap(),
                );
            }
            panel = panel.child(info);
            if s.can_operate() {
                panel = panel.child(project_actions(s, ip, p, n > 0, k));
            }
        }
        Row::Container(_, name) => {
            let Some(c) = h.docker.container(name) else { return panel };
            let (dot, word) = container_state(c);
            panel = panel.child(heading(c.name.clone(), format!("Container on {host_label}")));
            panel = panel.child(status_text(k, dot, &word));
            if let Some(st) = run_status(s, ip, k) {
                panel = panel.child(st);
            }
            let mut info = section(k, "docker-container", "Container")
                .child(field(k, "Status", c.status.clone()))
                .child(field(k, "Image", c.image.clone()))
                .child(field(
                    k,
                    "Image check",
                    match (h.docker.image_check(c), h.docker.images_checked_at) {
                        (Some(i), Some(t)) => format!("{}, {} ago", crate::hosts::capitalise(i.verdict.describe()), short_duration(now_unix().saturating_sub(t))),
                        (None, Some(_)) if !c.running() => "Not checked: only running containers are".to_owned(),
                        (None, Some(_)) => "Not checked since it was last started or recreated".to_owned(),
                        (_, None) => "Never checked. Run health-docker-containers from Playbooks".to_owned(),
                    },
                ))
                .child(field(k, "Ports", if c.published().is_empty() { "none published".into() } else { c.published() }))
                .child(field(k, "ID", c.id.clone()));
            if let Some(svc) = &c.service {
                info = info.child(field(k, "Compose service", svc.clone()));
            }
            // A newer image waiting: accept it (pinned on purpose), or the note that it is.
            if c.running() && h.docker.image_check(c).is_some_and(|i| i.verdict.outdated()) {
                let key = ygg_core::accept::image(&c.name);
                info = info.child(match s.acceptance(ip, &key) {
                    Some(a) => crate::accepted::note(s, k, a, "accepted-image".into()),
                    None => crate::accepted::button(s, k, "accept-image".into(), ip, key, format!("Newer image for {}", c.name)),
                });
            }
            panel = panel.child(info);
            if s.can_operate() {
                let target = || What::Container(c.name.clone());
                let mut actions = section(k, "docker-container-actions", "Actions")
                    .child(action(k, s, ip, Action::Start, target(), "Start", "docker-start", !c.running()))
                    .child(action(k, s, ip, Action::Stop, target(), "Stop", "docker-stop", c.running()))
                    .child(action(k, s, ip, Action::Restart, target(), "Restart", "docker-restart", true));
                // In Compose: pull its image and recreate it, and nothing else in the project.
                if let (Some(_), Some(svc)) = (c.project.as_deref().and_then(|p| h.docker.project(p)), &c.service) {
                    let name = c.name.clone();
                    let busy = s.docker_run(ip).is_some() || s.docker_waiting;
                    actions = actions.child(
                        col()
                            .w_full()
                            .gap(3.0)
                            .child(
                                Button::new("Update")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .disabled(busy)
                                    .on_press(move |s: &mut State| s.run_on_containers(Action::Update, &[(ip, name.clone())]))
                                    .build(k)
                                    .w_full()
                                    .key("docker-update"),
                            )
                            .child(
                                text(if c.running() {
                                    format!("docker compose pull {svc}, then up -d {svc}")
                                } else {
                                    format!("docker compose pull {svc} (it stays stopped)")
                                })
                                .font(k.ty.mono)
                                .color(theme::muted())
                                .wrap_anywhere(),
                            ),
                    );
                }
                panel = panel.child(actions);
            }

            if let Some(p) = c.project.as_deref().and_then(|p| h.docker.project(p)) {
                let id = Row::Project(ip, p.name.clone()).id();
                panel = panel.child(
                    Button::new(format!("Compose project: {}", p.name))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| {
                            s.docker_table.select(id.clone());
                            s.docker_confirm_down = None;
                        })
                        .build(k)
                        .key("docker-open-project"),
                );
            }
        }
    }
    panel
}

fn project_actions(s: &State, ip: IpAddr, p: &ComposeProject, has_containers: bool, k: &Kit) -> El {
    let target = || What::Project(p.clone());
    let mut box_ = section(k, "docker-project-actions", "Actions")
        .child(action(k, s, ip, Action::Up, target(), "Up", "docker-up", true))
        .child(action(k, s, ip, Action::PullUp, target(), "Pull and up", "docker-pull-up", true))
        .child(action(k, s, ip, Action::Rebuild, target(), "Rebuild", "docker-rebuild", true))
        .child(action(k, s, ip, Action::Down, target(), "Down", "docker-down", has_containers))
        .child(
            text(
                "Up, Pull and up and Rebuild only touch running containers; stopped ones stay stopped. \
                 With nothing running, they start the whole project.",
            )
            .font(k.ty.text_xsmall)
            .color(theme::muted())
            .wrap(),
        );

    if s.docker_confirm_down.as_deref() == Some(Row::Project(ip, p.name.clone()).id().as_str()) {
        let project = p.clone();
        box_ = box_.child(
            col()
                .key("confirm-down")
                .w_full()
                .gap(10.0)
                .padding(12.0)
                .radius(k.radius.md)
                .fill(theme::panel())
                .border(1.0, theme::color(theme::EMBER))
                .child(
                    text(format!(
                        "Bring {} down? Its containers stop and are removed (volumes stay). Up brings it back.",
                        p.name
                    ))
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
                                .on_press(|s: &mut State| s.docker_confirm_down = None)
                                .build(k)
                                .key("docker-down-cancel"),
                        )
                        .child(
                            Button::new("Bring down")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut State| s.docker_action(ip, Action::Down, &Target::Project(&project)))
                                .build(k)
                                .key("docker-down-confirm"),
                        ),
                ),
        );
    }

    if !has_containers && s.can_admin() {
        let name = p.name.clone();
        box_ = box_.child(
            col()
                .w_full()
                .gap(3.0)
                .pt(6.0)
                .child(
                    Button::new("Remove from list")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| s.send(Cmd::ForgetCompose(ip, name.clone())))
                        .build(k)
                        .w_full()
                        .key("docker-forget"),
                )
                .child(
                    text("Removes it from this list. Nothing on the host changes.")
                        .font(k.ty.text_xsmall)
                        .color(theme::muted())
                        .wrap(),
                ),
        );
    }
    box_
}

/// Several containers ticked: which, on which hosts, and what to do to them all.
fn several(s: &State, k: &Kit) -> El {
    let picked = s.picked_containers();
    let n = picked.len();
    let mut hosts: Vec<IpAddr> = picked.iter().map(|(ip, _)| *ip).collect();
    hosts.dedup();
    let shown: BTreeSet<String> = s.docker_rows.iter().map(Row::id).collect();
    let hidden = s.docker_picks.iter().filter(|id| !shown.contains(*id)).count();
    let names: Vec<String> = hosts
        .iter()
        .map(|ip| {
            let here: Vec<&str> = picked.iter().filter(|(i, _)| i == ip).map(|(_, c)| c.name.as_str()).collect();
            format!("{} on {}", here.join(", "), crate::vulns::short(s, *ip))
        })
        .collect();
    let mut head = col()
        .key("docker-several-head")
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!("{} selected", theme::count(n, "container", "containers")))
                        .font(k.ty.body_medium)
                        .color(k.c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(State::clear_docker)
                        .build(k)
                        .key("docker-clear-selection"),
                ),
        )
        .child(text(names.join("; ")).font(k.ty.text_small).color(theme::muted()).wrap());
    if hosts.len() > 1 {
        head = head.child(text(format!("On {}: one run each, at the same time.", theme::count(hosts.len(), "host", "hosts"))).font(k.ty.text_small).color(theme::muted()).wrap());
    }
    if hidden > 0 {
        head = head.child(
            text(format!("{hidden} of them {} hidden by the search.", if hidden == 1 { "is" } else { "are" }))
                .font(k.ty.text_small)
                .color(theme::color(theme::GOLD))
                .wrap(),
        );
    }
    let mut panel = col().key("docker-several").w_full().padding(18.0).gap(20.0).child(head);
    // Runs going (or failed) on their hosts.
    for ip in &hosts {
        if let Some(st) = run_status(s, *ip, k) {
            panel = panel.child(st);
        }
    }

    if s.can_operate() {
        let items: Vec<(IpAddr, String)> = picked.iter().map(|(ip, c)| (*ip, c.name.clone())).collect();
        let busy = s.docker_waiting || hosts.iter().any(|ip| s.docker_run(*ip).is_some());
        let button = |label: &str, key: &str, variant: ButtonVariant, action: Action| {
            let items = items.clone();
            let b = Button::new(label.to_owned())
                .variant(variant)
                .control_size(ControlSize::Small)
                .disabled(busy)
                .on_press(move |s: &mut State| match action {
                    // Starting changes nothing that's running: no need to ask.
                    Action::Start => s.run_on_containers(Action::Start, &items),
                    _ => s.docker_bulk = Some(DockerConfirm::new(s, action, items.clone())),
                })
                .build(k)
                .key(key.to_owned());
            // The command under it; the confirmation names the containers.
            crate::hosts::with_command(k, b, Some(action.command().to_owned()))
        };
        let outside: Vec<&str> = picked.iter().filter(|(ip, c)| !in_compose(s, *ip, &c.name)).map(|(_, c)| c.name.as_str()).collect();
        let mut actions = section(k, "docker-several-actions", "Actions")
            // One under another, as one container's: a command needs the width.
            .child(button("Start", "docker-bulk-start", ButtonVariant::Outline, Action::Start))
            .child(button("Stop…", "docker-bulk-stop", ButtonVariant::Danger, Action::Stop))
            .child(button("Restart…", "docker-bulk-restart", ButtonVariant::Outline, Action::Restart))
            .child(button("Update…", "docker-bulk-update", ButtonVariant::Outline, Action::Update))
            .child(
                text("Update pulls their newer images and recreates the running ones with them; stopped ones stay stopped. Nothing else in their Compose projects changes.")
                    .font(k.ty.text_xsmall)
                    .color(theme::muted())
                    .wrap(),
            );
        if !outside.is_empty() {
            actions = actions.child(
                text(format!("Not in Compose, so Update leaves {} out: {}.", if outside.len() == 1 { "it" } else { "them" }, outside.join(", ")))
                    .font(k.ty.text_xsmall)
                    .color(theme::muted())
                    .wrap(),
            );
        }
        panel = panel.child(actions);
    }

    // Newer images waiting: accept them all at once (pinned on purpose).
    let newer: Vec<crate::accepted::Item> = picked
        .iter()
        .filter_map(|(ip, c)| {
            let h = s.docker_host(*ip)?;
            let key = ygg_core::accept::image(&c.name);
            (c.running() && h.docker.image_check(c).is_some_and(|i| i.verdict.outdated()) && s.acceptance(*ip, &key).is_none())
                .then(|| crate::accepted::Item { ip: *ip, key, what: format!("Newer image for {}", c.name) })
        })
        .collect();
    if !newer.is_empty() {
        let label = format!("Accept {}…", theme::count(newer.len(), "newer image", "newer images"));
        let mut images = section(k, "docker-several-images", "Newer images").child(
            text(format!("{} of them {} a newer image waiting.", newer.len(), if newer.len() == 1 { "has" } else { "have" }))
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap(),
        );
        images = images.child(crate::accepted::button_many(s, k, &label, "docker-accept-images", newer));
        panel = panel.child(images);
    }
    panel
}

/// "Stop 3 containers?" (also Restart and Update): the list, each untickable.
pub fn dialogs(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(b) = &s.docker_bulk else { return };
    let n = b.selected.len();
    let what = theme::count(n, "container", "containers");
    let (title, explain, confirm) = match b.action {
        Action::Stop => (format!("Stop {what}?"), "They stop until something starts them again. Nothing is removed.", format!("Stop {n}")),
        Action::Restart => (format!("Restart {what}?"), "Each stops and starts again: whatever it serves is down for a moment.", format!("Restart {n}")),
        _ => (
            format!("Update {what}?"),
            "Their newer images are pulled, and the running ones are recreated with them: down for a moment. Stopped ones stay stopped. Nothing else in their Compose projects changes.",
            format!("Update {n}"),
        ),
    };
    let mut list = col().key("docker-bulk-list").w_full().gap(6.0);
    for (ip, name) in &b.items {
        let item = (*ip, name.clone());
        let outside = b.action == Action::Update && !in_compose(s, *ip, name);
        let mut label = format!("{name} on {}", crate::vulns::short(s, *ip));
        if outside {
            label.push_str(" (not in Compose: left out)");
        }
        list = list.child(
            Checkbox::new(b.selected.contains(&item))
                .label(label)
                .disabled(outside)
                .on_toggle(move |s: &mut State| {
                    if let Some(b) = s.docker_bulk.as_mut()
                        && !b.selected.remove(&item)
                    {
                        b.selected.insert(item.clone());
                    }
                })
                .build(k)
                .key(format!("docker-bulk-{ip}-{name}")),
        );
    }
    let go = |s: &mut State| {
        let Some(b) = s.docker_bulk.take() else { return };
        let items: Vec<(IpAddr, String)> = b.items.into_iter().filter(|i| b.selected.contains(i)).collect();
        if !items.is_empty() {
            s.run_on_containers(b.action, &items);
        }
    };
    let confirm_button = if b.action == Action::Stop {
        crate::hosts::red_button(k, &confirm, "docker-bulk-confirm", false, n > 0, go)
    } else {
        Button::new(confirm).variant(ButtonVariant::Contrast).disabled(n == 0).on_press(go).build(k).key("docker-bulk-confirm")
    };
    // The commands: by name for stop and restart, a line for each host.
    let mut runs = col().key("docker-bulk-runs").w_full().gap(4.0);
    if matches!(b.action, Action::Stop | Action::Restart) {
        let mut on: Vec<(IpAddr, Vec<&str>)> = Vec::new();
        for (ip, name) in b.items.iter().filter(|i| b.selected.contains(*i)) {
            match on.iter_mut().find(|(h, _)| h == ip) {
                Some((_, names)) => names.push(name),
                None => on.push((*ip, vec![name])),
            }
        }
        for (ip, names) in &on {
            let command = format!("{} {}", b.action.command(), names.join(" "));
            runs = runs.child(if on.len() > 1 { crate::hosts::runs_on_note(k, &crate::vulns::short(s, *ip), &command) } else { crate::hosts::runs_note(k, &command) });
        }
    } else if n > 0 {
        runs = runs.child(crate::hosts::runs_note(k, b.action.command()));
    }
    let body = col().w_full().px(16.0).pb(16.0).gap(12.0).child(text(explain).font(k.ty.ui).color(theme::muted()).wrap()).child(runs);
    let body = body
        .child(col().key(format!("docker-bulk-scroll-{}", b.opened)).w_full().max_h(320.0).scroll(ScrollSpec { stick_bottom: false }).child(list))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .pt(4.0)
                .justify_end()
                .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.docker_bulk = None).build(k).key("docker-bulk-cancel"))
                .child(confirm_button),
        );
    Dialog::new("docker-bulk", title).open(true).fit().width(460.0).on_close(|s: &mut State| s.docker_bulk = None).child(body).build(k, layer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ygg_core::docker::Docker;

    fn container(name: &str, project: Option<&str>, state: &str) -> Container {
        Container {
            id: name.into(),
            name: name.into(),
            image: "img".into(),
            state: state.into(),
            status: String::new(),
            ports: String::new(),
            project: project.map(Into::into),
            service: None,
        }
    }

    #[test]
    fn rows_group_by_project_and_keep_down_projects() {
        let ip: IpAddr = "198.51.100.226".parse().unwrap();
        let project = |n: &str| ComposeProject { name: n.into(), working_dir: format!("/{n}"), config_files: vec![], last_seen: 0 };
        let h = DockerHost {
            ip,
            scanned_at: 0,
            scan_error: None,
            docker: Docker {
                containers: vec![container("loose", None, "running"), container("zomboid", Some("games"), "exited")],
                projects: vec![project("games"), project("old")],
                ..Default::default()
            },
        };
        let ids: Vec<String> = rows(&[h]).iter().map(Row::id).collect();
        assert_eq!(
            ids,
            [
                "h/198.51.100.226",
                "p/198.51.100.226/games",
                "c/198.51.100.226/zomboid",
                "p/198.51.100.226/old",
                "c/198.51.100.226/loose"
            ]
        );
    }

    #[test]
    fn search_keeps_the_way_to_a_match() {
        let ip: IpAddr = "192.0.2.26".parse().unwrap();
        let project = |n: &str| ComposeProject { name: n.into(), working_dir: format!("/{n}"), config_files: vec![], last_seen: 0 };
        let mut loose = container("loose", None, "running");
        loose.image = "example/loose".into();
        let h = DockerHost {
            ip,
            scanned_at: 0,
            scan_error: None,
            docker: Docker {
                containers: vec![loose, container("game-server", Some("games"), "exited"), container("bot", Some("games"), "running")],
                projects: vec![project("games"), project("old")],
                ..Default::default()
            },
        };
        let labels: std::collections::HashMap<IpAddr, String> = [(ip, "docker1.example.lan (192.0.2.26)".to_owned())].into();
        let ids = |q: &str| rows_matching(std::slice::from_ref(&h), q, &labels).iter().map(Row::id).collect::<Vec<_>>();
        assert_eq!(ids("game-s"), ["h/192.0.2.26", "p/192.0.2.26/games", "c/192.0.2.26/game-server"], "a container, with its project and host");
        assert_eq!(ids("games"), ["h/192.0.2.26", "p/192.0.2.26/games", "c/192.0.2.26/game-server", "c/192.0.2.26/bot"], "a project, with all of its containers");
        assert_eq!(ids("docker1").len(), 6, "the host: everything on it");
        assert_eq!(ids("example/loose"), ["h/192.0.2.26", "c/192.0.2.26/loose"], "by image");
        assert!(ids("nothing-like-it").is_empty());
        assert_eq!(ids("").len(), 6);
    }
}
