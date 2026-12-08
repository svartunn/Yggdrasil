//! An extension's page (ADR 0010), drawn from its manifest: the latest
//! readings of its probes from one of its hosts, as tiles, details, notices
//! and tables, and their history as charts; and its actions, buttons that open
//! their playbooks' run forms for that host. Admins also get Settings: its
//! hosts and its settings' values, with suggestions from its probes and from
//! scans. Everything a host sent is shown as plain text.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rune::{El, Icon, ScrollSpec, TextEdit, TextStyle, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, Kit, RadioGroup, RadioItem, Select, SelectAppearance, TextInput};
use serde_json::Value;
use ygg_core::Host;
use ygg_core::device::Role;
use ygg_core::extension::{Action, Column, ExtensionSettings, Setting, Tile, Widget, chart_step, split};
use ygg_core::health::{long_duration, now_unix};
use ygg_core::probe::Reading;
use ygg_ipc::{ExtensionInfo, ExtensionPage, PlaybookInfo, Suggestions};

use crate::data::Cmd;
use crate::hosts::short_name;
use crate::overview::{Line, line_chart};
use crate::{Page, PageView, RunForm, State, banner, field, section, theme};

/// For an extension without an icon of its own: a puzzle piece.
pub static PLAIN: Icon = Icon {
    name: "ygg-extension",
    view: 16.0,
    body: r#"<path d="M3 5.5H6A1.5 1.5 0 1 1 9 5.5H12V8.5A1.5 1.5 0 1 1 12 11.5V13H3Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/>"#,
};

thread_local! {
    /// Each extension's icon, made once: an icon lives as long as the window.
    static ICONS: RefCell<HashMap<(String, String), &'static Icon>> = RefCell::new(HashMap::new());
}

/// An extension's icon, or the plain one when it has none.
pub fn glyph(e: &ExtensionInfo) -> &'static Icon {
    let Some(body) = &e.icon else { return &PLAIN };
    ICONS.with(|icons| {
        let mut icons = icons.borrow_mut();
        let n = icons.len();
        *icons.entry((e.id.clone(), body.clone())).or_insert_with(|| {
            Box::leak(Box::new(Icon {
                // A name of its own each time: an extension's icon can change.
                name: Box::leak(format!("ygg-extension-{}-{n}", e.id).into_boxed_str()),
                view: 16.0,
                body: Box::leak(body.clone().into_boxed_str()),
            }))
        })
    })
}

/// The loaded extensions, in name order: the sidebar's entries.
pub fn loaded(s: &State) -> Vec<&ExtensionInfo> {
    let mut out: Vec<&ExtensionInfo> = s.extensions.iter().filter(|e| e.problem.is_none()).collect();
    out.sort_by_cached_key(|e| e.name.to_lowercase());
    out
}

/// Opens an extension's page.
pub fn open(s: &mut State, id: &str) {
    s.page = Page::Extension;
    if s.extension_open.as_deref() != Some(id) {
        s.extension_open = Some(id.to_owned());
        s.extension_host = None;
        s.extension_host_open = false;
    }
}

/// The open extension's name, for the title bar.
pub fn title(s: &State) -> String {
    let id = s.extension_open.as_deref().unwrap_or_default();
    s.extensions.iter().find(|e| e.id == id).map_or_else(|| id.to_owned(), |e| e.name.clone())
}

/// The open extension's page, once it's here.
fn open_page(s: &State) -> Option<&ExtensionPage> {
    let id = s.extension_open.as_deref()?;
    s.extension_pages.iter().find(|p| p.info.id == id)
}

/// The hosts its page can show: its own, and any other one of its probes
/// read (a probe can have hosts of its own, set on Schedules), in the
/// inventory's order.
fn page_hosts<'a>(s: &'a State, page: &ExtensionPage) -> Vec<&'a Host> {
    let mine: BTreeSet<IpAddr> = page.settings.members(&s.hosts).iter().map(|h| h.ip).collect();
    s.hosts.iter().filter(|h| mine.contains(&h.ip) || page.readings.iter().any(|r| r.ip == h.ip)).collect()
}

/// The host the page shows: the one picked, or the first.
fn shown_host<'a>(s: &State, hosts: &[&'a Host]) -> Option<&'a Host> {
    hosts.iter().copied().find(|h| Some(h.ip) == s.extension_host).or_else(|| hosts.first().copied())
}

/// The probes its page shows (not those only its Settings run).
fn page_probes(page: &ExtensionPage) -> Vec<String> {
    let only = page.manifest.settings_only();
    page.manifest.probes().into_iter().filter(|p| !only.contains(p)).map(|p| format!("{}/{p}", page.info.id)).collect()
}

/// A probe's latest reading from a host.
fn reading<'a>(page: &'a ExtensionPage, probe: &str, ip: IpAddr) -> Option<&'a Reading> {
    let id = format!("{}/{probe}", page.info.id);
    page.readings.iter().find(|r| r.ip == ip && r.probe == id)
}

/// What a page names (`players.online`), as its probe's latest reading from a host has it.
enum Found<'a> {
    Value(&'a Value),
    /// That probe's latest reading failed.
    Failed,
    /// No reading yet, or none with that value.
    Nothing,
}

fn lookup<'a>(page: &'a ExtensionPage, name: &str, ip: IpAddr) -> Found<'a> {
    let Some((probe, value)) = split(name) else { return Found::Nothing };
    match reading(page, probe, ip) {
        Some(r) if r.error.is_some() => Found::Failed,
        Some(Reading { values: Some(values), .. }) => values.get(value).map_or(Found::Nothing, Found::Value),
        _ => Found::Nothing,
    }
}

/// A value as plain text: text as it is, numbers to two decimals at most,
/// yes or no, and a list's items.
pub fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "Yes" } else { "No" }.to_owned(),
        Value::Number(n) if n.is_f64() => number(n.as_f64().unwrap_or_default()),
        Value::Number(n) => n.to_string(),
        Value::Null => "—".to_owned(),
        Value::Array(items) if items.is_empty() => "None".to_owned(),
        Value::Array(items) => items.iter().map(plain).collect::<Vec<_>>().join(", "),
        Value::Object(_) => v.to_string(),
    }
}

/// Whether a notice shows: its value is true, a number other than 0, or text
/// or a list that isn't empty.
fn says_so(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Null => false,
    }
}

/// A number to two decimals at most: "61.4", "3".
fn number(f: f64) -> String {
    let s = format!("{f:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// A probe's name, as its header gives it.
fn probe_name(s: &State, id: &str) -> String {
    s.probes.iter().find(|p| p.id == id).map_or_else(|| id.rsplit('/').next().unwrap_or(id).to_owned(), |p| p.name.clone())
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let mut overlays = Vec::new();
    let Some(page) = open_page(s) else {
        // Not here: on its way, or removed or broken since.
        let words = match s.extensions.iter().find(|e| s.extension_open.as_ref() == Some(&e.id)) {
            Some(ExtensionInfo { problem: Some(why), .. }) => format!("This extension can't be loaded: {why}. The Status page lists it."),
            Some(_) => "Loading…".to_owned(),
            None if !s.loaded => "Loading…".to_owned(),
            None => "This extension isn't on the server any more.".to_owned(),
        };
        let main = col().key("extension-page").w_full().child(text(words).font(k.ty.ui).color(theme::muted()).wrap().key("extension-missing"));
        return PageView { main, actions: None, inspector: None, overlays };
    };

    let hosts = page_hosts(s, page);
    let host = shown_host(s, &hosts);
    let shown = page_probes(page);
    let mine: Vec<&Reading> = host.map(|h| page.readings.iter().filter(|r| r.ip == h.ip && shown.contains(&r.probe)).collect()).unwrap_or_default();
    let settings = s.can_admin().then(|| {
        Button::new("Settings")
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press(open_settings)
            .build(k)
            .key("extension-settings")
    });
    let last = host.map(|_| mine.iter().map(|r| r.at).max());
    let actions = match (last, settings) {
        (Some(at), Some(b)) => Some(crate::with_last_ran(k, "Last read", at, b)),
        (Some(at), None) => Some(crate::last_ran(k, "Last read", at)),
        (None, b) => b,
    };

    let mut body = col().w_full().gap(16.0).pb(24.0);
    if !page.info.about.trim().is_empty() {
        body = body.child(text(page.info.about.clone()).font(k.ty.ui).color(theme::muted()).wrap().key("extension-about"));
    }
    let Some(host) = host else {
        let words = if s.can_admin() {
            "No hosts yet: pick the hosts it reads in Settings."
        } else {
            "No hosts yet: an admin picks the hosts it reads in Settings."
        };
        body = body.child(text(words).font(k.ty.ui).color(theme::muted()).key("extension-no-hosts"));
        return PageView { main: scrolled(body), actions, inspector: None, overlays };
    };
    body = body.child(host_line(s, k, &hosts, host, &mut overlays));
    if let Some(buttons) = action_buttons(s, k, page) {
        body = body.child(buttons);
    }
    // Why a reading failed comes first: the figures below it say "Failed".
    for r in mine.iter().filter(|r| r.error.is_some()) {
        let ago = long_duration(now_unix().saturating_sub(r.at));
        let why = r.error.as_deref().unwrap_or_default();
        let words = format!("{} couldn't read {} {ago} ago: {why}", probe_name(s, &r.probe), short_name(host));
        body = body.child(banner(k, theme::color(theme::EMBER), &words).key(format!("extension-failed-{}", r.probe)));
    }
    if mine.is_empty() {
        body = body.child(text(format!("Nothing read from {} yet.", short_name(host))).font(k.ty.ui).color(theme::muted()).key("extension-unread"));
    }
    for (i, w) in page.manifest.page.iter().enumerate() {
        if let Some(e) = widget(s, k, page, w, host.ip, i) {
            body = body.child(e);
        }
    }
    PageView { main: scrolled(body), actions, inspector: None, overlays }
}

fn scrolled(body: El) -> El {
    col().key("extension-page").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(body)
}

/// Which host the page shows: its name, or a list to pick from when it has several.
fn host_line(s: &State, k: &Kit, hosts: &[&Host], host: &Host, overlays: &mut Vec<El>) -> El {
    let line = row().key("extension-host").gap(10.0).center_y().child(text("Host").font(k.ty.ui).color(theme::muted()));
    if hosts.len() < 2 {
        return line.child(text(host.to_string()).font(k.ty.ui).color(k.c.text_base));
    }
    let labels: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
    let ips: Vec<IpAddr> = hosts.iter().map(|h| h.ip).collect();
    let current = host.to_string();
    line.child(
        Select::new("extension-host-pick", &labels)
            .label("Host")
            .current(Some(&current))
            .appearance(SelectAppearance::Field)
            .width(280.0)
            .open(s.extension_host_open)
            .on_toggle(|s: &mut State| s.extension_host_open ^= true)
            .on_close(|s: &mut State| s.extension_host_open = false)
            .on_choose(move |s: &mut State, label: &str, _| {
                if let Some(i) = labels.iter().position(|l| l == label) {
                    s.extension_host = Some(ips[i]);
                }
                s.extension_host_open = false;
            })
            .build(k, overlays),
    )
}

/// The playbook an action runs: its file in the extension's `playbooks` folder.
fn action_playbook<'a>(s: &'a State, page: &ExtensionPage, a: &Action) -> Option<&'a PlaybookInfo> {
    let tail = Path::new(&page.info.id).join("playbooks").join(&a.playbook);
    s.playbooks.iter().find(|p| p.extension.is_some() && p.path.ends_with(&tail))
}

/// What running a playbook takes: for an extension's, the least role of the
/// actions that run it (the service holds every run of it to that role), else
/// an operator's.
pub fn run_access(s: &State, path: &Path) -> ygg_ipc::Access {
    let least = s
        .extension_pages
        .iter()
        .flat_map(|page| page.manifest.actions.iter().map(move |a| (page, a)))
        .filter(|(page, a)| action_playbook(s, page, a).is_some_and(|p| p.path == path))
        .map(|(_, a)| a.role)
        .min();
    if least == Some(Role::Admin) { ygg_ipc::Access::Admin } else { ygg_ipc::Access::Operate }
}

/// An extension action whose run form is open (its values are `State::form`,
/// as on the Playbooks page).
pub struct ActionForm {
    pub label: String,
    pub path: PathBuf,
    /// Which opening this is (it keys the scroll area, so each starts at the top).
    pub opened: u64,
}

/// Its actions this window's role may use: a button each, which opens its
/// playbook's run form for the host shown.
fn action_buttons(s: &State, k: &Kit, page: &ExtensionPage) -> Option<El> {
    let mut out = row().key("extension-actions").w_full().gap(8.0).flex_wrap();
    let mut any = false;
    for (i, a) in page.manifest.actions.iter().enumerate().filter(|(_, a)| s.me.1 >= a.role && action_playbook(s, page, a).is_some()) {
        out = out.child(
            Button::new(a.label.clone())
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| open_action(s, i))
                .build(k)
                .key(format!("extension-action-{i}")),
        );
        any = true;
    }
    any.then_some(out)
}

/// Opens the run form of the open page's action `i`, empty but for the host:
/// the one the page shows.
pub fn open_action(s: &mut State, i: usize) {
    let Some(page) = open_page(s) else { return };
    let hosts = page_hosts(s, page);
    let (Some(host), Some(a)) = (shown_host(s, &hosts), page.manifest.actions.get(i)) else { return };
    let Some(p) = action_playbook(s, page, a) else { return };
    let (limit, label, path, asks) = (host.ip.to_string(), a.label.clone(), p.path.clone(), p.asks_password);
    s.form = RunForm { limit: TextEdit::new(limit), ask_pass: asks, ..RunForm::default() };
    s.extension_action = Some(ActionForm { label, path, opened: crate::opening() });
}

/// One part of the page, as it stands on one host; `None` when it shows nothing.
fn widget(s: &State, k: &Kit, page: &ExtensionPage, w: &Widget, ip: IpAddr, i: usize) -> Option<El> {
    match w {
        Widget::Tiles(tiles) => {
            let mut out = row().key(format!("extension-tiles-{i}")).w_full().gap(12.0).flex_wrap();
            for (j, t) in tiles.iter().enumerate() {
                out = out.child(tile(k, page, t, ip).key(format!("extension-tile-{i}-{j}")));
            }
            Some(out)
        }
        Widget::Details { probe, values } => {
            let title = probe_name(s, &format!("{}/{probe}", page.info.id));
            let mut out = card(k, section(k, &format!("extension-details-{i}"), &title)).max_w(480.0);
            match reading(page, probe, ip) {
                Some(r) if r.error.is_some() => out = out.child(text("Failed.").font(k.ty.ui).color(theme::color(theme::EMBER))),
                Some(Reading { values: Some(got), .. }) => {
                    let names: Vec<&str> = if values.is_empty() { got.keys().map(String::as_str).collect() } else { values.iter().map(String::as_str).collect() };
                    for name in names {
                        out = out.child(field(k, name, got.get(name).map_or_else(|| "—".to_owned(), plain)));
                    }
                }
                _ => out = out.child(text("Nothing read yet.").font(k.ty.ui).color(theme::muted())),
            }
            Some(out)
        }
        Widget::Notice { when, text: words } => match lookup(page, when, ip) {
            Found::Value(v) if says_so(v) => Some(banner(k, theme::color(theme::GOLD), words).key(format!("extension-notice-{i}"))),
            _ => None,
        },
        Widget::Table { label, rows, columns } => Some(table(k, page, label, rows, columns, ip, i)),
        Widget::Chart { label, value, days } => {
            let line = page.charts.iter().find(|c| c.value == *value && c.days == *days && c.ip == ip);
            let points = line.map_or_else(Vec::new, |l| l.points.iter().map(|(at, v)| (*at, *v as f32)).collect());
            let latest = line.and_then(|l| l.points.last()).map_or_else(|| "—".to_owned(), |(_, v)| number(*v));
            let step = line.map_or_else(|| chart_step(*days, 0), |l| l.step);
            let chart = Line { key: "line", title: label, points, span: u64::from(*days) * 86_400, step, unit: "", latest };
            Some(card(k, col().key(format!("extension-chart-{i}")).w_full()).child(line_chart(k, chart)))
        }
    }
}

/// The page's panels: tiles, details, tables and charts.
fn card(k: &Kit, content: El) -> El {
    content.padding(20.0).radius(k.radius.lg).fill(theme::panel()).border(1.0, theme::color(theme::LINE))
}

/// The most rows a table shows.
const MAX_ROWS: usize = 100;

/// Rows from a list in the shown host's latest reading: of objects, a column
/// for each key it names (each key, in alphabetical order, when it names
/// none); of plain values, one.
fn table(k: &Kit, page: &ExtensionPage, label: &str, rows: &str, columns: &[Column], ip: IpAddr, i: usize) -> El {
    let out = card(k, section(k, &format!("extension-table-{i}"), label)).max_w(720.0);
    let say = |out: El, words: String, ink| out.child(text(words).font(k.ty.ui).color(ink).wrap());
    let items = match lookup(page, rows, ip) {
        Found::Value(Value::Array(items)) if !items.is_empty() => items,
        Found::Value(Value::Array(_)) => return say(out, "None.".into(), theme::muted()),
        Found::Value(_) => return say(out, format!("{rows} isn't a list."), theme::muted()),
        Found::Failed => return say(out, "Failed.".into(), theme::color(theme::EMBER)),
        Found::Nothing => return say(out, "Nothing read yet.".into(), theme::muted()),
    };
    // Each column's heading and key; a list of plain values has one column, headed only when named.
    let keys: BTreeSet<&str>;
    let heads: Vec<(&str, Option<&str>)> = if !items.iter().all(Value::is_object) {
        columns.first().map(|c| (c.label.as_str(), None)).into_iter().collect()
    } else if columns.is_empty() {
        keys = items.iter().filter_map(Value::as_object).flat_map(|o| o.keys().map(String::as_str)).collect();
        keys.iter().map(|key| (*key, Some(*key))).collect()
    } else {
        columns.iter().map(|c| (c.label.as_str(), Some(c.key.as_str()))).collect()
    };
    let cell = |words: String, font, ink| text(words.clone()).font(font).color(ink).truncate().grow(1.0).min_w(0.0).help_when_truncated(words);
    let ruled = || el().w_full().h(1.0).fill(theme::color(theme::ROW_LINE));
    let mut list = col().w_full();
    if !heads.is_empty() {
        let mut head = row().key("head").w_full().gap(16.0).pb(6.0);
        for (heading, _) in &heads {
            head = head.child(cell((*heading).to_owned(), k.ty.text_small, theme::muted()));
        }
        list = list.child(head).child(el().w_full().h(1.0).fill(theme::color(theme::LINE)));
    }
    for (r, item) in items.iter().take(MAX_ROWS).enumerate() {
        if r > 0 {
            list = list.child(ruled());
        }
        let mut line = row().key(format!("row{r}")).w_full().gap(16.0).py(8.0);
        match heads.as_slice() {
            [] | [(_, None)] => line = line.child(cell(plain(item), k.ty.ui, k.c.text_base)),
            _ => {
                for (_, key) in &heads {
                    let words = key.and_then(|key| item.get(key)).map_or_else(|| "—".to_owned(), plain);
                    line = line.child(cell(words, k.ty.ui, k.c.text_base));
                }
            }
        }
        list = list.child(line);
    }
    let out = out.child(list);
    match items.len().saturating_sub(MAX_ROWS) {
        0 => out,
        more => say(out, format!("And {more} more."), theme::muted()),
    }
}

/// A figure: its value ("3", or "3 of 10" with an `of`) over its label.
fn tile(k: &Kit, page: &ExtensionPage, t: &Tile, ip: IpAddr) -> El {
    let (words, ink) = match lookup(page, &t.value, ip) {
        Found::Failed => ("Failed".to_owned(), theme::color(theme::EMBER)),
        Found::Nothing => ("—".to_owned(), theme::muted()),
        Found::Value(v) => match t.of.as_deref().map(|of| lookup(page, of, ip)) {
            Some(Found::Value(of)) => (format!("{} of {}", plain(v), plain(of)), k.c.text_base),
            _ => (plain(v), k.c.text_base),
        },
    };
    card(k, col().min_w(160.0).max_w(360.0).gap(2.0))
        .child(text(words).font(TextStyle::new(26.0, 600.0).lh(32.0).features("'tnum' 1")).color(ink).wrap().key("value"))
        .child(text(t.label.clone()).font(k.ty.text_small).color(theme::muted()).wrap().key("label"))
}

// ---- Settings ----

/// An extension's Settings, while open: its hosts and its settings' values.
pub struct SettingsForm {
    pub id: String,
    pub name: String,
    /// Its settings, as its manifest gives them.
    pub settings: Vec<Setting>,
    pub hosts: BTreeSet<IpAddr>,
    pub groups: BTreeSet<String>,
    /// Each setting's value, as typed or picked.
    pub values: BTreeMap<String, TextEdit>,
    /// What its scans and probes suggest; `None` while it's being asked.
    pub suggestions: Option<Result<Suggestions, String>>,
    pub error: Option<String>,
    pub saving: bool,
    /// Which opening this is (it keys the scroll area, so each starts at the top).
    pub opened: u64,
}

impl SettingsForm {
    /// The hosts ticked, with the groups' members.
    fn members(&self, hosts: &[Host]) -> Vec<IpAddr> {
        let picked = ExtensionSettings { hosts: self.hosts.clone(), groups: self.groups.clone(), values: BTreeMap::new() };
        picked.members(hosts).iter().map(|h| h.ip).collect()
    }
}

/// Opens Settings for the open extension and asks for suggestions: its scans,
/// and its suggesting probes on its hosts.
pub fn open_settings(s: &mut State) {
    let Some(page) = open_page(s) else { return };
    let saved = &page.settings;
    let form = SettingsForm {
        id: page.info.id.clone(),
        name: page.info.name.clone(),
        settings: page.manifest.settings.clone(),
        hosts: saved.hosts.clone(),
        groups: saved.groups.clone(),
        values: page.manifest.settings.iter().map(|x| (x.name.clone(), TextEdit::new(saved.values.get(&x.name).cloned().unwrap_or_default()))).collect(),
        suggestions: None,
        error: None,
        saving: false,
        opened: crate::opening(),
    };
    let hosts = form.members(&s.hosts);
    let id = form.id.clone();
    s.extension_settings = Some(form);
    s.send(Cmd::ExtensionSuggestions { id, hosts });
}

/// Asks again, on the hosts ticked now.
fn suggest_again(s: &mut State) {
    let Some(f) = s.extension_settings.as_mut() else { return };
    let hosts = f.members(&s.hosts);
    f.suggestions = None;
    let id = f.id.clone();
    s.send(Cmd::ExtensionSuggestions { id, hosts });
}

/// Where a setting's typing goes (somewhere harmless if Settings just closed).
fn value_edit<'a>(s: &'a mut State, name: &str) -> &'a mut TextEdit {
    match s.extension_settings.as_mut() {
        Some(f) => f.values.entry(name.to_owned()).or_insert_with(|| TextEdit::new("")),
        None => &mut s.spare_edit,
    }
}

fn set_value(s: &mut State, name: &str, value: &str) {
    if let Some(f) = s.extension_settings.as_mut() {
        f.values.insert(name.to_owned(), TextEdit::new(value));
        f.error = None;
    }
}

/// Checks what's required and sends it.
fn save(s: &mut State) {
    let Some(f) = s.extension_settings.as_mut() else { return };
    if f.saving {
        return;
    }
    let value = |name: &str| f.values.get(name).map_or("", |e| e.text.trim());
    if let Some(x) = f.settings.iter().find(|x| x.required && value(&x.name).is_empty()) {
        f.error = Some(format!("{} needs a value.", x.label));
        return;
    }
    let values = f.settings.iter().filter(|x| !value(&x.name).is_empty()).map(|x| (x.name.clone(), value(&x.name).to_owned())).collect();
    let settings = ExtensionSettings { hosts: f.hosts.clone(), groups: f.groups.clone(), values };
    f.error = None;
    f.saving = true;
    let id = f.id.clone();
    s.send(Cmd::SaveExtensionSettings { id, settings });
}

pub fn dialogs(s: &State, k: &Kit, layer: &mut Vec<El>) {
    action_dialog(s, k, layer);
    settings_dialog(s, k, layer);
}

/// An action's run form: its playbook's, as on the Playbooks page.
fn action_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(ActionForm { label, path, opened }) = &s.extension_action else { return };
    let Some(p) = s.playbooks.iter().find(|p| &p.path == path) else { return };
    // Its lists open above the dialog.
    let mut lists = Vec::new();
    let form = crate::playbooks::fields(col().w_full().gap(14.0), s, k, p, &mut lists);
    let path = path.clone();
    let buttons = row()
        .w_full()
        .gap(8.0)
        .justify_end()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Ghost)
                .on_press(|s: &mut State| s.extension_action = None)
                .build(k)
                .key("ext-action-cancel"),
        )
        .child(
            Button::new("Run")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut State| {
                    crate::playbooks::run(s, path.clone());
                    if s.form.error.is_none() {
                        s.extension_action = None;
                    }
                })
                .build(k)
                .key("ext-action-run"),
        );
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(14.0)
        .child(col().key(format!("ext-action-fields-{opened}")).w_full().max_h(480.0).scroll(ScrollSpec { stick_bottom: false }).child(form))
        .child(buttons);
    Dialog::new("ext-action", label.clone()).open(true).fit().width(560.0).on_close(|s: &mut State| s.extension_action = None).child(body).build(k, layer);
    layer.extend(lists);
}

fn settings_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.extension_settings else { return };
    let suggested = f.suggestions.as_ref().and_then(|r| r.as_ref().ok());
    let mut scroll = col()
        .key(format!("ext-settings-fields-{}", f.opened))
        .w_full()
        .max_h(480.0)
        .scroll(ScrollSpec { stick_bottom: false })
        .gap(12.0)
        .child(note(k, "Its probes read these hosts, unless a probe has hosts of its own on the Schedules page.".into()))
        .child(groups_part(s, k, f))
        .child(rune::el().w_full().h(1.0).fill(theme::color(theme::LINE)))
        .child(hosts_part(s, k, f, suggested));
    if !f.settings.is_empty() {
        let mut fields = col().w_full().gap(14.0);
        for x in &f.settings {
            fields = fields.child(setting_field(s, k, f, x, suggested));
        }
        scroll = scroll.child(rune::el().w_full().h(1.0).fill(theme::color(theme::LINE))).child(fields);
    }
    let mut body = col().w_full().px(16.0).pb(16.0).gap(16.0).child(scroll).child(asking(s, k, f));
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("ext-settings-error"));
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .justify_end()
            .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.extension_settings = None).build(k).key("ext-settings-cancel"))
            .child(Button::new(if f.saving { "Saving…" } else { "Save" }).variant(ButtonVariant::Contrast).disabled(f.saving).on_press(save).build(k).key("ext-settings-save")),
    );
    Dialog::new("ext-settings", format!("{} settings", f.name))
        .open(true)
        .fit()
        .width(520.0)
        .on_close(|s: &mut State| s.extension_settings = None)
        .child(body)
        .build(k, layer);
}

fn heading(k: &Kit, t: &str) -> El {
    text(t.to_owned()).font(k.ty.ui_medium).color(k.c.text_base)
}

fn note(k: &Kit, t: String) -> El {
    text(t).font(k.ty.text_xsmall).color(theme::muted()).wrap()
}

/// Its groups, as on the Schedules page.
fn groups_part(s: &State, k: &Kit, f: &SettingsForm) -> El {
    let mut out = col().w_full().gap(6.0).child(heading(k, "Groups"));
    let groups: BTreeSet<String> = s.hosts.iter().flat_map(|h| h.groups.iter().cloned()).collect();
    if groups.is_empty() {
        out = out.child(text("No groups yet.").font(k.ty.ui).color(theme::muted()));
    }
    for g in groups {
        let (name, size) = (g.clone(), s.hosts.iter().filter(|h| h.groups.contains(&g)).count());
        out = out.child(
            Checkbox::new(f.groups.contains(&g))
                .label(format!("{g} ({})", theme::count(size, "host", "hosts")))
                .on_toggle(move |s: &mut State| {
                    if let Some(f) = s.extension_settings.as_mut()
                        && !f.groups.remove(&name)
                    {
                        f.groups.insert(name.clone());
                    }
                })
                .build(k)
                .key(format!("ext-group-{g}")),
        );
    }
    out
}

/// Its hosts, those its scans point at marked.
fn hosts_part(s: &State, k: &Kit, f: &SettingsForm, suggested: Option<&Suggestions>) -> El {
    let mut out = col().w_full().gap(6.0).child(heading(k, "Hosts"));
    if s.hosts.is_empty() {
        out = out.child(text("No hosts yet: add them on the Hosts page.").font(k.ty.ui).color(theme::muted()));
    }
    for h in &s.hosts {
        let ip = h.ip;
        let mut tick = Checkbox::new(f.hosts.contains(&ip)).label(h.to_string()).on_toggle(move |s: &mut State| {
            if let Some(f) = s.extension_settings.as_mut()
                && !f.hosts.remove(&ip)
            {
                f.hosts.insert(ip);
            }
        });
        if let Some(why) = suggested.and_then(|sg| sg.hosts.iter().find(|x| x.ip == ip)) {
            tick = tick.description(format!("Suggested: {}", why.why));
        }
        out = out.child(tick.build(k).key(format!("ext-host-{ip}")));
    }
    out
}

/// One setting's field (text, or a choice), with what its probes read on its
/// hosts as buttons that fill it in.
fn setting_field(s: &State, k: &Kit, f: &SettingsForm, x: &Setting, suggested: Option<&Suggestions>) -> El {
    let label = if x.required { x.label.clone() } else { format!("{} (optional)", x.label) };
    let mut out = col().w_full().gap(4.0);
    if x.choices.is_empty() {
        let (name, empty) = (x.name.clone(), TextEdit::new(""));
        out = out.child(text(label).font(k.ty.ui).color(theme::muted())).child(
            TextInput::new(f.values.get(&x.name).unwrap_or(&empty))
                .label(x.label.clone())
                .on_edit(move |s: &mut State| value_edit(s, &name))
                .build(k)
                .w_full()
                .key(format!("ext-setting-{}", x.name)),
        );
    } else {
        let current = f.values.get(&x.name).map_or("", |e| e.text.as_str());
        let mut group = RadioGroup::new();
        let unset = (!x.required).then(String::new);
        for choice in unset.iter().chain(&x.choices) {
            let (name, value) = (x.name.clone(), choice.clone());
            let words = if choice.is_empty() { "Not set".to_owned() } else { choice.clone() };
            group = group.item(RadioItem::new(words, current == choice).on_select(move |s: &mut State| set_value(s, &name, &value)));
        }
        out = out
            .child(text(label).font(k.ty.ui).color(theme::muted()).a11y_hidden())
            .child(group.build(k).label(x.label.clone()).key(format!("ext-setting-{}", x.name)));
    }
    if !x.help.is_empty() {
        out = out.child(note(k, x.help.clone()));
    }
    // The same value from several hosts is one suggestion.
    let mut offers: Vec<(String, Vec<String>)> = Vec::new();
    for v in suggested.iter().flat_map(|sg| &sg.values).filter(|v| v.setting == x.name) {
        let on = s.hosts.iter().find(|h| h.ip == v.ip).map_or_else(|| v.ip.to_string(), short_name);
        match offers.iter_mut().find(|(value, _)| *value == v.value) {
            Some((_, on_hosts)) => on_hosts.push(on),
            None => offers.push((v.value.clone(), vec![on])),
        }
    }
    if !offers.is_empty() {
        let mut chips = row().w_full().gap(6.0).flex_wrap().key(format!("ext-suggest-{}", x.name));
        for (i, (value, on)) in offers.into_iter().enumerate() {
            let name = x.name.clone();
            chips = chips.child(
                Button::new(format!("{value} (on {})", on.join(", ")))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| set_value(s, &name, &value))
                    .build(k)
                    .key(format!("ext-suggest-{}-{i}", x.name)),
            );
        }
        out = out.child(chips);
    }
    out
}

/// How asking for suggestions went, and Suggest again.
fn asking(s: &State, k: &Kit, f: &SettingsForm) -> El {
    let out = row().w_full().gap(10.0).center_y().key("ext-suggestions");
    let mut out = match &f.suggestions {
        None => out.child(note(k, "Asking its probes for suggestions…".into()).grow(1.0)),
        Some(Err(why)) => out.child(note(k, format!("Couldn't get suggestions: {why}")).grow(1.0)),
        Some(Ok(sg)) if !sg.problems.is_empty() => out.child(note(k, format!("Some suggestions are missing: {}.", sg.problems.join("; "))).grow(1.0)),
        Some(Ok(_)) => out.child(row().grow(1.0)),
    };
    if f.suggestions.is_some() && !f.members(&s.hosts).is_empty() {
        out = out.child(
            Button::new("Suggest again")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(suggest_again)
                .build(k)
                .help("Runs its suggesting probes on the hosts ticked above")
                .key("ext-suggest-again"),
        );
    }
    out
}
