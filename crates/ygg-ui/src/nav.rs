//! The navigation rail on the window's left edge. Collapsed (the default) it
//! shows the tree and an icon per page; the button at its top grows it to show
//! their names and counts too.
//!
//! Every size is a multiple of [`SCALE`], so the whole rail can be tried bigger
//! or smaller by changing one number.

use rune::{Color, El, Icon, TextStyle, col, el, icon, row, text};
use rune_kit::Kit;
use ygg_core::health::Status;
use ygg_core::run::RunStatus;

use crate::{Page, State, docker, status, theme};

/// 1.0 is the kit's own sidebar size (16-point icons, 13-point names).
pub const SCALE: f32 = 2.0;

const ICON: f32 = 16.0 * SCALE;
/// The tree at the top, a little bigger than the page icons.
pub const LOGO: f32 = 22.0 * SCALE;
const ROW_H: f32 = 26.0 * SCALE;
/// Inside each row, either side of the icon.
const ROW_PAD: f32 = 6.0 * SCALE;
/// Between the rail's edge and its rows.
const EDGE: f32 = 4.0 * SCALE;
const DOT: f32 = 7.0 * SCALE;
/// Collapsed: just the icons.
pub const RAIL: f32 = ICON + 2.0 * ROW_PAD + 2.0 * EDGE;
/// Expanded: icons, names and counts.
pub const EXPANDED: f32 = 150.0 * SCALE;
/// The words beside the icons when expanded: half the icons' scale (the user
/// found 2x text too big next to 2x icons).
const TEXT_SCALE: f32 = SCALE / 2.0;

fn name_font() -> TextStyle {
    TextStyle::new(13.0 * TEXT_SCALE, 500.0).lh(18.0 * TEXT_SCALE)
}

fn small_font() -> TextStyle {
    TextStyle::new(11.0 * TEXT_SCALE, 400.0).lh(15.0 * TEXT_SCALE)
}

/// The kit's sidebar glyph: a window with its side pane drawn in.
static ICON_EXPAND: &Icon = &rune_kit::shell::SIDEBAR;

/// A gauge: the Overview.
static ICON_OVERVIEW: Icon = Icon {
    name: "ygg-overview",
    view: 16.0,
    body: r#"<path d="M2.5 11 A5.5 5.5 0 0 1 13.5 11" stroke="currentColor" stroke-width="1.2" fill="none" stroke-linecap="round"/><path d="M8 11 L10.6 6.9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><circle cx="8" cy="11" r="1.1" fill="currentColor"/>"#,
};
static ICON_HOSTS: Icon = Icon {
    name: "ygg-hosts",
    view: 16.0,
    body: r#"<rect x="2.5" y="3" width="11" height="4" rx="1" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="2.5" y="9" width="11" height="4" rx="1" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="5" cy="5" r=".8" fill="currentColor"/><circle cx="5" cy="11" r=".8" fill="currentColor"/>"#,
};
static ICON_DOCKER: Icon = Icon {
    name: "ygg-docker",
    view: 16.0,
    body: r#"<rect x="2.5" y="8.5" width="5" height="4.5" rx=".8" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="8.5" y="8.5" width="5" height="4.5" rx=".8" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="5.5" y="3" width="5" height="4.5" rx=".8" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};
static ICON_RUNS: Icon = Icon {
    name: "ygg-runs",
    view: 16.0,
    body: r#"<path d="M5 3.5L12 8L5 12.5Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_PLAYBOOKS: Icon = Icon {
    name: "ygg-playbooks",
    view: 16.0,
    body: r#"<path d="M3.5 2.5H10.5L12.5 4.5V13.5H3.5Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/><path d="M5.5 7H10.5M5.5 9.5H10.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>"#,
};
static ICON_SCHEDULES: Icon = Icon {
    name: "ygg-schedules",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M8 5V8L10 9.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_ABOM: Icon = Icon {
    name: "ygg-abom",
    view: 16.0,
    body: r#"<path d="M8 2L13 4V7.5C13 10.5 10.8 12.9 8 14C5.2 12.9 3 10.5 3 7.5V4Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/><path d="M5.8 8L7.3 9.5L10.3 6.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// The page's name and icon, as the navigation shows them.
pub fn page_info(page: Page) -> (&'static str, Option<&'static Icon>) {
    match page {
        Page::Overview => ("Overview", Some(&ICON_OVERVIEW)),
        Page::Hosts => ("Hosts", Some(&ICON_HOSTS)),
        Page::Docker => ("Docker", Some(&ICON_DOCKER)),
        Page::Runs => ("Runs", Some(&ICON_RUNS)),
        Page::Playbooks => ("Playbooks", Some(&ICON_PLAYBOOKS)),
        Page::Schedules => ("Schedules", Some(&ICON_SCHEDULES)),
        Page::Abom => ("Security", Some(&ICON_ABOM)),
        // Drawn with the tree instead.
        Page::Status => ("Yggdrasil status", None),
        // Opened from the connection line at the bottom.
        Page::Servers => ("Servers", None),
        // Each has its own name and icon (`extensions::title`, `extensions::glyph`).
        Page::Extension => ("Extension", None),
    }
}

/// The top of the main panel: the page's icon (in mint, to stand out from
/// the panel) and its name.
pub fn page_title(s: &State, k: &Kit) -> El {
    // No icon: the rail beside it already shows the page's.
    let name = match s.shown_page() {
        Page::Extension => crate::extensions::title(s),
        page => page_info(page).0.to_owned(),
    };
    row()
        .key("page-title")
        .role("heading")
        .label(name.clone())
        .center_y()
        .child(text(name).font(TextStyle::new(21.0, 600.0).lh(28.0)).color(k.c.text_base).a11y_hidden())
}

pub(crate) static ICON_INFO: Icon = Icon {
    name: "ygg-info",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6.2" stroke="currentColor" stroke-width="1.3" fill="none"/><path d="M8 7.3V11.3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="8" cy="4.9" r="0.95" fill="currentColor"/>"#,
};

/// The alerts button at the right of every page's title bar: gold with a count
/// when something needs you, grey when nothing does. It opens the list; picking
/// one shows that host.
pub fn alerts(s: &State, k: &Kit, layer: &mut Vec<El>) -> El {
    let alerts = crate::hosts::alerts(s);
    let n = alerts.len();
    let (ink, label) = if n > 0 {
        (theme::color(theme::GOLD), theme::count(n, "alert", "alerts"))
    } else {
        (theme::muted(), "No alerts".to_owned())
    };
    let mut trigger = row()
        .key("alerts")
        .role("button")
        .label(label.clone())
        .focusable(true)
        .h(32.0)
        .px(8.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.md)
        .on_press(|s: &mut State| s.alerts_open ^= true)
        .child(icon(&ICON_INFO, 22.0).color(ink).a11y_hidden());
    if n > 0 {
        trigger = trigger.child(text(n.to_string()).font(TextStyle::new(15.0, 600.0).lh(20.0)).color(ink).a11y_hidden());
    }
    let trigger = k.interactive(trigger).help(label);

    let mut menu = rune_kit::Menu::new("alerts-menu")
        .trigger(trigger)
        .open(s.alerts_open)
        .min_width(380.0)
        .on_close(|s: &mut State| s.alerts_open = false);
    if alerts.is_empty() {
        menu = menu.item(rune_kit::MenuItem::new(crate::hosts::all_clear(s)).disabled(true));
    }
    for crate::hosts::Alert { ip, msg, docker_row } in alerts {
        menu = menu.item(rune_kit::MenuItem::new(msg).on_select(move |s: &mut State| {
            s.alerts_open = false;
            open_host_alert(s, ip, docker_row.as_deref());
        }));
    }
    menu.build(&alert_ink(k, n > 0), layer)
}

/// The shield beside the alerts button: security alerts only (vulnerabilities
/// that need you). Picking one shows it on the Security page.
pub fn security_alerts(s: &State, k: &Kit, layer: &mut Vec<El>) -> El {
    let alerts = crate::vulns::security_alerts(s);
    let any = !alerts.is_empty();
    let n = alerts.len();
    let (ink, label) = if n > 0 {
        (theme::color(theme::EMBER), format!("{} security {}", n, if n == 1 { "alert" } else { "alerts" }))
    } else {
        (theme::muted(), "No security alerts".to_owned())
    };
    let mut trigger = row()
        .key("security-alerts")
        .role("button")
        .label(label.clone())
        .focusable(true)
        .h(32.0)
        .px(8.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.md)
        .on_press(|s: &mut State| s.security_alerts_open ^= true)
        .child(icon(&ICON_ABOM, 22.0).color(ink).a11y_hidden());
    if n > 0 {
        trigger = trigger.child(text(n.to_string()).font(TextStyle::new(15.0, 600.0).lh(20.0)).color(ink).a11y_hidden());
    }
    let trigger = k.interactive(trigger).help(label);
    let mut menu = rune_kit::Menu::new("security-alerts-menu")
        .trigger(trigger)
        .open(s.security_alerts_open)
        .min_width(420.0)
        .on_close(|s: &mut State| s.security_alerts_open = false);
    if alerts.is_empty() {
        let quiet = if s.vulns.is_empty() {
            "Not checked yet: Security → Vulnerabilities → Check now.".to_owned()
        } else {
            "No Critical vulnerabilities with a fix waiting, no High ones overdue, and no watched certificate needing attention.".to_owned()
        };
        menu = menu.item(rune_kit::MenuItem::new(quiet).disabled(true));
    }
    for crate::vulns::SecurityAlert { msg, critical, shows } in alerts {
        menu = menu.item(
            rune_kit::MenuItem::new(msg)
                // Critical takes the danger ink (red); the rest are gold (`alert_ink`).
                .danger(critical)
                .on_select(move |s: &mut State| {
                    s.security_alerts_open = false;
                    crate::vulns::show(s, &shows);
                }),
        );
    }
    menu.build(&alert_ink(k, any), layer)
}

/// Shows what a host alert is about: the container on the Docker page (a newer
/// image), otherwise the host on the Hosts page.
pub fn open_host_alert(s: &mut State, ip: std::net::IpAddr, docker_row: Option<&str>) {
    if let Some(row) = docker_row {
        s.page = Page::Docker;
        s.docker_table.select(row.to_owned());
    } else {
        s.page = Page::Hosts;
        s.pick_host(&ip.to_string());
    }
}

/// An alert list's words carry its severity (no dots): the kit draws items in
/// its text colour and dangerous ones in its danger colour,
/// so the menu gets a copy of the kit with those set to gold and red. With
/// nothing to show (the "all clear" line), it stays plain.
fn alert_ink(k: &Kit, any: bool) -> Kit {
    let mut k = k.clone();
    if any {
        k.c.text_base = theme::color(theme::GOLD);
        k.c.danger.fg = theme::color(theme::EMBER);
    }
    k
}

fn dot(color: Color) -> El {
    el().size(DOT, DOT).radius(DOT / 2.0).fill(color)
}

/// A slow fade out and back, for the connection dot while the Servers page
/// needs you. Reduced motion holds it solid.
const PULSE: rune::Cycle = rune::Cycle { period: 1.6, phase: 0.0, stops: &[(0.0, 1.0), (0.5, 0.25), (1.0, 1.0)], still: 1.0, fps: 30.0 };

/// Hosts whose latest check needs your attention.
pub fn hosts_needing_you(s: &State) -> usize {
    s.hosts
        .iter()
        .filter(|h| h.monitored() && s.busy(h).is_none() && s.health.get(&h.ip).is_some_and(|r| r.status != Status::Ok))
        .count()
}

/// One page's row: its icon (with a status dot on it when collapsed), and its
/// name, count and status when expanded. Collapsed, hovering it shows the name.
fn nav_row(k: &Kit, s: &State, page: Page, label: &str, glyph: &'static Icon, detail: String, mark: Option<Color>) -> El {
    let entry = Entry { key: format!("nav-{label}"), label, glyph, detail, mark, selected: s.shown_page() == page };
    nav_entry(k, s, entry, move |s: &mut State| s.page = page)
}

/// An extension's row: its icon (or the plain one) and its name.
fn extension_row(k: &Kit, s: &State, e: &ygg_ipc::ExtensionInfo) -> El {
    let selected = s.shown_page() == Page::Extension && s.extension_open.as_deref() == Some(e.id.as_str());
    let entry = Entry { key: format!("nav-ext-{}", e.id), label: &e.name, glyph: crate::extensions::glyph(e), detail: String::new(), mark: None, selected };
    let id = e.id.clone();
    nav_entry(k, s, entry, move |s: &mut State| crate::extensions::open(s, &id))
}

/// What a row in the rail shows.
struct Entry<'a> {
    key: String,
    label: &'a str,
    glyph: &'static Icon,
    /// A count, shown when expanded.
    detail: String,
    /// A status dot.
    mark: Option<Color>,
    selected: bool,
}

/// A row in the rail: `go` opens its page.
fn nav_entry(k: &Kit, s: &State, entry: Entry, go: impl Fn(&mut State) + 'static) -> El {
    let Entry { key, label, glyph, detail, mark, selected } = entry;
    let (ink, tint) = if selected { (k.c.text_base, k.c.icon_base) } else { (k.c.text_muted, k.c.icon_muted) };
    let mut lead = row().key("lead").size(ICON, ICON).child(icon(glyph, ICON).color(tint).a11y_hidden());
    if !s.nav_expanded
        && let Some(c) = mark
    {
        lead = lead.child(dot(c).absolute(ICON - DOT * 0.6, -DOT * 0.3).key("mark"));
    }
    let mut r = row()
        .key(key)
        .role("button")
        .label(label.to_owned())
        .focusable(true)
        .w_full()
        .h(ROW_H)
        .px(ROW_PAD)
        .gap(4.0 * SCALE)
        .center_y()
        .radius(k.radius.md * SCALE.min(2.0))
        .on_press(go);
    r = k.interactive(r);
    if selected {
        r = r.fill(k.c.pressed);
    }
    r = r.child(lead);
    if s.nav_expanded {
        r = r.child(text(label.to_owned()).font(name_font()).color(ink).truncate().grow(1.0).shrink().a11y_hidden());
        if !detail.is_empty() {
            r = r.child(text(detail).font(small_font()).color(k.c.text_faint).a11y_hidden());
        }
        if let Some(c) = mark {
            r = r.child(dot(c).key("mark"));
        }
    } else {
        r = r.help(label.to_owned());
    }
    r
}

/// `buttons`: points the window's own buttons take at its leading corner
/// (macOS traffic lights; 0 elsewhere). The rail starts below them.
pub fn rail(s: &State, k: &Kit, buttons: f32) -> El {
    let expanded = s.nav_expanded;
    let gold = theme::color(theme::GOLD);
    let busy = theme::color(theme::GLACIER);
    let running = s.runs.iter().any(|r| r.status == RunStatus::Running);
    let app_problems = s
        .app_status
        .as_ref()
        .map_or(0, |a| a.files.iter().filter(|f| f.problem.is_some()).count() + usize::from(!status::same_build(a)))
        + s.device.iter().filter(|f| f.problem.is_some()).count();

    // Grow or shrink the rail.
    let label = if expanded { "Collapse the sidebar" } else { "Expand the sidebar" };
    let toggle = k
        .interactive(
            row()
                .key("nav-toggle")
                .role("button")
                .label(label)
                .focusable(true)
                .size(ICON + 2.0 * ROW_PAD, ROW_H * 0.8)
                .center()
                .radius(k.radius.md * SCALE.min(2.0))
                .on_press(|s: &mut State| s.nav_expanded = !s.nav_expanded),
        )
        .help(label)
        .child(icon(ICON_EXPAND, ICON * 0.75).color(k.c.icon_muted).a11y_hidden());

    // The tree (and, expanded, the name) opens the status page for Yggdrasil itself.
    let mut brand = row()
        .key("brand")
        .role("button")
        .label("Yggdrasil status")
        .focusable(true)
        .w_full()
        .h(LOGO + 4.0 * SCALE)
        .px(ROW_PAD - (LOGO - ICON) / 2.0)
        .gap(4.0 * SCALE)
        .center_y()
        .radius(k.radius.md * SCALE.min(2.0))
        .on_press(|s: &mut State| s.page = Page::Status);
    brand = k.interactive(brand);
    if s.shown_page() == Page::Status {
        brand = brand.fill(k.c.pressed);
    }
    let mut logo = row().key("logo-box").size(LOGO, LOGO);
    if let Some(img) = &s.logo {
        logo = logo.child(el().size(LOGO, LOGO).pixels(img.pixels()).key("logo"));
    }
    let problem = app_problems > 0 || s.error.is_some();
    if problem && !expanded {
        logo = logo.child(dot(gold).absolute(LOGO - DOT * 0.8, 0.0).key("brand-dot"));
    }
    brand = brand.child(logo);
    if expanded {
        brand = brand.child(
            text("Yggdrasil").font(TextStyle::new(15.0 * TEXT_SCALE, 600.0).lh(21.0 * TEXT_SCALE)).color(k.c.text_base).truncate().shrink(),
        );
        if problem {
            brand = brand.child(dot(gold).key("brand-dot"));
        }
    } else {
        brand = brand.help("Yggdrasil status");
    }

    let docker_busy = s.runs.iter().any(|r| r.status == RunStatus::Running && r.kind.label() == docker::PLAYBOOK);
    let scanning = s.abom_scanning.is_some() || s.runs.iter().any(|r| r.status == RunStatus::Running && r.kind.scan_target().is_some());
    let pages = [
        nav_row(k, s, Page::Overview, "Overview", &ICON_OVERVIEW, String::new(), None),
        nav_row(
            k,
            s,
            Page::Hosts,
            "Hosts",
            &ICON_HOSTS,
            s.hosts.len().to_string(),
            (hosts_needing_you(s) > 0).then_some(gold),
        ),
        nav_row(
            k,
            s,
            Page::Docker,
            "Docker",
            &ICON_DOCKER,
            s.docker.iter().map(|h| h.docker.containers.len()).sum::<usize>().to_string(),
            docker_busy.then_some(busy),
        ),
        nav_row(k, s, Page::Runs, "Runs", &ICON_RUNS, String::new(), running.then_some(busy)),
        nav_row(k, s, Page::Playbooks, "Playbooks", &ICON_PLAYBOOKS, s.playbooks.len().to_string(), None),
        nav_row(
            k,
            s,
            Page::Schedules,
            "Schedules",
            &ICON_SCHEDULES,
            s.schedules.len().to_string(),
            s.schedules.iter().any(|v| v.running).then_some(busy),
        ),
        nav_row(
            k,
            s,
            Page::Abom,
            "Security",
            &ICON_ABOM,
            s.vulns.iter().flat_map(|v| &v.findings).filter(|f| f.counts()).count().to_string(),
            (scanning || s.vuln_checking).then_some(busy),
        ),
    ];

    // Spacing alone groups the pages; no dividers between them.
    let mut rows = col().key("nav-rows").w_full().gap(SCALE);
    for page in pages {
        rows = rows.child(page);
    }
    // Extensions' pages, below a line: they're the server's, not Yggdrasil's.
    let extensions = crate::extensions::loaded(s);
    if !extensions.is_empty() {
        rows = rows.child(
            row()
                .key("nav-extensions")
                .w_full()
                .px(ROW_PAD)
                .py(3.0 * SCALE)
                .a11y_hidden()
                .child(el().w_full().h(1.0).fill(theme::color(theme::LINE))),
        );
        for e in extensions {
            rows = rows.child(extension_row(k, s, e));
        }
    }

    // Whether the service is there: a dot, with words when there's room. A
    // server elsewhere is named, so it's always clear which one this is.
    // Pressed, it opens the Servers page.
    let elsewhere = match &s.target {
        Some(ygg_ipc::Target::Ssh(to)) => Some(to.name.as_str()),
        _ => None,
    };
    let action = s.servers_action().is_some();
    let (color, words) = if s.target.is_none() {
        (theme::color(theme::EMBER), "No server configured".to_owned())
    } else if s.locked.is_some() {
        (theme::color(theme::EMBER), elsewhere.map_or("Key locked".to_owned(), |n| format!("{n}: key locked")))
    } else if s.out_of_date() {
        (gold, "Restart required".to_owned())
    } else if s.error.is_some() {
        (theme::color(theme::EMBER), elsewhere.map_or("Unable to connect to the service".to_owned(), |n| format!("Unable to connect to {n}")))
    } else if s.loaded {
        (theme::color(theme::MINT), elsewhere.map_or("Online".to_owned(), |n| format!("Connected to {n}")))
    } else {
        (theme::muted(), elsewhere.map_or("Connecting…".to_owned(), |n| format!("Connecting to {n}…")))
    };
    let mut service = row()
        .key("service")
        .role("button")
        .label(format!("{words}. Servers"))
        .focusable(true)
        .w_full()
        .h(ROW_H * 0.7)
        .px(ROW_PAD + (ICON - DOT) / 2.0)
        .gap(4.0 * SCALE)
        .center_y()
        .radius(k.radius.md * SCALE.min(2.0))
        .on_press(|s: &mut State| s.page = Page::Servers)
        .child(if action { dot(color).cycle(PULSE).key("service-dot") } else { dot(color).key("service-dot") });
    service = k.interactive(service);
    if s.shown_page() == Page::Servers {
        service = service.fill(k.c.pressed);
    }
    service = if expanded {
        service.child(text(words.clone()).font(small_font()).color(k.c.text_base).truncate().shrink())
    } else {
        service.help(format!("{words}: servers"))
    };

    col()
        .key("nav")
        .w(if expanded { EXPANDED } else { RAIL })
        .h_full()
        .px(EDGE)
        .pt(EDGE + if buttons > 0.0 { 28.0 } else { 0.0 })
        .pb(EDGE)
        .gap(3.0 * SCALE)
        .fill(theme::color(theme::OUTSIDE))
        .clip_rounded(0.0)
        .child(toggle)
        .child(brand)
        .child(rows)
        .child(row().grow(1.0))
        .child(service)
}
