//! The Security page: its ABOM tab (the old ABOM page) and its
//! Vulnerabilities tab (Critical and High vulnerabilities from the service's
//! check, one row per vulnerability across hosts), its Certificates and
//! Accepted tabs (`certs`, `accepted`), plus the security alerts behind the
//! shield in the title bar.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;

use rune::{Color, El, ScrollSpec, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, SegmentedControl, Switch, Table, TableColumn};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::vuln::{Finding, Fix, Severity, Tier};

use crate::data::Cmd;
use crate::{Page, PageView, SecurityTab, State, status_text, field, rows as cells, section, theme};

/// What the table shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    pub critical: bool,
    pub high: bool,
    /// Also the ones that don't count (no fix yet, or waiting on TrueNAS).
    pub uncounted: bool,
    /// Only this exposure / this fix status (`None`: any).
    pub tier: Option<Tier>,
    pub fix: Option<Fix>,
}

impl Default for Filter {
    fn default() -> Self {
        Filter { critical: true, high: true, uncounted: false, tier: None, fix: None }
    }
}

/// What each Exposure option means (hover the grey (i) beside it).
const EXPOSURE_LEGEND: &[&str] = &[
    "Any: every exposure.",
    "Service: the vulnerable package is the program listening on a port the internet can reach (from the host's \"Reachable from the internet\" setting).",
    "Host: on a host the internet can reach, but not in a program listening on an exposed port.",
    "Internal: on a host set to Internal (not reachable from outside).",
];

/// What each Fix option means.
const FIX_LEGEND: &[&str] = &[
    "Any: every fix status.",
    "Update: a fixed version is out; Install updates fixes it.",
    "Reboot: the fix is installed but not running yet (the kernel); reboot to use it.",
    "None yet: no fixed version released. Listed, but doesn't count (unless it scores 10.0).",
    "TrueNAS: Debian has fixed it, but TrueNAS's packages only change with TrueNAS releases. Listed, doesn't count.",
];

/// A small grey (i) that shows `rows` when hovered (also beside the
/// Certificates tab's issuers).
pub(crate) fn legend(key: &str, rows: &[&str]) -> El {
    let mut i = row()
        .key(key.to_owned())
        .role("img")
        .label(rows.join(" "))
        .size(18.0, 18.0)
        .center()
        .child(rune::icon(&crate::nav::ICON_INFO, 15.0).color(theme::muted()).a11y_hidden());
    for r in rows {
        i = i.help_row(*r);
    }
    i
}

const TIERS: [Option<Tier>; 4] = [None, Some(Tier::ExposedService), Some(Tier::ExposedHost), Some(Tier::Internal)];
const FIXES: [Option<Fix>; 5] = [None, Some(Fix::UpdateReady), Some(Fix::NeedsReboot), Some(Fix::NoFix), Some(Fix::VendorRelease)];

/// One vulnerability, on every host that has it.
#[derive(Clone, Debug)]
pub struct Row {
    pub id: String,
    pub severity: Severity,
    pub score: Option<f32>,
    pub rated_by: String,
    pub summary: String,
    pub url: String,
    pub aliases: Vec<String>,
    pub package: String,
    pub on: Vec<(IpAddr, Finding)>,
    /// The most urgent of its hosts'.
    pub tier: Tier,
    pub fix: Fix,
    pub counts: bool,
    pub alerts: bool,
    /// Accepted on every host it's shown on.
    pub accepted: bool,
}

/// The table's rows: grouped by vulnerability, filtered, most urgent first.
pub fn rows(s: &State) -> Vec<Row> {
    let now = now_unix();
    let f = s.vuln_filter;
    let needle = s.vuln_search.text.trim().to_lowercase();
    let mut by_id: BTreeMap<String, Row> = BTreeMap::new();
    for v in &s.vulns {
        // Searching by host (name or IP), package or id.
        let host = format!("{} {}", s.host_label(&v.ip.to_string()), v.ip).to_lowercase();
        for x in &v.findings {
            let shown = match x.severity {
                Severity::Critical => f.critical,
                Severity::High => f.high,
            } && (f.uncounted || x.counts())
                && f.tier.is_none_or(|t| t == x.tier)
                && f.fix.is_none_or(|fx| fx == x.fix)
                && (needle.is_empty()
                    || host.contains(&needle)
                    || x.package.to_lowercase().contains(&needle)
                    || x.id.to_lowercase().contains(&needle)
                    || x.aliases.iter().any(|a| a.to_lowercase().contains(&needle)));
            if !shown {
                continue;
            }
            let r = by_id.entry(x.id.clone()).or_insert_with(|| Row {
                id: x.id.clone(),
                severity: x.severity,
                score: x.score,
                rated_by: x.rated_by.clone(),
                summary: x.summary.clone(),
                url: x.url.clone(),
                aliases: x.aliases.clone(),
                package: x.package.clone(),
                on: Vec::new(),
                tier: x.tier,
                fix: x.fix,
                counts: false,
                alerts: false,
                accepted: true,
            });
            r.tier = r.tier.min(x.tier);
            r.fix = r.fix.min(x.fix);
            r.severity = r.severity.min(x.severity);
            r.counts |= x.counts();
            r.alerts |= x.alerts(now);
            r.accepted &= x.accepted;
            if !r.package.split(", ").any(|p| p == x.package) {
                r.package = format!("{}, {}", r.package, x.package);
            }
            r.on.push((v.ip, x.clone()));
        }
    }
    let mut out: Vec<Row> = by_id.into_values().collect();
    out.sort_by(|a, b| (!a.alerts, a.tier, a.severity, a.fix, &a.id).cmp(&(!b.alerts, b.tier, b.severity, b.fix, &b.id)));
    out
}

fn severity_color(s: Severity) -> Color {
    match s {
        Severity::Critical => theme::color(theme::EMBER),
        Severity::High => theme::color(theme::GOLD),
    }
}

fn fix_color(f: Fix) -> Color {
    match f {
        Fix::UpdateReady | Fix::NeedsReboot => theme::color(theme::GOLD),
        Fix::NoFix | Fix::VendorRelease => theme::muted(),
    }
}

fn severity_text(sev: Severity, score: Option<f32>) -> String {
    match score {
        Some(x) => format!("{} {x:.1}", sev.label()),
        None => sev.label().to_owned(),
    }
}

fn tier_text(t: Tier, ports: &[u16]) -> String {
    match (t, ports) {
        (Tier::ExposedService, [_, ..]) => {
            format!("Exposed service ({})", ports.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
        }
        _ => t.label().to_owned(),
    }
}

/// The Security page: tabs over the ABOM and the vulnerabilities.
pub fn security_view(s: &State, k: &Kit) -> PageView {
    let counted = s.vulns.iter().flat_map(|v| &v.findings).filter(|f| f.counts()).count();
    let accepted = s.accepted.len();
    let certs = s.cert_rows.iter().filter(|r| r.status.needs_you()).count();
    let tabs = SegmentedControl::new(
        &[
            "ABOM".to_owned(),
            if counted > 0 { format!("Vulnerabilities ({counted})") } else { "Vulnerabilities".to_owned() },
            if certs > 0 { format!("Certificates ({certs})") } else { "Certificates".to_owned() },
            if accepted > 0 { format!("Accepted ({accepted})") } else { "Accepted".to_owned() },
        ],
        Some(match s.security_tab {
            SecurityTab::Abom => 0,
            SecurityTab::Vulns => 1,
            SecurityTab::Certs => 2,
            SecurityTab::Accepted => 3,
        }),
    )
    .fit()
    .label("Security view")
    .on_pick(|s: &mut State, i, _| {
        s.security_tab = match i {
            0 => SecurityTab::Abom,
            1 => SecurityTab::Vulns,
            2 => SecurityTab::Certs,
            _ => SecurityTab::Accepted,
        };
    })
    .build(k)
    .key("security-tabs");
    let mut page = match s.security_tab {
        SecurityTab::Abom => crate::abom::view(s, k),
        SecurityTab::Vulns => view(s, k),
        SecurityTab::Certs => crate::certs::view(s, k),
        SecurityTab::Accepted => crate::accepted::view(s, k),
    };
    page.main = col().w_full().grow(1.0).min_h(0.0).gap(14.0).child(row().child(tabs)).child(page.main);
    page
}

fn view(s: &State, k: &Kit) -> PageView {
    let check = Button::new(if s.vuln_checking { "Checking…" } else { "Check now" })
        .variant(if s.vuln_checking { ButtonVariant::Loading } else { ButtonVariant::Neutral })
        .disabled(s.vuln_checking || s.abom_scanning.is_some())
        .on_press(|s: &mut State| {
            s.vuln_checking = true;
            s.send(Cmd::VulnCheck(Vec::new()));
        })
        .build(k)
        .key("vuln-check");

    let now = now_unix();
    let all: Vec<&Finding> = s.vulns.iter().flat_map(|v| &v.findings).collect();
    let counted: Vec<&&Finding> = all.iter().filter(|f| f.counts()).collect();
    let crit = counted.iter().filter(|f| f.severity == Severity::Critical).count();
    let alerts = all.iter().filter(|f| f.alerts(now)).count();
    let hosts = s.vulns.iter().filter(|v| v.findings.iter().any(Finding::counts)).count();
    let summary = if s.vulns.is_empty() {
        "Not checked yet. Check now scans every host, then compares what's installed with Fedora's \
         security advisories (Fedora hosts) and OSV.dev (Debian and Ubuntu hosts)."
            .to_owned()
    } else {
        let checked = s.vulns.iter().map(|v| v.checked_at).min().unwrap_or(0);
        format!(
            "{crit} Critical and {} High with a fix waiting, on {}. {}. {} more listed that don't count (no fix yet, or waiting on TrueNAS). Checked {} ago.",
            counted.len() - crit,
            theme::count(hosts, "host", "hosts"),
            if alerts == 0 { "Nothing to alert on".to_owned() } else { theme::count(alerts, "alert", "alerts") },
            all.len() - counted.len(),
            short_duration(now.saturating_sub(checked)),
        )
    };

    let f = s.vuln_filter;
    let filters = row()
        .w_full()
        .gap(20.0)
        .wrap()
        .child(Switch::new(f.critical).label("Critical").on_toggle(|s: &mut State| toggle(s, |f| f.critical ^= true)).build(k).key("vf-critical"))
        .child(Switch::new(f.high).label("High").on_toggle(|s: &mut State| toggle(s, |f| f.high ^= true)).build(k).key("vf-high"))
        .child(
            Switch::new(f.uncounted)
                .label("Also the ones that don't count")
                .on_toggle(|s: &mut State| toggle(s, |f| f.uncounted ^= true))
                .build(k)
                .key("vf-uncounted"),
        );

    let exposure = SegmentedControl::new(
        &["Any", "Service", "Host", "Internal"],
        TIERS.iter().position(|t| *t == f.tier),
    )
    .fit()
    .label("Exposure")
    .on_pick(|s: &mut State, i, _| toggle(s, |f| f.tier = TIERS[i]))
    .build(k)
    .key("vf-tier");
    let fix = SegmentedControl::new(&["Any", "Update", "Reboot", "None yet", "TrueNAS"], FIXES.iter().position(|x| *x == f.fix))
        .fit()
        .label("Fix")
        .on_pick(|s: &mut State, i, _| toggle(s, |f| f.fix = FIXES[i]))
        .build(k)
        .key("vf-fix");
    let mut main = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(14.0)
        .child(text(summary).font(k.ty.body).color(theme::muted()).wrap().key("vuln-summary"))
        .child(crate::search_box(
            k,
            &s.vuln_search,
            "Search by host, IP, package or CVE",
            "vuln-search",
            |s| &mut s.vuln_search,
            |s| s.vuln_rows = rows(s),
        ))
        .child(filters)
        .child({
            let label = |t: &str| text(t.to_owned()).font(k.ty.ui).color(theme::muted());
            row()
                .w_full()
                .gap(10.0)
                .wrap()
                .center_y()
                .child(row().gap(5.0).center_y().child(label("Exposure")).child(legend("legend-exposure", EXPOSURE_LEGEND)))
                .child(exposure)
                .child(row().w(14.0))
                .child(row().gap(5.0).center_y().child(label("Fix")).child(legend("legend-fix", FIX_LEGEND)))
                .child(fix)
        });
    // Hosts it couldn't check, or only partly.
    for v in &s.vulns {
        let who = s.host_label(&v.ip.to_string());
        if let Some(e) = &v.error {
            main = main.child(text(format!("{who}: {e}")).font(k.ty.text_xsmall).color(theme::color(theme::EMBER)).wrap());
        }
    }
    if !s.vuln_rows.is_empty() {
        main = main.child(table(s, k));
    } else if !s.vulns.is_empty() {
        main = main.child(text("Nothing to show with these filters.").font(k.ty.ui).color(theme::muted()));
    }

    let inspector = col()
        .key("vuln-panel")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(details(s, k)));
    let last = s.vulns.iter().map(|v| v.checked_at).max();
    let actions = crate::with_last_ran(k, "Last checked", last, if s.can_operate() { check } else { rune::el() });
    PageView { main, actions: Some(actions), inspector: Some(inspector), overlays: Vec::new() }
}

fn toggle(s: &mut State, f: impl FnOnce(&mut Filter)) {
    f(&mut s.vuln_filter);
    s.vuln_rows = rows(s);
}

fn table(s: &State, k: &Kit) -> El {
    let kit = k.clone();
    Table::new(
        |s: &State| &s.vulns_table,
        |s: &mut State| &mut s.vulns_table,
        |s: &State| s.vuln_rows.len(),
        |s: &State, i| Cow::Owned(s.vuln_rows[i].id.clone()),
    )
    .name("Vulnerabilities")
    .style(theme::table_style(k))
    .column(TableColumn::new("id", "Vulnerability").width(190.0).min(150.0))
    .column(TableColumn::new("severity", "Severity").width(120.0))
    .column(TableColumn::new("package", "Package").flex(1.0).min(110.0))
    .column(TableColumn::new("hosts", "Hosts").flex(1.2).min(120.0))
    .column(TableColumn::new("fix", "Fix").width(190.0))
    .column(TableColumn::new("tier", "Exposure").width(150.0))
    .cell(move |s: &State, i, col| {
        let k = &kit;
        let r = &s.vuln_rows[i];
        match col {
            "id" => {
                let ink = if r.alerts { theme::color(theme::GOLD) } else { k.c.text_base };
                cells::el(text(r.id.clone()).font(k.ty.ui).color(ink).truncate())
            }
            "severity" => cells::el(status_text(k, severity_color(r.severity), &severity_text(r.severity, r.score))),
            "package" => cells::muted(k, r.package.clone()),
            "hosts" => {
                let names: Vec<String> = r.on.iter().map(|(ip, _)| short(s, *ip)).collect();
                cells::muted(k, names.join(", "))
            }
            "fix" if r.accepted => cells::muted(k, "Accepted"),
            "fix" => cells::el(status_text(k, fix_color(r.fix), r.fix.label())),
            _ => {
                let ports: Vec<u16> = r.on.iter().flat_map(|(_, f)| f.ports.clone()).collect();
                let ink = if r.tier == Tier::ExposedService { theme::color(theme::EMBER) } else { theme::muted() };
                cells::el(text(tier_text(r.tier, &ports)).font(k.ty.ui).color(ink).truncate())
            }
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0)
}

/// "web1" for web1.example.lan (192.0.2.50).
pub fn short(s: &State, ip: IpAddr) -> String {
    if ip == ygg_core::appbom::APP_IP {
        return "Yggdrasil".into();
    }
    s.hosts
        .iter()
        .find(|h| h.ip == ip)
        .and_then(|h| h.name.as_deref())
        .map_or_else(|| ip.to_string(), |n| n.split('.').next().unwrap_or(n).to_owned())
}

fn details(s: &State, k: &Kit) -> El {
    let mut panel = col().key("vuln-details").w_full().padding(18.0).gap(20.0);
    let Some(r) = s.vulns_table.selected().next().and_then(|id| s.vuln_rows.iter().find(|r| r.id == id)) else {
        return panel.child(text("Pick a vulnerability to see where it is and what fixes it.").font(k.ty.ui).color(theme::muted()).wrap());
    };
    let mut head = col()
        .key("vuln-head")
        .w_full()
        .gap(6.0)
        .child(text(r.id.clone()).font(k.ty.body_medium).color(k.c.text_base).wrap_anywhere())
        .child(status_text(k, severity_color(r.severity), &format!("{}, rated by {}", severity_text(r.severity, r.score), r.rated_by)));
    if !r.summary.is_empty() {
        head = head.child(text(r.summary.clone()).font(k.ty.ui).color(theme::muted()).wrap());
    }
    if !r.aliases.is_empty() {
        head = head.child(text(format!("Also: {}", r.aliases.join(", "))).font(k.ty.text_xsmall).color(theme::muted()).wrap_anywhere());
    }
    head = head.child(text(r.url.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap_anywhere().key("vuln-url"));
    panel = panel.child(head);

    let now = now_unix();
    let mut hosts = section(k, "vuln-hosts", "Where");
    // On several hosts: accept it on them all at once (or for a group, or every host).
    let open: Vec<crate::accepted::Item> = r
        .on
        .iter()
        .filter(|(ip, f)| f.counts() && *ip != ygg_core::appbom::APP_IP && s.acceptance(*ip, &ygg_core::accept::vuln(&f.id)).is_none())
        .map(|(ip, f)| crate::accepted::Item { ip: *ip, key: ygg_core::accept::vuln(&f.id), what: format!("{} in {} ({})", f.id, f.package, f.severity.label()) })
        .collect();
    if open.len() > 1 {
        let label = format!("Accept on all {}…", open.len());
        hosts = hosts.child(crate::accepted::button_many(s, k, &label, "accept-all-hosts", open));
    }
    for (ip, f) in &r.on {
        let mut block = col()
            .w_full()
            .gap(2.0)
            .child(status_text(k, fix_color(f.fix), &format!("{}: {}", short(s, *ip), f.fix.label())))
            .child(
                text(format!(
                    "{} {} → {}",
                    f.package,
                    f.installed,
                    f.fixed.as_deref().unwrap_or("no fix released")
                ))
                .font(k.ty.text_xsmall)
                .color(theme::muted())
                .wrap_anywhere(),
            )
            .child(
                text(format!(
                    "{}. First seen {} ago{}",
                    tier_text(f.tier, &f.ports),
                    short_duration(now.saturating_sub(f.first_seen)),
                    if f.alerts(now) { ". Alerting." } else { "." }
                ))
                .font(k.ty.text_xsmall)
                .color(theme::muted())
                .wrap(),
            );
        // Accepted on this host, or offered when it counts there.
        let key = ygg_core::accept::vuln(&f.id);
        if let Some(a) = s.acceptance(*ip, &key) {
            block = block.child(crate::accepted::note(s, k, a, format!("accepted-{ip}")).pt(2.0));
        } else if f.counts() && *ip != ygg_core::appbom::APP_IP {
            let what = format!("{} in {} ({})", f.id, f.package, f.severity.label());
            block = block.child(crate::accepted::button(s, k, format!("accept-{ip}"), *ip, key, what));
        }
        block = block.pb(6.0);
        hosts = hosts.child(block);
    }
    panel = panel.child(hosts);

    // What fixes it.
    let app = ygg_core::appbom::APP_IP;
    let ready: Vec<IpAddr> = r.on.iter().filter(|(ip, f)| f.fix == Fix::UpdateReady && *ip != app).map(|(ip, _)| *ip).collect();
    let in_app: Vec<&Finding> = r.on.iter().filter(|(ip, f)| *ip == app && f.fix == Fix::UpdateReady).map(|(_, f)| f).collect();
    let reboot: Vec<String> = r.on.iter().filter(|(_, f)| f.fix == Fix::NeedsReboot).map(|(ip, _)| short(s, *ip)).collect();
    let mut act = section(k, "vuln-actions", "Fixing it");
    let nothing = ready.is_empty() && reboot.is_empty() && in_app.is_empty();
    for f in &in_app {
        act = act.child(
            text(format!(
                "Yggdrasil: update the library to {} or later (cargo update -p {}), then reinstall the service, CLI and window.",
                f.fixed.as_deref().unwrap_or("a fixed version"),
                f.package
            ))
            .font(k.ty.ui)
            .color(k.c.text_base)
            .wrap(),
        );
    }
    if !ready.is_empty() && s.can_operate() {
        let n = ready.len();
        let command = s.playbook_runs("install-available-updates.yaml", &ready);
        act = act.child(crate::hosts::with_command(
            k,
            Button::new(format!("Install updates on {}", theme::count(n, "host", "hosts")))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| crate::hosts::run_playbook(s, "install-available-updates.yaml", &ready, None))
                .build(k)
                .key("vuln-install"),
            command,
        ));
        act = act.child(
            text("Runs Install updates on them now. Hosts that sign in as a sudo user need its password: use the Hosts page for those.")
                .font(k.ty.text_xsmall)
                .color(theme::muted())
                .wrap(),
        );
    }
    if !reboot.is_empty() {
        act = act.child(
            text(format!("Reboot {} to use the fix that's already installed (Hosts page → Reboot).", reboot.join(", ")))
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap(),
        );
    }
    if nothing {
        act = act.child(
            text(match r.fix {
                Fix::VendorRelease => "Debian has fixed it, but TrueNAS's packages only change with TrueNAS releases: install the next TrueNAS update.",
                _ => "No fix has been released yet. If it's an exposed service, consider closing or limiting that port.",
            })
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
        );
    }
    panel = panel.child(act);
    panel.child(field(k, "Counts toward totals", if r.counts { "Yes" } else { "No" }))
}

/// Security alerts for the shield in the title bar: alerting findings,
/// grouped by package and fix ("9 Critical in linux on web1: reboot"), and
/// watched certificates that need looking at.
pub struct SecurityAlert {
    pub msg: String,
    /// Shown in red: Critical, or a certificate expired or not trusted.
    pub critical: bool,
    /// What picking it shows.
    pub shows: Shows,
}

/// A row on the Security page.
#[derive(Clone)]
pub enum Shows {
    Vuln(String),
    Cert(String),
}

/// Shows what an alert is about.
pub fn show(s: &mut State, what: &Shows) {
    match what {
        Shows::Vuln(id) => open(s, id),
        Shows::Cert(id) => crate::certs::open(s, id),
    }
}

pub fn security_alerts(s: &State) -> Vec<SecurityAlert> {
    let now = now_unix();
    #[derive(Default)]
    struct Group {
        ids: Vec<String>,
        ips: Vec<IpAddr>,
        critical: usize,
    }
    let mut groups: BTreeMap<(String, Fix), Group> = BTreeMap::new();
    // Hosts not monitored don't alert; their findings stay on the Security page.
    let quiet: Vec<IpAddr> = s.hosts.iter().filter(|h| !h.monitored()).map(|h| h.ip).collect();
    for v in s.vulns.iter().filter(|v| !quiet.contains(&v.ip)) {
        for f in v.findings.iter().filter(|f| f.alerts(now)) {
            let g = groups.entry((f.package.clone(), f.fix)).or_default();
            if !g.ids.contains(&f.id) {
                g.ids.push(f.id.clone());
            }
            if !g.ips.contains(&v.ip) {
                g.ips.push(v.ip);
            }
            if f.severity == Severity::Critical {
                g.critical += 1;
            }
        }
    }
    let mut out: Vec<SecurityAlert> = groups
        .into_iter()
        .map(|((package, fix), Group { ids, ips, critical: crit })| {
            let first = ids[0].clone();
            let what = if ids.len() == 1 { ids[0].clone() } else { format!("{} vulnerabilities", ids.len()) };
            let hosts: Vec<String> = ips.iter().map(|ip| short(s, *ip)).collect();
            let sev = if crit > 0 { "Critical" } else { "High" };
            let todo = match fix {
                Fix::NeedsReboot => "reboot to use the installed fix",
                Fix::UpdateReady => "update ready",
                _ => "no fix yet",
            };
            SecurityAlert { msg: format!("{sev}: {what} in {package} on {}: {todo}.", hosts.join(", ")), critical: crit > 0, shows: Shows::Vuln(first) }
        })
        .collect();
    out.extend(crate::certs::alerts(s).into_iter().map(|(critical, msg, id)| SecurityAlert { msg, critical, shows: Shows::Cert(id) }));
    out.sort_by_key(|a| !a.critical);
    out
}

/// Shows one vulnerability on the Security page.
pub fn open(s: &mut State, id: &str) {
    s.page = Page::Abom;
    s.security_tab = SecurityTab::Vulns;
    if !s.vuln_rows.iter().any(|r| r.id == id) {
        // Filtered out: show everything so it's there.
        s.vuln_filter = Filter { critical: true, high: true, uncounted: true, tier: None, fix: None };
        s.vuln_search.clear();
        s.vuln_rows = rows(s);
    }
    s.vulns_table.select(id.to_owned());
}
