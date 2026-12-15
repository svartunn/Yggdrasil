//! Overview: the whole environment at a glance, and the page the window opens
//! on. Top to bottom: what needs you, health and uptime, performance, recent
//! activity, and the security posture last. What needs you leads, on the page
//! itself; the rest each sit on a tile. It's about the environment as a
//! whole: a host is named only when it needs you, missed checks or is near a
//! limit. Everything on it opens the page with the details.

use rune::{Color, El, ScrollSpec, Shape, canvas, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use ygg_core::Host;
use ygg_core::health::now_unix;
use ygg_core::history::{HOUR, TREND_SECS};
use ygg_core::run::RunStatus;
use ygg_core::schedule::{SystemJob, local_day, local_day_start, local_time};
use ygg_core::vuln::{Finding, Severity, Tier};

use crate::{Page, PageView, SecurityTab, State, section, theme};

/// Days in the runs chart.
const RUN_DAYS: u64 = 14;
/// The runs chart's bar height at the busiest day.
const BARS_H: f32 = 72.0;

pub fn view(s: &State, k: &Kit) -> PageView {
    let actions = crate::last_ran(k, "Last health check", s.health.values().map(|h| h.checked_at).max());
    let body = if !s.loaded {
        col().child(text("Loading…").font(k.ty.ui).color(theme::muted()))
    } else if s.hosts.is_empty() {
        col().child(text("No hosts yet. Add one on the Hosts page and it shows up here after its first health check.").font(k.ty.body).color(theme::muted()).wrap())
    } else {
        col()
            .w_full()
            .gap(16.0)
            .pb(24.0)
            // The headline, on the page, with a little more space under it than between tiles.
            .child(needs_you(s, k).pb(8.0))
            .child(health(s, k))
            .child(performance(s, k))
            .child(activity(s, k))
            .child(security(s, k))
    };
    let mut overlays = Vec::new();
    crate::missed::dialog(s, k, &mut overlays);
    PageView {
        main: col().key("overview").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(body),
        actions: Some(actions),
        inspector: None,
        overlays,
    }
}

/// A part of the page on its own tile: the panel colour with a line around it,
/// so each part reads as one unit (the colour alone is too close to the page's).
fn tile(k: &Kit, key: &str, title: &str) -> El {
    section(k, key, title).padding(20.0).radius(k.radius.lg).fill(theme::panel()).border(1.0, theme::color(theme::LINE))
}

// ---- what needs you ----

/// Alerts shown before "Show all".
const ALERTS_SHOWN: usize = 3;

fn needs_you(s: &State, k: &Kit) -> El {
    let host = crate::hosts::alerts(s);
    let sec = crate::vulns::security_alerts(s);
    let n = host.len() + sec.len();
    let near = near_limits(s);
    let mut out = col().key("needs-you").w_full().gap(4.0);
    if n == 0 {
        out = out.child(text("No alerts.").font(theme::attention()).color(theme::color(theme::MINT)));
        return out.child(near_line(k, &near));
    }
    let open = s.overview_alerts_open;
    let mut head = row().gap(14.0).center_y().child(
        text(format!("{}.", theme::count(n, "alert", "alerts")))
            .font(theme::attention())
            .color(theme::color(theme::GOLD)),
    );
    if n > ALERTS_SHOWN {
        head = head.child(
            Button::new(if open { "Show fewer".to_owned() } else { format!("Show all {n}") })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.overview_alerts_open ^= true)
                .build(k)
                .key("needs-you-toggle"),
        );
    }
    out = out.child(head);
    // Security first (Critical in red), then the hosts' own (gold), as in the alert
    // lists; the first few always, the rest with "Show all".
    let mut rows: Vec<El> = Vec::new();
    for (i, a) in sec.into_iter().enumerate() {
        let ink = theme::color(if a.critical { theme::EMBER } else { theme::GOLD });
        let shows = a.shows;
        rows.push(alert_row(k, format!("ov-sec-{i}"), a.msg, ink, move |s: &mut State| crate::vulns::show(s, &shows)));
    }
    for (i, a) in host.into_iter().enumerate() {
        let (ip, docker_row) = (a.ip, a.docker_row);
        rows.push(alert_row(k, format!("ov-host-{i}"), a.msg, theme::color(theme::GOLD), move |s: &mut State| {
            crate::nav::open_host_alert(s, ip, docker_row.as_deref())
        }));
    }
    let keep = if open { rows.len() } else { ALERTS_SHOWN };
    let list = col().key("needs-you-list").w_full().gap(2.0).pt(6.0).children(rows.into_iter().take(keep));
    out.child(list).child(near_line(k, &near).pt(6.0))
}

/// Disks, memory and CPUs at 80% or more on the monitored hosts, fullest
/// first: "proxmox's disk 100% full".
fn near_limits(s: &State) -> Vec<String> {
    let mut near: Vec<(u32, String)> = Vec::new();
    for h in monitored(s) {
        let Some(r) = s.health.get(&h.ip) else { continue };
        let sample = ygg_core::history::Sample::of(r);
        let who = name(s, h);
        // A disk past the warning line is already an alert above, so isn't repeated.
        if let Some(d) = sample.disk.filter(|d| (80..ygg_core::health::DISK_WARN_PERCENT).contains(d)) {
            near.push((u32::from(d), format!("{who}'s disk {d}% full")));
        }
        // What the host reports, VMs at what they reserve: that's what can run out.
        if let Some(mem) = r.memory.filter(|m| m.total_kb > 0 && m.used_percent() >= 80) {
            let m = mem.used_percent();
            let vms = if mem.vms_kb.unwrap_or(0) > 0 { ", counting what its VMs reserve" } else { "" };
            near.push((u32::from(m), format!("{who}'s memory {m}% in use{vms}")));
        }
        if let Some(l) = sample.load.filter(|l| *l >= 80) {
            near.push((l, format!("{who}'s CPU {l}% busy")));
        }
    }
    near.sort_by_key(|a| std::cmp::Reverse(a.0));
    near.into_iter().take(4).map(|(_, w)| w).collect()
}

/// "Closest to a limit: …", in plain text: what's past a limit is already an alert above.
fn near_line(k: &Kit, near: &[String]) -> El {
    let line = if near.is_empty() {
        "Every disk, memory and CPU is under 80%.".to_owned()
    } else {
        format!("Closest to a limit: {}.", near.join(", "))
    };
    text(line).font(k.ty.ui).color(k.c.text_base).wrap().key("ov-near")
}

fn alert_row(k: &Kit, key: String, msg: String, ink: Color, on_press: impl Fn(&mut State) + 'static) -> El {
    let r = row()
        .key(key)
        .role("button")
        .label(msg.clone())
        .focusable(true)
        .w_full()
        .px(10.0)
        .py(6.0)
        .radius(k.radius.md)
        .on_press(on_press)
        .child(text(msg).font(k.ty.ui).color(ink).wrap().shrink());
    k.interactive(r)
}

// ---- health ----

fn health(s: &State, k: &Kit) -> El {
    let tr = &s.trends;
    let now = now_unix();
    // Only monitored hosts count; the others are checked but left out.
    let watched = monitored(s);
    let healthy = watched.iter().filter(|h| s.health.get(&h.ip).is_some_and(|r| r.status == ygg_core::health::Status::Ok)).count();
    let up_ink = |u: Option<f32>| match u {
        Some(u) if u < 0.95 => theme::color(theme::EMBER),
        Some(u) if u < 0.99 => theme::color(theme::GOLD),
        _ => k.c.text_base,
    };
    let up = |u: Option<f32>| u.map_or("—".to_owned(), percent);
    // The week is the figure; the other windows sit beside it, smaller and plain.
    let mut others = col().gap(2.0).pt(4.0);
    for i in [0, 2, 3] {
        let label = ["last 24 hours", "last 7 days", "last 30 days", "last 12 months"][i];
        let line = row()
            .gap(8.0)
            .child(text(up(tr.uptime[i])).font(k.ty.text_small.features("'tnum' 1")).color(k.c.text_base).w(52.0))
            .child(text(label).font(k.ty.text_small).color(theme::muted()));
        // The last 24 hours opens what was missed in them.
        others = others.child(if i == 0 { opens_missed(k, "ov-uptime-24h", line, "Last 24 hours", 86_400) } else { line });
    }
    let figures = row()
        .w_full()
        .gap(28.0)
        .flex_wrap()
        .child(figure(k, format!("{healthy} of {}", watched.len()), "monitored hosts healthy now", if healthy < watched.len() { theme::color(theme::GOLD) } else { k.c.text_base }))
        .child(opens_missed(k, "ov-uptime-7d", figure(k, up(tr.uptime[1]), "up, last 7 days", up_ink(tr.uptime[1])), "Last 7 days", 7 * 86_400))
        .child(others);

    // One short line; the whole explanation is its tooltip.
    let (mut note, mut help) = match tr.since {
        None => (
            "Recording starts with the next health check.".to_owned(),
            "Uptime is the share of health checks answered, across the monitored hosts. Recording starts with the next health check (every 5 minutes by default).".to_owned(),
        ),
        Some(t) if now.saturating_sub(t) < ygg_core::history::UPTIME_WINDOWS[3] => (
            format!("Recorded since {}.", local_time(t)),
            format!("Uptime is the share of health checks answered, across the monitored hosts. Recorded since {}, so the longer windows cover that much for now.", local_time(t)),
        ),
        Some(_) => (String::new(), "Uptime is the share of health checks answered, across the monitored hosts.".to_owned()),
    };
    let off: Vec<String> = s.hosts.iter().filter(|h| !h.monitored()).map(|h| name(s, h)).collect();
    if !off.is_empty() {
        note.push_str(&format!(" Not monitored: {}.", off.join(", ")));
        help.push_str(&format!(
            " Not monitored, so left out here and under Performance, and not alerting (still checked): {}.",
            off.join(", ")
        ));
    }

    // The lowest host this week, named only when it missed checks.
    let lowest = tr.hosts.iter().filter_map(|h| Some((h.uptime[1]?, h.ip))).filter(|(u, _)| *u < 1.0).min_by(|a, b| a.0.total_cmp(&b.0));
    let lowest = match lowest {
        Some((u, ip)) => {
            let who = s.hosts.iter().find(|h| h.ip == ip).map_or(ip.to_string(), |h| name(s, h));
            // Plain: the week's figure above already carries the colour.
            let line = text(format!("Lowest this week: {who}, {}.", percent(u))).font(k.ty.ui).color(k.c.text_base);
            opens_missed(k, "ov-lowest", row().child(line), "Last 7 days", 7 * 86_400)
        }
        None if tr.since.is_some() => text("Every host answered every check this week.").font(k.ty.ui).color(k.c.text_base),
        None => el(),
    };

    tile(k, "ov-health", "Health")
        .child(figures.pt(4.0))
        .child(text(note.trim().to_owned()).font(k.ty.text_small).color(k.c.text_faint).wrap().help(help).pt(4.0))
        .child(daily_strip(k, &tr.days).pt(10.0))
        .child(lowest)
}

/// `content`, which opens what was missed over the last `secs` (up to and
/// including now).
fn opens_missed(k: &Kit, key: &str, content: El, title: &'static str, secs: u64) -> El {
    let r = row()
        .key(key.to_owned())
        .role("button")
        .label(format!("What was missed, {}", title.to_lowercase()))
        .focusable(true)
        .radius(k.radius.sm)
        .on_press(move |s: &mut State| {
            let now = now_unix();
            crate::missed::open(s, title, now.saturating_sub(secs), now + 1);
        })
        .child(content);
    k.interactive(r)
}

/// One cell per day for the last 90 days, like a status page: every check
/// answered, some missed, under 95%, or nothing recorded.
fn daily_strip(k: &Kit, days: &[ygg_core::history::Day]) -> El {
    let kinds = [
        ("Every check answered", theme::color(theme::MINT)),
        ("Some missed", theme::color(theme::GOLD)),
        ("Under 95%", theme::color(theme::EMBER)),
        ("Not recorded", theme::color(theme::LINE)),
    ];
    let mut cells = row().key("ov-days").w_full().h(28.0).gap(2.0);
    for (i, d) in days.iter().enumerate() {
        // Checks missed while one of Yggdrasil's runs rebooted the host are
        // counted apart, and don't change the colour.
        let maintenance = if d.maintenance > 0 { format!(", {} during maintenance", d.maintenance) } else { String::new() };
        let (kind, help) = if d.checks == 0 && d.maintenance == 0 {
            (3, format!("{}: not recorded", local_day(d.at)))
        } else if d.checks == 0 {
            (0, format!("{}: {} during maintenance", local_day(d.at), d.maintenance))
        } else {
            let u = d.up as f32 / d.checks as f32;
            let kind = if d.up == d.checks { 0 } else if u >= 0.95 { 1 } else { 2 };
            (kind, format!("{}: {} of {} checks answered{maintenance}", local_day(d.at), percent(u), d.checks))
        };
        // A day opens what was missed that day.
        let day = d.at;
        let cell = el()
            .key(format!("ov-day-{i}"))
            .role("button")
            .label(help.clone())
            .grow(1.0)
            .h(28.0)
            .radius(2.0)
            .fill(kinds[kind].1)
            .help(help)
            .on_press(move |s: &mut State| crate::missed::open(s, local_day(day), day, ygg_core::schedule::local_day_end(day)));
        cells = cells.child(k.interactive(cell));
    }
    let ends = row()
        .w_full()
        .child(text(days.first().map_or(String::new(), |d| local_day(d.at))).font(k.ty.text_xsmall).color(theme::muted()))
        .child(el().grow(1.0))
        .child(text("Today").font(k.ty.text_xsmall).color(theme::muted()));
    let mut legend = row().gap(16.0).flex_wrap();
    for (word, ink) in kinds {
        legend = legend.child(row().gap(6.0).center_y().child(el().size(10.0, 10.0).radius(2.0).fill(ink)).child(text(word).font(k.ty.text_small).color(k.c.text_base)));
    }
    col()
        .w_full()
        .gap(6.0)
        .child(text("Daily uptime, last 90 days").font(k.ty.ui_medium).color(k.c.text_base))
        .child(cells)
        .child(ends)
        .child(legend)
}

// ---- performance ----

fn performance(s: &State, k: &Kit) -> El {
    // Right now, across the machines: load over all CPUs, memory over all
    // memory. Guests (VMs and containers on a host here) are left out, since
    // their host's figures include them; so are containers' load (their host's).
    let guests = ygg_core::guests(&s.hosts);
    let watched = monitored(s);
    let machines: Vec<&ygg_core::health::HostHealth> = watched.iter().filter(|h| !guests.contains(&h.ip)).filter_map(|h| s.health.get(&h.ip)).collect();
    let (load, cpus) = machines.iter().filter(|h| h.container.is_none()).filter_map(|h| Some((h.load?[0], h.cpus?))).fold((0.0, 0), |(l, c), (load, cpus)| (l + load, c + cpus));
    // What's actually in use: a VM host's VMs at what they use, not what they hold.
    let (used, total) = machines.iter().filter_map(|h| h.memory).fold((0u64, 0u64), |(u, t), m| (u + m.load_kb(), t + m.total_kb));
    let reserved: u64 = machines.iter().filter_map(|h| h.memory?.vms_kb).sum();
    let unmeasured: u32 = machines.iter().filter_map(|h| h.memory?.vms_unmeasured).sum();
    // Installed RAM, when every machine reports it.
    let installed: Option<u64> = machines.iter().map(|h| h.memory.and_then(|m| m.installed_kb)).sum();
    let mut lat: Vec<u32> = watched.iter().filter_map(|h| s.health.get(&h.ip)?.latency_ms).collect();
    lat.sort();
    let cpu_now = (cpus > 0).then(|| load / cpus as f32 * 100.0);
    let mem_now = (total > 0).then(|| used as f32 / total as f32 * 100.0);
    let lat_now = lat.get(lat.len() / 2).copied();
    let gb = |kb: u64| kb as f64 / 1_048_576.0;
    let on = theme::count(machines.len(), "machine", "machines");
    // VMs and containers (by their ABOM) that don't say what they run on are
    // counted as machines of their own, which may count something twice.
    let unset: Vec<String> = watched
        .iter()
        .filter(|h| h.runs_on().is_none())
        .filter(|h| s.abom.iter().any(|a| a.ip == h.ip && a.virtualization.as_deref().is_some_and(|v| v != "none")))
        .map(|h| name(s, h))
        .collect();

    let figures = row()
        .w_full()
        .gap(28.0)
        .flex_wrap()
        .child(figure(k, cpu_now.map_or("—".into(), |v| format!("{v:.0}%")), &format!("CPU in use, of {cpus} CPUs on {on}"), k.c.text_base))
        .child(figure(
            k,
            format!("{:.0} / {:.0} GB", gb(used), gb(total)),
            &match installed {
                Some(i) => format!("memory in use on {on} ({}; {:.0} GB installed)", mem_now.map_or("—".into(), |v| format!("{v:.0}%")), gb(i)),
                None => format!("memory in use on {on} ({})", mem_now.map_or("—".into(), |v| format!("{v:.0}%"))),
            },
            k.c.text_base,
        ))
        .child(figure(k, latency(lat_now), "median latency to SSH", k.c.text_base));

    let hours = &s.trends.hours;
    let charts = row()
        .w_full()
        .gap(28.0)
        .flex_wrap()
        .child(line_chart(k, fleet_line("ov-cpu", "CPU in use", hours, |h| h.cpu, "%")))
        .child(line_chart(k, fleet_line("ov-mem", "Memory in use", hours, |h| h.mem, "%")))
        .child(line_chart(k, fleet_line("ov-latency", "Median latency", hours, |h| h.latency_ms, " ms")));

    let vms = if guests.is_empty() { "VMs and containers".to_owned() } else { theme::count(guests.len(), "VM or container", "VMs and containers") };
    tile(k, "ov-performance", "Performance")
        .child(figures.pt(4.0))
        .child(
            text(format!("Machines only: {vms} count in their host's figures."))
                .font(k.ty.text_small)
                .color(k.c.text_faint)
                .wrap()
                .help(format!(
                    "CPU and memory are the machines' own: {vms} on a host here aren't added on top, since the host's figures already include them. The lines are hour by hour over the last 7 days; latency is the median host's."
                ))
                .pt(4.0),
        )
        .child(if reserved == 0 {
            el()
        } else {
            let mut note = format!(
                "Memory counts what VMs actually use. They reserve {} GB in all, which their hosts count as in use.",
                ygg_core::health::gb(reserved)
            );
            match unmeasured {
                0 => {}
                1 => note.push_str(" 1 VM isn't a host in Yggdrasil, so it counts at what it reserves."),
                n => note.push_str(&format!(" {n} VMs aren't hosts in Yggdrasil, so they count at what they reserve.")),
            }
            if let Some(t) = s.trends.memory_load_since.filter(|t| s.trends.hours.first().is_some_and(|h| h.at < *t)) {
                note.push_str(&format!(" The memory chart counts this way from {}; earlier points count what VMs reserve.", local_time(t)));
            }
            text(note).font(k.ty.text_small).color(k.c.text_faint).wrap().key("ov-reserved").pt(2.0)
        })
        .child(if unset.is_empty() {
            el()
        } else {
            text(format!(
                "{} {} a VM or container but {} say what it runs on, so it's counted as a machine of its own. Set Runs on in its settings on the Hosts page.",
                unset.join(", "),
                if unset.len() == 1 { "is" } else { "are each" },
                if unset.len() == 1 { "doesn't" } else { "don't" },
            ))
            .font(k.ty.ui)
            .color(theme::color(theme::GOLD))
            .wrap()
            .pt(2.0)
        })
        .child(charts.pt(10.0))
}

/// "<1 ms" for a LAN (it rounds to 0), "15 ms".
fn latency(ms: Option<u32>) -> String {
    match ms {
        None => "—".to_owned(),
        Some(0) => "<1 ms".to_owned(),
        Some(v) => format!("{v} ms"),
    }
}

/// One fleet measure, hourly over the last 7 days.
fn fleet_line<'a>(key: &'a str, title: &'a str, hours: &[ygg_core::history::FleetHour], pick: impl Fn(&ygg_core::history::FleetHour) -> Option<f32>, unit: &'a str) -> Line<'a> {
    let points: Vec<(u64, f32)> = hours.iter().filter_map(|h| Some((h.at, pick(h)?))).collect();
    let latest = match points.last() {
        None => "—".to_owned(),
        Some((_, v)) if unit == " ms" && *v < 1.0 => "<1 ms".to_owned(),
        Some((_, v)) => format!("{v:.0}{unit}"),
    };
    Line { key, title, points, span: TREND_SECS, step: HOUR, unit, latest }
}

/// A line over time, as `line_chart` draws it.
pub struct Line<'a> {
    pub key: &'a str,
    pub title: &'a str,
    /// (unix seconds, value), oldest first: each the start of its step.
    pub points: Vec<(u64, f32)>,
    /// How far back it reaches, in seconds.
    pub span: u64,
    /// How long each point covers, in seconds: points further apart have
    /// nothing between them.
    pub step: u64,
    /// After the numbers on its scale: "%", " ms".
    pub unit: &'a str,
    /// Its latest value, as shown beside the title.
    pub latest: String,
}

/// A measure over time: a line between quiet lines at the bottom and top of
/// the scale, its latest value beside the title. The scale runs from 0 (or the
/// next 10 below the lowest point, when one is below 0) to the next 10 above
/// the peak (never past 100%), and says so under the line.
pub fn line_chart(k: &Kit, line: Line) -> El {
    let Line { key, title, points, span, step, unit, latest } = line;
    // Drawn a week of hours wide, whatever it covers: the marks keep their size.
    let (wide, start) = (168.0, now_unix().saturating_sub(span));
    let per_step = wide * step as f32 / span.max(1) as f32;
    let vals: Vec<(f32, f32)> = points.iter().map(|(at, v)| ((at.saturating_sub(start) / step.max(1)) as f32 * per_step, *v)).collect();
    let (bottom, top) = bounds(vals.iter().map(|(_, v)| *v), unit);

    let mut shape = Shape::new()
        .view_box(wide, 100.0)
        .line([0.0, 99.5], [wide, 99.5], 1.0, rune::LineCap::Butt, theme::color(theme::LINE))
        // The top of the scale, like the baseline: a fainter line all but vanishes on the tile.
        .line([0.0, 4.0], [wide, 4.0], 1.0, rune::LineCap::Butt, theme::color(theme::LINE));
    let points: Vec<[f32; 2]> = vals.iter().map(|(x, v)| [*x, 98.0 - (v - bottom) / (top - bottom) * 94.0]).collect();
    // Steps apart (nothing was read between them): a faint thin join, so the
    // trend reads as one line without pretending the gap had data.
    let apart = 1.5 * per_step;
    let faint = theme::color(theme::MOSS).alpha(0.35);
    for pair in points.windows(2).filter(|p| p[1][0] - p[0][0] > apart) {
        shape = shape.stroke(vec![pair[0], pair[1]], 1.0, faint);
    }
    // Consecutive steps: the line itself.
    let ink = theme::color(theme::MINT);
    let mut run: Vec<[f32; 2]> = Vec::new();
    for p in points {
        if run.last().is_some_and(|last: &[f32; 2]| p[0] - last[0] > apart) {
            shape = draw_run(shape, std::mem::take(&mut run), ink);
        }
        run.push(p);
    }
    if !run.is_empty() {
        shape = draw_run(shape, run, ink);
    }
    let scale = format!("{} to {}{unit}", trim(bottom), trim(top));
    let per = match step / HOUR {
        0 | 1 => "hourly".to_owned(),
        n => format!("every {n} hours"),
    };
    let over = match span / 86_400 {
        0 | 1 => format!("{} hours", span / HOUR),
        days => format!("{days} days"),
    };
    col()
        .key(key.to_owned())
        .grow(1.0)
        .min_w(240.0)
        .gap(6.0)
        .child(row().w_full().center_y().child(text(title.to_owned()).font(k.ty.ui_medium).color(k.c.text_base)).child(el().grow(1.0)).child(text(latest).font(k.ty.ui).color(k.c.text_base)))
        .child(canvas(shape).w_full().h(64.0).help(format!("{title}, {per} over {over} ({scale})")))
        .child(
            row()
                .w_full()
                .child(text(format!("{over} ago")).font(k.ty.text_xsmall).color(theme::muted()))
                .child(el().grow(1.0))
                .child(text(scale).font(k.ty.text_xsmall).color(theme::muted()))
                .child(el().grow(1.0))
                .child(text("now").font(k.ty.text_xsmall).color(theme::muted())),
        )
}

/// A chart's scale for its values: from 0, or the next 10 below the lowest
/// when it's below 0, to the next 10 above the peak (never past 100%).
fn bounds(values: impl Iterator<Item = f32> + Clone, unit: &str) -> (f32, f32) {
    let low = values.clone().fold(0.0, f32::min);
    let top = next_ten(values.fold(0.0, f32::max));
    (if low < 0.0 { -next_ten(-low) } else { 0.0 }, if unit == "%" { top.min(100.0) } else { top })
}

/// The next multiple of 10 above `x`, so the line stays below the top:
/// 8 → 10, 13 → 20, 20 → 30. 10 for nothing yet.
fn next_ten(x: f32) -> f32 {
    if !x.is_finite() || x < 0.0 {
        return 10.0;
    }
    (x / 10.0).floor() * 10.0 + 10.0
}

/// "10", "2.5", "0.5": no trailing zeros.
fn trim(v: f32) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_owned()
}

fn draw_run(shape: Shape, run: Vec<[f32; 2]>, ink: Color) -> Shape {
    // A lone point is a short bar (1.5 hours of a week each side), so it still
    // shows where an hour of a week is about 2 points wide.
    let run = if run.len() == 1 { vec![[run[0][0] - 1.5, run[0][1]], [run[0][0] + 1.5, run[0][1]]] } else { run };
    shape.stroke(run, 2.5, ink)
}

/// A figure and what it is: "6%" over "CPU in use, of 103 CPUs".
fn figure(k: &Kit, value: String, label: &str, ink: Color) -> El {
    col()
        .gap(2.0)
        .min_w(120.0)
        .child(text(value).font(rune::TextStyle::new(26.0, 600.0).lh(32.0).features("'tnum' 1")).color(ink))
        .child(text(label.to_owned()).font(k.ty.text_small).color(theme::muted()))
}

// ---- activity ----

fn activity(s: &State, k: &Kit) -> El {
    let docker = {
        let hosts = s.docker.iter().filter(|d| !d.docker.containers.is_empty()).count();
        let total: usize = s.docker.iter().map(|d| d.docker.containers.len()).sum();
        let running: usize = s.docker.iter().map(|d| d.docker.running()).sum();
        let newer = crate::hosts::alerts(s).iter().filter(|a| a.docker_row.is_some()).count();
        if total == 0 {
            "Docker: no containers seen yet.".to_owned()
        } else {
            let mut line = format!("Docker: {running} of {total} containers running on {}.", theme::count(hosts, "host", "hosts"));
            if newer > 0 {
                line.push_str(&format!(" {} on the registry.", theme::count(newer, "newer image", "newer images")));
            }
            line
        }
    };
    let docker_line = row()
        .key("ov-docker")
        .role("button")
        .label(docker.clone())
        .focusable(true)
        .py(4.0)
        .radius(k.radius.md)
        .on_press(|s: &mut State| s.page = Page::Docker)
        .child(text(docker).font(k.ty.ui).color(k.c.text_base));
    tile(k, "ov-activity", "Activity")
        .child(row().w_full().gap(40.0).pt(4.0).child(runs_chart(s, k)).child(coming_up(s, k)))
        .child(k.interactive(docker_line))
}

/// Runs a day over the last 14 days, stacked by outcome.
fn runs_chart(s: &State, k: &Kit) -> El {
    let now = now_unix();
    let days: Vec<u64> = (0..RUN_DAYS).rev().map(|d| local_day_start(now.saturating_sub(d * 86_400))).collect();
    let first = days[0];
    // (succeeded, partial, failed) per day.
    let mut counts = vec![(0usize, 0usize, 0usize); days.len()];
    for r in s.runs.iter().filter(|r| r.started_at >= first) {
        let day = local_day_start(r.started_at);
        let Some(i) = days.iter().position(|d| *d == day) else { continue };
        match r.status {
            RunStatus::Succeeded => counts[i].0 += 1,
            RunStatus::Partial => counts[i].1 += 1,
            RunStatus::Failed | RunStatus::Error => counts[i].2 += 1,
            RunStatus::Running | RunStatus::Cancelled => {}
        }
    }
    let busiest = counts.iter().map(|(a, b, c)| a + b + c).max().unwrap_or(0).max(1) as f32;
    let (ok, partial, failed) = counts.iter().fold((0, 0, 0), |t, c| (t.0 + c.0, t.1 + c.1, t.2 + c.2));
    let colors = [theme::color(theme::MINT), theme::color(theme::GOLD), theme::color(theme::EMBER)];

    let mut bars = row().w_full().h(BARS_H).gap(4.0).center_y();
    for (i, (day, c)) in days.iter().zip(&counts).enumerate() {
        let total = c.0 + c.1 + c.2;
        // Failed on top, then partial, then succeeded at the baseline; 2 points of page between.
        let mut stack = col().w(18.0).h(BARS_H).gap(2.0).justify_end();
        for (n, ink) in [(c.2, colors[2]), (c.1, colors[1]), (c.0, colors[0])] {
            if n > 0 {
                stack = stack.child(el().w(18.0).h((n as f32 / busiest * (BARS_H - 4.0)).max(2.0)).radius(2.0).fill(ink));
            }
        }
        if total == 0 {
            stack = stack.child(el().w(18.0).h(1.0).fill(theme::color(theme::LINE)));
        }
        let help = if total == 0 {
            format!("{}: no runs", local_day(*day))
        } else {
            format!("{}: {} succeeded, {} partial, {} failed", local_day(*day), c.0, c.1, c.2)
        };
        bars = bars.child(row().key(format!("ov-day-{i}")).grow(1.0).h(BARS_H).center().help(help).child(stack));
    }
    let ends = row()
        .w_full()
        .child(text(local_day(first)).font(k.ty.text_xsmall).color(theme::muted()))
        .child(el().grow(1.0))
        .child(text("Today").font(k.ty.text_xsmall).color(theme::muted()));
    // The legend names every colour, with its total, so nothing is colour alone.
    let mut legend = row().gap(16.0).flex_wrap();
    for (word, n, ink) in [("succeeded", ok, colors[0]), ("partial", partial, colors[1]), ("failed", failed, colors[2])] {
        legend = legend.child(row().gap(6.0).center_y().child(el().size(10.0, 10.0).radius(2.0).fill(ink)).child(text(format!("{n} {word}")).font(k.ty.text_small).color(k.c.text_base)));
    }
    let chart = col().key("ov-runs").w_full().gap(6.0).child(bars).child(ends).child(legend);
    let open = row()
        .key("ov-runs-open")
        .role("button")
        .label("Open Runs".to_owned())
        .focusable(true)
        .on_press(|s: &mut State| s.page = Page::Runs)
        .child(text("Runs, last 14 days").font(k.ty.ui_medium).color(k.c.text_base));
    col().grow(3.0).min_w(260.0).gap(10.0).child(k.interactive(open)).child(chart)
}

/// The next scheduled runs, built-in vulnerability checks included (health
/// checks run every few minutes, so they'd fill the list).
fn coming_up(s: &State, k: &Kit) -> El {
    let mut next: Vec<(u64, String)> = s
        .system_schedules
        .iter()
        .filter(|v| v.job != SystemJob::Health && v.timing.enabled)
        .filter_map(|v| Some((v.next_fire?, v.job.label().to_owned())))
        .chain(s.schedules.iter().filter(|v| v.schedule.enabled).filter_map(|v| Some((v.next_fire?, v.schedule.name.clone()))))
        .collect();
    next.sort();
    let mut list = col().w_full().gap(6.0);
    if next.is_empty() {
        list = list.child(text("Nothing scheduled.").font(k.ty.ui).color(theme::muted()));
    }
    for (i, (at, name)) in next.into_iter().take(6).enumerate() {
        list = list.child(
            row()
                .key(format!("ov-next-{i}"))
                .w_full()
                .gap(12.0)
                .child(text(local_time(at)).font(k.ty.ui).color(theme::muted()).w(150.0))
                .child(text(name).font(k.ty.ui).color(k.c.text_base).truncate().shrink().min_w(0.0)),
        );
    }
    let open = row()
        .key("ov-schedules-open")
        .role("button")
        .label("Open Schedules".to_owned())
        .focusable(true)
        .on_press(|s: &mut State| s.page = Page::Schedules)
        .child(text("Coming up").font(k.ty.ui_medium).color(k.c.text_base));
    col().grow(2.0).min_w(260.0).gap(10.0).child(k.interactive(open)).child(list)
}

// ---- security ----

fn security(s: &State, k: &Kit) -> El {
    let now = now_unix();
    let all: Vec<&Finding> = s.vulns.iter().flat_map(|v| &v.findings).collect();
    let counted: Vec<&&Finding> = all.iter().filter(|f| f.counts()).collect();
    let crit = counted.iter().filter(|f| f.severity == Severity::Critical).count();
    let high = counted.len() - crit;
    let hosts: Vec<&ygg_core::abom::AbomSummary> = s.abom.iter().filter(|a| a.ip != ygg_core::appbom::APP_IP).collect();
    let ports: usize = hosts.iter().map(|a| a.exposed()).sum();
    let findings: usize = hosts.iter().map(|a| a.warnings).sum();

    let hot = |n: usize, c: &str| if n > 0 { theme::color(c) } else { k.c.text_base };
    let figures = row()
        .w_full()
        .gap(28.0)
        .flex_wrap()
        .child(figure(k, crit.to_string(), "Critical that count", hot(crit, theme::EMBER)))
        .child(figure(k, high.to_string(), "High that count", hot(high, theme::GOLD)))
        .child(figure(k, (all.len() - counted.len()).to_string(), "listed, not counted", k.c.text_base))
        .child(figure(k, ports.to_string(), "ports open to the network", k.c.text_base))
        .child(figure(k, findings.to_string(), "ABOM findings", k.c.text_base));

    let by_tier = |t: Tier| counted.iter().filter(|f| f.tier == t).count();
    let age = |lo: u64, hi: u64| counted.iter().filter(|f| (lo..hi).contains(&now.saturating_sub(f.first_seen))).count();
    let lines = if s.vulns.is_empty() {
        "Not checked yet: the vulnerability check runs daily, or now from Security.".to_owned()
    } else {
        format!(
            "Of the ones that count: {} on exposed services, {} on exposed hosts, {} internal. {} found this week, {} in the 3 weeks before, {} older.",
            by_tier(Tier::ExposedService),
            by_tier(Tier::ExposedHost),
            by_tier(Tier::Internal),
            age(0, 7 * 86_400),
            age(7 * 86_400, 28 * 86_400),
            age(28 * 86_400, u64::MAX),
        )
    };
    let checked = s.vulns.iter().map(|v| v.checked_at).min();
    tile(k, "ov-security", "Security")
        .child(figures.pt(4.0))
        .child(text(lines).font(k.ty.body).color(theme::muted()).wrap().pt(6.0))
        .child(
            row()
                .gap(12.0)
                .center_y()
                .pt(6.0)
                .child(
                    Button::new("Open vulnerabilities")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State| {
                            s.page = Page::Abom;
                            s.security_tab = SecurityTab::Vulns;
                        })
                        .build(k)
                        .key("ov-open-vulns"),
                )
                .child(crate::last_ran(k, "Last checked", checked)),
        )
}

/// The host's short name ("plex"), or its full name when another host
/// shares the short one (vps.example.com and vps.example.lan).
fn name(s: &State, h: &Host) -> String {
    let short = crate::hosts::short_name(h);
    let shared = s.hosts.iter().filter(|o| crate::hosts::short_name(o) == short).count() > 1;
    match &h.name {
        Some(full) if shared => full.clone(),
        _ => short,
    }
}

/// The hosts the figures count (`monitor` on).
fn monitored(s: &State) -> Vec<&Host> {
    s.hosts.iter().filter(|h| h.monitored()).collect()
}

/// "99.8%", "100%".
/// An uptime share as text: "100%" only when every check was answered;
/// otherwise rounded down, to two decimals from 99% ("99.96%", one missed
/// check of 2520) and one below ("98.3%"), so a missed check never reads as
/// 100% beside the colour that says some were missed.
fn percent(f: f32) -> String {
    if f >= 1.0 {
        return "100%".to_owned();
    }
    let p = f64::from(f) * 100.0;
    if p >= 99.0 { format!("{:.2}%", (p * 100.0).floor() / 100.0) } else { format!("{:.1}%", (p * 10.0).floor() / 10.0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_reads_100_only_when_every_check_was_answered() {
        assert_eq!(percent(1.0), "100%");
        // A day with one check missed of 2520: gold, so not "100%".
        assert_eq!(percent(2519.0 / 2520.0), "99.96%");
        assert_eq!(percent(0.99999), "99.99%");
        assert_eq!(percent(2590.0 / 2592.0), "99.92%");
        assert_eq!(percent(0.99), "99.00%");
        assert_eq!(percent(0.98362), "98.3%");
        assert_eq!(percent(0.92388), "92.3%");
    }

    #[test]
    fn scales_go_up_in_tens() {
        assert_eq!([0.0, 8.0, 13.0, 20.0, 92.4].map(next_ten), [10.0, 10.0, 20.0, 30.0, 100.0]);
        assert_eq!((trim(10.0), trim(2.5), trim(0.5)), ("10".to_owned(), "2.5".to_owned(), "0.5".to_owned()));
        assert_eq!(bounds([3.0, 8.0].into_iter(), ""), (0.0, 10.0));
        assert_eq!(bounds([92.4].into_iter(), "%"), (0.0, 100.0), "never past 100%");
        assert_eq!(bounds([-63.0, 5.0].into_iter(), ""), (-70.0, 10.0), "below 0, the scale reaches down too");
        assert_eq!(bounds(std::iter::empty(), ""), (0.0, 10.0), "nothing yet");
        assert_eq!(trim(-70.0), "-70");
    }
}
