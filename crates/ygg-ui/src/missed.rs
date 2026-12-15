//! The Overview's missed checks: a span's misses by host (when and why), the
//! checks missed during maintenance, and the runs that failed then, in a
//! popup opened from the Health tile (`MissedChecks`).

use std::net::IpAddr;

use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{Dialog, Kit};
use ygg_core::missed::{Missed, Span};
use ygg_core::schedule::{local_clock, local_day_start, local_time};

use crate::data::Cmd;
use crate::{Page, State, theme};

/// The popup, while it's open.
pub struct MissedView {
    /// What it's for: "Mon 14 Dec", "Last 7 days".
    pub title: String,
    pub from: u64,
    pub to: u64,
    /// The service's answer, once it's come.
    pub answer: Option<Result<Missed, String>>,
    /// Which opening this is (it keys the scroll area, so each starts at the top).
    pub opened: u64,
}

/// Opens the popup for a span and asks for it.
pub fn open(s: &mut State, title: impl Into<String>, from: u64, to: u64) {
    s.missed = Some(MissedView { title: title.into(), from, to, answer: None, opened: crate::opening() });
    s.send(Cmd::MissedChecks { from, to });
}

/// The answer, if it's for the span still open.
pub fn answered(s: &mut State, from: u64, to: u64, result: Result<Missed, String>) {
    if let Some(v) = s.missed.as_mut().filter(|v| (v.from, v.to) == (from, to)) {
        v.answer = Some(result);
    }
}

/// "1 of 2520 checks missed", "every check answered", "no checks recorded".
fn headline(m: &Missed) -> String {
    let missed = m.checks - m.answered.min(m.checks);
    if m.checks == 0 && m.maintenance == 0 {
        "no checks recorded".into()
    } else if missed == 0 {
        "every check answered".into()
    } else {
        format!("{missed} of {} missed", theme::count(m.checks as usize, "check", "checks"))
    }
}

pub fn dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(v) = &s.missed else { return };
    let (title, body) = match &v.answer {
        None => (v.title.clone(), text("Loading…").font(k.ty.ui).color(theme::muted())),
        Some(Err(e)) => (v.title.clone(), text(format!("Couldn't load it: {e}")).font(k.ty.ui).color(theme::color(theme::GOLD)).wrap()),
        Some(Ok(m)) => (format!("{}: {}", v.title, headline(m)), content(s, k, m)),
    };
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .child(col().key(format!("missed-body-{}", v.opened)).w_full().max_h(520.0).scroll(ScrollSpec { stick_bottom: false }).child(body));
    Dialog::new("missed-checks", title).open(true).fit().width(600.0).on_close(|s: &mut State| s.missed = None).child(body).build(k, layer);
}

fn content(s: &State, k: &Kit, m: &Missed) -> El {
    let muted = |t: String| text(t).font(k.ty.text_small).color(theme::muted()).wrap();
    let long = m.to - m.from > 86_400 + 3_600;
    let at = |t: u64| if long { local_time(t) } else { local_clock(t) };
    // "03:10–03:25"; over longer spans "Mon 14 Dec, 03:10–03:25", the day once if it's the same.
    let when = |sp: &Span| {
        let (a, b) = (at(sp.from), at(sp.to));
        if a == b {
            a
        } else if long && local_day_start(sp.from) == local_day_start(sp.to) {
            format!("{a}–{}", local_clock(sp.to))
        } else {
            format!("{a}–{b}")
        }
    };
    let span_line = |sp: &Span| {
        let why = if sp.reasons.is_empty() { String::new() } else { format!(": {}", sp.reasons.join("; ")) };
        format!("{}, {}{why}", when(sp), theme::count(sp.checks as usize, "check", "checks"))
    };

    let mut out = col().w_full().gap(14.0);
    let mut notes = Vec::new();
    if m.maintenance > 0 {
        notes.push(format!("{} during maintenance, not counted.", theme::count(m.maintenance as usize, "check", "checks")));
    }
    if m.partly_hourly {
        notes.push("Older than 30 days, only hourly counts are kept: those spans are whole hours, without reasons.".into());
    }
    if !notes.is_empty() {
        out = out.child(muted(notes.join(" ")));
    }

    if !m.hosts.is_empty() {
        let mut part = part(k, "missed-hosts", "Missed");
        for (i, h) in m.hosts.iter().enumerate() {
            let ip = h.ip;
            let mut block = col()
                .key(format!("missed-host-{i}"))
                .w_full()
                .gap(2.0)
                .child(link(k, format!("missed-host-{i}-open"), format!("{}, {}", host_name(s, ip), theme::count(h.checks as usize, "check", "checks")), move |s: &mut State| open_host(s, ip)));
            for sp in &h.spans {
                block = block.child(muted(span_line(sp)).pl(12.0));
            }
            part = part.child(block);
        }
        out = out.child(part);
    }

    if !m.maintenance_runs.is_empty() {
        let mut part = part(k, "missed-maintenance", "Maintenance");
        for (i, r) in m.maintenance_runs.iter().enumerate() {
            let mut block = col().key(format!("missed-maintenance-{i}")).w_full().gap(2.0);
            block = block.child(match r.run {
                Some(id) => link(k, format!("missed-maintenance-{i}-open"), format!("Run #{id}: {}", r.title), move |s: &mut State| open_run(s, id)),
                None => text(r.title.clone()).font(k.ty.ui).color(k.c.text_base),
            });
            for h in &r.hosts {
                for sp in &h.spans {
                    block = block.child(muted(format!("{}: {}", host_name(s, h.ip), span_line(sp))).pl(12.0));
                }
            }
            part = part.child(block);
        }
        out = out.child(part);
    }

    if !m.failed_runs.is_empty() {
        let mut part = part(k, "missed-runs", "Failed runs");
        for (i, r) in m.failed_runs.iter().enumerate() {
            let id = r.id;
            let outcome = r.outcome(|h| h.parse().map_or_else(|_| h.to_owned(), |ip| host_name(s, ip)));
            let mut block = col()
                .key(format!("missed-run-{i}"))
                .w_full()
                .gap(2.0)
                .child(link(k, format!("missed-run-{i}-open"), format!("Run #{id}: {}, {outcome}", r.title), move |s: &mut State| open_run(s, id)));
            if let Some(p) = &r.problem {
                block = block.child(muted(p.clone()).pl(12.0));
            }
            part = part.child(block);
        }
        out = out.child(part);
    }

    if m.hosts.is_empty() && m.checks > 0 {
        out = out.child(text("Every check was answered.").font(k.ty.ui).color(k.c.text_base));
    }
    out
}

/// A titled part of the popup.
fn part(k: &Kit, key: &str, title: &str) -> El {
    col().key(key.to_owned()).w_full().gap(8.0).child(text(title.to_owned()).font(k.ty.ui_medium).color(k.c.text_base))
}

/// Text that opens something: mint, like the window's other actions.
fn link(k: &Kit, key: String, label: String, on_press: impl Fn(&mut State) + 'static) -> El {
    let r = row()
        .key(key)
        .role("link")
        .label(label.clone())
        .focusable(true)
        .radius(k.radius.sm)
        .on_press(on_press)
        .child(text(label).font(k.ty.ui).color(theme::color(theme::MINT)).wrap().shrink());
    k.interactive(r)
}

fn host_name(s: &State, ip: IpAddr) -> String {
    s.host_label(&ip.to_string())
}

fn open_host(s: &mut State, ip: IpAddr) {
    s.missed = None;
    s.page = Page::Hosts;
    s.pick_host(&ip.to_string());
}

fn open_run(s: &mut State, id: ygg_core::run::RunId) {
    s.missed = None;
    s.page = Page::Runs;
    s.select_run(id);
}
