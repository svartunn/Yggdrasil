//! Runs: history, the selected run's log (live while it runs), cancel, retry,
//! and the password retry for hosts that refused the SSH key.

use std::borrow::Cow;

use rune::{Align, El, ScrollSpec, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit, Table, TableColumn, TextInput};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::run::{Outcome, RetryOn, RunEvent, RunKind, RunRecord, RunStatus, is_report};
use ygg_ipc::{Password, StartRun};

use crate::data::Cmd;
use crate::{PageView, State, banner, status_text, theme};
use crate::rows;

/// Lines of command output shown per result.
const MAX_OUTPUT_LINES: usize = 12;
/// Reports longer than this are cut short until "Show all".
const REPORT_PREVIEW: usize = 220;

/// What a run did, in plain words: "Install updates on proxmox".
pub fn run_title(s: &State, r: &RunRecord) -> String {
    let (what, target) = match &r.kind {
        RunKind::Playbook { path } => {
            let title = s
                .playbooks
                .iter()
                .find(|p| &p.path == path)
                .and_then(|p| p.title.clone())
                .unwrap_or_else(|| r.kind.label());
            (title, r.options.limit.clone().unwrap_or_else(|| "all hosts".into()))
        }
        RunKind::AdHoc { pattern, module, args } => {
            let short = module.rsplit('.').next().unwrap_or(module);
            let what = match (short, args) {
                ("command" | "shell", Some(a)) => format!("Command: {a}"),
                ("ping", _) => "Ping".into(),
                ("setup", _) => "Gather facts".into(),
                (m, Some(a)) => format!("{m}: {a}"),
                (m, None) => m.to_owned(),
            };
            (what, r.options.limit.clone().unwrap_or_else(|| pattern.clone()))
        }
        RunKind::AbomScan { ip, ips, .. } | RunKind::VulnCheck { ip, ips } => {
            // Several hosts read as "N hosts" (see target_label).
            let target = ygg_core::run::scan_hosts(*ip, ips).map(|l| l.iter().map(ToString::to_string).collect::<Vec<_>>().join(","));
            (r.kind.label(), target.unwrap_or_else(|| "all hosts".into()))
        }
        RunKind::FleetKey { ips, .. } => {
            let target = ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
            (r.kind.label(), if target.is_empty() { "no hosts".into() } else { target })
        }
    };
    format!("{what} on {}", target_label(s, &target))
}

/// A single host's short name, or the pattern as given.
fn target_label(s: &State, target: &str) -> String {
    // A list of hosts (bulk actions): just how many.
    let parts: Vec<&str> = target.split(',').filter(|p| !p.trim().is_empty()).collect();
    if parts.len() > 1 && parts.iter().all(|p| p.trim().parse::<std::net::IpAddr>().is_ok()) {
        return theme::count(parts.len(), "host", "hosts");
    }
    s.hosts
        .iter()
        .find(|h| h.ip.to_string() == target)
        .and_then(|h| h.name.as_deref())
        .and_then(|n| n.split('.').next())
        .map_or_else(|| target.to_owned(), str::to_owned)
}

fn summary(s: &State, r: &RunRecord) -> String {
    let failed = r.hosts.values().filter(|h| h.failed > 0).count();
    let unreachable = r.hosts.values().filter(|h| h.unreachable > 0).count();
    let mut parts = vec![theme::count(r.hosts.len(), "host", "hosts")];
    if failed > 0 {
        parts.push(format!("{failed} failed"));
    }
    if unreachable > 0 {
        parts.push(format!("{unreachable} unreachable"));
    }
    // A whole-inventory run: scans tried them without counting them; playbooks left them out.
    if !r.not_monitored.is_empty() {
        let n = r.not_monitored.len();
        parts.push(match r.kind {
            ygg_core::run::RunKind::Playbook { .. } | ygg_core::run::RunKind::AdHoc { .. } => format!("{n} not monitored left out"),
            _ => format!("{n} not monitored"),
        });
    }
    if r.options.check {
        parts.push("dry run".into());
    }
    if let Some(of) = r.retry_of {
        parts.push(format!("retry of #{of}"));
    }
    if let Some(id) = r.schedule {
        match s.schedules.iter().find(|v| v.schedule.id == id) {
            Some(v) => parts.push(format!("scheduled: {}", v.schedule.name)),
            None => parts.push("scheduled".into()),
        }
    }
    parts.join(", ")
}

/// The `i`th run the table shows (after the search).
fn shown(s: &State, i: usize) -> Option<&RunRecord> {
    s.runs_shown.get(i).and_then(|&j| s.runs.get(j))
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let kit = k.clone();
    let table = Table::new(
        |s: &State| &s.runs_table,
        |s: &mut State| &mut s.runs_table,
        |s: &State| s.runs_shown.len(),
        |s: &State, i| Cow::Owned(shown(s, i).map(|r| r.id.to_string()).unwrap_or_default()),
    )
    .name("Runs")
    .style(theme::table_style(k))
    .column(TableColumn::new("id", "#").width(48.0).align(Align::End))
    .column(TableColumn::new("status", "Status").width(116.0))
    .column(TableColumn::new("what", "What").flex(3.0).min(200.0))
    .column(TableColumn::new("started", "Started").width(84.0).align(Align::End))
    .column(TableColumn::new("took", "Took").width(56.0).align(Align::End))
    .column(TableColumn::new("summary", "Result").flex(2.0).min(140.0))
    .cell(move |s: &State, i, col| {
        let Some(r) = shown(s, i) else { return rows::text(&kit, "") };
        let now = now_unix();
        match col {
            "id" => rows::muted_end(&kit, r.id.to_string()),
            "status" => rows::el(status_text(&kit, theme::run_status_color(r.status), theme::run_status_label(r.status))),
            "what" => rows::text(&kit, run_title(s, r)),
            "started" => rows::muted_end(&kit, format!("{} ago", short_duration(now.saturating_sub(r.started_at)))),
            "took" => rows::text_end(&kit, short_duration(r.finished_at.unwrap_or(now).saturating_sub(r.started_at))),
            _ => rows::muted(&kit, summary(s, r)),
        }
    })
    .on_select(|s: &mut State, id, _| {
        if let Ok(id) = id.parse()
            && s.selected_run != Some(id)
        {
            s.select_run(id);
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);

    let table_frame = col()
        .key("runs-frame")
        .w_full()
        .h(232.0)
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(table);

    let search = crate::search_box(k, &s.runs_search, "Search run logs (any text in their output)", "runs-search", |s| &mut s.runs_search, |s| {
        s.refilter();
        let text = s.runs_search.text.trim().to_lowercase();
        if !text.is_empty() {
            s.send(Cmd::SearchRuns(text));
        }
    });
    let mut top = row().w_full().gap(14.0).center_y().child(search);
    if !s.runs_search.text.trim().is_empty() {
        let n = s.runs_shown.len();
        top = top.child(text(format!("{} mention it", theme::count(n, "run", "runs"))).font(k.ty.ui).color(theme::muted()));
    }
    let mut main = col().w_full().grow(1.0).min_h(0.0).gap(14.0).child(top).child(table_frame);
    let selected = s.selected_run_record();
    if let Some(retry) = selected.and_then(|r| retry_panel(s, r, k)) {
        main = main.child(retry);
    }
    main = main.child(log_panel(s, selected, k));

    let actions = selected.and_then(|r| {
        let id = r.id;
        if r.status == RunStatus::Running {
            return s.can_operate().then(|| {
                Button::new("Cancel run")
                    .variant(ButtonVariant::Danger)
                    .on_press(move |s: &mut State| s.send(Cmd::Cancel(id)))
                    .build(k)
                    .key("cancel")
            });
        }
        let on = r.retry_on().filter(|_| s.can(run_access(s, r)))?;
        Some(
            Button::new("Retry…")
                .on_press(move |s: &mut State| s.retry_run = Some(id))
                .build(k)
                .help(match on {
                    RetryOn::Hosts(_) => "Run it again on the hosts that failed or were unreachable",
                    RetryOn::Everything => "Run it again with the same settings",
                })
                .key("retry-run"),
        )
    });

    let mut overlays = Vec::new();
    if let Some(r) = s.retry_run.and_then(|id| s.runs.iter().find(|r| r.id == id)) {
        retry_dialog(s, r, k, &mut overlays);
    }
    PageView { main, actions, inspector: None, overlays }
}

/// What running it again takes: an ad-hoc command, an admin; a playbook, an
/// operator, or an admin for an extension's admin action.
fn run_access(s: &State, r: &RunRecord) -> ygg_ipc::Access {
    match &r.kind {
        RunKind::AdHoc { .. } => ygg_ipc::Access::Admin,
        RunKind::Playbook { path } => crate::extensions::run_access(s, path),
        _ => ygg_ipc::Access::Operate,
    }
}

fn close_retry(s: &mut State) {
    s.retry_run = None;
    s.retry_ssh.clear();
    s.retry_become.clear();
}

/// "Retry run #N?": what it runs on, what's left out and why, and the
/// passwords the run used, asked again (never stored).
fn retry_dialog(s: &State, r: &RunRecord, k: &Kit, layer: &mut Vec<El>) {
    let Some(on) = r.retry_on() else { return };
    let what = if matches!(r.kind, RunKind::AdHoc { .. }) { "command" } else { "playbook" };
    let names = |hosts: &[String]| hosts.iter().map(|h| s.host_label(h)).collect::<Vec<_>>().join(", ");
    let mut body = col().w_full().px(16.0).pb(16.0).gap(12.0).child(
        text(match &on {
            RetryOn::Hosts(hosts) => {
                let who = match hosts.len() {
                    1 => "the host that failed or was unreachable".to_owned(),
                    n => format!("the {n} hosts that failed or were unreachable"),
                };
                format!("Runs the same {what} with the same settings on {who}: {}.", names(hosts))
            }
            RetryOn::Everything => format!("Runs the same {what} again with the same settings and hosts."),
        })
        .font(k.ty.ui)
        .color(k.c.text_base)
        .wrap(),
    );
    if matches!(on, RetryOn::Hosts(_)) {
        let key_problems = r.host_key_problem_hosts();
        if !key_problems.is_empty() {
            body = body.child(
                text(format!("Not included (host key not trusted; verify it from Edit first): {}.", names(&key_problems)))
                    .font(k.ty.ui)
                    .color(theme::muted())
                    .wrap(),
            );
        }
        let refused = if r.used_password { Vec::new() } else { r.auth_failed_hosts() };
        if !refused.is_empty() {
            body = body.child(
                text(format!("Not included (refused the SSH key; use Retry with password): {}.", names(&refused)))
                    .font(k.ty.ui)
                    .color(theme::muted())
                    .wrap(),
            );
        }
    }
    if r.options.check {
        body = body.child(text("This is a dry run, like the original.").font(k.ty.ui).color(theme::muted()).wrap());
    }
    if r.used_password || r.used_become_password {
        body = body.child(
            text("The original run used a password. It is used for this run only and never stored.")
                .font(k.ty.text_small)
                .color(theme::muted())
                .wrap(),
        );
    }
    if r.used_password {
        body = body.child(
            TextInput::new(&s.retry_ssh)
                .secure()
                .label("SSH password")
                .placeholder("SSH password")
                .on_edit(|s: &mut State| &mut s.retry_ssh)
                .on_submit(|s: &mut State, _| retry(s))
                .build(k)
                .w_full()
                .key("retry-ssh"),
        );
    }
    if r.used_become_password {
        body = body.child(
            TextInput::new(&s.retry_become)
                .secure()
                .label("Sudo password")
                .placeholder(if r.used_password { "Sudo password (empty: the SSH password)" } else { "Sudo password" })
                .on_edit(|s: &mut State| &mut s.retry_become)
                .on_submit(|s: &mut State, _| retry(s))
                .build(k)
                .w_full()
                .key("retry-become"),
        );
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(close_retry).build(k).key("retry-cancel"))
            .child(
                Button::new("Retry")
                    .variant(ButtonVariant::Contrast)
                    .disabled(retry_passwords(s, r).is_none())
                    .on_press(retry)
                    .build(k)
                    .key("retry-confirm"),
            ),
    );
    Dialog::new("retry-run", format!("Retry run #{}?", r.id)).open(true).fit().width(460.0).on_close(close_retry).child(body).build(k, layer);
}

/// The passwords a retry of `r` sends, once the ones it needs are typed: the
/// SSH one if `r` used one, and the sudo one (empty: the SSH one), as the
/// Playbooks form does.
fn retry_passwords(s: &State, r: &RunRecord) -> Option<(Option<Password>, Option<Password>)> {
    let ssh = (!s.retry_ssh.text.is_empty()).then(|| Password::new(s.retry_ssh.text.clone()));
    if r.used_password && ssh.is_none() {
        return None;
    }
    let become_ = match (r.used_become_password, s.retry_become.text.is_empty()) {
        (false, _) => None,
        (true, false) => Some(Password::new(s.retry_become.text.clone())),
        (true, true) => Some(ssh.clone()?),
    };
    Some((ssh.filter(|_| r.used_password), become_))
}

fn retry(s: &mut State) {
    let Some(r) = s.retry_run.and_then(|id| s.runs.iter().find(|r| r.id == id)).cloned() else { return };
    let (Some(on), Some((ssh, become_))) = (r.retry_on(), retry_passwords(s, &r)) else { return };
    let start = StartRun { ssh_password: ssh, become_password: become_, ..StartRun::retry(&r, &on) };
    close_retry(s);
    s.start(start);
}

/// Offered when a finished run had hosts refuse the key (and no password was used yet).
fn retry_panel(s: &State, r: &RunRecord, k: &Kit) -> Option<El> {
    let refused = r.auth_failed_hosts();
    // ABOM scans use the key only; there's no password retry for them.
    if r.status == RunStatus::Running || r.used_password || refused.is_empty() || matches!(r.kind, RunKind::AbomScan { .. } | RunKind::VulnCheck { .. }) {
        return None;
    }
    if !s.can(run_access(s, r)) {
        return None;
    }
    let names: Vec<String> = refused.iter().map(|h| s.host_label(h)).collect();
    let (id, kind, options) = (r.id, r.kind.clone(), r.options.clone());
    let submit = move |s: &mut State| {
        if s.retry_password.text.is_empty() {
            return;
        }
        let mut options = options.clone();
        options.limit = Some(refused.join(","));
        let start = StartRun {
            kind: kind.clone(),
            options,
            ssh_password: Some(Password::new(s.retry_password.text.clone())),
            become_password: None,
            retry_of: Some(id),
        };
        s.retry_password.clear();
        s.start(start);
    };
    let submit2 = submit.clone();
    Some(
        col()
            .key("retry")
            .w_full()
            .gap(8.0)
            .padding(14.0)
            .radius(k.radius.md)
            .fill(theme::panel())
            .border(1.0, theme::color(theme::GOLD))
            .child(
                text(format!(
                    "{} refused the SSH key: {}.",
                    theme::count(names.len(), "host", "hosts"),
                    names.join(", ")
                ))
                .font(k.ty.ui_medium)
                .color(theme::color(theme::GOLD))
                .wrap(),
            )
            .child(
                text("Retry just those with a password. It's used for this run only and never stored.")
                    .font(k.ty.ui)
                    .color(theme::muted())
                    .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.retry_password)
                            .secure()
                            .placeholder("SSH password")
                            .label("SSH password")
                            .on_edit(|s: &mut State| &mut s.retry_password)
                            .on_submit(move |s: &mut State, _| submit(s))
                            .build(k)
                            .grow(1.0)
                            .key("retry-password"),
                    )
                    .child(
                        Button::new("Retry with password")
                            .variant(ButtonVariant::Contrast)
                            .on_press(move |s: &mut State| submit2(s))
                            .build(k)
                            .key("retry-button"),
                    ),
            ),
    )
}

fn log_panel(s: &State, selected: Option<&RunRecord>, k: &Kit) -> El {
    let frame = col().key("log-frame").w_full().grow(1.0).min_h(0.0).radius(k.radius.md).fill(theme::panel());
    let Some(r) = selected else {
        return frame
            .center()
            .child(text("Pick a run to see what it did.").font(k.ty.ui).color(theme::muted()));
    };

    let skipped = s
        .log
        .iter()
        .filter(|e| matches!(e, RunEvent::HostResult { outcome: Outcome::Skipped, .. }))
        .count();
    let mut header = row()
        .w_full()
        .px(16.0)
        .pt(12.0)
        .pb(8.0)
        .gap(12.0)
        .center_y()
        .child(text(run_title(s, r)).font(k.ty.body_medium).color(k.c.text_base).wrap().shrink())
        .child(status_text(k, theme::run_status_color(r.status), theme::run_status_label(r.status)));
    if skipped > 0 {
        header = header.child(row().grow(1.0)).child(
            Button::new(if s.show_skipped { format!("Hide skipped ({skipped})") } else { format!("Show skipped ({skipped})") })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.show_skipped ^= true)
                .build(k)
                .key("toggle-skipped"),
        );
    }

    let mut lines = col().w_full().px(16.0).pb(14.0).gap(10.0);
    for block in blocks(s, r, k) {
        lines = lines.child(block);
    }
    if let Some(e) = &r.error {
        lines = lines.child(banner(k, theme::color(theme::EMBER), e).key("run-error"));
    }
    if s.log.is_empty() && r.status != RunStatus::Running {
        lines = lines.child(text("Loading…").font(k.ty.ui).color(theme::muted()));
    }

    frame.child(header).child(
        col()
            .key("log")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec { stick_bottom: true })
            .child(lines),
    )
}

/// The log as plays, tasks with their host results, and the ending. A task
/// whose only results are hidden (skipped) doesn't show at all.
fn blocks(s: &State, r: &RunRecord, k: &Kit) -> Vec<El> {
    let adhoc = matches!(r.kind, RunKind::AdHoc { .. });
    let mut out = Vec::new();
    let mut task: Option<(usize, String, Vec<El>)> = None;
    let flush = |task: &mut Option<(usize, String, Vec<El>)>, out: &mut Vec<El>| {
        if let Some((i, name, results)) = task.take()
            && !results.is_empty()
        {
            // A line above each task, and fainter ones between its hosts, so
            // each machine's result reads on its own.
            let line = |hex: &str| el().w_full().h(1.0).fill(theme::color(hex));
            let mut b = col().key(format!("task-{i}")).w_full().gap(6.0);
            if !out.is_empty() {
                b = b.child(line(theme::LINE));
            }
            b = b.child(text(name).font(k.ty.ui).color(theme::muted()));
            for (n, res) in results.into_iter().enumerate() {
                if n > 0 {
                    b = b.child(line(theme::ROW_LINE));
                }
                b = b.child(res);
            }
            out.push(b);
        }
    };

    for (i, ev) in s.log.iter().enumerate() {
        match ev {
            RunEvent::PlayStart { name } => {
                flush(&mut task, &mut out);
                if !name.is_empty() && name != "Ansible Ad-Hoc" {
                    out.push(text(name.clone()).font(k.ty.ui_medium).color(k.c.text_base).key(format!("play-{i}")));
                }
            }
            RunEvent::TaskStart { name } => {
                flush(&mut task, &mut out);
                task = Some((i, strip_role(name), Vec::new()));
            }
            RunEvent::HostResult { outcome: Outcome::Skipped, .. } if !s.show_skipped => {}
            RunEvent::HostResult { .. } => {
                let el = host_result(s, i, ev, adhoc, k);
                match &mut task {
                    Some((_, _, results)) => results.push(el),
                    None => out.push(el),
                }
            }
            RunEvent::Output { line } => {
                out.push(text(line.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap_anywhere().key(format!("out-{i}")));
            }
            RunEvent::Finished { record } => {
                flush(&mut task, &mut out);
                let took = record.finished_at.unwrap_or(record.started_at).saturating_sub(record.started_at);
                out.push(
                    status_text(
                        k,
                        theme::run_status_color(record.status),
                        &format!("{} in {}", theme::run_status_label(record.status), short_duration(took)),
                    )
                    .pt(4.0)
                    .key("finished"),
                );
            }
        }
    }
    flush(&mut task, &mut out);
    out
}

fn host_result(s: &State, i: usize, ev: &RunEvent, adhoc: bool, k: &Kit) -> El {
    let RunEvent::HostResult { host, outcome, msg, output, action, .. } = ev else { unreachable!() };
    let (word, ink) = match outcome {
        Outcome::Ok => ("ok", theme::muted()),
        Outcome::Changed => ("changed", theme::color(theme::MINT)),
        Outcome::Failed => ("failed", theme::color(theme::EMBER)),
        Outcome::Unreachable => ("unreachable", theme::color(theme::EMBER)),
        Outcome::Skipped => ("skipped", theme::muted()),
    };
    let bad = matches!(outcome, Outcome::Failed | Outcome::Unreachable);
    let mut line = row()
        .w_full()
        .gap(12.0)
        .pl(14.0)
        .child(text(word).font(k.ty.ui).color(ink).w(84.0))
        .child(text(s.host_label(host)).font(k.ty.ui).color(k.c.text_base));
    let mut block = col().key(format!("ev-{i}")).w_full().gap(3.0);

    if let Some(m) = msg {
        if bad {
            line = line.child(text(m.lines().next().unwrap_or("").to_owned()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().shrink());
        } else if is_report(action.as_deref()) {
            // A report's message is the result ("3 updates available: ...").
            let long = m.chars().count() > REPORT_PREVIEW;
            let open = s.expanded.contains(&i);
            let shown = if long && !open { preview(m) } else { m.clone() };
            block = block.child(line).child(text(shown).font(k.ty.ui).color(k.c.text_base).wrap().pl(110.0));
            if long {
                block = block.child(
                    row().pl(104.0).child(
                        Button::new(if open { "Show less" } else { "Show all" })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut State| {
                                if !s.expanded.remove(&i) {
                                    s.expanded.insert(i);
                                }
                            })
                            .build(k)
                            .key(format!("expand-{i}")),
                    ),
                );
            }
            return block;
        }
    }
    block = block.child(line);
    if let Some(out) = output.as_ref().filter(|_| bad || adhoc) {
        let all: Vec<&str> = out.lines().collect();
        for l in all.iter().take(MAX_OUTPUT_LINES) {
            block = block.child(text((*l).to_owned()).font(k.ty.mono).color(theme::color(theme::LICHEN)).pl(110.0).wrap_anywhere());
        }
        if all.len() > MAX_OUTPUT_LINES {
            block = block.child(
                text(format!("{} more lines", all.len() - MAX_OUTPUT_LINES))
                    .font(k.ty.text_xsmall)
                    .color(theme::muted())
                    .pl(110.0),
            );
        }
    }
    block
}

/// The first part of a long report, cut at a word.
fn preview(m: &str) -> String {
    let cut: String = m.chars().take(REPORT_PREVIEW).collect();
    let cut = cut.rsplit_once([' ', ',']).map_or(cut.as_str(), |(head, _)| head);
    format!("{}…", cut.trim_end_matches([',', ' ']))
}

/// "updates : Check for updates" -> "Check for updates" (Ansible prefixes a
/// role's tasks with the role name).
fn strip_role(name: &str) -> String {
    name.split_once(" : ").map_or(name, |(_, task)| task).to_owned()
}
