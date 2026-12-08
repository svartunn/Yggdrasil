//! Yggdrasil's own health: the service, its database, Ansible, and the
//! permissions of every file it depends on. Opened from the tree in the sidebar.

use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit};
use ygg_core::device::Role;
use ygg_core::health::{long_duration, now_unix, short_duration};
use ygg_ipc::{AppStatus, FileCheck, PROTOCOL_VERSION, Target};

use crate::data::Cmd;
use crate::{PageView, State, section, theme};

pub fn view(s: &State, k: &Kit) -> PageView {
    let refresh = Button::new("Refresh")
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(|s: &mut State| s.send(Cmd::Refresh))
        .build(k)
        .key("refresh-status");

    let body = match &s.app_status {
        // Its key is locked: nothing's been tried.
        None if s.locked.is_some() => col()
            .w_full()
            .gap(26.0)
            .child(
                col()
                    .key("verdict")
                    .w_full()
                    .gap(6.0)
                    .child(text("This computer's key is locked.").font(theme::attention()).color(theme::color(theme::GOLD)))
                    .child(text("Unlock it on the Servers page to connect.").font(k.ty.ui).color(theme::muted()).wrap()),
            )
            .child(server(s, None, k))
            .child(this_computer(s, k)),
        // Never reached: why, and where it was trying (and this computer's side,
        // which may be why).
        None if s.error.is_some() => {
            let mut never = col().w_full().gap(26.0).child(lost(s, k).key("verdict"));
            if matches!(s.target, Some(Target::Local(_))) && !s.out_of_date() {
                never = never.child(text("On this server, start it with: systemctl start yggdrasild").font(k.ty.ui).color(theme::muted()).key("start-hint"));
            }
            never.child(server(s, None, k)).child(this_computer(s, k))
        }
        None => col().child(text("Loading…").font(k.ty.ui).color(theme::muted())),
        // Data from before the connection was lost: say so, and don't vouch for it.
        Some(st) if s.error.is_some() => col()
            .w_full()
            .gap(26.0)
            .child(lost(s, k).key("verdict"))
            .child(
                text(format!(
                    "Showing the last known state, from {} ago.",
                    long_duration(now_unix().saturating_sub(s.fresh_at))
                ))
                .font(k.ty.ui)
                .color(theme::muted())
                .key("stale"),
            )
            .child(content(s, st, k, false)),
        Some(st) => content(s, st, k, true),
    };

    let page = col()
        .key("status-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec { stick_bottom: false })
        .child(col().w_full().max_w(760.0).gap(26.0).pb(24.0).child(servers_card(s, k)).child(body));
    PageView { main: page, actions: Some(refresh), inspector: None, overlays: Vec::new() }
}

/// When the Servers page needs you (no server, a locked key, a refused
/// sign-in): what, and the way there.
fn servers_card(s: &State, k: &Kit) -> El {
    let Some(why) = s.servers_action() else { return col() };
    row()
        .key("servers-action")
        .w_full()
        .gap(12.0)
        .padding(14.0)
        .center_y()
        .radius(k.radius.md)
        .fill(theme::panel())
        .border(1.0, theme::color(theme::EMBER))
        .child(rune::el().size(8.0, 8.0).radius(4.0).fill(theme::color(theme::EMBER)))
        .child(text(format!("{why} Resolve it on the Servers page.")).font(k.ty.ui).color(k.c.text_base).wrap().grow(1.0).shrink())
        .child(
            Button::new("Open Servers")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.page = crate::Page::Servers)
                .build(k)
                .key("open-servers-action"),
        )
}

/// What to say when the service can't be reached (or refuses this window).
fn lost(s: &State, k: &Kit) -> El {
    let (headline, detail) = if s.out_of_date() {
        (
            "This window is out of date.".to_owned(),
            "Restart Yggdrasil to continue.".to_owned(),
        )
    } else {
        let what = match &s.target {
            Some(Target::Ssh(to)) => to.name.clone(),
            _ => "the service".to_owned(),
        };
        (format!("Unable to connect to {what}."), s.error.clone().unwrap_or_default())
    };
    col()
        .w_full()
        .gap(6.0)
        .child(text(headline).font(theme::attention()).color(theme::color(theme::EMBER)))
        .child(text(detail).font(k.ty.ui).color(theme::muted()).wrap())
}

/// `live` is false when this is the last known state, not a current one.
fn content(s: &State, st: &AppStatus, k: &Kit, live: bool) -> El {
    let now = now_unix();
    let ago = |t: u64| format!("{} ago", short_duration(now.saturating_sub(t)));
    let files = st.files.iter().filter(|f| f.problem.is_some()).count();
    let here = s.device.iter().filter(|f| f.problem.is_some()).count();
    let mut issues = Vec::new();
    if !same_build(st) {
        issues.push("This window is from a different build than the service".to_owned());
    }
    if files > 0 {
        issues.push(format!("{} on the server {}", theme::count(files, "file", "files"), if files == 1 { "needs attention" } else { "need attention" }));
    }
    if here > 0 {
        issues.push(format!("{} on this computer {}", theme::count(here, "thing", "things"), if here == 1 { "needs attention" } else { "need attention" }));
    }
    let broken = s.extensions.iter().filter(|e| e.problem.is_some()).count();
    if broken > 0 {
        issues.push(format!("{} can't be loaded", theme::count(broken, "extension", "extensions")));
    }
    let verdict = if issues.is_empty() {
        text("All checks passed.").font(theme::attention()).color(theme::color(theme::MINT))
    } else {
        text(format!("{}.", issues.join(", and "))).font(theme::attention()).color(theme::color(theme::GOLD)).wrap()
    };

    let matches = same_build(st);
    let window = if matches {
        text(format!("Window and service are on the same build ({}).", ygg_core::BUILD_ID)).font(k.ty.ui).color(theme::muted())
    } else {
        let fix = match &s.target {
            Some(Target::Local(_)) => "Install the same build on both (on this server, its yggdrasil packages), then reopen this window.",
            _ => "Install the same build on both (on the server, its yggdrasil packages; here, the window's), then reopen this window.",
        };
        text(format!(
            "This window is build {}, but the service is build {}: they were built from different code. {fix}",
            ygg_core::BUILD_ID, st.build
        ))
        .font(k.ty.ui)
        .color(theme::color(theme::GOLD))
        .wrap()
    };
    let service = section(k, "service", "Service")
        .child(kv(k, "Version", st.version.clone()))
        .child(kv(k, "Uptime", short_duration(now.saturating_sub(st.started_at))))
        .child(kv(k, "User", format!("{} (process {})", st.user, st.pid)))
        .child(kv(
            k,
            "Active runs",
            if st.running_runs == 0 { "None".into() } else { st.running_runs.to_string() },
        ))
        .child(kv(
            k,
            "Health checks",
            format!(
                "{}, last round {}",
                if st.health_schedule.is_empty() { "?" } else { st.health_schedule.as_str() },
                st.last_health_round.map_or("not yet".into(), ago)
            ),
        ))
        .child(kv(
            k,
            "Build",
            st.build.clone(),
        ));

    let db = &st.database;
    let database = section(k, "database", "Database")
        .child(kv(k, "File", db.path.display().to_string()))
        .child(kv(k, "Size", size(db.size_bytes)))
        .child(kv(k, "Schema", format!("Version {}", db.schema_version)))
        .child(kv(k, "Hosts", format!("{} in {}", db.hosts, theme::count(db.groups as usize, "group", "groups"))))
        .child(kv(k, "Health records", db.health_records.to_string()))
        .child(kv(k, "Runs", format!("{}, with {} log events", db.runs, db.run_events)))
        .child(kv(k, "Secrets", st.secrets.to_string()));

    let a = &st.ansible;
    let mut ansible = section(k, "ansible", "Ansible")
        .child(kv(k, "ansible-core", a.core_version.clone().unwrap_or_else(|| "Not found".into())))
        .child(kv(
            k,
            "ansible.posix",
            a.posix_version.clone().unwrap_or_else(|| "Not installed: ansible-galaxy collection install ansible.posix".into()),
        ))
        .child(kv(k, "Inventory script", a.inventory_script.display().to_string()));
    if a.playbook_dirs.is_empty() {
        ansible = ansible.child(kv(k, "Playbook folders", "None yet: yggdrasil playbook dirs add <path>"));
    }
    for d in &a.playbook_dirs {
        let what = if d.exists { theme::count(d.playbooks, "playbook", "playbooks") } else { "Missing".into() };
        ansible = ansible.child(kv(k, "Playbook folder", format!("{} ({what})", d.path.display())));
    }

    let mut files = section(k, "files", "Files and permissions, on the server");
    for (i, f) in st.files.iter().enumerate() {
        files = files.child(file_row(f, k).key(format!("file-{i}")));
    }

    let top = if live { col().w_full().gap(26.0).child(verdict.key("verdict")).child(window.key("build-check")) } else { col() };
    col()
        .w_full()
        .gap(26.0)
        .child(top)
        .child(server(s, Some(st), k))
        .child(this_computer(s, k))
        .child(fleet_key(s, k))
        .child(service)
        .child(database)
        .child(ansible)
        .child(extensions(s, k))
        .child(files)
}

/// The extensions in the server's extensions folder (ADR 0010): each loaded,
/// or why it isn't.
fn extensions(s: &State, k: &Kit) -> El {
    let mut sec = section(k, "extensions", "Extensions");
    if s.extensions.is_empty() {
        return sec.child(
            text("None added. Extensions are added on the server: sudo yggdrasil-admin extensions add <folder>")
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap()
                .key("no-extensions"),
        );
    }
    for e in &s.extensions {
        let (dot, ink) = match e.problem {
            Some(_) => (theme::color(theme::GOLD), theme::color(theme::GOLD)),
            None => (theme::color(theme::MINT), k.c.text_base),
        };
        let what = match (e.version.is_empty(), e.author.is_empty()) {
            (false, false) => format!("Version {}, by {}", e.version, e.author),
            (false, true) => format!("Version {}", e.version),
            _ => String::new(),
        };
        let mut block = col().w_full().gap(3.0).py(4.0).child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(rune::el().size(8.0, 8.0).radius(4.0).fill(dot))
                .child(text(e.name.clone()).font(k.ty.ui).color(ink).w(210.0))
                .child(text(what).font(k.ty.ui).color(theme::muted()).wrap().shrink()),
        );
        block = match &e.problem {
            Some(problem) => block.child(text(format!("Not loaded: {problem}.")).font(k.ty.text_xsmall).color(k.c.text_base).wrap().pl(18.0)),
            None if !e.about.is_empty() => block.child(text(e.about.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap().pl(18.0)),
            None => block,
        };
        sec = sec.child(block.key(format!("extension-{}", e.id)));
    }
    sec
}

/// Yggdrasil's own key (docs/adr/0006): which hosts log in with it, and making,
/// placing and rotating it.
fn fleet_key(s: &State, k: &Kit) -> El {
    let mut sec = section(k, "fleet", "Yggdrasil's key");
    let Some(fl) = &s.fleet else {
        return sec.child(text("Not reported by this version of the service.").font(k.ty.ui).color(theme::muted()));
    };
    let name = |ip: &std::net::IpAddr| s.hosts.iter().find(|h| h.ip == *ip).map_or_else(|| ip.to_string(), crate::hosts::short_name);
    let list = |ips: &[std::net::IpAddr]| ips.iter().map(name).collect::<Vec<_>>().join(", ");
    let Some(key) = &fl.key else {
        sec = sec.child(
            text("Yggdrasil has no key yet. One is created the first time it's added to a host, or you can create it now.")
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap(),
        );
        if !s.can_admin() {
            return sec;
        }
        return sec.child(
            row().pt(4.0).child(
                Button::new("Create key")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| s.send(Cmd::MakeFleetKey))
                    .build(k)
                    .key("fleet-make"),
            ),
        );
    };
    sec = sec
        .child(kv(k, "Key", key.name.clone()))
        .child(kv(k, "Fingerprint", key.fingerprint.clone()))
        .child(kv(k, "Created", ygg_core::abom::date(key.created_at)))
        .child(kv(
            k,
            "Used by",
            if fl.on_key.is_empty() { "No host yet".to_owned() } else { format!("{}: {}", theme::count(fl.on_key.len(), "host", "hosts"), list(&fl.on_key)) },
        ));
    if let Some(old) = &fl.previous {
        sec = sec.child(kv(k, "Replaces", format!("{}, {}", old.name, old.fingerprint)));
        if !fl.waiting.is_empty() {
            sec = sec.child(kv(k, "Waiting to move", format!("{}: each moves when it next answers a health check", list(&fl.waiting))));
        }
    }
    if !fl.other.is_empty() {
        sec = sec.child(kv(k, "Using other keys", list(&fl.other)));
    }
    if !s.can_admin() {
        return sec;
    }
    let mut buttons = row().gap(8.0).pt(4.0);
    if !fl.other.is_empty() {
        let others = fl.other.clone();
        buttons = buttons.child(
            Button::new("Add to remaining hosts")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| s.send(Cmd::InstallFleetKey { ips: others.clone(), password: None, via: None }))
                .build(k)
                .help("Signs in to each with the key it uses now, adds Yggdrasil's key, and checks that it signs in.")
                .key("fleet-install"),
        );
    }
    let rotating = fl.previous.is_some();
    buttons = buttons.child(
        Button::new(if rotating { "Resume rotation" } else { "Rotate key…" })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| if rotating { s.send(Cmd::RotateFleetKey) } else { s.rotate_confirm = true })
            .build(k)
            .key("fleet-rotate"),
    );
    sec.child(buttons)
}

/// "Rotate Yggdrasil's key?"
pub fn dialogs(s: &State, k: &Kit, layer: &mut Vec<El>) {
    if !s.rotate_confirm {
        return;
    }
    let n = s.fleet.as_ref().map_or(0, |f| f.on_key.len());
    let body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            text(format!(
                "Creates a new key and moves {} to it: adds the new key to each, checks that it signs in, then removes the old one. \
                 A host that's off keeps the old key until it next answers; the old key is deleted once none uses it. \
                 Nothing else on the hosts is touched.",
                theme::count(n, "host", "hosts")
            ))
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
                .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.rotate_confirm = false).build(k).key("rotate-cancel"))
                .child(
                    Button::new("Rotate")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut State| {
                            s.rotate_confirm = false;
                            s.send(Cmd::RotateFleetKey);
                        })
                        .build(k)
                        .key("rotate-go"),
                ),
        );
    Dialog::new("rotate-confirm", "Rotate Yggdrasil's key?")
        .open(true)
        .fit()
        .width(440.0)
        .on_close(|s: &mut State| s.rotate_confirm = false)
        .child(body)
        .build(k, layer);
}

/// Which server this window is connected to, and as whom (docs/adr/0001).
/// Shown even when it can't be reached: that's when it matters most.
fn server(s: &State, st: Option<&AppStatus>, k: &Kit) -> El {
    let mut server = section(k, "server", "Server");
    server = match &s.target {
        Some(Target::Ssh(to)) => server.child(kv(k, "Name", to.name.clone())).child(kv(
            k,
            "Address",
            match to.port {
                Some(port) => format!("{}, port {port}", to.destination),
                None => to.destination.clone(),
            },
        )),
        Some(Target::Local(socket)) => server.child(kv(k, "Name", "This computer")).child(kv(k, "Socket", socket.display().to_string())),
        None => server.child(kv(k, "Name", "None configured")),
    };
    if let Some(st) = st.filter(|st| !st.hostname.is_empty()) {
        let machine = if st.os.is_empty() { st.hostname.clone() } else { format!("{}, {}", st.hostname, st.os) };
        server = server.child(kv(k, "Machine", machine));
    }
    match (&s.target, &s.me) {
        (Some(Target::Ssh(to)), (device, role)) => {
            // Unknown until the server has answered once.
            if let Some(device) = device {
                server = server.child(kv(k, "Signed in as", format!("{device} ({}: {})", crate::hosts::capitalise(role.label()), allows(*role))));
            }
            let key = to.identity.as_deref().map_or_else(|| "Whatever ssh offers (its agent or default keys)".to_owned(), crate::servers::home_short);
            server = server.child(kv(k, "Device key", key));
        }
        (Some(Target::Local(_)), _) => server = server.child(kv(k, "Signed in as", "The service's own user, so everything is allowed")),
        (None, _) => {}
    }
    server.child(
        row().pt(4.0).child(
            Button::new("Manage servers…")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.page = crate::Page::Servers)
                .build(k)
                .help("Switch to another server, or add one")
                .key("open-servers"),
        ),
    )
}

/// What a role may do, in the words of the glossary.
fn allows(role: Role) -> &'static str {
    match role {
        Role::Viewer => "read-only access",
        Role::Operator => "can run playbooks, checks and scans",
        Role::Admin => "full access",
    }
}

/// What this window needs here to reach the server (docs/adr/0008): the saved
/// servers, the device key, the server's host key. Nothing for a window on the
/// server itself.
fn this_computer(s: &State, k: &Kit) -> El {
    if s.device.is_empty() {
        return col();
    }
    let mut sec = section(k, "this-computer", "This computer").child(
        text("Files this window needs to connect to the server.").font(k.ty.text_small).color(theme::muted()).wrap(),
    );
    for (i, f) in s.device.iter().enumerate() {
        sec = sec.child(file_row(f, k).key(format!("device-{i}")));
    }
    sec
}

fn file_row(f: &FileCheck, k: &Kit) -> El {
    let (dot, label_color) = match (&f.problem, &f.note) {
        (Some(_), _) => (theme::color(theme::GOLD), theme::color(theme::GOLD)),
        // Nothing there, and nothing needed ("Not configured", no key picked).
        (None, Some(_)) if f.mode.is_none() => (theme::muted(), k.c.text_base),
        // There and right; a note only adds detail ("Has 198.51.100.2's key").
        (None, _) => (theme::color(theme::MINT), k.c.text_base),
    };
    let mode = f.mode.map_or("—".into(), |m| format!("{m:o}"));
    let mut block = col().w_full().gap(3.0).py(4.0).child(
        row()
            .w_full()
            .gap(10.0)
            .center_y()
            .child(rune::el().size(8.0, 8.0).radius(4.0).fill(dot))
            .child(text(f.label.clone()).font(k.ty.ui).color(label_color).w(210.0))
            .child(text(mode).font(k.ty.ui).color(theme::muted()).w(44.0))
            .child(text(crate::servers::home_short(&f.path)).font(k.ty.ui).color(theme::muted()).wrap_anywhere().shrink()),
    );
    if let Some(problem) = &f.problem {
        block = block.child(text(problem.clone()).font(k.ty.text_xsmall).color(k.c.text_base).wrap().pl(18.0));
        if let Some(fix) = &f.fix {
            block = block.child(
                text(fix.clone())
                    .font(k.ty.mono)
                    .color(theme::color(theme::LICHEN))
                    .selectable(true)
                    .selection_color(k.selection())
                    .wrap_anywhere()
                    .pl(18.0),
            );
        }
    }
    if let Some(note) = &f.note {
        block = block.child(text(note.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap().pl(18.0));
    }
    block
}

fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b => format!("{} KB", b.div_ceil(1024)),
    }
}

/// A label and its value side by side (the page is wide; values sit next to
/// their labels instead of at the far edge).
fn kv(k: &Kit, label: &str, value: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(16.0)
        .child(text(label.to_owned()).font(k.ty.ui).color(theme::muted()).w(180.0))
        .child(text(value.into()).font(k.ty.ui).color(k.c.text_base).wrap_anywhere().shrink())
}

/// The window and the service were built from the same source.
pub fn same_build(st: &AppStatus) -> bool {
    st.build == ygg_core::BUILD_ID && st.protocol == PROTOCOL_VERSION
}
