//! ABOM: what's on each host (kernel, OS, every installed package with its
//! version, open ports) and how exposed it is (SSH settings, firewall,
//! kernel waiting for a reboot, certificates), from an on-demand scan.

use std::borrow::Cow;
use std::net::IpAddr;

use rune::{Align, Color, El, ScrollSpec, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Cell, ControlSize, Kit, Table, TableColumn, TableState, TextInput};
use ygg_core::abom::{Abom, AbomSummary, CERT_WARN_DAYS, Port, SshConfig, date, is_container, machine_kind};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::run::{RunId, RunRecord, RunStatus};

use crate::data::Cmd;
use crate::{PageView, State, status_text, theme};

impl State {
    /// Shows one host's ABOM (fetches its package list).
    pub fn select_abom(&mut self, ip: IpAddr) {
        self.abom_table.select(ip.to_string());
        if self.abom_detail.as_ref().is_some_and(|a| a.ip == ip) {
            return;
        }
        self.abom_detail = None;
        self.abom_rows.clear();
        self.packages_table = TableState::new();
        self.send(Cmd::LoadAbom(ip));
    }

    /// Re-filters the package list after the search text or the host changed.
    pub fn filter_packages(&mut self) {
        let needle = self.abom_filter.text.trim().to_lowercase();
        self.abom_rows = match &self.abom_detail {
            Some(a) => a
                .packages
                .iter()
                .enumerate()
                .filter(|(_, p)| needle.is_empty() || p.name.to_lowercase().contains(&needle) || p.version.contains(&needle))
                .map(|(i, _)| i)
                .collect(),
            None => Vec::new(),
        };
    }

    pub fn scan_abom(&mut self, ip: Option<IpAddr>) {
        if self.abom_scanning.is_none() {
            self.abom_scanning = Some(ip);
            self.send(Cmd::AbomScan(ip));
        }
    }

    pub fn abom_selected(&self) -> Option<IpAddr> {
        self.abom_table.selected().next()?.parse().ok()
    }

    /// Being scanned right now: from this window, the CLI, or a playbook.
    pub fn abom_busy(&self, ip: IpAddr) -> bool {
        self.abom_scanning.is_some_and(|t| t.is_none_or(|i| i == ip))
            || self.runs.iter().any(|r| r.status == RunStatus::Running && scan_covers(r, ip))
    }

    /// The latest scan run that covered this host (its log).
    fn last_scan(&self, ip: IpAddr) -> Option<&RunRecord> {
        self.runs.iter().filter(|r| scan_covers(r, ip)).max_by_key(|r| r.id)
    }
}

fn scan_covers(r: &RunRecord, ip: IpAddr) -> bool {
    r.kind.scan_target().is_some_and(|t| t.is_none_or(|ips| ips.contains(&ip)))
}

/// What the machine is, from the scan; older scans fall back to the health
/// check's container detection.
fn kind(s: &State, ip: IpAddr, virt: Option<&str>) -> Option<String> {
    match virt {
        Some(v) => Some(machine_kind(v)),
        None => s.health.get(&ip).and_then(|h| h.container.as_deref()).map(machine_kind),
    }
}

fn container(s: &State, ip: IpAddr, virt: Option<&str>) -> bool {
    match virt {
        Some(v) => is_container(v),
        None => s.health.get(&ip).is_some_and(|h| h.container.is_some()),
    }
}

/// A container runs on its host's kernel; say so.
fn kernel_text(s: &State, ip: IpAddr, virt: Option<&str>, kernel: Option<&str>) -> String {
    let k = kernel.unwrap_or("").to_owned();
    if !k.is_empty() && container(s, ip, virt) { format!("{k} (host's)") } else { k }
}

fn ports_text(a: &AbomSummary) -> String {
    let exposed = a.exposed();
    format!("{exposed} network, {} local", a.ports.len() - exposed)
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let scanning_all = s.abom_scanning == Some(None);
    let scan_all = Button::new(if scanning_all { "Scanning…" } else { "Scan all" })
        .variant(if scanning_all { ButtonVariant::Loading } else { ButtonVariant::Neutral })
        .disabled(s.abom_scanning.is_some())
        .on_press(|s: &mut State| s.scan_abom(None))
        .build(k)
        .key("abom-scan-all");

    // One line saying how current it is and how exposed things are.
    let hosts: Vec<&AbomSummary> = s.abom.iter().filter(|a| a.ip != ygg_core::appbom::APP_IP).collect();
    let summary = if hosts.is_empty() {
        text("Not scanned yet. Scan all reads every host's kernel, OS, installed packages, open ports, SSH settings, firewall and certificates. It's read-only.")
            .font(k.ty.body)
            .color(theme::muted())
            .wrap()
    } else {
        let oldest = hosts.iter().map(|a| a.scanned_at).min().unwrap_or(0);
        let exposed: usize = hosts.iter().map(|a| a.exposed()).sum();
        let warnings: usize = hosts.iter().map(|a| a.warnings).sum();
        let flagged = hosts.iter().filter(|a| a.warnings > 0).count();
        let findings = if warnings == 0 {
            "No security findings.".to_owned()
        } else {
            format!("{} to look at on {}.", theme::count(warnings, "finding", "findings"), theme::count(flagged, "host", "hosts"))
        };
        text(format!(
            "{} scanned, the oldest {} ago. {} open to the network across them. {findings}",
            theme::count(hosts.len(), "host", "hosts"),
            short_duration(now_unix().saturating_sub(oldest)),
            theme::count(exposed, "port", "ports"),
        ))
        .font(k.ty.body)
        .color(theme::muted())
        .wrap()
    };

    let mut main = col().w_full().grow(1.0).min_h(0.0).gap(14.0).child(summary.key("abom-summary"));
    if !s.abom.is_empty() {
        main = main.child(hosts_table(s, k)).child(detail(s, k));
    }
    // The last Scan all (from the runs list), else the newest scan of any host.
    let last_all = s
        .runs
        .iter()
        .filter(|r| matches!(r.kind, ygg_core::run::RunKind::AbomScan { ip: None, .. }))
        .filter_map(|r| r.finished_at)
        .max()
        .or_else(|| s.abom.iter().filter(|a| a.ip != ygg_core::appbom::APP_IP).map(|a| a.scanned_at).max());
    let actions = crate::with_last_ran(k, "Last full scan", last_all, if s.can_operate() { scan_all } else { rune::el() });
    PageView { main, actions: Some(actions), inspector: None, overlays: Vec::new() }
}

fn hosts_table(s: &State, k: &Kit) -> El {
    let kit = k.clone();
    let table = Table::new(
        |s: &State| &s.abom_table,
        |s: &mut State| &mut s.abom_table,
        |s: &State| s.abom.len(),
        |s: &State, i| Cow::Owned(s.abom[i].ip.to_string()),
    )
    .name("ABOM")
    // Fits a 1320-point window; wider ones give the extra to host and kernel.
    .style(theme::table_style(k))
    .column(TableColumn::new("host", "Host").flex(3.0).min(210.0))
    .column(TableColumn::new("kind", "Type").width(120.0))
    .column(TableColumn::new("os", "OS").width(176.0))
    .column(TableColumn::new("kernel", "Kernel").flex(2.0).min(160.0))
    .column(TableColumn::new("packages", "Packages").width(80.0).align(Align::End))
    .column(TableColumn::new("ports", "Open ports").width(160.0))
    .column(TableColumn::new("findings", "Findings").width(116.0))
    .column(TableColumn::new("scan", "Scan").width(104.0))
    .cell(move |s: &State, i, col| {
        let a = &s.abom[i];
        let app = a.ip == ygg_core::appbom::APP_IP;
        match col {
            "host" => Cell::text(s.host_label(&a.ip.to_string())),
            // Yggdrasil itself: no machine type, ports, findings or scan of its own.
            "kind" if app => Cell::text("App"),
            "ports" | "findings" if app => Cell::text(""),
            "scan" if app => Cell::text("This build").muted(),
            "kind" => Cell::text(kind(s, a.ip, a.virtualization.as_deref()).unwrap_or_default()),
            // "Fedora Linux 43 (Server Edition)" -> "Fedora Linux 43"; the full name is below.
            "os" => Cell::text(a.os.as_deref().map(|o| o.split(" (").next().unwrap_or(o).to_owned()).unwrap_or_default()).muted(),
            "kernel" => Cell::text(kernel_text(s, a.ip, a.virtualization.as_deref(), a.kernel.as_deref())),
            "packages" => Cell::text(a.packages.to_string()),
            "ports" => Cell::text(ports_text(a)).muted(),
            "scan" if s.abom_busy(a.ip) => Cell::el(status_text(&kit, theme::color(theme::GLACIER), "Scanning")),
            "scan" if a.unreached.is_some() => Cell::el(status_text(&kit, theme::color(theme::GOLD), "Not reached")),
            "scan" if a.error.is_some() => Cell::el(status_text(&kit, theme::color(theme::GOLD), "Scan problem")),
            "scan" => Cell::el(status_text(
                &kit,
                theme::color(theme::MINT),
                &format!("{} ago", short_duration(now_unix().saturating_sub(a.scanned_at))),
            )),
            _ if !a.security => Cell::text(if a.error.is_some() { "" } else { "Not checked" }).muted(),
            _ if a.warnings == 0 && a.accepted > 0 => Cell::text(format!("{} accepted", a.accepted)).muted(),
            _ if a.warnings == 0 => Cell::el(status_text(&kit, theme::color(theme::MINT), "None")),
            _ => Cell::el(status_text(&kit, theme::color(theme::GOLD), &format!("{} to look at", a.warnings))),
        }
    })
    .on_select(|s: &mut State, id, _| {
        if let Ok(ip) = id.parse() {
            s.select_abom(ip);
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);
    col()
        .key("abom-frame")
        .w_full()
        // Whole rows only (up to 10, more scroll), so none is cut in half at the edge.
        .h(((s.abom.len().min(10) as f32 + 1.0) * 28.0 + 8.0).max(90.0))
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(table)
}

fn detail(s: &State, k: &Kit) -> El {
    let frame = col().key("abom-detail").w_full().grow(1.0).min_h(0.0);
    let Some(ip) = s.abom_selected() else {
        return frame.child(text("Pick a host to see its security findings, open ports and every installed package.").font(k.ty.ui).color(theme::muted()));
    };
    let Some(a) = s.abom_detail.as_ref().filter(|a| a.ip == ip) else {
        return frame.child(text("Loading…").font(k.ty.ui).color(theme::muted()));
    };

    let scanning_this = s.abom_busy(ip);
    let log = s.last_scan(ip).map(|r| {
        let id: RunId = r.id;
        Button::new("Scan log")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| {
                s.page = crate::Page::Runs;
                s.select_run(id);
            })
            .build(k)
            .key("abom-scan-log")
    });
    let facts = row()
        .w_full()
        .gap(18.0)
        .center_y()
        .child(text(s.host_label(&ip.to_string())).font(k.ty.body_medium).color(k.c.text_base))
        .child(text(kind(s, ip, a.virtualization.as_deref()).unwrap_or_default()).font(k.ty.ui).color(k.c.text_base))
        .child(text(a.os.clone().unwrap_or_default()).font(k.ty.ui).color(theme::muted()))
        .child(
            text(format!("Kernel {}", kernel_text(s, ip, a.virtualization.as_deref(), a.kernel.as_deref())))
                .font(k.ty.ui)
                .color(theme::muted()),
        )
        .child(text(a.arch.clone().unwrap_or_default()).font(k.ty.ui).color(theme::muted()))
        .child(row().grow(1.0))
        .child(if ip == ygg_core::appbom::APP_IP {
            text("From the running build").font(k.ty.ui).color(theme::muted())
        } else if scanning_this {
            status_text(k, theme::color(theme::GLACIER), "Scanning")
        } else {
            text(format!("Scanned {} ago", short_duration(now_unix().saturating_sub(a.scanned_at))))
                .font(k.ty.ui)
                .color(theme::muted())
        })
        .child(log.filter(|_| ip != ygg_core::appbom::APP_IP).unwrap_or_else(row))
        .child(if ip == ygg_core::appbom::APP_IP || !s.can_operate() {
            // Yggdrasil itself isn't scanned: it's read from this build.
            row()
        } else {
            Button::new(if scanning_this { "Scanning…" } else { "Scan this host" })
                .variant(if scanning_this { ButtonVariant::Loading } else { ButtonVariant::Outline })
                .control_size(ControlSize::Small)
                .disabled(s.abom_scanning.is_some() || scanning_this)
                .on_press(move |s: &mut State| s.scan_abom(Some(ip)))
                .build(k)
                .key("abom-scan-one")
        });
    let mut head = col().w_full().gap(4.0).child(facts);
    if let Some(u) = &a.unreached {
        let ago = short_duration(now_unix().saturating_sub(u.at));
        head = head.child(
            text(format!("The scan {ago} ago didn't reach it: {}. What's shown is from the last scan that did.", u.error))
                .font(k.ty.ui)
                .color(theme::color(theme::GOLD))
                .wrap(),
        );
    }
    if let Some(e) = &a.error {
        head = head.child(text(format!("This scan had a problem: {e}")).font(k.ty.ui).color(theme::color(theme::GOLD)).wrap());
    }

    frame
        .gap(12.0)
        .child(head)
        .child(row().w_full().grow(1.0).min_h(0.0).gap(14.0).child(security_panel(s, a, k)).child(packages_panel(s, a, k)))
}

/// Yggdrasil's own entry: what it is, the tools it runs, and how its
/// libraries fared in the last vulnerability check.
fn app_panel(s: &State, a: &Abom, k: &Kit) -> El {
    let (gold, mint, base, muted) = (theme::color(theme::GOLD), theme::color(theme::MINT), k.c.text_base, theme::muted());
    let mut list = col()
        .w_full()
        .gap(6.0)
        .px(14.0)
        .pb(14.0)
        .child(first_section(k, "Yggdrasil itself"))
        .child(text("Every library compiled into the service, CLI and window (from the Cargo.lock it was built from), and the tools it runs. It's read from the running build, so there's nothing to scan.").font(k.ty.ui).color(muted).wrap());
    let libs = a.packages.iter().filter(|p| p.arch != "tool").count();
    let from = |src: &str| a.packages.iter().filter(|p| p.arch == src).count();
    list = list.child(setting(
        k,
        "Libraries",
        format!("{libs}: {} from crates.io, {} from git, {} its own", from("crates.io"), from("git"), from("workspace")),
        base,
    ));
    list = list.child(section(k, "Tools"));
    for p in a.packages.iter().filter(|p| p.arch == "tool") {
        list = list.child(setting(k, &p.name, p.version.clone(), base));
    }
    list = list.child(section(k, "Vulnerabilities"));
    match s.vulns.iter().find(|v| v.ip == ygg_core::appbom::APP_IP) {
        None => list = list.child(text("Not checked yet: Vulnerabilities → Check now includes these libraries.").font(k.ty.ui).color(muted).wrap()),
        Some(v) => {
            let counted = v.findings.iter().filter(|f| f.counts()).count();
            let when = short_duration(now_unix().saturating_sub(v.checked_at));
            list = list.child(if counted == 0 {
                dot_line(k, mint, base, format!("No Critical or High in its crates.io libraries (OSV.dev, {when} ago)"))
            } else {
                dot_line(k, gold, base, format!("{counted} Critical or High in its libraries: see the Vulnerabilities tab ({when} ago)"))
            });
        }
    }
    col()
        .key("abom-security")
        .w_frac(0.45)
        .h_full()
        .min_h(0.0)
        .radius(k.radius.md)
        .fill(theme::panel())
        .clip_rounded(k.radius.md)
        .child(col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(list))
}

/// A small heading inside the security panel, with a line running from it to
/// the panel's edge.
fn section(k: &Kit, title: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(10.0)
        .center_y()
        .pt(14.0)
        .child(text(title.into()).font(k.ty.ui_medium).color(k.c.text_base))
        .child(el().h(1.0).grow(1.0).fill(theme::color(theme::LINE)))
}

/// The panel's first heading, without the line.
fn first_section(k: &Kit, title: impl Into<String>) -> El {
    text(title.into()).font(k.ty.ui_medium).color(k.c.text_base).pt(12.0)
}

/// A coloured dot and text that wraps.
fn dot_line(k: &Kit, dot: Color, ink: Color, msg: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(8.0)
        .child(el().size(8.0, 8.0).radius(4.0).fill(dot).mt(5.0))
        .child(text(msg.into()).font(k.ty.ui).color(ink).wrap().grow(1.0).shrink())
}

/// "Label    value" with the label muted.
fn setting(k: &Kit, label: &str, value: impl Into<String>, ink: Color) -> El {
    row()
        .w_full()
        .gap(10.0)
        .child(text(label.to_owned()).font(k.ty.ui).color(theme::muted()).w(130.0))
        .child(text(value.into()).font(k.ty.ui).color(ink).wrap().grow(1.0).shrink())
}

fn on(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

fn root_login(v: Option<&str>) -> &'static str {
    match v.unwrap_or("") {
        "yes" => "allowed, with a password too",
        "prohibit-password" | "without-password" => "keys only",
        "forced-commands-only" => "forced commands only",
        "no" => "not allowed",
        _ => "unknown",
    }
}

fn ssh_rows(k: &Kit, ssh: &SshConfig) -> Vec<El> {
    let gold = theme::color(theme::GOLD);
    let base = k.c.text_base;
    let passwords = on(&ssh.password_authentication) || on(&ssh.kbd_interactive_authentication);
    let root = root_login(ssh.permit_root_login.as_deref());
    let root_ink = if on(&ssh.permit_root_login) && passwords { gold } else { base };
    let ports = ssh.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    vec![
        setting(k, "Password logins", if passwords { "allowed" } else { "not allowed, keys only" }, if passwords { gold } else { base }),
        setting(k, "Root login", root, root_ink),
        setting(k, "Empty passwords", if on(&ssh.permit_empty_passwords) { "allowed" } else { "not allowed" }, if on(&ssh.permit_empty_passwords) { gold } else { base }),
        setting(k, "X11 forwarding", if on(&ssh.x11_forwarding) { "on" } else { "off" }, base),
        setting(k, "Listens on port", if ports.is_empty() { "22".into() } else { ports }, base),
        text(format!("Read with {}", ssh.source)).font(k.ty.text_xsmall).color(theme::muted()),
    ]
}

/// Yggdrasil's playbook that turns SSH password logins off: the password findings' fix.
pub const PASSWORDS_PLAYBOOK: &str = "turn-off-ssh-password-logins.yaml";

/// A finding's fix, where Yggdrasil has one and this window may run it: for
/// the password findings, the playbook that turns password logins off, its
/// run form opened for this host (with Dry run there to try it first).
fn fix_button(s: &State, k: &Kit, ip: std::net::IpAddr, finding: &str) -> El {
    let fixable = matches!(finding, "ssh-passwords" | "ssh-root-password");
    let playbook = s.playbooks.iter().find(|p| p.builtin && p.path.file_name().is_some_and(|n| n == PASSWORDS_PLAYBOOK));
    let (true, true, Some(p)) = (fixable, s.can_operate(), playbook) else { return rune::el().key("fix-finding") };
    let (label, path) = (p.title.clone().unwrap_or_else(|| "Turn off SSH password logins".into()), p.path.clone());
    let button = Button::new("Turn off…")
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State| crate::playbooks::open_run_dialog(s, label.clone(), path.clone(), ip))
        .build(k)
        .help("Turn off SSH password logins on this host (its form has Dry run, to see what it would do first)")
        .key("button");
    row().key("fix-finding").child(button)
}

/// Findings, then SSH, firewall, kernel, certificates and open ports.
fn security_panel(s: &State, a: &Abom, k: &Kit) -> El {
    let (gold, mint, base, muted) = (theme::color(theme::GOLD), theme::color(theme::MINT), k.c.text_base, theme::muted());
    let now = now_unix();
    let mut list = col().w_full().gap(6.0).px(14.0).pb(14.0);
    if a.ip == ygg_core::appbom::APP_IP {
        return app_panel(s, a, k);
    }

    // What needs looking at first, then what the scan couldn't check.
    let checked = a.ssh.is_some() || a.firewall.is_some();
    // Accepted ones after the rest, quietly, with their note.
    let (accepted, warnings): (Vec<_>, Vec<_>) = a
        .findings(now)
        .into_iter()
        .filter(|f| f.warn)
        .partition(|f| s.acceptance(a.ip, &ygg_core::accept::finding(&f.key)).is_some());
    list = list.child(first_section(k, "Findings"));
    if !checked {
        list = list.child(text("This scan is from before the security checks existed. Scan this host to run them.").font(k.ty.ui).color(muted).wrap());
    } else if warnings.is_empty() {
        list = list.child(dot_line(k, mint, base, "Nothing to look at"));
    }
    for f in &warnings {
        list = list.child(
            row()
                .key(format!("finding-{}", f.key))
                .w_full()
                .gap(8.0)
                .items_start()
                .child(dot_line(k, gold, base, f.text.clone()).grow(1.0).shrink())
                .child(fix_button(s, k, a.ip, &f.key))
                .child(crate::accepted::button(s, k, "accept-finding".into(), a.ip, ygg_core::accept::finding(&f.key), f.text.clone())),
        );
    }
    for f in &accepted {
        if let Some(acc) = s.acceptance(a.ip, &ygg_core::accept::finding(&f.key)) {
            list = list.child(
                col()
                    .key(format!("accepted-{}", f.key))
                    .w_full()
                    .gap(2.0)
                    .child(dot_line(k, theme::color(theme::MOSS), base, f.text.clone()))
                    .child(crate::accepted::note(s, k, acc, "accepted-note".into()).pl(16.0)),
            );
        }
    }
    for n in &a.notes {
        list = list.child(text(n.clone()).font(k.ty.text_xsmall).color(muted).wrap());
    }

    if checked {
        list = list.child(section(k, "SSH server"));
        match &a.ssh {
            Some(ssh) => {
                for r in ssh_rows(k, ssh) {
                    list = list.child(r);
                }
            }
            None => list = list.child(text("Not readable from this login.").font(k.ty.ui).color(muted)),
        }

        list = list.child(section(k, "Firewall"));
        if let Some(fw) = &a.firewall {
            let name = match fw.kind.as_str() {
                "none" => "None running",
                "pve-firewall" => "Proxmox firewall",
                other => other,
            };
            list = list.child(setting(k, "Running", name, if fw.kind == "none" { gold } else { base }));
            for d in &fw.details {
                list = list.child(text(d.clone()).font(k.ty.ui).color(muted).wrap());
            }
        }

        list = list.child(section(k, "Kernel"));
        if container(s, a.ip, a.virtualization.as_deref()) {
            list = list.child(setting(k, "Running", kernel_text(s, a.ip, a.virtualization.as_deref(), a.kernel.as_deref()), base));
        } else {
            let running = a.kernel.clone().unwrap_or_default();
            list = list.child(setting(k, "Running", running.clone(), base));
            match &a.kernel_installed {
                Some(i) if *i == running => list = list.child(setting(k, "Newest installed", "the same, nothing waiting for a reboot", base)),
                Some(i) => list = list.child(setting(k, "Newest installed", format!("{i}, waiting for a reboot"), gold)),
                None => list = list.child(setting(k, "Newest installed", "not found in /boot", muted)),
            }
        }

        list = list.child(section(k, "Certificates"));
        if a.certs.is_empty() {
            let none = if a.notes.iter().any(|n| n.contains("openssl")) { "Not checked" } else { "No TLS on any listening port" };
            list = list.child(text(none).font(k.ty.ui).color(muted));
        }
        for c in &a.certs {
            let left = c.not_after as i64 - now as i64;
            let (when, ink) = if left <= 0 {
                (format!("expired {}", date(c.not_after)), gold)
            } else if (left as u64) < CERT_WARN_DAYS * 86_400 {
                (format!("expires {}, in {} days", date(c.not_after), left / 86_400), gold)
            } else {
                (format!("expires {}", date(c.not_after)), base)
            };
            let from = if c.self_signed() { "self-signed".to_owned() } else { format!("issued by {}", crate::certs::issued_by_in_full(s, c)) };
            list = list.child(
                col()
                    .key(format!("cert-{}", c.port))
                    .w_full()
                    .gap(2.0)
                    .child(setting(k, &format!("Port {}", c.port), format!("{}, {when}", c.name()), ink))
                    .child(text(from).font(k.ty.text_xsmall).color(muted).pl(140.0).wrap()),
            );
        }
    }

    list = list.child(ports_section(a, k));
    col()
        .key("abom-security")
        .w_frac(0.45)
        .h_full()
        .min_h(0.0)
        .radius(k.radius.md)
        .fill(theme::panel())
        .clip_rounded(k.radius.md)
        .child(col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(list))
}

fn ports_section(a: &Abom, k: &Kit) -> El {
    let mut ports: Vec<&Port> = a.ports.iter().collect();
    // Network-reachable first: they're the ones that matter for security.
    ports.sort_by_key(|p| (p.local_only(), p.port, p.proto.clone()));
    let exposed = ports.iter().filter(|p| !p.local_only()).count();

    let mut list = col()
        .key("abom-ports")
        .w_full()
        .gap(4.0)
        .child(section(k, format!("Open ports: {exposed} on the network, {} local only", ports.len() - exposed)).pb(4.0));
    for p in &ports {
        let (ink, reach) = if p.local_only() { (theme::muted(), "local only") } else { (k.c.text_base, "network") };
        list = list.child(
            row()
                .key(format!("port-{}-{}-{}", p.proto, p.port, p.address))
                .w_full()
                .gap(10.0)
                .child(text(format!("{} {}", p.port, p.proto)).font(k.ty.ui).color(ink).w(84.0))
                .child(text(reach).font(k.ty.text_xsmall).color(ink).w(70.0))
                .child(text(p.process.clone().unwrap_or_default()).font(k.ty.ui).color(ink).w(130.0).shrink())
                .child(text(p.address.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap_anywhere().shrink()),
        );
    }
    if ports.is_empty() {
        list = list.child(text("Nothing listening.").font(k.ty.ui).color(theme::muted()));
    }
    list
}

fn packages_panel(s: &State, a: &Abom, k: &Kit) -> El {
    let table = Table::new(
        |s: &State| &s.packages_table,
        |s: &mut State| &mut s.packages_table,
        |s: &State| s.abom_rows.len(),
        |s: &State, i| Cow::Owned(s.abom_rows[i].to_string()),
    )
    .name("Packages")
    .style(theme::table_style(k))
    .column(TableColumn::new("name", "Package").flex(3.0).min(140.0))
    .column(TableColumn::new("version", "Version").flex(3.0).min(120.0))
    .column(TableColumn::new("arch", "Arch").width(70.0))
    .cell(|s: &State, i, col| {
        let Some(p) = s.abom_detail.as_ref().and_then(|a| a.packages.get(s.abom_rows[i])) else { return Cell::text("") };
        match col {
            "name" => Cell::text(p.name.clone()),
            "version" => Cell::text(p.version.clone()),
            _ => Cell::text(p.arch.clone()).muted(),
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);

    let search = TextInput::new(&s.abom_filter)
        .label("Find a package")
        .placeholder("Find a package (e.g. openssl)")
        .on_edit(|s: &mut State| &mut s.abom_filter)
        .on_change(|s: &mut State, _| s.filter_packages())
        .build(k)
        .w_full()
        .key("abom-filter");

    let shown = if s.abom_filter.text.trim().is_empty() {
        format!("{} installed ({})", theme::count(a.packages.len(), "package", "packages"), a.package_manager.as_deref().unwrap_or("no package manager found"))
    } else {
        format!("{} of {} match", s.abom_rows.len(), a.packages.len())
    };

    col()
        .key("abom-packages")
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .gap(8.0)
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .child(
            col()
                .w_full()
                .gap(8.0)
                .px(14.0)
                .pt(12.0)
                .child(text(shown).font(k.ty.ui_medium).color(k.c.text_base))
                .child(search),
        )
        .child(table)
}
