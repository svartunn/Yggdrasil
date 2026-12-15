//! Security → Certificates: every certificate Yggdrasil knows of, the ones
//! hosts serve on their own ports (from their latest scans) and the names the
//! server watches (docs/workflows/certificates.md), soonest to expire first.

use std::borrow::Cow;
use std::net::IpAddr;

use rune::{Color, El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit, Table, TableColumn, TextInput};
use ygg_core::abom::{CERT_WARN_DAYS, Cert, common_name, date};
use ygg_core::cert::{DEFAULT_PORT, Watched};
use ygg_core::health::{now_unix, short_duration};
use ygg_ipc::CertList;

use crate::data::Cmd;
use crate::{Page, PageView, SecurityTab, State, field, rows as cells, section, status_text, theme};

/// Yggdrasil's playbook that renews a host's certificates: a host row's Renew….
pub const RENEW_PLAYBOOK: &str = "renew-certificates.yaml";

/// Yggdrasil's playbooks for your CA: a host gets a certificate from it, or
/// trusts it.
pub const GET_CERT_PLAYBOOK: &str = "get-certificate-from-yggdrasil-ca.yaml";
pub const TRUST_CA_PLAYBOOK: &str = "trust-yggdrasil-ca.yaml";

/// How many of what it issued the section lists (newest first).
const ISSUED_SHOWN: usize = 5;

/// Where a certificate stands, worst first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// A watched name the server couldn't check, and why.
    Unreachable(String),
    Expired,
    /// A watched name's certificate isn't trusted, in openssl's words.
    Untrusted(String),
    /// Under 30 days left: how many whole days.
    Expiring(u64),
    Valid,
    /// A watched name that hasn't been checked yet.
    NotChecked,
}

impl Status {
    pub fn label(&self) -> String {
        match self {
            Status::Unreachable(_) => "Can't be checked".into(),
            Status::Expired => "Expired".into(),
            Status::Untrusted(_) => "Not trusted".into(),
            Status::Expiring(0) => "Under a day left".into(),
            Status::Expiring(d) => format!("{} left", theme::count(*d as usize, "day", "days")),
            Status::Valid => "Valid".into(),
            Status::NotChecked => "Not checked yet".into(),
        }
    }

    fn color(&self) -> Color {
        match self {
            Status::Expired | Status::Untrusted(_) => theme::color(theme::EMBER),
            Status::Unreachable(_) | Status::Expiring(_) => theme::color(theme::GOLD),
            Status::Valid => theme::color(theme::MINT),
            Status::NotChecked => theme::muted(),
        }
    }

    /// Needs looking at.
    pub fn needs_you(&self) -> bool {
        !matches!(self, Status::Valid | Status::NotChecked)
    }
}

/// One certificate: a watched name's, or one a host serves on a port.
#[derive(Clone, Debug)]
pub struct Row {
    /// `w/<name>:<port>` or `h/<ip>/<port>`.
    pub id: String,
    /// The watched name, for its rows.
    pub watched: Option<Watched>,
    /// The host, for its rows.
    pub ip: Option<IpAddr>,
    pub port: u16,
    /// None for a watched name not checked yet, or that couldn't be.
    pub cert: Option<Cert>,
    /// When it was checked (a watched name) or the host scanned.
    pub at: Option<u64>,
    pub status: Status,
}

impl Row {
    /// Whole days left; negative once expired.
    pub fn days(&self, now: u64) -> Option<i64> {
        self.cert.as_ref().map(|c| (c.not_after as i64 - now as i64).div_euclid(86_400))
    }
}

fn standing(cert: &Cert, now: u64, untrusted: Option<&str>) -> Status {
    if cert.not_after <= now {
        Status::Expired
    } else if let Some(why) = untrusted {
        Status::Untrusted(why.to_owned())
    } else if cert.not_after - now < CERT_WARN_DAYS * 86_400 {
        Status::Expiring((cert.not_after - now) / 86_400)
    } else {
        Status::Valid
    }
}

/// The table's rows: the ones that couldn't be checked first, then by days
/// left, then the ones not checked yet.
pub fn rows(list: &CertList, now: u64) -> Vec<Row> {
    let mut out = Vec::new();
    for w in &list.watched {
        let (cert, at, status) = match &w.check {
            None => (None, None, Status::NotChecked),
            Some(c) => {
                let status = match (&c.error, &c.cert) {
                    (Some(e), _) => Status::Unreachable(e.clone()),
                    (None, None) => Status::Unreachable("no certificate was served".into()),
                    (None, Some(cert)) => standing(cert, now, c.untrusted.as_deref()),
                };
                (c.cert.clone(), Some(c.checked_at), status)
            }
        };
        out.push(Row { id: format!("w/{}", w.watch.label()), watched: Some(w.watch.clone()), ip: None, port: w.watch.port, cert, at, status });
    }
    for h in &list.hosts {
        out.push(Row {
            id: format!("h/{}/{}", h.ip, h.cert.port),
            watched: None,
            ip: Some(h.ip),
            port: h.cert.port,
            cert: Some(h.cert.clone()),
            at: Some(h.scanned_at),
            status: standing(&h.cert, now, None),
        });
    }
    let rank = |r: &Row| match (&r.cert, &r.status) {
        (Some(_), _) => 1,
        (None, Status::NotChecked) => 2,
        (None, _) => 0,
    };
    out.sort_by(|a, b| (rank(a), a.days(now), &a.id).cmp(&(rank(b), b.days(now), &b.id)));
    out
}

/// "plex.example.com", "plex.example.com:8443": the port only when it isn't 443.
fn name_of(w: &Watched) -> String {
    if w.port == DEFAULT_PORT { w.name.clone() } else { w.label() }
}

/// "plex.example.com (watched)", "media, port 443".
fn place(s: &State, r: &Row) -> String {
    match (&r.watched, r.ip) {
        (Some(w), _) => format!("{} (watched)", name_of(w)),
        (None, Some(ip)) => format!("{}, port {}", crate::vulns::short(s, ip), r.port),
        (None, None) => String::new(),
    }
}

/// Who issued it, in words: "Let's Encrypt", "Self-signed", or "Your CA"
/// for one your own CA signed.
fn issuer(s: &State, c: &Cert) -> String {
    match &s.ca.ca {
        Some(ca) if !c.self_signed() && common_name(&c.issuer) == ca.name => "Your CA".into(),
        _ => c.issued_by(),
    }
}

/// "Let's Encrypt (YE2)": who, and the certificate that signed it when that
/// says more; "Itself (self-signed)".
pub(crate) fn issued_by_in_full(s: &State, c: &Cert) -> String {
    if c.self_signed() {
        return "Itself (self-signed)".into();
    }
    let (who, name) = (issuer(s, c), common_name(&c.issuer));
    if who == name { who } else if who == "Your CA" { format!("Your CA, {name}") } else { format!("{who} ({name})") }
}

/// How many issuers' places the Issuers section names before "and N more".
const PLACES_SHOWN: usize = 6;

/// Issuers: who signed the certificates in the table, each with how many and
/// where, the ones that signed most first.
fn issuers(s: &State, k: &Kit) -> El {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for r in &s.cert_rows {
        let Some(c) = &r.cert else { continue };
        let who = issuer(s, c);
        let at = place(s, r);
        match groups.iter_mut().find(|(g, _)| *g == who) {
            Some((_, places)) => places.push(at),
            None => groups.push((who, vec![at])),
        }
    }
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    let mut out = section(k, "cert-issuers", "Issuers");
    for (i, (who, places)) in groups.iter().enumerate() {
        let mut shown: Vec<String> = places.iter().take(PLACES_SHOWN).cloned().collect();
        if places.len() > PLACES_SHOWN {
            shown.push(format!("and {} more", places.len() - PLACES_SHOWN));
        }
        let note = match who.as_str() {
            "Self-signed" => Some("Each signed by itself: devices warn about these unless told to trust each one."),
            "Your CA" => Some("Trusted wherever your CA has been added (Trust on hosts…)."),
            _ => None,
        };
        let title = text(format!("{who}: {}", theme::count(places.len(), "certificate", "certificates"))).font(k.ty.ui).color(k.c.text_base);
        // The note shows on hovering its (i).
        let head = match note {
            Some(note) => row().gap(6.0).center_y().child(title).child(crate::vulns::legend(&format!("issuer-note-{i}"), &[note])),
            None => title,
        };
        let block = col()
            .key(format!("issuer-{i}"))
            .w_full()
            .gap(2.0)
            .pb(8.0)
            .child(head)
            .child(text(shown.join("; ")).font(k.ty.text_small).color(theme::muted()).wrap());
        // A line between issuers.
        out = out.child(if i == 0 { block.pt(2.0) } else { block.pt(10.0).border_sides([1.0, 0.0, 0.0, 0.0], theme::color(theme::ROW_LINE)) });
    }
    out
}

/// "4 Feb 2027 (52 days)", "2 Dec 2026 (expired)".
fn expires(c: &Cert, now: u64) -> String {
    if c.not_after <= now {
        format!("{} (expired)", date(c.not_after))
    } else {
        let days = (c.not_after - now) / 86_400;
        format!("{} ({})", date(c.not_after), theme::count(days as usize, "day", "days"))
    }
}

/// Watched names that need looking at, for the security alerts: whether it's
/// serious (expired, not trusted), what's wrong, and its row.
pub fn alerts(s: &State) -> Vec<(bool, String, String)> {
    let now = now_unix();
    s.certs
        .watched
        .iter()
        .filter_map(|w| {
            let c = w.check.as_ref()?;
            let problem = c.problem(now)?;
            let serious = c.error.is_none() && c.cert.as_ref().is_some_and(|cert| cert.not_after <= now || c.untrusted.is_some());
            Some((serious, format!("Certificate on {} {problem}.", name_of(&w.watch)), format!("w/{}", w.watch.label())))
        })
        .collect()
}

/// Shows one certificate on the Security page.
pub fn open(s: &mut State, id: &str) {
    s.page = Page::Abom;
    s.security_tab = SecurityTab::Certs;
    s.certs_table.select(id.to_owned());
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let now = now_unix();
    let watched = s.certs.watched.len();
    let on_hosts = s.certs.hosts.len();
    let attention = s.cert_rows.iter().filter(|r| r.status.needs_you()).count();
    let summary = if s.cert_rows.is_empty() {
        if s.can_admin() {
            "No certificates yet. Each host's security scan lists the certificates on its own ports; Watch a name… adds a public name, or a port the scan skips, for the server to check."
        } else {
            "No certificates yet. Each host's security scan lists the certificates on its own ports, and an admin can add names for the server to check."
        }
        .to_owned()
    } else {
        format!(
            "{} on hosts' own ports, {} watched by name. {} Watched names are checked from the server after the daily vulnerability check.",
            on_hosts,
            watched,
            if attention == 0 { "Nothing needs looking at.".to_owned() } else { format!("{} looking at.", theme::count(attention, "needs", "need")) },
        )
    };

    let mut buttons = row().gap(8.0);
    if s.can_admin() {
        buttons = buttons.child(
            Button::new("Watch a name…")
                .variant(ButtonVariant::Neutral)
                .on_press(|s: &mut State| s.cert_watch = Some(WatchForm::new()))
                .build(k)
                .key("cert-watch"),
        );
    }
    if s.can_operate() {
        buttons = buttons.child(
            Button::new(if s.certs_checking { "Checking…" } else { "Check now" })
                .variant(if s.certs_checking { ButtonVariant::Loading } else { ButtonVariant::Neutral })
                .disabled(s.certs_checking || watched == 0)
                .on_press(check)
                .build(k)
                .key("cert-check"),
        );
    }
    let last = s.certs.watched.iter().filter_map(|w| w.check.as_ref().map(|c| c.checked_at)).max();
    let actions = crate::with_last_ran(k, "Last checked", last, buttons);

    let mut main = col().w_full().grow(1.0).min_h(0.0).gap(14.0).child(text(summary).font(k.ty.body).color(theme::muted()).wrap().key("cert-summary"));
    // Under the table, side by side so the table keeps its room: who issued
    // what, and your CA, each in a panel of the same height.
    let panel = |c: El| c.px(16.0).py(14.0).radius(k.radius.md).fill(theme::panel());
    let mut below = row().w_full().gap(14.0).items_stretch();
    if !s.cert_rows.is_empty() {
        main = main.child(table(s, k, now));
        below = below.child(panel(col().w_frac(0.45).child(issuers(s, k))));
    }
    main = main.child(below.child(panel(col().grow(1.0).min_w(0.0).child(your_ca(s, k)))));
    let inspector = col()
        .key("cert-panel")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(details(s, k, now)));
    let mut overlays = Vec::new();
    dialog(s, k, &mut overlays);
    ca_dialog(s, k, &mut overlays);
    PageView { main, actions: Some(actions), inspector: Some(inspector), overlays }
}

fn check(s: &mut State) {
    s.certs_checking = true;
    s.send(Cmd::CheckCerts);
}

fn table(s: &State, k: &Kit, now: u64) -> El {
    let kit = k.clone();
    Table::new(
        |s: &State| &s.certs_table,
        |s: &mut State| &mut s.certs_table,
        |s: &State| s.cert_rows.len(),
        |s: &State, i| Cow::Owned(s.cert_rows[i].id.clone()),
    )
    .name("Certificates")
    .style(theme::table_style(k))
    .column(TableColumn::new("where", "Where").flex(1.5).min(170.0))
    .column(TableColumn::new("for", "For").flex(1.0).min(100.0))
    .column(TableColumn::new("issuer", "Issuer").width(100.0))
    .column(TableColumn::new("expires", "Expires").width(165.0))
    .column(TableColumn::new("status", "Status").width(150.0))
    .cell(move |s: &State, i, col| {
        let k = &kit;
        let r = &s.cert_rows[i];
        match col {
            "where" => cells::text(k, place(s, r)),
            "for" => cells::muted(k, r.cert.as_ref().map_or_else(String::new, |c| c.name().to_owned())),
            "issuer" => cells::muted(k, r.cert.as_ref().map_or_else(String::new, |c| issuer(s, c))),
            "expires" => cells::muted(k, r.cert.as_ref().map_or_else(String::new, |c| expires(c, now))),
            _ => cells::el(status_text(k, r.status.color(), &r.status.label())),
        }
    })
    .build(s, k)
    .grow(1.0)
    .min_h(0.0)
}

fn details(s: &State, k: &Kit, now: u64) -> El {
    let mut panel = col().key("cert-details").w_full().padding(18.0).gap(20.0);
    let Some(r) = s.certs_table.selected().next().and_then(|id| s.cert_rows.iter().find(|r| r.id == id)) else {
        return panel.child(text("Pick a certificate to see who it's for, who issued it and when it expires.").font(k.ty.ui).color(theme::muted()).wrap());
    };
    let status = match &r.status {
        Status::Unreachable(why) => format!("Can't be checked: {why}"),
        Status::Untrusted(why) => format!("Not trusted: {why}"),
        other => other.label(),
    };
    panel = panel.child(
        col()
            .key("cert-head")
            .w_full()
            .gap(6.0)
            .child(text(place(s, r)).font(k.ty.body_medium).color(k.c.text_base).wrap_anywhere())
            .child(text(status).font(k.ty.ui).color(if r.status == Status::Valid { k.c.text_base } else { r.status.color() }).wrap().key("cert-status")),
    );

    if let Some(c) = &r.cert {
        let left = c.not_after as i64 - now as i64;
        let days = |secs: u64| theme::count((secs / 86_400) as usize, "day", "days");
        let when = match left {
            l if l <= 0 => format!("{}, expired {} ago", date(c.not_after), days(l.unsigned_abs())),
            l if l < 86_400 => format!("{}, in under a day", date(c.not_after)),
            l => format!("{}, in {}", date(c.not_after), days(l as u64)),
        };
        panel = panel.child(
            section(k, "cert-what", "Certificate")
                .child(field(k, "For", c.name()))
                .child(field(k, "Issued by", issued_by_in_full(s, c)))
                .child(text(c.issuer.clone()).font(k.ty.text_xsmall).color(theme::muted()).wrap_anywhere().key("cert-issuer-dn"))
                .child(field(k, "Expires", when)),
        );
    }

    let from = match (&r.watched, r.ip, r.at) {
        (Some(_), _, None) => "Not checked yet: Check now, or wait for the daily vulnerability check.".to_owned(),
        (Some(_), _, Some(at)) => {
            format!("Checked from the server {} ago, as a visitor would: the name, on its port, against the server's trusted certificate authorities.", short_duration(now.saturating_sub(at)))
        }
        (None, Some(ip), Some(at)) => {
            format!("From {}'s latest security scan, {} ago. Scan the host again to see a change.", crate::vulns::short(s, ip), short_duration(now.saturating_sub(at)))
        }
        _ => String::new(),
    };
    let mut about = section(k, "cert-from", "Where it's from").child(text(from).font(k.ty.ui).color(theme::muted()).wrap());
    // A host's own: renew it there, with the client it has (operators).
    let playbook = s.playbooks.iter().find(|p| p.builtin && p.path.file_name().is_some_and(|n| n == RENEW_PLAYBOOK));
    if let (Some(ip), Some(p), true) = (r.ip, playbook, s.can_operate()) {
        let (label, path) = (p.title.clone().unwrap_or_else(|| "Renew certificates".into()), p.path.clone());
        about = about.child(
            row().pt(6.0).child(
                Button::new("Renew…")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| crate::playbooks::open_run_dialog(s, label.clone(), path.clone(), ip))
                    .build(k)
                    .help("Renew this host's certificates with the client it has, certbot or acme.sh (its form has Dry run, to test renewal first)")
                    .key("cert-renew"),
            ),
        );
    }
    if let (Some(w), true) = (&r.watched, s.can_admin()) {
        let w = w.clone();
        about = about.child(
            row().pt(6.0).child(
                Button::new("Stop watching")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| s.send(Cmd::UnwatchCert(w.clone())))
                    .build(k)
                    .key("cert-unwatch"),
            ),
        );
    }
    panel.child(about)
}

/// One of Yggdrasil's own playbooks, by file name: its title and path.
fn builtin(s: &State, file: &str, title: &str) -> Option<(String, std::path::PathBuf)> {
    let p = s.playbooks.iter().find(|p| p.builtin && p.path.file_name().is_some_and(|n| n == file))?;
    Some((p.title.clone().unwrap_or_else(|| title.to_owned()), p.path.clone()))
}

/// Your CA: making it (admins); its certificate and fingerprint, what it
/// issued, and getting a certificate from it or trusting it on hosts (operators).
fn your_ca(s: &State, k: &Kit) -> El {
    let mut out = section(k, "your-ca", "Your CA");
    let muted = |t: String| text(t).font(k.ty.ui).color(theme::muted()).wrap();
    let Some(ca) = &s.ca.ca else {
        out = out.child(muted(
            "A certificate authority of your own signs certificates for your internal domains, which your hosts and devices can then trust. Its key stays on the server.".into(),
        ));
        if s.can_admin() {
            out = out.child(
                row().pt(4.0).child(
                    Button::new("Make a CA…")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State| s.ca_form = Some(CaForm::new()))
                        .build(k)
                        .key("ca-make"),
                ),
            );
        } else {
            out = out.child(muted("There's none yet: an admin can make one.".into()));
        }
        return out;
    };
    out = out
        .child(
            text(format!("{}, for {} and everything under them. Valid until {}.", ca.name, ca.domains.join(", "), date(ca.not_after)))
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap()
                .key("ca-what"),
        )
        .child(
            col().w_full().gap(2.0).child(text("SHA-256 fingerprint, to compare before trusting it on a device").font(k.ty.text_xsmall).color(theme::muted())).child(
                text(ca.fingerprint.clone())
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .selectable(true)
                    .selection_color(k.selection())
                    .wrap_anywhere()
                    .key("ca-fingerprint"),
            ),
        );

    let pem = ca.pem.clone();
    let mut buttons = row().gap(8.0).pt(4.0).wrap().child(
        Button::new(if s.ca_copied { "Copied" } else { "Copy its certificate" })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut State, tx| {
                tx.copy(pem.clone());
                s.ca_copied = true;
            })
            .build(k)
            .key("ca-copy"),
    );
    if s.can_operate() {
        for (file, title, label, key) in [
            (GET_CERT_PLAYBOOK, "Get a certificate from Yggdrasil's CA", "Get a certificate…", "ca-get"),
            (TRUST_CA_PLAYBOOK, "Trust Yggdrasil's CA", "Trust on hosts…", "ca-trust"),
        ] {
            if let Some((title, path)) = builtin(s, file, title) {
                buttons = buttons.child(
                    Button::new(label)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| crate::playbooks::open_run_dialog_on(s, title.clone(), path.clone(), ""))
                        .build(k)
                        .key(key),
                );
            }
        }
    }
    out = out.child(buttons);

    let issued = &s.ca.issued;
    if issued.is_empty() {
        return out.child(muted("It hasn't issued any certificates yet.".into()).key("ca-issued"));
    }
    let mut list = col().key("ca-issued").w_full().gap(2.0).pt(4.0).child(
        text(format!("Issued {}", theme::count(issued.len(), "certificate", "certificates"))).font(k.ty.ui).color(theme::muted()),
    );
    for i in issued.iter().rev().take(ISSUED_SHOWN) {
        let by = i.by.as_deref().map_or_else(String::new, |d| format!(", asked by {d}"));
        list = list.child(text(format!("{}: until {}{by}", i.names.join(", "), date(i.not_after))).font(k.ty.text_small).color(k.c.text_base).wrap_anywhere());
    }
    if issued.len() > ISSUED_SHOWN {
        list = list.child(text(format!("and {} more (yggdrasil ca lists them all).", issued.len() - ISSUED_SHOWN)).font(k.ty.text_small).color(theme::muted()));
    }
    out.child(list)
}

/// The "Make a CA" dialog's state.
pub struct CaForm {
    pub name: TextEdit,
    pub domains: TextEdit,
    pub saving: bool,
    pub error: Option<String>,
}

impl CaForm {
    pub fn new() -> Self {
        CaForm { name: TextEdit::new(""), domains: TextEdit::new(""), saving: false, error: None }
    }
}

fn ca_dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.ca_form else { return };
    let label = |t: &str| text(t.to_owned()).font(k.ty.ui).color(theme::muted()).pt(4.0).a11y_hidden();
    let mut body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(10.0)
        .child(
            text("Its key is made on the server and never leaves it. It signs only for the domains you name here, and everything under them, for 10 years. It's made once: the certificates it signs and the hosts that trust it depend on it.")
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap(),
        )
        .child(label("Name"))
        .child(
            TextInput::new(&f.name)
                .label("Name")
                .placeholder("What devices show for it: Home Lab CA")
                .on_edit(|s: &mut State| match s.ca_form.as_mut() {
                    Some(f) => &mut f.name,
                    None => &mut s.spare_edit,
                })
                .on_submit(|s: &mut State, _| ca_submit(s))
                .build(k)
                .w_full()
                .key("ca-form-name"),
        )
        .child(label("Domains"))
        .child(
            TextInput::new(&f.domains)
                .label("Domains")
                .placeholder("Separated by commas: example.lan, home.arpa")
                .on_edit(|s: &mut State| match s.ca_form.as_mut() {
                    Some(f) => &mut f.domains,
                    None => &mut s.spare_edit,
                })
                .on_submit(|s: &mut State, _| ca_submit(s))
                .build(k)
                .w_full()
                .key("ca-form-domains"),
        );
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("ca-form-error"));
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.ca_form = None).build(k).key("ca-form-cancel"))
            .child(
                Button::new(if f.saving { "Making…" } else { "Make the CA" })
                    .variant(if f.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                    .disabled(f.saving)
                    .on_press(ca_submit)
                    .build(k)
                    .key("ca-form-make"),
            ),
    );
    Dialog::new("ca-form", "Make a CA")
        .open(true)
        .fit()
        .width(480.0)
        .on_close(|s: &mut State| s.ca_form = None)
        .child(body)
        .build(k, layer);
}

fn ca_submit(s: &mut State) {
    let Some(f) = s.ca_form.as_mut() else { return };
    if f.saving {
        return;
    }
    let domains: Vec<String> = f.domains.text.split([',', ' ', '\n']).map(str::trim).filter(|d| !d.is_empty()).map(str::to_owned).collect();
    let checked = ygg_core::ca::check_name(&f.name.text).and_then(|name| ygg_core::ca::check_domains(&domains).map(|d| (name, d)));
    match checked {
        Err(e) => f.error = Some(e),
        Ok((name, domains)) => {
            f.saving = true;
            f.error = None;
            s.send(Cmd::CreateCa { name, domains });
        }
    }
}

/// The "Watch a name" dialog's state.
pub struct WatchForm {
    pub name: TextEdit,
    pub port: TextEdit,
    pub saving: bool,
    pub error: Option<String>,
}

impl WatchForm {
    pub fn new() -> Self {
        WatchForm { name: TextEdit::new(""), port: TextEdit::new(DEFAULT_PORT.to_string()), saving: false, error: None }
    }
}

fn dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.cert_watch else { return };
    let mut body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(10.0)
        .child(
            text("The server connects to it as a visitor would and reads the certificate it's served: who it's for, who issued it, when it expires and whether it's trusted. It's checked now, then after each daily vulnerability check.")
                .font(k.ty.ui)
                .color(theme::muted())
                .wrap(),
        )
        .child(text("Name").font(k.ty.ui).color(theme::muted()).pt(4.0).a11y_hidden())
        .child(
            TextInput::new(&f.name)
                .label("Name")
                .placeholder("plex.example.com, or an IP address")
                .on_edit(|s: &mut State| match s.cert_watch.as_mut() {
                    Some(f) => &mut f.name,
                    None => &mut s.spare_edit,
                })
                .on_submit(|s: &mut State, _| submit(s))
                .build(k)
                .w_full()
                .key("cert-watch-name"),
        )
        .child(text("Port").font(k.ty.ui).color(theme::muted()).pt(4.0).a11y_hidden())
        .child(
            TextInput::new(&f.port)
                .label("Port")
                .on_edit(|s: &mut State| match s.cert_watch.as_mut() {
                    Some(f) => &mut f.port,
                    None => &mut s.spare_edit,
                })
                .on_submit(|s: &mut State, _| submit(s))
                .build(k)
                .w(140.0)
                .key("cert-watch-port"),
        );
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("cert-watch-error"));
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.cert_watch = None).build(k).key("cert-watch-cancel"))
            .child(
                Button::new(if f.saving { "Watching…" } else { "Watch" })
                    .variant(if f.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                    .disabled(f.saving)
                    .on_press(submit)
                    .build(k)
                    .key("cert-watch-submit"),
            ),
    );
    Dialog::new("cert-watch-dialog", "Watch a name")
        .open(true)
        .fit()
        .width(460.0)
        .on_close(|s: &mut State| s.cert_watch = None)
        .child(body)
        .build(k, layer);
}

fn submit(s: &mut State) {
    let Some(f) = s.cert_watch.as_mut() else { return };
    if f.saving {
        return;
    }
    if f.name.text.trim().is_empty() {
        f.error = Some("Give the name to check (like plex.example.com) or an IP address.".into());
        return;
    }
    let port = f.port.text.trim();
    let w = port.parse::<u16>().map_err(|_| format!("{port:?} isn't a port (1 to 65535)")).and_then(|p| Watched::new(&f.name.text, p));
    match w {
        Err(e) => f.error = Some(e),
        Ok(w) => {
            f.saving = true;
            f.error = None;
            s.send(Cmd::WatchCert(w));
        }
    }
}
