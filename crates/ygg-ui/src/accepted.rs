//! Accepted risks in the window: the Accept… button wherever something can be
//! accepted, the note that says it is (with Take back), the dialog that asks
//! which hosts, how long and why, and the list of them all (Security → Accepted).
//!
//! An acceptance covers one host, every host in a group or every host
//! (docs/adr/0007). A group's or every host's leaves internet-facing hosts out
//! unless "Include internet-facing hosts" is ticked. Host problems (unreachable,
//! key refused…) are accepted one host at a time.

use std::net::IpAddr;

use rune::{El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, Kit, RadioGroup, RadioItem, SegmentedControl, TextInput};
use ygg_core::Host;
use ygg_core::accept::{Acceptance, Accepted, Scope, groupable};
use ygg_core::health::{now_unix, short_duration};
use ygg_core::vuln::INTERNET_FACING;

use crate::data::Cmd;
use crate::{PageView, State, theme};

/// How long, as offered in the dialog; 90 days unless picked.
const LENGTHS: [(&str, Option<u32>); 4] = [("30 days", Some(30)), ("90 days", Some(90)), ("1 year", Some(365)), ("Never", None)];
const DEFAULT_LENGTH: usize = 1;

/// One thing on one host the dialog was opened for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub ip: IpAddr,
    pub key: String,
    /// For people: "/ 100% full", "Newer image for radarr".
    pub what: String,
}

/// Who an acceptance from the dialog covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Covers {
    /// Each host it was opened for, one acceptance each.
    Listed,
    /// One acceptance for this group or every host.
    Wide(Scope),
}

/// The "Accept this risk" dialog's state.
pub struct AcceptForm {
    /// What it's for: usually one thing on one host; several from a
    /// vulnerability on many hosts, or the newer images of ticked containers.
    pub items: Vec<Item>,
    /// Accepting again what a group or every host had: that scope only.
    pub fixed: Option<Scope>,
    pub covers: Covers,
    /// A group's or every host's covers internet-facing hosts too.
    pub internet_facing: bool,
    pub reason: TextEdit,
    /// Index into the lengths offered.
    pub length: usize,
    pub saving: bool,
    pub error: Option<String>,
    /// Which opening this is (`crate::opening`): keys its scroll area.
    pub opened: u64,
}

impl AcceptForm {
    /// For these things, each on its host.
    pub fn new(items: Vec<Item>) -> Self {
        AcceptForm { items, fixed: None, covers: Covers::Listed, internet_facing: false, reason: TextEdit::new(""), length: DEFAULT_LENGTH, saving: false, error: None, opened: crate::opening() }
    }

    /// For one thing on one host.
    pub fn one(ip: IpAddr, key: String, what: String) -> Self {
        Self::new(vec![Item { ip, key, what }])
    }

    /// Accepting again an acceptance that ran out, for the same hosts.
    fn again(a: &Acceptance) -> Self {
        match &a.scope {
            Scope::Host(ip) => Self::one(*ip, a.key.clone(), a.what.clone()),
            wide => {
                let mut f = Self::new(Vec::new());
                f.fixed = Some(wide.clone());
                f.covers = Covers::Wide(wide.clone());
                f.internet_facing = a.internet_facing;
                // No host of its own: the scope is fixed, so the IP is never used.
                f.items = vec![Item { ip: IpAddr::from([0, 0, 0, 0]), key: a.key.clone(), what: a.what.clone() }];
                f
            }
        }
    }

    /// A filled-in dialog for screenshots (`YGG_SNAP_DIALOG=accept`).
    pub fn for_snapshot(ip: IpAddr, key: String, what: String) -> Self {
        let mut f = Self::one(ip, key, what);
        f.reason = TextEdit::new("Small root disk; the VMs live on other storage");
        f.length = 3;
        f
    }

    /// The one key every item shares, if they share one.
    fn shared_key(&self) -> Option<&str> {
        let first = self.items.first()?;
        self.items.iter().all(|i| i.key == first.key).then_some(first.key.as_str())
    }
}

impl State {
    /// The acceptance that holds for this on this host now, if any: its own,
    /// else a group's, else every host's.
    pub fn acceptance(&self, ip: IpAddr, key: &str) -> Option<&Acceptance> {
        Accepted::new(&self.accepted, now_unix(), &self.hosts).get(ip, key)
    }
}

/// "Accept…" for one thing on one host: opens the dialog. Nothing for those
/// who may not accept risks.
pub fn button(s: &State, k: &Kit, el_key: String, ip: IpAddr, key: String, what: String) -> El {
    button_labeled(s, k, "Accept…", el_key, ip, key, what)
}

/// The same, saying which ("Accept /var…") when there are several side by side.
pub fn button_labeled(s: &State, k: &Kit, label: &str, el_key: String, ip: IpAddr, key: String, what: String) -> El {
    if !s.can_admin() {
        return rune::el().key(el_key);
    }
    let button = Button::new(label.to_owned())
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State| s.accept_form = Some(AcceptForm::one(ip, key.clone(), what.clone())))
        .build(k)
        .help("Accept this risk: it raises no alerts until it expires or is revoked")
        .key("button");
    // In a row of its own, so it keeps its size in a column instead of stretching.
    row().key(el_key).child(button)
}

/// "Accept on all 6…" for several things at once (a vulnerability on many
/// hosts, newer images of ticked containers). Nothing for those who may not.
pub fn button_many(s: &State, k: &Kit, label: &str, el_key: &str, items: Vec<Item>) -> El {
    if !s.can_admin() || items.is_empty() {
        return rune::el().key(el_key.to_owned());
    }
    row().key(el_key.to_owned()).child(
        Button::new(label.to_owned())
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| s.accept_form = Some(AcceptForm::new(items.clone())))
            .build(k)
            .help("Accept them all at once: for each of them, for a group, or for every host")
            .key("button"),
    )
}

/// Until when, in words: "until 21 Feb 2027", "until revoked".
fn until(a: &Acceptance) -> String {
    match a.expires_at {
        None => "until revoked".to_owned(),
        Some(e) => format!("until {}", ygg_core::abom::date(e)),
    }
}

/// Who it covers, for people: the host, "every host in lan", "every host".
pub fn covers_text(s: &State, a: &Acceptance) -> String {
    let exposed = if a.internet_facing { ", internet-facing ones too" } else { "" };
    match &a.scope {
        Scope::Host(ip) => s.host_label(&ip.to_string()),
        wide => format!("{}{exposed}", wide.describe()),
    }
}

/// "Accepted until 21 Feb 2027" (or "Accepted for every host in lan, …") with
/// Take back for those who may, then the reason, if any.
pub fn note(s: &State, k: &Kit, a: &Acceptance, el_key: String) -> El {
    let scope = a.scope.clone();
    let key = a.key.clone();
    let words = match &a.scope {
        Scope::Host(_) => format!("Accepted {}", until(a)),
        wide => format!("Accepted for {}, {}", wide.describe(), until(a)),
    };
    let mut line = row().w_full().gap(8.0).center_y().child(text(words).font(k.ty.text_small).color(theme::muted()).grow(1.0).shrink().wrap());
    if s.can_admin() {
        let help = match &a.scope {
            Scope::Host(_) => "Alert on it again".to_owned(),
            wide => format!("Alert on it again on {}", wide.describe()),
        };
        line = line.child(
            Button::new("Revoke")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| s.send(Cmd::Unaccept(scope.clone(), key.clone())))
                .build(k)
                .help(help)
                .key("take-back"),
        );
    }
    let mut out = col().key(el_key).w_full().gap(2.0).child(line);
    if let Some(r) = &a.reason {
        out = out.child(text(r.clone()).font(k.ty.text_small).color(k.c.text_base).wrap());
    }
    out
}

/// The hosts a group's or every host's acceptance would cover, and the
/// internet-facing ones it leaves out (without the box ticked).
fn reach<'a>(hosts: &'a [Host], scope: &Scope) -> (Vec<&'a Host>, Vec<&'a Host>) {
    let members: Vec<&Host> = hosts
        .iter()
        .filter(|h| match scope {
            Scope::Group(g) => h.groups.contains(g),
            Scope::All => true,
            Scope::Host(ip) => h.ip == *ip,
        })
        .collect();
    members.into_iter().partition(|h| !h.groups.contains(INTERNET_FACING))
}

/// What the dialog offers: the hosts it was opened for, then (for a thing that
/// can be) the groups they're in, most of them first, then every host.
fn choices(s: &State, f: &AcceptForm) -> Vec<(Covers, String)> {
    if let Some(fixed) = &f.fixed {
        return vec![(Covers::Wide(fixed.clone()), capitalise(&fixed.describe()))];
    }
    let listed = match f.items.as_slice() {
        [one] => format!("This host: {}", s.host_label(&one.ip.to_string())),
        many => {
            let hosts: std::collections::BTreeSet<IpAddr> = many.iter().map(|i| i.ip).collect();
            format!("Each listed host ({})", hosts.len())
        }
    };
    let mut out = vec![(Covers::Listed, listed)];
    if f.shared_key().is_none_or(|k| !groupable(k)) {
        return out;
    }
    let ips: Vec<IpAddr> = f.items.iter().map(|i| i.ip).collect();
    let mut groups: Vec<(String, usize)> = Vec::new();
    for h in s.hosts.iter().filter(|h| ips.contains(&h.ip)) {
        for g in h.groups.iter().filter(|g| *g != INTERNET_FACING) {
            match groups.iter_mut().find(|(x, _)| x == g) {
                Some((_, n)) => *n += 1,
                None => groups.push((g.clone(), 1)),
            }
        }
    }
    groups.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (g, _) in groups {
        let n = s.hosts.iter().filter(|h| h.groups.contains(&g)).count();
        out.push((Covers::Wide(Scope::Group(g.clone())), format!("Every host in {g} ({}), and any put in it later", theme::count(n, "host", "hosts"))));
    }
    out.push((Covers::Wide(Scope::All), format!("Every host ({}), and any added later", s.hosts.len())));
    out
}

fn capitalise(t: &str) -> String {
    crate::hosts::capitalise(t)
}

/// The dialog: what's being accepted, for which hosts, for how long, and why.
pub fn dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.accept_form else { return };
    let labels: Vec<&str> = LENGTHS.iter().map(|(l, _)| *l).collect();
    let headline = match (f.items.as_slice(), &f.fixed) {
        ([one], None) => format!("{}: {}", s.host_label(&one.ip.to_string()), one.what),
        ([one], Some(_)) => one.what.clone(),
        (many, _) => {
            let hosts: std::collections::BTreeSet<IpAddr> = many.iter().map(|i| i.ip).collect();
            match f.shared_key() {
                Some(_) => format!("{}, on {}", many[0].what, theme::count(hosts.len(), "host", "hosts")),
                None => format!("{} things on {}", many.len(), theme::count(hosts.len(), "host", "hosts")),
            }
        }
    };
    let mut body = col()
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(text(headline).font(k.ty.ui_medium).color(k.c.text_base).wrap())
        .child(
            text("While accepted, it raises no alerts. Alerts resume when it expires or is revoked.")
                .font(k.ty.text_small)
                .color(theme::muted())
                .wrap(),
        );
    if f.items.len() > 1 && f.shared_key().is_none() {
        let list: Vec<String> = f.items.iter().map(|i| format!("{} on {}", i.what, crate::vulns::short(s, i.ip))).collect();
        body = body.child(text(list.join("; ")).font(k.ty.text_small).color(theme::muted()).wrap().key("accept-items"));
    }

    // Who it covers.
    let options = choices(s, f);
    if options.len() > 1 || f.fixed.is_some() {
        let mut group = RadioGroup::new();
        for (covers, label) in &options {
            let pick = covers.clone();
            group = group.item(RadioItem::new(label.clone(), *covers == f.covers).on_select(move |s: &mut State| {
                if let Some(f) = s.accept_form.as_mut() {
                    f.covers = pick.clone();
                }
            }));
        }
        body = body.child(col().w_full().gap(5.0).child(text("Covers").font(k.ty.ui).color(theme::muted()).a11y_hidden()).child(group.build(k).label("Covers").key("accept-covers")));
    }
    if let Covers::Wide(scope) = &f.covers {
        let (inside, exposed) = reach(&s.hosts, scope);
        if !exposed.is_empty() {
            let names: Vec<String> = exposed.iter().map(|h| crate::hosts::short_name(h)).collect();
            body = body.child(
                Checkbox::new(f.internet_facing)
                    .label(format!("Include internet-facing hosts ({})", names.join(", ")))
                    .on_toggle(|s: &mut State| {
                        if let Some(f) = s.accept_form.as_mut() {
                            f.internet_facing ^= true;
                        }
                    })
                    .build(k)
                    .key("accept-internet-facing"),
            );
        }
        let n = inside.len() + if f.internet_facing { exposed.len() } else { 0 };
        let mut words = format!("Covers {} now.", theme::count(n, "host", "hosts"));
        if !exposed.is_empty() && !f.internet_facing {
            let names: Vec<String> = exposed.iter().map(|h| crate::hosts::short_name(h)).collect();
            words.push_str(&match names.as_slice() {
                [one] => format!(" {one} is internet-facing, so it still alerts."),
                many => format!(" {} are internet-facing, so they still alert.", many.join(", ")),
            });
        }
        if f.fixed.is_none() {
            let missed: Vec<String> = f
                .items
                .iter()
                .filter(|i| s.hosts.iter().find(|h| h.ip == i.ip).is_none_or(|h| !reach_covers(h, scope, f.internet_facing)))
                .map(|i| crate::vulns::short(s, i.ip))
                .collect();
            if !missed.is_empty() {
                words.push_str(&format!(" Not {}: it's outside.", missed.join(", ")));
            }
        }
        body = body.child(text(words).font(k.ty.text_small).color(theme::muted()).wrap().key("accept-reach"));
    }

    body = body
        .child(
            col().w_full().gap(5.0).child(text("For").font(k.ty.ui).color(theme::muted())).child(
                SegmentedControl::new(&labels, Some(f.length))
                    .fit()
                    .label("For")
                    .on_pick(|s: &mut State, i, _| {
                        if let Some(f) = s.accept_form.as_mut() {
                            f.length = i;
                        }
                    })
                    .build(k)
                    .key("accept-length"),
            ),
        )
        .child(
            col().w_full().gap(5.0).child(text("Reason (optional)").font(k.ty.ui).color(theme::muted())).child(
                TextInput::new(&f.reason)
                    .label("Reason")
                    .placeholder("Why it's fine, so you know later")
                    .on_edit(|s: &mut State| match s.accept_form {
                        Some(ref mut f) => &mut f.reason,
                        None => &mut s.spare_edit,
                    })
                    .on_submit(|s: &mut State, _| submit(s))
                    .build(k)
                    .w_full()
                    .key("accept-reason"),
            ),
        );
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("accept-error"));
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .pt(4.0)
            .justify_end()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Ghost)
                    .on_press(|s: &mut State| s.accept_form = None)
                    .build(k)
                    .key("accept-cancel"),
            )
            .child(
                Button::new(if f.saving { "Accepting…" } else { "Accept" })
                    .variant(if f.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                    .disabled(f.saving)
                    .on_press(submit)
                    .build(k)
                    .key("accept-submit"),
            ),
    );
    let title = if f.items.len() > 1 { "Accept these risks" } else { "Accept this risk" };
    Dialog::new("accept", title)
        .open(true)
        .fit()
        .width(500.0)
        .on_close(|s: &mut State| s.accept_form = None)
        .child(col().key(format!("accept-scroll-{}", f.opened)).w_full().max_h(620.0).scroll(ScrollSpec { stick_bottom: false }).child(body))
        .build(k, layer);
}

fn reach_covers(h: &Host, scope: &Scope, internet_facing: bool) -> bool {
    Acceptance { scope: scope.clone(), internet_facing, key: String::new(), what: String::new(), reason: None, accepted_at: 0, expires_at: None }.covers_host(h)
}

/// What a group's or every host's acceptance says it is: a full disk without
/// one host's percentage, otherwise as the first host has it.
fn wide_what(item: &Item) -> String {
    match item.key.strip_prefix("disk:") {
        Some(mount) => format!("{mount} full"),
        None => item.what.clone(),
    }
}

fn submit(s: &mut State) {
    let Some(f) = s.accept_form.as_mut() else { return };
    if f.saving {
        return;
    }
    f.saving = true;
    f.error = None;
    let reason = Some(f.reason.text.trim().to_owned()).filter(|r| !r.is_empty());
    let days = LENGTHS[f.length].1;
    let list: Vec<ygg_ipc::Accept> = match &f.covers {
        Covers::Listed => f
            .items
            .iter()
            .map(|i| ygg_ipc::Accept { scope: Scope::Host(i.ip), key: i.key.clone(), what: i.what.clone(), reason: reason.clone(), days, internet_facing: false })
            .collect(),
        Covers::Wide(scope) => f
            .items
            .first()
            .map(|i| ygg_ipc::Accept { scope: scope.clone(), key: i.key.clone(), what: wide_what(i), reason: reason.clone(), days, internet_facing: f.internet_facing })
            .into_iter()
            .collect(),
    };
    s.send(Cmd::Accept(list));
}

/// Security → Accepted: every accepted risk, newest first, the expired ones
/// (alerting again) at the top.
pub fn view(s: &State, k: &Kit) -> PageView {
    let now = now_unix();
    let mut list: Vec<&Acceptance> = s.accepted.iter().collect();
    list.sort_by_key(|a| (a.active(now), std::cmp::Reverse(a.accepted_at)));
    let expired = list.iter().filter(|a| !a.active(now)).count();
    let summary = if list.is_empty() {
        "Nothing accepted. Accept… is beside a full disk or a host problem (Hosts), a finding (Security → ABOM), a vulnerability, and a newer image (Docker).".to_owned()
    } else if expired > 0 {
        format!("{} accepted; {expired} ran out and {} alerting again.", list.len() - expired, if expired == 1 { "is" } else { "are" })
    } else {
        format!("{} accepted.", theme::count(list.len(), "risk", "risks"))
    };

    let mut rows = col().key("accepted-list").w_full().gap(0.0);
    for (i, a) in list.iter().enumerate() {
        let live = a.active(now);
        let when = match a.expires_at {
            Some(e) if !live => format!("Expired {} ago: alerting again", short_duration(now.saturating_sub(e))),
            Some(e) => format!("For {} more ({})", short_duration(e - now), ygg_core::abom::date(e)),
            None => "Until revoked".to_owned(),
        };
        let (scope, key) = (a.scope.clone(), a.key.clone());
        let mut actions = row().gap(6.0);
        if s.can_admin() {
            if !live {
                let again = (*a).clone();
                actions = actions.child(
                    Button::new("Accept…")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| s.accept_form = Some(AcceptForm::again(&again)))
                        .build(k)
                        .key("accept-again"),
                );
            }
            actions = actions.child(
                Button::new(if live { "Revoke" } else { "Remove" })
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| s.send(Cmd::Unaccept(scope.clone(), key.clone())))
                    .build(k)
                    .key("take-back"),
            );
        }
        let mut what_col = col()
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .gap(2.0)
            .child(text(a.what.clone()).font(k.ty.ui).color(k.c.text_base).wrap())
            .child(text(format!("{}  ·  {}", capitalise(&covers_text(s, a)), a.key)).font(k.ty.text_small).color(theme::muted()).wrap_anywhere());
        if let Some(r) = &a.reason {
            what_col = what_col.child(text(r.clone()).font(k.ty.text_small).color(k.c.text_base).wrap());
        }
        rows = rows.child(
            row()
                .key(format!("accepted-{i}"))
                .w_full()
                .gap(16.0)
                .py(10.0)
                .items_start()
                .child(what_col)
                .child(
                    col()
                        .w(230.0)
                        .gap(2.0)
                        .child(text(when).font(k.ty.text_small).color(if live { k.c.text_base } else { theme::color(theme::GOLD) }).wrap())
                        .child(text(format!("Accepted {} ago", short_duration(now.saturating_sub(a.accepted_at)))).font(k.ty.text_small).color(theme::muted())),
                )
                .child(actions),
        );
        rows = rows.child(rune::el().w_full().h(1.0).fill(theme::color(theme::ROW_LINE)));
    }
    let main = col()
        .key("accepted-page")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(10.0)
        .child(text(summary).font(k.ty.body).color(theme::muted()).wrap())
        .child(col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(rows));
    PageView { main, actions: None, inspector: None, overlays: Vec::new() }
}
