//! "Scan a network…": the machines in a range that answer SSH, their host keys
//! in one list to compare, and the ones ticked added together, with one login
//! and groups, and Yggdrasil's key put on them in one run.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rune::{El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, Kit, TextInput};
use ygg_core::Host;
use ygg_ipc::{FoundHost, NetworkScan, Password};

use crate::data::Cmd;
use crate::hosts::{group_suggestions, labeled, user_suggestions};
use crate::{State, theme};

pub struct ScanForm {
    pub range: TextEdit,
    pub scanning: bool,
    pub result: Option<Result<NetworkScan, String>>,
    /// The hosts ticked to add.
    pub picked: BTreeSet<IpAddr>,
    pub user: TextEdit,
    pub groups: TextEdit,
    /// You compared the host keys shown with the hosts' own, and they match.
    pub keys_match: bool,
    /// Put Yggdrasil's key on them now, signing in once with `password`.
    pub install: bool,
    /// Signing in as root: sign in once as another account (`via_user`) and use sudo.
    pub via: bool,
    pub via_user: TextEdit,
    pub password: TextEdit,
    pub error: Option<String>,
    pub adding: bool,
    /// Keys the scroll areas, so each opening starts at the top.
    pub opened: u64,
}

impl ScanForm {
    pub fn new() -> Self {
        ScanForm {
            range: TextEdit::default(),
            scanning: false,
            result: None,
            picked: BTreeSet::new(),
            user: TextEdit::new("root"),
            groups: TextEdit::default(),
            keys_match: false,
            install: true,
            via: false,
            via_user: TextEdit::default(),
            password: TextEdit::default(),
            error: None,
            adding: false,
            opened: crate::opening(),
        }
    }

    /// A scan's answer: every new host starts ticked.
    pub fn scanned(&mut self, result: Result<NetworkScan, String>) {
        self.scanning = false;
        self.error = None;
        self.picked = result.iter().flat_map(|scan| scan.found.iter().filter(|h| can_add(h)).map(|h| h.ip)).collect();
        self.result = Some(result);
    }

    /// After adding: the hosts added are added, and no longer ticked.
    pub fn added(&mut self, added: &[IpAddr]) {
        self.adding = false;
        self.password.clear();
        if let Some(Ok(scan)) = &mut self.result {
            for h in scan.found.iter_mut().filter(|h| added.contains(&h.ip)) {
                h.added = true;
            }
        }
        self.picked.retain(|ip| !added.contains(ip));
    }
}

/// New, not the server, and answering SSH with a key.
pub fn can_add(h: &FoundHost) -> bool {
    !h.added && !h.this_server && h.problem.is_none() && !h.offered.is_empty()
}

/// What a row says besides its key: why it can't be ticked, or that its key
/// is trusted already.
fn note(h: &FoundHost) -> Option<String> {
    if h.this_server {
        Some("This server".into())
    } else if let Some(p) = &h.problem {
        Some(p.clone())
    } else if h.added {
        Some("Added already".into())
    } else if !h.trusted.is_empty() {
        Some("Its key is trusted already".into())
    } else {
        None
    }
}

/// The networks to suggest: the server's own, then your home networks, IPv4
/// and small enough to scan.
fn range_suggestions(s: &State) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in s.setup.networks.iter().chain(&s.setup.defaults.networks) {
        if !out.contains(n) && ygg_core::hostkey::scan_addresses(n).is_ok() {
            out.push(n.clone());
        }
    }
    out
}

fn form(s: &mut State) -> &mut ScanForm {
    s.scan_form.get_or_insert_with(ScanForm::new)
}

fn start(s: &mut State) {
    let Some(f) = s.scan_form.as_mut() else { return };
    let range = f.range.text.trim().to_owned();
    if f.scanning || range.is_empty() {
        return;
    }
    if let Err(e) = ygg_core::hostkey::scan_addresses(&range) {
        f.result = Some(Err(format!("{e}.")));
        return;
    }
    f.scanning = true;
    f.result = None;
    f.keys_match = false;
    s.send(Cmd::ScanNetwork(range));
}

/// Checks the settings and sends the hosts ticked to be added, or says what's missing.
fn submit(s: &mut State) {
    let fleet = s.fleet.as_ref().and_then(|fl| fl.path.clone());
    let Some(f) = &s.scan_form else { return };
    if f.adding {
        return;
    }
    match plan(f, fleet.as_deref()) {
        Ok(cmd) => {
            let f = form(s);
            f.error = None;
            f.adding = true;
            s.send(cmd);
        }
        Err(e) => form(s).error = Some(e),
    }
}

/// The hosts ticked as `Cmd::AddScanned`: each with the key to trust (only when
/// you said they match, and only if none is trusted yet), and the first
/// sign-in for Yggdrasil's key; or what's missing.
pub fn plan(f: &ScanForm, fleet: Option<&std::path::Path>) -> Result<Cmd, String> {
    let Some(Ok(scan)) = &f.result else { return Err("Scan a range first.".into()) };
    let picked: Vec<&FoundHost> = scan.found.iter().filter(|h| f.picked.contains(&h.ip) && can_add(h)).collect();
    if picked.is_empty() {
        return Err("Tick the hosts to add.".into());
    }
    let user = f.user.text.trim();
    if user.is_empty() {
        return Err("Enter the account Yggdrasil signs in as, or choose a suggestion.".into());
    }
    let mut groups = BTreeSet::new();
    for g in f.groups.text.split(',').map(str::trim).filter(|g| !g.is_empty()) {
        ygg_core::validate_group_name(g).map_err(|e| format!("{}.", crate::hosts::capitalise(&e)))?;
        groups.insert(g.to_owned());
    }
    let untrusted = picked.iter().any(|h| h.trusted.is_empty());
    let (password, via) = if f.install {
        if untrusted && !f.keys_match {
            return Err("Compare the host keys with the ones the hosts show, then confirm they match: the server only signs in to hosts whose key it trusts.".into());
        }
        let via = if user == "root" && f.via {
            let account = f.via_user.text.trim().to_owned();
            if account.is_empty() {
                return Err("Enter the account with sudo to sign in as.".into());
            }
            ygg_core::fleet::valid_account(&account)?;
            Some(account)
        } else {
            None
        };
        if f.password.text.is_empty() {
            return Err("Enter the password for the account Yggdrasil signs in as once.".into());
        }
        (Some(Password::new(f.password.text.clone())), via)
    } else {
        if fleet.is_none() {
            return Err("Yggdrasil has no key yet: turn on Add Yggdrasil's key to them.".into());
        }
        (None, None)
    };
    let hosts = picked
        .iter()
        .map(|h| {
            let mut host = Host::new(h.ip);
            host.name = h.name.clone();
            host.ansible_user = Some(user.to_owned());
            // Being put on now: the run sets it once the key signs in.
            host.ssh_key = if f.install { None } else { fleet.map(std::path::Path::to_path_buf) };
            host.groups = groups.clone();
            let trust = (f.keys_match && h.trusted.is_empty()).then(|| h.offered.first().map(|k| k.fingerprint.clone())).flatten();
            (host, trust)
        })
        .collect();
    Ok(Cmd::AddScanned { hosts, password, via })
}

/// One-click values for a field of the form.
fn chips(k: &Kit, key: &str, options: Vec<(String, String)>, set: fn(&mut ScanForm, &str)) -> El {
    let mut r = row().w_full().gap(6.0).flex_wrap().key(format!("scan-suggest-{key}"));
    for (i, (value, label)) in options.into_iter().take(8).enumerate() {
        r = r.child(
            Button::new(label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| {
                    if let Some(f) = s.scan_form.as_mut() {
                        set(f, &value);
                    }
                })
                .build(k)
                .key(format!("scan-suggest-{key}-{i}")),
        );
    }
    r
}

fn input(k: &Kit, edit: &TextEdit, label: &str, placeholder: &str, key: &str, get: fn(&mut State) -> &mut TextEdit) -> El {
    labeled(k, label, TextInput::new(edit).label(label).placeholder(placeholder).on_edit(get).build(k).w_full().key(key.to_owned()))
}

pub fn dialog(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(f) = &s.scan_form else { return };
    let muted = |t: &str| text(t.to_owned()).font(k.ty.text_xsmall).color(theme::muted()).wrap();
    let mut body = col().w_full().px(16.0).pb(4.0).gap(12.0).child(
        text("Finds the machines in a range that answer SSH, to add several at once. It connects to port 22 on every address in the range, which an intrusion detection system may report.")
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
    );
    let range = TextInput::new(&f.range)
        .label("Range")
        .placeholder("192.0.2.0/24, or 192.0.2.10-60")
        .on_edit(|s: &mut State| &mut form(s).range)
        .on_submit(|s: &mut State, _| start(s))
        .build(k)
        .key("scan-range");
    let scan = Button::new(if f.scanning { "Scanning…" } else if f.result.is_some() { "Scan again" } else { "Scan" })
        .variant(if f.scanning { ButtonVariant::Loading } else { ButtonVariant::Outline })
        .disabled(f.scanning || f.range.text.trim().is_empty())
        .on_press(start)
        .build(k)
        .key("scan-start");
    body = body
        .child(labeled(k, "Range", row().w_full().gap(8.0).center_y().child(range.grow(1.0)).child(scan)))
        .child(chips(k, "range", range_suggestions(s).into_iter().map(|n| (n.clone(), n)).collect(), |f, v| f.range = TextEdit::new(v)))
        .child(muted("A network (at most a /22), a span or one address; IPv4 only."));

    let mut addable = 0;
    match &f.result {
        None => {}
        Some(Err(e)) => body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("scan-error")),
        Some(Ok(scan)) if scan.found.is_empty() => {
            body = body.child(
                text(format!("Nothing in {} answered on port 22 ({} tried).", scan.range, theme::count(scan.addresses as usize, "address", "addresses")))
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .wrap()
                    .key("scan-headline"),
            );
        }
        Some(Ok(scan)) => {
            addable = scan.found.iter().filter(|h| can_add(h)).count();
            body = body.child(
                text(format!("{} of {} answer SSH: {} new.", scan.found.len(), theme::count(scan.addresses as usize, "address", "addresses"), addable))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .key("scan-headline"),
            );
            // The new ones, each with its key to compare; the rest in a line each.
            let mut list = col().key("scan-found").w_full().gap(10.0);
            let mut others: Vec<(String, Vec<String>)> = Vec::new();
            for h in &scan.found {
                let ip = h.ip;
                let title = h.name.as_ref().map_or_else(|| ip.to_string(), |n| format!("{n} ({ip})"));
                if !can_add(h) {
                    let why = note(h).unwrap_or_default();
                    match others.iter_mut().find(|(w, _)| *w == why) {
                        Some((_, hosts)) => hosts.push(title),
                        None => others.push((why, vec![title])),
                    }
                    continue;
                }
                let mut item = col().w_full().gap(2.0).child(
                    Checkbox::new(f.picked.contains(&ip))
                        .label(title)
                        .on_toggle(move |s: &mut State| {
                            let f = form(s);
                            if !f.picked.remove(&ip) {
                                f.picked.insert(ip);
                            }
                        })
                        .build(k)
                        .key(format!("scan-pick-{ip}")),
                );
                if let Some(best) = h.offered.first() {
                    item = item.child(
                        text(format!("{}  {}", best.kind, best.fingerprint))
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .selectable(true)
                            .selection_color(k.selection())
                            .wrap_anywhere()
                            .pl(28.0)
                            .key(format!("scan-key-{ip}")),
                    );
                }
                if let Some(n) = note(h) {
                    item = item.child(text(n).font(k.ty.text_xsmall).color(theme::muted()).wrap().pl(28.0));
                }
                list = list.child(item);
            }
            body = body.child(list);
            for (i, (why, hosts)) in others.into_iter().enumerate() {
                body = body.child(muted(&format!("{why}: {}.", hosts.join(", "))).key(format!("scan-other-{i}")));
            }
            if addable > 0 {
                body = settings(s, f, scan, k, body);
            }
        }
    }
    if let Some(e) = &f.error {
        body = body.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("scan-add-error"));
    }

    let n = f.picked.len();
    let label = if f.adding { "Adding…".to_owned() } else { format!("Add {}", theme::count(n, "host", "hosts")) };
    let fields = col().key(format!("scan-fields-{}", f.opened)).w_full().max_h(560.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(body);
    let footer = row()
        .w_full()
        .gap(8.0)
        .px(16.0)
        .pt(12.0)
        .pb(16.0)
        .justify_end()
        .child(Button::new("Cancel").variant(ButtonVariant::Ghost).on_press(|s: &mut State| s.scan_form = None).build(k).key("scan-cancel"))
        .child(
            Button::new(label)
                .variant(if f.adding { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                .disabled(f.adding || n == 0 || addable == 0)
                .on_press(submit)
                .build(k)
                .key("scan-add"),
        );
    Dialog::new("scan-form", "Scan a network")
        .open(true)
        .fit()
        .width(520.0)
        .on_close(|s: &mut State| s.scan_form = None)
        .child(col().w_full().child(fields).child(footer))
        .build(k, layer);
}

/// How the hosts ticked sign in, their groups, their keys, and Yggdrasil's key.
fn settings(s: &State, f: &ScanForm, scan: &NetworkScan, k: &Kit, mut body: El) -> El {
    let muted = |t: String| text(t).font(k.ty.text_xsmall).color(theme::muted()).wrap();
    body = body
        .child(input(k, &f.user, "They sign in as", "the account Yggdrasil uses on them", "scan-user", |s| &mut form(s).user))
        .child(chips(k, "user", user_suggestions(s), |f, v| f.user = TextEdit::new(v)))
        .child(input(k, &f.groups, "Groups, separated by commas", "optional", "scan-groups", |s| &mut form(s).groups))
        .child(chips(k, "groups", group_suggestions(s), |f, v| {
            let mut gs: Vec<String> = f.groups.text.split(',').map(|g| g.trim().to_owned()).filter(|g| !g.is_empty()).collect();
            if !gs.iter().any(|g| g == v) {
                gs.push(v.to_owned());
            }
            f.groups = TextEdit::new(gs.join(", "));
        }));
    // Their keys: trusted only once you say they match.
    if scan.found.iter().any(|h| f.picked.contains(&h.ip) && h.trusted.is_empty()) {
        body = body
            .child(muted(
                "Compare each host key above with what the host itself shows: on its console (not over SSH), run ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub.".into(),
            ))
            .child(
                rune_kit::Switch::new(f.keys_match)
                    .label("The host keys match what the hosts show")
                    .on_toggle(|s: &mut State| form(s).keys_match ^= true)
                    .build(k)
                    .key("scan-keys-match"),
            );
        if !f.keys_match {
            body = body.child(muted("Until then their keys aren't trusted, and nothing can sign in to them; trust each later from Edit.".into()));
        }
    }
    body = body.child(
        rune_kit::Switch::new(f.install)
            .label("Add Yggdrasil's key to them")
            .on_toggle(|s: &mut State| form(s).install ^= true)
            .build(k)
            .key("scan-install"),
    );
    if !f.install {
        return body;
    }
    let root = f.user.text.trim() == "root";
    if root {
        body = body.child(labeled(
            k,
            "Sign in once as",
            rune_kit::SegmentedControl::new(&["root", "An account with sudo"], Some(usize::from(f.via)))
                .fit()
                .label("Sign in once as")
                .on_pick(|s: &mut State, i, _| form(s).via = i == 1)
                .build(k)
                .key("scan-via"),
        ));
    }
    let via = root && f.via;
    if via {
        body = body.child(input(k, &f.via_user, "Account with sudo", "an account on the hosts that can use sudo", "scan-via-user", |s| &mut form(s).via_user));
    }
    let who = if via { f.via_user.text.trim() } else { f.user.text.trim() };
    let who = if who.is_empty() { "the account" } else { who };
    body.child(labeled(
        k,
        &format!("Password for {who}, the same on each host"),
        TextInput::new(&f.password)
            .secure()
            .label("Password")
            .placeholder("Used once to sign in; never stored")
            .on_edit(|s: &mut State| &mut form(s).password)
            .on_submit(|s: &mut State, _| submit(s))
            .build(k)
            .w_full()
            .key("scan-password"),
    ))
    .child(muted(format!(
        "Yggdrasil signs in to each as {who} once, adds its key{}, and confirms the key works, all in one run on the Runs page. sshd is then set to accept only keys for root.",
        if via { " for root with sudo" } else { "" }
    )))
}
