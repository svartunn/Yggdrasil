//! The Servers page (docs/adr/0008): the Yggdrasil servers this window can
//! manage, switching between them, and adding one. Adding takes four steps,
//! each done here:
//!
//! 1. where it is: its address and the account the yggdrasil-server package made;
//! 2. its host key, compared with what the server itself shows before this
//!    computer trusts it (a key already trusted is never replaced);
//! 3. this computer's key: one it has, or a new one, locked with a passphrase
//!    unless you say not (ssh-agent then keeps it unlocked until you sign out);
//! 4. letting that key in, which is done on the server: the page shows the command.
//!
//! The server picked becomes the default for the command line too.

use rune::{El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Kit, RadioGroup, RadioItem, SegmentedControl, TextInput};
use ygg_ipc::{Password, Servers, SshServer, Target};

use crate::data::{self, Msg};
use crate::ssh_local::{self, HostKeys, LocalKey};
use crate::{Page, PageView, State, section, theme};

/// The roles a device can have, as the command on the server takes them.
const ROLES: [&str; 3] = ["viewer", "operator", "admin"];

pub struct ServersPage {
    /// What's saved in servers.json.
    pub saved: Servers,
    pub load_error: Option<String>,
    /// This computer's keys in ~/.ssh.
    pub keys: Vec<LocalKey>,
    /// The form for adding one is open (always, while none is saved).
    pub adding: bool,
    pub name: TextEdit,
    pub host: TextEdit,
    pub port: TextEdit,
    pub account: TextEdit,
    /// The host key check: for which host and port, and what it found.
    pub scan: Option<(String, Option<u16>, Result<HostKeys, String>)>,
    pub scanning: bool,
    /// You compared the offered host key with the server's own: the same.
    pub host_key_ok: bool,
    /// The key picked, by name.
    pub key: Option<String>,
    /// Making a new key instead of picking one.
    pub new_key: bool,
    pub key_name: TextEdit,
    pub passphrase: TextEdit,
    pub passphrase2: TextEdit,
    pub no_passphrase: bool,
    pub making: bool,
    pub device: TextEdit,
    /// Index into [`ROLES`]; admin until picked.
    pub role: usize,
    pub copied: bool,
    pub saving: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    /// Unlocking this device's key, when it's locked.
    pub unlock: TextEdit,
    pub unlocking: bool,
    pub unlock_error: Option<String>,
    /// A saved server waiting for "Remove this server from this computer?".
    pub forget: Option<String>,
}

impl ServersPage {
    pub fn load() -> Self {
        let (saved, load_error) = match Servers::load() {
            Ok(s) => (s, None),
            Err(e) => (Servers::default(), Some(e)),
        };
        let keys = ssh_local::keys();
        let adding = saved.servers.is_empty();
        ServersPage {
            new_key: keys.is_empty(),
            saved,
            load_error,
            keys,
            adding,
            name: TextEdit::new(""),
            host: TextEdit::new(""),
            port: TextEdit::new(""),
            account: TextEdit::new(""),
            scan: None,
            scanning: false,
            host_key_ok: false,
            key: None,
            key_name: TextEdit::new(""),
            passphrase: TextEdit::new("").secure(),
            passphrase2: TextEdit::new("").secure(),
            no_passphrase: false,
            making: false,
            device: TextEdit::new(""),
            role: 2,
            copied: false,
            saving: false,
            error: None,
            notice: None,
            unlock: TextEdit::new("").secure(),
            unlocking: false,
            unlock_error: None,
            forget: None,
        }
    }

    /// Reads the saved servers and this computer's keys again.
    pub fn reload(&mut self) {
        match Servers::load() {
            Ok(s) => {
                self.saved = s;
                self.load_error = None;
            }
            Err(e) => self.load_error = Some(e),
        }
        self.keys = ssh_local::keys();
    }

    /// The port typed, if any: `Err` when it isn't one.
    fn port(&self) -> Result<Option<u16>, String> {
        match self.port.text.trim() {
            "" => Ok(None),
            p => p.parse::<u16>().ok().filter(|p| *p > 0).map(Some).ok_or_else(|| format!("`{p}` isn't a port")),
        }
    }

    /// The host key check, if it's for the address typed now.
    fn fresh_scan(&self) -> Option<&Result<HostKeys, String>> {
        let port = self.port().ok()?;
        self.scan.as_ref().filter(|(h, p, _)| *h == self.host.text.trim() && *p == port).map(|(_, _, r)| r)
    }

    /// The key picked, if there's one.
    fn picked(&self) -> Option<&LocalKey> {
        if self.new_key {
            return None;
        }
        self.key.as_deref().and_then(|n| self.keys.iter().find(|k| k.name == n))
    }
}

/// Runs work on this computer (ssh-keygen, ssh-keyscan, ssh-add) off the window's thread.
fn local(s: &State, job: impl FnOnce() -> Msg + Send + 'static) {
    data::local(&s.inbox, s.waker.as_ref(), job);
}

pub fn host_keys(s: &mut State, host: String, port: Option<u16>, result: Result<HostKeys, String>) {
    let p = &mut s.servers;
    p.scanning = false;
    p.host_key_ok = false;
    p.scan = Some((host, port, result));
}

pub fn key_made(s: &mut State, result: Result<LocalKey, String>) {
    let p = &mut s.servers;
    p.making = false;
    p.passphrase.clear();
    p.passphrase2.clear();
    match result {
        Ok(key) => {
            p.notice = Some(if key.encrypted {
                format!("Created ~/.ssh/{}, locked with your passphrase. ssh-agent keeps it unlocked until you sign out.", key.name)
            } else {
                format!("Created ~/.ssh/{}, with no passphrase.", key.name)
            });
            p.keys = ssh_local::keys();
            p.key = Some(key.name);
            p.new_key = false;
            p.error = None;
        }
        Err(e) => p.error = Some(e),
    }
}

pub fn unlocked(s: &mut State, result: Result<(), String>) {
    s.servers.unlocking = false;
    s.servers.unlock.clear();
    match result {
        Ok(()) => {
            s.servers.unlock_error = None;
            s.connect();
            if s.cmd.is_some() {
                s.page = Page::Status;
            }
        }
        Err(e) => s.servers.unlock_error = Some(e),
    }
}

pub fn view(s: &State, k: &Kit) -> PageView {
    let p = &s.servers;
    let mut body = col().w_full().max_w(760.0).gap(26.0).pb(24.0);
    if let Some(key) = &s.locked {
        body = body.child(unlock_card(s, key, k));
    }
    if p.saved.servers.is_empty() {
        body = body.child(
            col()
                .w_full()
                .gap(6.0)
                .child(text("Connect this window to your Yggdrasil server.").font(theme::attention()).color(k.c.text_base))
                .child(
                    text(
                        "Yggdrasil runs on a server of its own, installed from its packages. This window manages it through ssh, \
                         with a key of this computer's that the server only lets talk to Yggdrasil.",
                    )
                    .font(k.ty.ui)
                    .color(theme::muted())
                    .wrap(),
                ),
        );
    }
    if let Some(e) = &p.load_error {
        body = body.child(crate::banner(k, theme::color(theme::EMBER), e).key("servers-load-error"));
    }
    if !p.saved.servers.is_empty() {
        body = body.child(saved(s, k));
    }
    if p.adding {
        body = body.child(form(s, k));
    } else {
        body = body.child(
            row().child(
                Button::new("Add a server")
                    .variant(ButtonVariant::Outline)
                    .on_press(|s: &mut State| s.servers.adding = true)
                    .build(k)
                    .key("servers-add"),
            ),
        );
    }
    let main = col().key("servers-scroll").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(body);
    PageView { main, actions: None, inspector: None, overlays: Vec::new() }
}

/// This device's key is locked: its passphrase, to unlock it into ssh-agent.
fn unlock_card(s: &State, key: &std::path::Path, k: &Kit) -> El {
    let p = &s.servers;
    let name = match &s.target {
        Some(Target::Ssh(server)) => server.name.clone(),
        _ => "the server".to_owned(),
    };
    let agent = ssh_local::agent_socket().is_some();
    let mut card = col()
        .key("unlock")
        .w_full()
        .gap(10.0)
        .padding(16.0)
        .radius(k.radius.md)
        .fill(theme::panel())
        .border(1.0, theme::color(theme::GOLD))
        .child(text(format!("The device key for {name} is locked.")).font(k.ty.ui_medium).color(theme::color(theme::GOLD)))
        .child(
            text(format!(
                "{} has a passphrase. Unlock it to connect: ssh-agent keeps it unlocked until you sign out, for the command line too.",
                home_short(key)
            ))
            .font(k.ty.ui)
            .color(theme::muted())
            .wrap(),
        );
    if !agent {
        return card.child(
            text("There's no ssh-agent in this session to keep it unlocked. Start one (systemctl --user enable --now ssh-agent.socket, then sign in again), or use a key without a passphrase.")
                .font(k.ty.ui)
                .color(theme::color(theme::EMBER))
                .wrap(),
        );
    }
    let path = key.to_owned();
    let go = move |s: &mut State| {
        if s.servers.unlocking || s.servers.unlock.text.is_empty() {
            return;
        }
        let Some(agent) = ssh_local::agent_socket() else { return };
        let pass = Password::new(s.servers.unlock.text.clone());
        s.servers.unlock.clear();
        s.servers.unlocking = true;
        s.servers.unlock_error = None;
        let path = path.clone();
        local(s, move || Msg::Unlocked(ssh_local::unlock(&path, &pass, &agent)));
    };
    let go2 = go.clone();
    card = card.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&p.unlock)
                    .secure()
                    .label("Passphrase")
                    .placeholder("Its passphrase; never stored")
                    .on_edit(|s: &mut State| &mut s.servers.unlock)
                    .on_submit(move |s: &mut State, _| go(s))
                    .build(k)
                    .grow(1.0)
                    .key("unlock-passphrase"),
            )
            .child(
                Button::new(if p.unlocking { "Unlocking…" } else { "Unlock" })
                    .variant(if p.unlocking { ButtonVariant::Loading } else { ButtonVariant::Contrast })
                    .disabled(p.unlocking)
                    .on_press(go2)
                    .build(k)
                    .key("unlock-go"),
            ),
    );
    if let Some(e) = &p.unlock_error {
        card = card.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("unlock-error"));
    }
    card
}

/// The servers saved here: which one this window shows, and switching.
fn saved(s: &State, k: &Kit) -> El {
    let p = &s.servers;
    let current = match &s.target {
        Some(Target::Ssh(server)) => Some(server.name.as_str()),
        _ => None,
    };
    let mut list = section(k, "servers-saved", "Saved servers");
    for server in &p.saved.servers {
        let name = server.name.clone();
        let is_current = current == Some(name.as_str());
        let is_default = p.saved.default.as_deref() == Some(name.as_str());
        let mut badges = Vec::new();
        if is_current {
            badges.push("this window");
        }
        if is_default {
            badges.push("the default");
        }
        let address = match server.port {
            Some(port) => format!("{}, port {port}", server.destination),
            None => server.destination.clone(),
        };
        let key = server.identity.as_deref().map_or_else(|| "whatever ssh offers".to_owned(), home_short);
        let mut line = row()
            .key(format!("server-{name}"))
            .w_full()
            .gap(12.0)
            .py(6.0)
            .center_y()
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        row()
                            .gap(8.0)
                            .center_y()
                            .child(text(name.clone()).font(k.ty.ui_medium).color(k.c.text_base))
                            .child(text(badges.join(", ")).font(k.ty.text_small).color(theme::color(theme::MINT))),
                    )
                    .child(text(format!("{address}, key {key}")).font(k.ty.text_small).color(theme::muted()).wrap_anywhere()),
            );
        if p.forget.as_deref() == Some(name.as_str()) {
            let (yes, no) = (name.clone(), name.clone());
            line = line
                .child(text("Remove this server from this computer?").font(k.ty.ui).color(k.c.text_base))
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |s: &mut State| {
                            if s.servers.forget.as_deref() == Some(no.as_str()) {
                                s.servers.forget = None;
                            }
                        })
                        .build(k)
                        .key("forget-cancel"),
                )
                .child(crate::hosts::red_button(k, "Remove", "forget-confirm", false, true, move |s: &mut State| forget(s, &yes)));
        } else {
            if !is_current {
                let to = server.clone();
                line = line.child(
                    Button::new("Connect")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| switch(s, to.clone()))
                        .build(k)
                        .key(format!("connect-{name}")),
                );
            } else if s.error.is_some() && s.locked.is_none() {
                line = line.child(
                    Button::new("Retry")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State| s.send(crate::data::Cmd::Refresh))
                        .build(k)
                        .key("server-retry"),
                );
            }
            let which = name.clone();
            line = line.child(
                Button::new("Remove…")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| s.servers.forget = Some(which.clone()))
                    .build(k)
                    .help("Removes it from this computer's list. Nothing on the server changes.")
                    .key(format!("forget-{name}")),
            );
        }
        list = list.child(line);
    }
    if let (Some(e), Some(_)) = (&s.error, current) {
        list = list.child(text(e.clone()).font(k.ty.text_small).color(theme::color(theme::EMBER)).wrap().key("server-error"));
    }
    list
}

/// Shows another saved server: it becomes the default (for the command line too).
fn switch(s: &mut State, server: SshServer) {
    if let Err(e) = make_default(&server.name) {
        s.servers.error = Some(e);
        return;
    }
    s.switch_to(Some(Target::Ssh(server)));
    s.page = Page::Status;
}

fn make_default(name: &str) -> Result<(), String> {
    let mut saved = Servers::load()?;
    saved.default = Some(name.to_owned());
    saved.save()
}

fn forget(s: &mut State, name: &str) {
    let result = Servers::load().and_then(|mut saved| {
        saved.servers.retain(|x| x.name != name);
        if saved.default.as_deref() == Some(name) {
            saved.default = None;
        }
        saved.save()
    });
    s.servers.forget = None;
    if let Err(e) = result {
        s.servers.error = Some(e);
        return;
    }
    let showing = matches!(&s.target, Some(Target::Ssh(server)) if server.name == name);
    if showing {
        // Nothing left to show from it.
        s.switch_to(None);
        s.page = Page::Servers;
    } else {
        s.servers.reload();
    }
}

fn labeled(k: &Kit, label: &str, input: El) -> El {
    col().w_full().gap(4.0).child(text(label.to_owned()).font(k.ty.ui).color(theme::muted())).child(input)
}

/// The same, only as wide as its field: for fields side by side.
fn labeled_fit(k: &Kit, label: &str, input: El) -> El {
    col().gap(4.0).child(text(label.to_owned()).font(k.ty.ui).color(theme::muted())).child(input)
}

fn step(k: &Kit, key: &str, n: u8, title: &str) -> El {
    col().key(key.to_owned()).w_full().gap(10.0).child(
        row()
            .gap(10.0)
            .center_y()
            .child(text(n.to_string()).font(k.ty.ui_medium).color(theme::color(theme::MINT)))
            .child(text(title.to_owned()).font(k.ty.ui_medium).color(k.c.text_base)),
    )
}

fn note(k: &Kit, t: impl Into<String>) -> El {
    text(t.into()).font(k.ty.text_small).color(theme::muted()).wrap()
}

/// Suggestion chips under a field.
fn chips(k: &Kit, key: &str, options: Vec<(String, String)>, set: fn(&mut State, &str)) -> El {
    let mut r = row().w_full().gap(6.0).flex_wrap().key(format!("suggest-{key}"));
    for (i, (value, label)) in options.into_iter().enumerate() {
        r = r.child(
            Button::new(label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State| set(s, &value))
                .build(k)
                .key(format!("suggest-{key}-{i}")),
        );
    }
    r
}

/// Adding a server, in four steps.
fn form(s: &State, k: &Kit) -> El {
    let p = &s.servers;
    let mut out = section(k, "servers-form", "Add a server").gap(22.0);

    // 1. Where it is.
    let name = TextInput::new(&p.name)
        .label("Name")
        .placeholder("What to call it, e.g. lab")
        .on_edit(|s: &mut State| &mut s.servers.name)
        .build(k)
        .w(220.0)
        .key("server-name");
    let host = TextInput::new(&p.host)
        .label("Server")
        .placeholder("Its name or address, e.g. ygg.example.lan")
        .on_edit(|s: &mut State| &mut s.servers.host)
        .build(k)
        .w(340.0)
        .key("server-host");
    let port = TextInput::new(&p.port)
        .label("Port")
        .placeholder("22")
        .on_edit(|s: &mut State| &mut s.servers.port)
        .build(k)
        .w(90.0)
        .key("server-port");
    let account = TextInput::new(&p.account)
        .label("Account")
        .placeholder("The service account on the server")
        .on_edit(|s: &mut State| &mut s.servers.account)
        .build(k)
        .w(260.0)
        .key("server-account");
    let mut account_field = labeled(k, "Account", account);
    if p.account.text.trim().is_empty() {
        account_field = account_field.child(chips(
            k,
            "account",
            vec![("ratatoskr".into(), "ratatoskr (the account the yggdrasil-server package makes)".into())],
            |s, v| s.servers.account = TextEdit::new(v),
        ));
    }
    out = out.child(
        step(k, "server-step-where", 1, "Server address")
            .child(labeled(k, "Name", name))
            .child(row().gap(10.0).items_start().child(labeled_fit(k, "Server", host)).child(labeled_fit(k, "Port", port)))
            .child(account_field),
    );

    // 2. Its host key.
    out = out.child(host_key_step(s, k));

    // 3. This computer's key.
    out = out.child(key_step(s, k));

    // 4. Letting it in.
    out = out.child(let_in_step(s, k));

    if let Some(n) = &p.notice {
        out = out.child(text(n.clone()).font(k.ty.ui).color(theme::color(theme::MINT)).wrap().key("servers-notice"));
    }
    if let Some(e) = &p.error {
        out = out.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("servers-error"));
    }
    let mut buttons = row().w_full().gap(8.0).justify_end();
    if !p.saved.servers.is_empty() {
        buttons = buttons.child(
            Button::new("Cancel")
                .variant(ButtonVariant::Ghost)
                .on_press(|s: &mut State| {
                    let saved = std::mem::take(&mut s.servers.saved);
                    s.servers = ServersPage::load();
                    s.servers.saved = saved;
                    s.servers.adding = false;
                })
                .build(k)
                .key("servers-cancel"),
        );
    }
    buttons = buttons.child(
        Button::new(if p.saving { "Connecting…" } else { "Save and connect" })
            .variant(if p.saving { ButtonVariant::Loading } else { ButtonVariant::Contrast })
            .disabled(p.saving)
            .on_press(submit)
            .build(k)
            .key("servers-connect"),
    );
    out.child(buttons)
}

fn host_key_step(s: &State, k: &Kit) -> El {
    let p = &s.servers;
    let ready = !p.host.text.trim().is_empty() && p.port().is_ok();
    let check = Button::new(if p.scanning { "Fetching…" } else if p.scan.is_some() { "Fetch again" } else { "Fetch host key" })
        .variant(if p.scanning { ButtonVariant::Loading } else { ButtonVariant::Outline })
        .control_size(ControlSize::Small)
        .disabled(!ready || p.scanning)
        .on_press(|s: &mut State| {
            let host = s.servers.host.text.trim().to_owned();
            let Ok(port) = s.servers.port() else { return };
            s.servers.scanning = true;
            s.servers.scan = None;
            s.servers.host_key_ok = false;
            local(s, move || Msg::ServerHostKeys { result: ssh_local::scan(&host, port), host, port });
        })
        .build(k)
        .key("server-hostkey-check");
    let mut out = step(k, "server-step-hostkey", 2, "Verify host key").child(row().child(check));
    out = match p.fresh_scan() {
        None if p.scan.is_some() => out.child(note(k, "The address changed since the host key was fetched: fetch it again.")),
        None => out.child(note(k, "This computer only connects to a server whose key it trusts. Fetch it, then compare it with what the server itself shows.")),
        Some(Err(e)) => out.child(text(e.clone()).font(k.ty.ui).color(theme::color(theme::EMBER)).wrap().key("server-hostkey-error")),
        Some(Ok(keys)) => match keys.offered.first() {
            None => out.child(note(k, "It offered no key this computer can use.")),
            Some((kind, fp)) if keys.trusted.contains(fp) => out.child(
                text(format!("Trusted already on this computer: {kind} {fp}"))
                    .font(k.ty.ui)
                    .color(theme::color(theme::MINT))
                    .wrap_anywhere()
                    .key("server-hostkey-trusted"),
            ),
            Some(_) if !keys.trusted.is_empty() => out.child(
                text(format!(
                    "This computer already trusts a different key for it ({}). A changed key is never replaced from here: if the server was reinstalled, remove the old one first (ssh-keygen -R <server>).",
                    keys.trusted.join(", ")
                ))
                .font(k.ty.ui)
                .color(theme::color(theme::EMBER))
                .wrap()
                .key("server-hostkey-changed"),
            ),
            Some((kind, fp)) => {
                let file = match kind.as_str() {
                    "ssh-ed25519" => "ssh_host_ed25519_key.pub",
                    "ssh-rsa" => "ssh_host_rsa_key.pub",
                    _ => "ssh_host_ecdsa_key.pub",
                };
                out.child(
                    text(format!("{kind}  {fp}"))
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .selectable(true)
                        .selection_color(k.selection())
                        .wrap_anywhere()
                        .key("server-hostkey-offered"),
                )
                .child(note(k, format!("On the server's console (not over SSH), run ssh-keygen -lf /etc/ssh/{file}. The fingerprint must match.")))
                .child(
                    Checkbox::new(p.host_key_ok)
                        .label("The fingerprints match")
                        .on_toggle(|s: &mut State| s.servers.host_key_ok ^= true)
                        .build(k)
                        .key("server-hostkey-ok"),
                )
            }
        },
    };
    out
}

fn key_step(s: &State, k: &Kit) -> El {
    let p = &s.servers;
    let mut out = step(k, "server-step-key", 3, "Device key");
    let mut group = RadioGroup::new();
    for key in &p.keys {
        let name = key.name.clone();
        let kind = key.public.split_whitespace().next().unwrap_or("?").trim_start_matches("ssh-").to_owned();
        let lock = if key.encrypted { "with a passphrase" } else { "no passphrase" };
        group = group.item(
            RadioItem::new(format!("~/.ssh/{}", key.name), !p.new_key && p.key.as_deref() == Some(name.as_str()))
                .description(format!("{kind}, {lock}"))
                .on_select(move |s: &mut State| {
                    s.servers.key = Some(name.clone());
                    s.servers.new_key = false;
                    s.servers.copied = false;
                }),
        );
    }
    group = group.item(RadioItem::new("Create a new key", p.new_key).description("ed25519, just for Yggdrasil").on_select(|s: &mut State| {
        s.servers.new_key = true;
        s.servers.copied = false;
    }));
    out = out.child(group.build(k).label("Device key").key("server-keys"));
    if !p.new_key {
        return out;
    }
    let suggested = ssh_local::ssh_dir().map(|d| ssh_local::free_name(&d, p.name.text.trim())).unwrap_or_default();
    let mut new = col().key("server-new-key").w_full().gap(10.0).pl(26.0).child(labeled(
        k,
        "File in ~/.ssh",
        TextInput::new(&p.key_name)
            .label("File in ~/.ssh")
            .placeholder(suggested.clone())
            .on_edit(|s: &mut State| &mut s.servers.key_name)
            .build(k)
            .w(260.0)
            .key("server-key-name"),
    ));
    if !p.no_passphrase {
        new = new.child(
            row()
                .w_full()
                .gap(10.0)
                .child(labeled(
                    k,
                    "Passphrase",
                    TextInput::new(&p.passphrase)
                        .secure()
                        .label("Passphrase")
                        .placeholder("Never stored")
                        .on_edit(|s: &mut State| &mut s.servers.passphrase)
                        .build(k)
                        .w_full()
                        .key("server-passphrase"),
                ).grow(1.0))
                .child(labeled(
                    k,
                    "Again",
                    TextInput::new(&p.passphrase2)
                        .secure()
                        .label("Passphrase again")
                        .placeholder("The same")
                        .on_edit(|s: &mut State| &mut s.servers.passphrase2)
                        .build(k)
                        .w_full()
                        .key("server-passphrase2"),
                ).grow(1.0)),
        );
    }
    new = new.child(
        Checkbox::new(p.no_passphrase)
            .label("No passphrase")
            .on_toggle(|s: &mut State| {
                s.servers.no_passphrase ^= true;
                s.servers.passphrase.clear();
                s.servers.passphrase2.clear();
            })
            .build(k)
            .key("server-no-passphrase"),
    );
    new = new.child(note(
        k,
        if p.no_passphrase {
            "Without one, anyone who can read your home folder can use the key to manage the server."
        } else {
            "ssh-agent keeps it unlocked until you sign out; after that, the window asks for it once."
        },
    ));
    new = new.child(
        row().child(
            Button::new(if p.making { "Creating…" } else { "Create key" })
                .variant(if p.making { ButtonVariant::Loading } else { ButtonVariant::Outline })
                .control_size(ControlSize::Small)
                .disabled(p.making)
                .on_press(move |s: &mut State| make_key(s, &suggested))
                .build(k)
                .key("server-make-key"),
        ),
    );
    out.child(new)
}

fn make_key(s: &mut State, suggested: &str) {
    let p = &mut s.servers;
    let name = match p.key_name.text.trim() {
        "" => suggested.to_owned(),
        n => n.to_owned(),
    };
    if let Err(e) = ssh_local::valid_key_name(&name) {
        p.error = Some(e);
        return;
    }
    let pass = if p.no_passphrase {
        None
    } else if p.passphrase.text.is_empty() {
        p.error = Some("Type a passphrase twice, or tick No passphrase.".into());
        return;
    } else if p.passphrase.text != p.passphrase2.text {
        p.error = Some("The passphrases do not match.".into());
        p.passphrase2.clear();
        return;
    } else {
        Some(Password::new(p.passphrase.text.clone()))
    };
    let Some(dir) = ssh_local::ssh_dir() else {
        p.error = Some("HOME isn't set, so there's no ~/.ssh".into());
        return;
    };
    p.making = true;
    p.error = None;
    p.notice = None;
    let comment = format!("yggdrasil-device@{}", ssh_local::device_name());
    local(s, move || {
        let made = ssh_local::make_key(&dir.join(&name), &comment, pass.as_ref());
        // Locked: put it in ssh-agent now, while the passphrase is at hand.
        let made = match (made, pass, ssh_local::agent_socket()) {
            (Ok(key), Some(pass), Some(agent)) => match ssh_local::unlock(&key.path, &pass, &agent) {
                Ok(()) => Ok(key),
                Err(e) => Err(format!("Created ~/.ssh/{}, but couldn't unlock it in ssh-agent: {e}", key.name)),
            },
            (made, _, _) => made,
        };
        Msg::KeyMade(made)
    });
}

fn let_in_step(s: &State, k: &Kit) -> El {
    let p = &s.servers;
    let mut out = step(k, "server-step-let-in", 4, "Authorize this device");
    let Some(key) = p.picked() else {
        return out.child(note(k, "Once there's a key, this shows the command that authorizes it."));
    };
    let device = TextInput::new(&p.device)
        .label("Device name on the server")
        .placeholder("e.g. laptop")
        .on_edit(|s: &mut State| &mut s.servers.device)
        .on_change(|s: &mut State, _| s.servers.copied = false)
        .build(k)
        .w(220.0)
        .key("server-device");
    let mut device_field = labeled(k, "Device name on the server", device);
    let suggestion = ssh_local::device_name();
    if p.device.text.trim().is_empty() && !suggestion.is_empty() {
        device_field = device_field.child(chips(k, "device", vec![(suggestion.clone(), format!("{suggestion} (this computer's name)"))], |s, v| {
            s.servers.device = TextEdit::new(v);
        }));
    }
    let roles = SegmentedControl::new(&["Viewer", "Operator", "Admin"], Some(p.role))
        .fit()
        .label("Role")
        .on_pick(|s: &mut State, i, _| {
            s.servers.role = i;
            s.servers.copied = false;
        })
        .build(k)
        .key("server-role");
    out = out.child(row().w_full().gap(16.0).items_start().child(device_field).child(labeled(k, "Role", roles)));
    let device = p.device.text.trim();
    let named = if device.is_empty() { "<name>" } else { device };
    let command = ssh_local::admin_command(named, ROLES[p.role], &key.public);
    let copy = command.clone();
    out = out
        .child(note(k, "Run this on the server, as root. The key may then only talk to Yggdrasil, with that role."))
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_start()
                .child(
                    text(command)
                        .font(k.ty.mono)
                        .color(theme::color(theme::LICHEN))
                        .selectable(true)
                        .selection_color(k.selection())
                        .wrap_anywhere()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .key("server-admin-command"),
                )
                .child(
                    Button::new(if p.copied { "Copied" } else { "Copy" })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(device.is_empty())
                        .on_press_tx(move |s: &mut State, tx| {
                            tx.copy(copy.clone());
                            s.servers.copied = true;
                        })
                        .build(k)
                        .key("server-copy"),
                ),
        );
    if device.is_empty() {
        out = out.child(note(k, "Enter a device name first."));
    } else if let Err(e) = ygg_core::device::validate_name(device) {
        out = out.child(text(e).font(k.ty.text_small).color(theme::color(theme::EMBER)).wrap());
    }
    out
}

/// Checks the form; trusts the server's host key if that's what was agreed;
/// saves it as the default and switches the window to it.
fn submit(s: &mut State) {
    let p = &mut s.servers;
    if p.saving {
        return;
    }
    let ready = (|| -> Result<(SshServer, Option<String>), String> {
        let name = p.name.text.trim().to_owned();
        if name.is_empty() {
            return Err("Enter a name for this server.".into());
        }
        if name == ygg_ipc::LOCAL {
            return Err("`local` always means this computer's own service; pick another name.".into());
        }
        let host = p.host.text.trim();
        let account = p.account.text.trim();
        if host.is_empty() || account.is_empty() {
            return Err("Enter the server address and account.".into());
        }
        let port = p.port()?;
        let key = p.picked().ok_or("Pick this computer's key, or create one.")?;
        let server = SshServer { name, destination: format!("{account}@{host}"), port, identity: Some(key.path.clone()) };
        server.validate()?;
        // The host key: trusted already, or compared and agreed to.
        let trust = match p.fresh_scan() {
            Some(Ok(keys)) => match keys.offered.first() {
                Some((_, fp)) if keys.trusted.contains(fp) => None,
                Some(_) if !keys.trusted.is_empty() => return Err("This computer already trusts a different key for it; see step 2.".into()),
                Some((_, fp)) if p.host_key_ok => Some(fp.clone()),
                Some(_) => return Err("Compare its host key with what the server itself shows, then tick \"The fingerprints match\".".into()),
                None => return Err("It offered no key this computer can use.".into()),
            },
            Some(Err(_)) | None => return Err("Fetch its host key first (step 2).".into()),
        };
        Ok((server, trust))
    })();
    let (server, trust) = match ready {
        Ok(r) => r,
        Err(e) => {
            p.error = Some(e);
            return;
        }
    };
    p.error = None;
    p.saving = true;
    local(s, move || {
        let saved = (|| {
            let host = server.destination.split_once('@').map_or(server.destination.as_str(), |(_, h)| h);
            if let Some(fp) = &trust {
                ssh_local::trust(host, server.port, fp)?;
            }
            let mut all = Servers::load()?;
            all.servers.retain(|x| x.name != server.name);
            all.servers.push(server.clone());
            all.default = Some(server.name.clone());
            all.save()?;
            Ok(server)
        })();
        Msg::ServerSaved(saved)
    });
}

/// A path with the home folder written as `~`.
pub fn home_short(path: &std::path::Path) -> String {
    match std::env::var_os("HOME").map(std::path::PathBuf::from).and_then(|home| path.strip_prefix(home).ok().map(|p| p.to_owned())) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}
