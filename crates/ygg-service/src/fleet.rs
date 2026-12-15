//! Yggdrasil's own SSH key (docs/adr/0006): made here, never sent anywhere.
//! Yggdrasil puts it on hosts and rotates it itself, over SSH, checking each
//! step before the next. On a host, only Yggdrasil's own key lines are ever
//! added or taken off; nothing else in authorized_keys is touched.
//!
//! A rotation goes host by host: put the next key on (logging in with the
//! current one), log in with it, take the old line off, and only then switch
//! the host over. A host that doesn't answer stays on the old key, and moves
//! when it next answers a health check; the old key is deleted once no host
//! uses it.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{info, warn};
use ygg_core::Host;
use ygg_core::fleet::{self, FleetKey, Key};
use ygg_core::health::{HostHealth, Status, now_unix};
use ygg_core::paths::expand_tilde;
use ygg_core::run::{FleetAction, HostRecap, Outcome, RunEvent, RunId, RunKind, RunRecord, RunStatus};
use ygg_ipc::{FleetStatus, KeyInfo, Password};

use crate::State;
use crate::devices::ssh_dir;

/// One login and its script.
const SSH_TIMEOUT: Duration = Duration::from_secs(45);
const PARALLEL: usize = 8;
/// A host still on the old key is tried again after a health check at most this often.
const RETRY_AFTER: u64 = 6 * 3600;
/// What the run log calls the steps.
const ACTION: &str = "yggdrasil.key";

/// The private key's path, for a name Yggdrasil made.
pub fn path(name: &str) -> Result<PathBuf> {
    path_in(&ssh_dir()?, name)
}

fn path_in(dir: &Path, name: &str) -> Result<PathBuf> {
    anyhow::ensure!(fleet::valid_name(name), "{name} isn't a key Yggdrasil made");
    Ok(dir.join(name))
}

/// A key's `TYPE BASE64`, read from its `.pub` and checked.
fn public_key(name: &str) -> Result<String> {
    public_key_in(&ssh_dir()?, name)
}

fn public_key_in(dir: &Path, name: &str) -> Result<String> {
    let file = path_in(dir, name)?.with_file_name(format!("{name}.pub"));
    let text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
    ygg_core::device::parse_public_key(text.trim()).map_err(anyhow::Error::msg)
}

fn info_of(dir: &Path, key: &Key) -> Result<KeyInfo> {
    let public = public_key_in(dir, &key.name)?;
    Ok(KeyInfo { name: key.name.clone(), fingerprint: ygg_core::device::fingerprint(&public).unwrap_or_default(), created_at: key.created_at })
}

async fn load(state: &State) -> Result<Option<FleetKey>> {
    let store = state.store.clone();
    Ok(tokio::task::spawn_blocking(move || store.setting(fleet::SETTING)).await??)
}

async fn save(state: &State, key: &FleetKey) -> Result<()> {
    let (store, key) = (state.store.clone(), key.clone());
    Ok(tokio::task::spawn_blocking(move || store.put_setting(fleet::SETTING, &key)).await??)
}

async fn hosts(state: &State) -> Result<Vec<Host>> {
    let store = state.store.clone();
    Ok(tokio::task::spawn_blocking(move || store.hosts()).await??)
}

/// At start: hosts on Yggdrasil's own key keep its full path, so after the
/// service's folder moves (the account was renamed from `yggdrasil` to
/// `ratatoskr`), point them at the key where it is now. Returns how many moved.
pub fn follow_moved_key(store: &ygg_store::Store) -> Result<usize> {
    follow_moved_key_in(store, &ssh_dir()?)
}

fn follow_moved_key_in(store: &ygg_store::Store, dir: &Path) -> Result<usize> {
    let Some(key) = store.setting::<FleetKey>(fleet::SETTING)? else { return Ok(0) };
    let names: Vec<&str> = std::iter::once(&key.current).chain(key.previous.as_ref()).map(|k| k.name.as_str()).collect();
    let mut moved = 0;
    for mut host in store.hosts()? {
        let Some(name) = host.ssh_key.as_deref().and_then(Path::file_name).and_then(|n| n.to_str()).filter(|n| names.contains(n)) else {
            continue;
        };
        let now = path_in(dir, name)?;
        if host.ssh_key.as_deref().map(expand_tilde).as_deref() != Some(now.as_path()) {
            host.ssh_key = Some(now);
            store.put_host(&host)?;
            moved += 1;
        }
    }
    Ok(moved)
}

/// Which host logs in with what.
pub async fn status(state: &State) -> Result<FleetStatus> {
    status_of(load(state).await?.as_ref(), &hosts(state).await?, &ssh_dir()?)
}

/// `dir`: the service account's `~/.ssh`.
fn status_of(key: Option<&FleetKey>, hosts: &[Host], dir: &Path) -> Result<FleetStatus> {
    let mut st = FleetStatus::default();
    let (current, previous) = match key {
        Some(k) => {
            st.key = Some(info_of(dir, &k.current)?);
            st.previous = k.previous.as_ref().map(|p| info_of(dir, p)).transpose()?;
            (Some(path_in(dir, &k.current.name)?), k.previous.as_ref().map(|p| path_in(dir, &p.name)).transpose()?)
        }
        None => (None, None),
    };
    st.path = current.clone();
    for h in hosts {
        let uses = h.ssh_key.as_deref().map(expand_tilde);
        if uses.is_some() && uses == current {
            st.on_key.push(h.ip);
        } else if uses.is_some() && uses == previous {
            st.waiting.push(h.ip);
        } else {
            st.other.push(h.ip);
        }
    }
    Ok(st)
}

/// Makes Yggdrasil's key, when it has none.
pub async fn make(state: &Arc<State>) -> Result<FleetStatus> {
    let _busy = state.fleet_lock.clone().try_lock_owned().map_err(|_| busy())?;
    if load(state).await?.is_some() {
        bail!("Yggdrasil already has a key; to replace it, rotate it");
    }
    let current = generate().await?;
    save(state, &FleetKey { current, previous: None }).await?;
    status(state).await
}

fn busy() -> anyhow::Error {
    anyhow!("Yggdrasil's key is being added to hosts or rotated right now; try again when that run is done")
}

/// A new ed25519 key in `~/.ssh`. It has no passphrase: the service uses it
/// unattended, and the account and the server are what protect it.
async fn generate() -> Result<Key> {
    let dir = ssh_dir()?;
    // Down to the second, so a name never comes back after its key is deleted.
    let made = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let name = fleet::new_name(&made, |n| dir.join(n).exists() || dir.join(format!("{n}.pub")).exists());
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C"])
        .arg(fleet::comment(&name))
        .arg("-f")
        .arg(dir.join(&name))
        .stdin(Stdio::null())
        .output()
        .await
        .context("running ssh-keygen")?;
    if !out.status.success() {
        bail!("ssh-keygen: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    info!(key = %name, "made Yggdrasil's key");
    Ok(Key { name, created_at: now_unix() })
}

/// Starts adding the current key to `ips` (making it first, if there's none)
/// and returns the run. The first sign-in uses `password` when given, otherwise
/// each host's key. With `via`, it signs in as that account and uses sudo to
/// add the key for root (docs/adr/0009).
pub async fn install(state: &Arc<State>, ips: Vec<IpAddr>, password: Option<Password>, via: Option<String>, started_by: Option<String>) -> Result<RunId> {
    anyhow::ensure!(!ips.is_empty(), "say which hosts to add Yggdrasil's key to");
    if let Some(account) = &via {
        fleet::valid_account(account).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(password.is_some(), "signing in as {account} needs its password");
    }
    let busy_lock = state.fleet_lock.clone().try_lock_owned().map_err(|_| busy())?;
    let all = hosts(state).await?;
    let mut chosen = Vec::new();
    for ip in &ips {
        chosen.push(all.iter().find(|h| h.ip == *ip).cloned().ok_or_else(|| anyhow!("{ip} isn't in the inventory"))?);
    }
    if password.is_some() && which("sshpass").is_none() {
        bail!("signing in with a password needs sshpass on the server (dnf install sshpass)");
    }
    let key = match load(state).await? {
        Some(k) => k,
        None => {
            let k = FleetKey { current: generate().await?, previous: None };
            save(state, &k).await?;
            k
        }
    };
    let mut run = Run::begin(state, FleetAction::Install, ips, password.is_some(), started_by).await?;
    let id = run.record.id;
    let state = state.clone();
    tokio::spawn(async move {
        let result = install_hosts(&state, &key.current.name, chosen, password, via, &mut run).await;
        let done = run.succeeded();
        run.finish(&state, result).await;
        drop(busy_lock);
        check_after(&state, &done).await;
    });
    Ok(id)
}

/// Starts a rotation: makes the next key and moves every host on the current
/// one over. With one unfinished, carries on with the hosts still waiting.
pub async fn rotate(state: &Arc<State>, started_by: Option<String>) -> Result<RunId> {
    let busy_lock = state.fleet_lock.clone().try_lock_owned().map_err(|_| busy())?;
    let mut key = load(state).await?.ok_or_else(|| anyhow!("Yggdrasil has no key to rotate yet"))?;
    if key.previous.is_none() {
        let next = generate().await?;
        key = FleetKey { previous: Some(key.current), current: next };
        save(state, &key).await?;
        info!(from = %key.previous.as_ref().map_or("", |p| &p.name), to = %key.current.name, "rotating Yggdrasil's key");
    }
    let waiting = status_of(Some(&key), &hosts(state).await?, &ssh_dir()?)?.waiting;
    start_rotation(state, key, waiting, started_by, busy_lock).await
}

async fn start_rotation(
    state: &Arc<State>,
    key: FleetKey,
    ips: Vec<IpAddr>,
    started_by: Option<String>,
    busy_lock: tokio::sync::OwnedMutexGuard<()>,
) -> Result<RunId> {
    let all = hosts(state).await?;
    let chosen: Vec<Host> = all.into_iter().filter(|h| ips.contains(&h.ip)).collect();
    let mut run = Run::begin(state, FleetAction::Rotate, ips, false, started_by).await?;
    let id = run.record.id;
    let state = state.clone();
    tokio::spawn(async move {
        let result = rotate_hosts(&state, &key, chosen, &mut run).await;
        let done = run.succeeded();
        run.finish(&state, result).await;
        drop(busy_lock);
        check_after(&state, &done).await;
    });
    Ok(id)
}

/// A health check of the hosts a key run just moved, so their status shows
/// the key working (and the window needn't check them before it does).
async fn check_after(state: &Arc<State>, ips: &[IpAddr]) {
    if ips.is_empty() {
        return;
    }
    if let Err(e) = crate::health::run(state, ips).await {
        warn!("checking the hosts after the key run: {e:#}");
    }
}

/// After a health round: hosts still on the old key that answered move over
/// now (each tried at most every few hours, so one that keeps failing doesn't
/// start a run every round).
///
/// It goes off on its own: a health round never waits for it (and a key run's
/// own check afterwards can't end up waiting on another key run).
pub fn after_health(state: &Arc<State>, results: &[HostHealth]) {
    let answered: Vec<IpAddr> = results.iter().filter(|h| matches!(h.status, Status::Ok | Status::Degraded)).map(|h| h.ip).collect();
    if answered.is_empty() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move { carry_on(&state, &answered).await });
}

async fn carry_on(state: &Arc<State>, answered: &[IpAddr]) {
    let Ok(Some(key)) = load(state).await else { return };
    if key.previous.is_none() {
        return;
    }
    let Ok(all) = hosts(state).await else { return };
    let Ok(dir) = ssh_dir() else { return };
    let Ok(st) = status_of(Some(&key), &all, &dir) else { return };
    let now = now_unix();
    let ready: Vec<IpAddr> = {
        let mut tried = state.fleet_tried.lock().unwrap();
        let ready: Vec<IpAddr> = answered
            .iter()
            .copied()
            .filter(|ip| st.waiting.contains(ip))
            .filter(|ip| tried.get(ip).is_none_or(|t| now.saturating_sub(*t) >= RETRY_AFTER))
            .collect();
        for ip in &ready {
            tried.insert(*ip, now);
        }
        ready
    };
    if ready.is_empty() {
        return;
    }
    let Ok(lock) = state.fleet_lock.clone().try_lock_owned() else { return };
    info!(hosts = ready.len(), "carrying on with the key rotation: hosts on the old key answered");
    if let Err(e) = start_rotation(state, key, ready, None, lock).await {
        warn!("carrying on with the key rotation: {e:#}");
    }
}

async fn install_hosts(state: &Arc<State>, name: &str, targets: Vec<Host>, password: Option<Password>, via: Option<String>, run: &mut Run) -> Result<()> {
    let new = path(name)?;
    let line = format!("{} {}", public_key(name)?, fleet::comment(name));
    let password = Arc::new(password);
    let limit = Arc::new(Semaphore::new(PARALLEL));
    let mut tasks = JoinSet::new();
    for host in targets {
        let (limit, new, line, password, via) = (limit.clone(), new.clone(), line.clone(), password.clone(), via.clone());
        tasks.spawn(async move {
            let _permit = limit.acquire_owned().await;
            let result = install_one(&host, &new, &line, password.as_ref().as_ref(), via.as_deref(), &Sshd::system()).await;
            (host, result)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        let (host, result) = joined?;
        if result.is_ok() {
            // Through another account, the key went to root: root signs in from now on.
            switch(state, host.ip, &new, via.is_some()).await?;
        }
        run.host(&host, result);
    }
    Ok(())
}

async fn rotate_hosts(state: &Arc<State>, key: &FleetKey, targets: Vec<Host>, run: &mut Run) -> Result<()> {
    let Some(old) = &key.previous else { return Ok(()) };
    let (new_path, old_path) = (path(&key.current.name)?, path(&old.name)?);
    let new_line = format!("{} {}", public_key(&key.current.name)?, fleet::comment(&key.current.name));
    let old_blob = blob(&public_key(&old.name)?).to_owned();
    if targets.is_empty() {
        run.say("No host is on the old key.");
    }
    let limit = Arc::new(Semaphore::new(PARALLEL));
    let mut tasks = JoinSet::new();
    for host in targets {
        let (limit, new_path, old_path, new_line, old_blob) = (limit.clone(), new_path.clone(), old_path.clone(), new_line.clone(), old_blob.clone());
        tasks.spawn(async move {
            let _permit = limit.acquire_owned().await;
            let result = rotate_one(&host, &old_path, &new_path, &new_line, &old_blob).await;
            (host, result)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        let (host, result) = joined?;
        if result.is_ok() {
            switch(state, host.ip, &new_path, false).await?;
        }
        run.host(&host, result);
    }

    // Done when no host is left on the old key: then the old key goes.
    let left = status_of(Some(key), &hosts(state).await?, &ssh_dir()?)?.waiting;
    if left.is_empty() {
        for file in [old_path.clone(), old_path.with_file_name(format!("{}.pub", old.name))] {
            if let Err(e) = std::fs::remove_file(&file)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                warn!("deleting the old key {}: {e}", file.display());
            }
        }
        save(state, &FleetKey { current: key.current.clone(), previous: None }).await?;
        info!(key = %old.name, "the old key is off every host and deleted");
        run.say(&format!("Every host is on the new key; the old key ({}) is deleted.", old.name));
    } else {
        let all = hosts(state).await?;
        let names: Vec<String> =
            left.iter().map(|ip| all.iter().find(|h| h.ip == *ip).and_then(|h| h.name.clone()).unwrap_or_else(|| ip.to_string())).collect();
        run.say(&format!(
            "Waiting to move to the new key: {}. Each moves the next time it answers a health check; the old key stays until then.",
            names.join(", ")
        ));
    }
    Ok(())
}

/// From now on, `ip` signs in with the key at `key` (as root, when `root`).
async fn switch(state: &State, ip: IpAddr, key: &std::path::Path, root: bool) -> Result<()> {
    let (store, key) = (state.store.clone(), key.to_path_buf());
    tokio::task::spawn_blocking(move || -> Result<()> {
        let Some(mut host) = store.host(ip)? else { return Ok(()) };
        host.ssh_key = Some(key);
        if root {
            host.ansible_user = Some("root".into());
        }
        store.put_host(&host)?;
        Ok(())
    })
    .await?
}

/// How one host went.
#[derive(Debug)]
enum Failed {
    /// Nothing answered.
    Unreachable(String),
    /// Its host key isn't trusted, or changed.
    HostKey(String),
    /// The login was refused.
    Auth(String),
    Other(String),
}

impl Failed {
    fn message(&self) -> &str {
        match self {
            Failed::Unreachable(m) | Failed::HostKey(m) | Failed::Auth(m) | Failed::Other(m) => m,
        }
    }
}

/// Adds the key to one host and checks it signs in. It goes straight to the
/// sign-in that works today: trying Yggdrasil's key first would be a failed
/// sign-in when it isn't there yet, and a host's sshd turns a source away for a
/// while after a few (OpenSSH's PerSourcePenalties). Adding it twice is harmless.
///
/// For root (signing in as root, or as `via` with sudo), root's SSH sign-in is
/// made key-only too (docs/adr/0009): enabled before the key is tried when sshd
/// refuses root, restricted only after the key has signed in when sshd takes
/// root's password, so a host is never left with no way in. If root can't sign
/// in with the key in the end, a change made to sshd is undone.
async fn install_one(host: &Host, new: &std::path::Path, line: &str, password: Option<&Password>, via: Option<&str>, sshd: &Sshd) -> Result<String, Failed> {
    let user = match via {
        Some(_) => "root",
        None => user(host)?,
    };
    if user != "root" {
        let how = if password.is_some() { "with the password" } else { "with its current key" };
        let said = script(host, user, Login::from(host, password), &add_script(line)).await?;
        login(host, user, new).await.map_err(|e| Failed::Other(format!("Added the key (signing in {how}), but signing in with it failed: {}", e.message())))?;
        return Ok(format!("{} Yggdrasil now signs in as {user} with its key.", key_said(&said, user)));
    }
    let first = format!("{}\n{}", add_script(line), root_login_script(RootLogin::Enable, sshd));
    let said = match (via, password) {
        (Some(account), Some(p)) => sudo_script(host, account, p, &first).await?,
        (Some(account), None) => return Err(Failed::Other(format!("Signing in as {account} needs its password."))),
        (None, _) => root_script(host, Login::from(host, password), &first).await.map_err(|f| match (f, password) {
            // Most systems don't take root's password over SSH at all.
            (Failed::Auth(m), Some(_)) => Failed::Auth(format!("{m} Most systems don't accept root's password over SSH: sign in once as an account with sudo instead.")),
            (f, _) => f,
        })?,
    };
    let enabled = sshd_said(&said);
    if let Err(e) = login(host, "root", new).await {
        let mut msg = format!("Added the key for root, but root couldn't sign in with it: {}", e.message());
        if matches!(enabled, SshdSaid::Changed { .. }) {
            let undone = match (via, password) {
                (Some(account), Some(p)) => sudo_script(host, account, p, &root_login_script(RootLogin::Undo, sshd)).await.is_ok(),
                _ => false,
            };
            msg.push_str(if undone { " The change to sshd was undone." } else { " The change to sshd couldn't be undone: check it on the host." });
        }
        return Err(Failed::Other(msg));
    }
    // Root's password: off now that the key works, signing in with the key itself.
    let restricted = if enabled == (SshdSaid::Kept { value: "yes".into() }) {
        match root_script(host, Login::Key(new.to_path_buf()), &root_login_script(RootLogin::Restrict, sshd)).await {
            Ok(said) => Some(Ok(sshd_said(&said))),
            Err(e) => Some(Err(e)),
        }
    } else {
        None
    };
    let mut msg = match via {
        Some(account) => format!("Signed in as {account} and used sudo. {}", key_said(&said, "root")),
        None => key_said(&said, "root"),
    };
    msg.push(' ');
    msg.push_str(&match (&enabled, &restricted) {
        (SshdSaid::Changed { was, file }, _) => format!("sshd now lets root sign in with a key only (it was set to {was}; the setting is in {file})."),
        (_, Some(Ok(SshdSaid::Changed { file, .. }))) => format!("sshd no longer lets root sign in with a password (the setting is in {file})."),
        (_, Some(Err(e))) => format!("Root can still sign in with a password: changing sshd failed: {}", e.message()),
        (SshdSaid::Unknown, _) => "sshd's setting for root couldn't be read, so it was left as it is.".into(),
        _ => "sshd already lets root sign in with a key only.".into(),
    });
    msg.push_str(" Yggdrasil now signs in as root with its key.");
    Ok(msg)
}

/// What the key script said, for people: "Added Yggdrasil's key for root."
fn key_said(said: &str, user: &str) -> String {
    if said.contains("already had the key") { format!("{user} already had Yggdrasil's key.") } else { format!("Added Yggdrasil's key for {user}.") }
}

/// What the sshd part of a script said (its `SSHD …` line).
#[derive(Debug, PartialEq, Eq)]
enum SshdSaid {
    /// Set to prohibit-password; it was `was`, and the setting is in `file`.
    Changed { was: String, file: String },
    /// Left as it was.
    Kept { value: String },
    Unknown,
    Undone,
    /// No sshd part ran.
    Silent,
}

fn sshd_said(said: &str) -> SshdSaid {
    let Some(line) = said.lines().rev().find(|l| l.starts_with("SSHD ")) else { return SshdSaid::Silent };
    let mut words = line.split_whitespace().skip(1);
    match (words.next(), words.next(), words.next()) {
        (Some("changed"), Some(was), Some(file)) => SshdSaid::Changed { was: was.into(), file: file.into() },
        (Some("kept"), Some(value), _) => SshdSaid::Kept { value: value.into() },
        (Some("undone"), _, _) => SshdSaid::Undone,
        _ => SshdSaid::Unknown,
    }
}

/// Where sshd's settings are on a host, and how it's reloaded (the tests use
/// their own, never this machine's).
struct Sshd {
    config: String,
    dropins: String,
    /// sshd's usual place when it isn't on PATH.
    program: String,
    reload: String,
}

impl Sshd {
    fn system() -> Self {
        Sshd {
            config: "/etc/ssh/sshd_config".into(),
            dropins: "/etc/ssh/sshd_config.d".into(),
            program: "/usr/sbin/sshd".into(),
            reload: r#"systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || { [ -f /run/sshd.pid ] && kill -HUP "$(cat /run/sshd.pid)"; } || true"#.into(),
        }
    }
}

/// What to do about root signing in over SSH.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RootLogin {
    /// Let root sign in with a key, when sshd refuses root (`no`,
    /// `forced-commands-only`): before the key is tried.
    Enable,
    /// Stop root signing in with a password, when sshd allows it (`yes`): after
    /// the key has signed in.
    Restrict,
    /// Take Yggdrasil's change back (root couldn't sign in with the key).
    Undo,
}

/// The file Yggdrasil keeps its setting in, where sshd reads such files.
const DROPIN: &str = "00-yggdrasil-root.conf";

/// Shell, run as root, that reads root's effective `PermitRootLogin` for this
/// connection (`sshd -T`, with the address the server signs in from, YGG_CONN)
/// and, per `mode`, sets `prohibit-password`: in its own file in
/// sshd_config.d when sshd reads that folder, else at the top of sshd_config
/// (the file as it was kept beside it). It's checked with `sshd -t` and read
/// back before sshd reloads; anything wrong and it's put back as it was.
/// Prints `SSHD changed <was> <file>`, `SSHD kept <value>`, `SSHD unknown` or
/// `SSHD undone`.
fn root_login_script(mode: RootLogin, sshd: &Sshd) -> String {
    let mode = match mode {
        RootLogin::Enable => "enable",
        RootLogin::Restrict => "restrict",
        RootLogin::Undo => "undo",
    };
    format!(
        r##"conf='{config}'
dir='{dropins}'
dropin="$dir/{dropin_name}"
backup="$conf.yggdrasil-before"
sshd=$(command -v sshd 2>/dev/null || echo '{program}')
mark='# Added by Yggdrasil: root signs in over SSH with a key only, never'
# Keywords in any case: newer OpenSSH (10.6) prints them capitalised.
effective() {{
  v=''
  if [ -n "$YGG_CONN" ]; then
    set -- $YGG_CONN
    v=$("$sshd" -T -C "user=root,host=$1,addr=$1,laddr=$3,lport=$4" 2>/dev/null | awk 'tolower($1)=="permitrootlogin"{{print $2; exit}}')
  fi
  [ -n "$v" ] || v=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="permitrootlogin"{{print $2; exit}}')
  echo "$v"
}}
apply() {{
  if [ -d "$dir" ] && grep -Eqi '^[[:space:]]*Include[[:space:]].*sshd_config\.d/' "$conf"; then
    printf '%s
' "$mark" '# a password. Delete this file and reload sshd to undo.' 'PermitRootLogin prohibit-password' > "$dropin" || return 1
    chmod 600 "$dropin"
    where=$dropin
  else
    cp -p "$conf" "$backup" || return 1
    {{ printf '%s
' "$mark" "# a password. The file as it was is $backup." 'PermitRootLogin prohibit-password'; cat "$backup"; }} > "$conf.yggdrasil-new" || return 1
    chmod 600 "$conf.yggdrasil-new"
    mv -f "$conf.yggdrasil-new" "$conf" || return 1
    where=$conf
  fi
  if command -v restorecon >/dev/null 2>&1; then restorecon "$where" >/dev/null 2>&1 || true; fi
}}
undo() {{
  rm -f "$dropin"
  if [ -f "$backup" ] && head -n 1 "$conf" | grep -qF "$mark"; then mv -f "$backup" "$conf"; fi
}}
reload() {{
  {reload}
}}
change() {{
  apply || {{ undo; echo "Couldn't write sshd's settings, so nothing was changed." >&2; exit 3; }}
  if ! err=$("$sshd" -t 2>&1); then
    undo
    echo "sshd rejected the change ($err), so it was undone." >&2
    exit 3
  fi
  now=$(effective)
  case "$now" in
    prohibit-password|without-password) ;;
    *) undo; echo "Another sshd setting decides root sign-in (it stays $now), so the change was undone." >&2; exit 4 ;;
  esac
  reload
  echo "SSHD changed $1 $where"
}}
was=$(effective)
case '{mode}' in
  enable)
    case "$was" in
      no|forced-commands-only) change "$was" ;;
      '') echo 'SSHD unknown' ;;
      *) echo "SSHD kept $was" ;;
    esac ;;
  restrict)
    case "$was" in
      yes) change "$was" ;;
      '') echo 'SSHD unknown' ;;
      *) echo "SSHD kept $was" ;;
    esac ;;
  undo)
    undo
    if "$sshd" -t >/dev/null 2>&1; then reload; fi
    echo 'SSHD undone' ;;
esac
"##,
        config = sshd.config,
        dropins = sshd.dropins,
        dropin_name = DROPIN,
        program = sshd.program,
        reload = sshd.reload,
    )
}

/// `s` in single quotes, for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The remote command that runs `script` as root through sudo. sudo reads the
/// password from ssh's stdin, which carries nothing else; the script goes as an
/// argument, so a password sudo doesn't ask for is never run as a command. The
/// address the server signs in from goes in as YGG_CONN (sudo clears the
/// environment).
fn sudo_command(script: &str) -> String {
    format!("sudo -S -p '' -H -- env YGG_CONN=\"$SSH_CONNECTION\" sh -c {}", sh_quote(script))
}

/// Moves one host from the old key to the new one: put the new key on (logging
/// in with the old), log in with it, take the old line off (logging in with the
/// new). Safe to repeat from any point.
async fn rotate_one(host: &Host, old: &std::path::Path, new: &std::path::Path, new_line: &str, old_blob: &str) -> Result<String, Failed> {
    let user = user(host)?;
    if login(host, user, new).await.is_err() {
        script(host, user, Login::Key(old.to_path_buf()), &add_script(new_line)).await?;
        login(host, user, new).await.map_err(|e| Failed::Other(format!("Added the new key, but signing in with it didn't work: {}", e.message())))?;
    }
    let said = script(host, user, Login::Key(new.to_path_buf()), &remove_script(old_blob))
        .await
        .map_err(|e| Failed::Other(format!("On the new key, but removing the old one didn't work, so it stays on the old key for now: {}", e.message())))?;
    Ok(format!("On the new key; the old one is {}.", said.trim()))
}

fn user(host: &Host) -> Result<&str, Failed> {
    host.ansible_user.as_deref().filter(|u| !u.is_empty()).ok_or_else(|| Failed::Other("It has no sign-in user; set who it signs in as first.".into()))
}

/// How to log in for a step.
enum Login {
    Key(PathBuf),
    /// The host's own key, whatever it is (or ssh's defaults).
    Current(Option<PathBuf>),
    Password(Password),
}

impl Login {
    fn from(host: &Host, password: Option<&Password>) -> Self {
        match password {
            Some(p) => Login::Password(p.clone()),
            None => Login::Current(host.ssh_key.as_deref().map(expand_tilde)),
        }
    }
}

/// ssh, set up the way Yggdrasil always logs in: host keys checked strictly
/// and never learned, its own connection, no agent.
fn ssh(login: &Login) -> Command {
    let mut cmd = match login {
        Login::Password(p) => {
            let mut c = Command::new("sshpass");
            // -e: the password comes from SSHPASS in this child's environment,
            // never its command line.
            c.arg("-e").arg("ssh").env("SSHPASS", p.expose());
            c.args(["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "NumberOfPasswordPrompts=1"]);
            c
        }
        Login::Key(_) | Login::Current(_) => {
            let mut c = Command::new("ssh");
            c.args(["-o", "BatchMode=yes"]);
            c
        }
    };
    cmd.args([
        "-T",
        "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "LogLevel=ERROR",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ForwardAgent=no",
    ]);
    match login {
        Login::Key(k) | Login::Current(Some(k)) => {
            cmd.arg("-i").arg(k).args(["-o", "IdentitiesOnly=yes"]);
        }
        _ => {}
    }
    cmd.env_remove("SSH_AUTH_SOCK").kill_on_drop(true);
    cmd
}

/// Logs in with `key` and does nothing: does the key work?
async fn login(host: &Host, user: &str, key: &std::path::Path) -> Result<(), Failed> {
    let mut cmd = ssh(&Login::Key(key.to_path_buf()));
    cmd.arg("-l").arg(user).arg("--").arg(host.ip.to_string()).arg("true");
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let out = tokio::time::timeout(SSH_TIMEOUT, cmd.output()).await.map_err(|_| Failed::Unreachable("Timed out.".into()))?.map_err(|e| Failed::Other(format!("running ssh: {e}")))?;
    if out.status.success() { Ok(()) } else { Err(failure(out.status.code(), &out.stderr, false)) }
}

/// Runs `script` on the host with `sh -s` (the script on stdin, so nothing
/// about it is in anyone's command line), and returns what it printed.
async fn script(host: &Host, user: &str, login: Login, text: &str) -> Result<String, Failed> {
    remote(host, user, login, "sh -s", text.as_bytes()).await
}

/// The same as root, with the address the server signs in from (YGG_CONN) for
/// the sshd part.
async fn root_script(host: &Host, login: Login, text: &str) -> Result<String, Failed> {
    remote(host, "root", login, r#"env YGG_CONN="$SSH_CONNECTION" sh -s"#, text.as_bytes()).await
}

/// Signs in as `account` with its password and runs `text` as root with sudo
/// (that password again, on stdin).
async fn sudo_script(host: &Host, account: &str, password: &Password, text: &str) -> Result<String, Failed> {
    let input = Password::new(format!("{}\n", password.expose()));
    remote(host, account, Login::Password(password.clone()), &sudo_command(text), input.expose().as_bytes()).await.map_err(|f| sudo_failure(f, account))
}

/// sudo's refusals, in words.
fn sudo_failure(f: Failed, account: &str) -> Failed {
    let m = f.message();
    if ["not in the sudoers", "is not allowed to execute", "may not run sudo"].iter().any(|w| m.contains(w)) {
        Failed::Auth(format!("{account} can't use sudo on this host."))
    } else if ["incorrect password", "Sorry, try again", "no password was provided", "a password is required"].iter().any(|w| m.contains(w)) {
        Failed::Auth("sudo didn't accept the password.".into())
    } else if m.contains("must have a tty") {
        Failed::Other("sudo on this host needs a terminal (requiretty in its sudoers settings).".into())
    } else {
        f
    }
}

/// Runs `command` on the host as `user`, with `input` on its stdin, and
/// returns what it printed.
async fn remote(host: &Host, user: &str, login: Login, command: &str, input: &[u8]) -> Result<String, Failed> {
    let password = matches!(login, Login::Password(_));
    let mut cmd = ssh(&login);
    drop(login);
    cmd.arg("-l").arg(user).arg("--").arg(host.ip.to_string()).arg(command);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let run = async {
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input).await?;
        }
        child.wait_with_output().await
    };
    let out = tokio::time::timeout(SSH_TIMEOUT, run)
        .await
        .map_err(|_| Failed::Unreachable("Timed out.".into()))?
        .map_err(|e| Failed::Other(if password { format!("running sshpass: {e}") } else { format!("running ssh: {e}") }))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        // Some refusals come on stdout ("This account is currently not available.").
        let said = if out.stderr.trim_ascii().is_empty() { &out.stdout } else { &out.stderr };
        Err(failure(out.status.code(), said, password))
    }
}

/// What went wrong, in words, from ssh's (or sshpass's) exit and stderr.
fn failure(code: Option<i32>, stderr: &[u8], password: bool) -> Failed {
    let err = String::from_utf8_lossy(stderr);
    let err = err.trim();
    if err.contains("Host key verification failed") || err.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") || (password && code == Some(6)) {
        return Failed::HostKey("Its host key isn't trusted (or changed): verify it first, from Add host, before signing in.".into());
    }
    if password && code == Some(5) {
        return Failed::Auth("The password was refused.".into());
    }
    // sshd dropping the connection before it starts: most often a penalty for
    // logins from here that failed just before (OpenSSH's PerSourcePenalties).
    // Through sshpass, ssh says nothing at all.
    if err.contains("Connection reset by peer") || err.contains("kex_exchange_identification") || (password && code == Some(255) && err.is_empty()) {
        return Failed::Unreachable(
            "Its SSH server turned the connection away. If sign-ins from the server failed there just now, it's waiting out a short penalty (OpenSSH's PerSourcePenalties): try again in a minute.".into(),
        );
    }
    if err.contains("Permission denied") {
        return Failed::Auth(format!("The sign-in was refused: {err}"));
    }
    if ["No route to host", "Connection refused", "Connection timed out", "timed out", "Network is unreachable", "Could not resolve"].iter().any(|w| err.contains(w)) {
        return Failed::Unreachable(err.to_owned());
    }
    Failed::Other(if err.is_empty() { format!("ssh exited with {}", code.map_or("a signal".into(), |c| c.to_string())) } else { err.to_owned() })
}

/// The data part of `TYPE BASE64`.
fn blob(key: &str) -> &str {
    key.split_whitespace().nth(1).unwrap_or_default()
}

/// Shell for one key line: only the characters a key line Yggdrasil made can
/// hold, so it can sit inside single quotes.
fn quotable(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || " +/=:-_.@".contains(c))
}

/// Adds `line` to the login user's authorized_keys if its key isn't there,
/// making ~/.ssh if it's missing; prints what it did.
fn add_script(line: &str) -> String {
    assert!(quotable(line), "key line with unexpected characters");
    let blob = blob(line);
    format!(
        r#"set -e
umask 077
d="$HOME/.ssh"
f="$d/authorized_keys"
[ -d "$d" ] || mkdir -m 700 "$d"
chmod go-w "$d"
if [ -f "$f" ] && grep -qF '{blob}' "$f"; then
  echo "it already had the key."
else
  if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi
  printf '%s\n' '{line}' >> "$f"
  echo "added the key."
fi
chmod go-w "$f"
if command -v restorecon >/dev/null 2>&1; then restorecon -R "$d" >/dev/null 2>&1 || true; fi
"#
    )
}

/// Takes every line with `blob` (the old key) out of authorized_keys, by
/// writing the rest to a file beside it and moving that into place, so the file
/// is never half-written; prints what it did.
fn remove_script(blob: &str) -> String {
    assert!(quotable(blob) && !blob.contains(' '), "key with unexpected characters");
    format!(
        r#"set -e
f="$HOME/.ssh/authorized_keys"
if [ ! -f "$f" ] || ! grep -qF '{blob}' "$f"; then
  echo "already gone"
  exit 0
fi
t=$(mktemp "$f.XXXXXX")
grep -vF '{blob}' "$f" > "$t" || true
chmod 600 "$t"
if command -v restorecon >/dev/null 2>&1; then restorecon "$t" >/dev/null 2>&1 || true; fi
mv -f "$t" "$f"
echo "removed"
"#
    )
}

/// A program on PATH.
fn which(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join(program)).find(|f| f.is_file()))
}

/// A key run's record and log, kept the way the ABOM scan keeps its.
struct Run {
    record: RunRecord,
    live: Arc<crate::runner::Live>,
    events: Vec<RunEvent>,
}

impl Run {
    async fn begin(state: &Arc<State>, action: FleetAction, ips: Vec<IpAddr>, used_password: bool, started_by: Option<String>) -> Result<Run> {
        let store = state.store.clone();
        let id = tokio::task::spawn_blocking(move || store.next_run_id()).await??;
        let record = RunRecord {
            id,
            kind: RunKind::FleetKey { action, ips },
            options: Default::default(),
            started_at: now_unix(),
            finished_at: None,
            status: RunStatus::Running,
            exit_code: None,
            hosts: BTreeMap::new(),
            used_password,
            used_become_password: false,
            retry_of: None,
            schedule: None,
            error: None,
            not_monitored: Vec::new(),
            started_by,
        };
        let (store, saved) = (state.store.clone(), record.clone());
        tokio::task::spawn_blocking(move || store.put_run(&saved)).await??;
        let live = state.runner.begin(id);
        let mut run = Run { record, live, events: Vec::new() };
        let label = run.record.kind.label();
        run.event(RunEvent::PlayStart { name: label });
        run.event(RunEvent::TaskStart { name: match action { FleetAction::Install => "Add Yggdrasil's key", FleetAction::Rotate => "Move to the new key" }.into() });
        info!(run = id, "starting {}", run.record.kind.label());
        Ok(run)
    }

    /// The hosts that went through.
    fn succeeded(&self) -> Vec<IpAddr> {
        self.record.hosts.iter().filter(|(_, h)| h.failed + h.unreachable == 0).filter_map(|(ip, _)| ip.parse().ok()).collect()
    }

    fn event(&mut self, ev: RunEvent) {
        self.live.publish(ev.clone());
        self.events.push(ev);
    }

    fn say(&mut self, line: &str) {
        self.event(RunEvent::Output { line: line.to_owned() });
    }

    fn host(&mut self, host: &Host, result: Result<String, Failed>) {
        let task = match self.record.kind {
            RunKind::FleetKey { action: FleetAction::Rotate, .. } => "Move to the new key",
            _ => "Add Yggdrasil's key",
        };
        let (outcome, recap, msg) = match result {
            Ok(m) => (Outcome::Changed, HostRecap { ok: 1, changed: 1, ..Default::default() }, m),
            Err(f) => {
                let msg = f.message().to_owned();
                let mut recap = HostRecap { last_error: Some(msg.clone()), ..Default::default() };
                let outcome = match f {
                    Failed::Unreachable(_) => {
                        recap.unreachable = 1;
                        Outcome::Unreachable
                    }
                    Failed::HostKey(_) => {
                        recap.failed = 1;
                        recap.host_key_problem = true;
                        Outcome::Failed
                    }
                    Failed::Auth(_) => {
                        recap.failed = 1;
                        recap.auth_failed = true;
                        Outcome::Failed
                    }
                    Failed::Other(_) => {
                        recap.failed = 1;
                        Outcome::Failed
                    }
                };
                (outcome, recap, msg)
            }
        };
        self.record.hosts.insert(host.ip.to_string(), recap);
        self.event(RunEvent::HostResult { host: host.ip.to_string(), task: task.into(), outcome, msg: Some(msg), output: None, action: Some(ACTION.into()) });
    }

    async fn finish(mut self, state: &Arc<State>, result: Result<()>) {
        self.record.finished_at = Some(now_unix());
        let (ok, bad) = self.record.hosts.values().fold((0, 0), |(o, b), h| if h.failed + h.unreachable > 0 { (o, b + 1) } else { (o + 1, b) });
        self.record.status = match (&result, ok, bad) {
            (Err(e), _, _) => {
                self.record.error = Some(format!("{e:#}"));
                RunStatus::Error
            }
            (_, _, 0) => RunStatus::Succeeded,
            (_, 0, _) => RunStatus::Failed,
            _ => RunStatus::Partial,
        };
        info!(run = self.record.id, status = self.record.status.label(), "{} finished", self.record.kind.label());
        let (store, record, events) = (state.store.clone(), self.record.clone(), std::mem::take(&mut self.events));
        let saved = tokio::task::spawn_blocking(move || -> Result<()> {
            store.append_run_events(record.id, 0, &events)?;
            store.put_run(&record)?;
            Ok(())
        })
        .await;
        if let Err(e) = saved.map_err(anyhow::Error::from).and_then(|r| r) {
            warn!("saving key run {}: {e:#}", self.record.id);
        }
        self.live.publish(RunEvent::Finished { record: self.record.clone() });
        state.runner.end(self.record.id);
    }
}

/// When each host still on the old key was last tried.
pub type Tried = std::sync::Mutex<HashMap<IpAddr, u64>>;

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr yggdrasil-key:yggdrasil-20261124";

    #[test]
    fn scripts_carry_only_the_key_and_change_only_its_line() {
        let add = add_script(LINE);
        assert!(add.contains(&format!("printf '%s\\n' '{LINE}' >> \"$f\"")));
        assert!(add.contains("grep -qF 'AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr'"));
        let remove = remove_script(blob(LINE));
        assert!(remove.contains("grep -vF 'AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr' \"$f\" > \"$t\""));
        // Moved into place, never written over in place.
        assert!(remove.contains("mv -f \"$t\" \"$f\""));
        assert!(!quotable("ssh-ed25519 AAAA x'; rm -rf ~"));
        assert!(!quotable("ssh-ed25519 AAAA $(id)"));
    }

    #[test]
    fn the_scripts_do_what_they_say() {
        // Run them for real, against a throwaway home.
        let home = tempfile::tempdir().unwrap();
        let sh = |script: &str| {
            let out = std::process::Command::new("sh")
                .arg("-s")
                .env("HOME", home.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .and_then(|mut c| {
                    use std::io::Write;
                    c.stdin.take().unwrap().write_all(script.as_bytes())?;
                    c.wait_with_output()
                })
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let keys = home.path().join(".ssh/authorized_keys");
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        // Someone else's key, with no newline at the end.
        std::fs::write(&keys, "ssh-ed25519 AAAAothers someone@laptop").unwrap();
        assert_eq!(sh(&add_script(LINE)).trim(), "added the key.");
        assert_eq!(sh(&add_script(LINE)).trim(), "it already had the key.");
        assert_eq!(std::fs::read_to_string(&keys).unwrap(), format!("ssh-ed25519 AAAAothers someone@laptop\n{LINE}\n"));
        assert_eq!(sh(&remove_script(blob(LINE))).trim(), "removed");
        assert_eq!(sh(&remove_script(blob(LINE))).trim(), "already gone");
        assert_eq!(std::fs::read_to_string(&keys).unwrap(), "ssh-ed25519 AAAAothers someone@laptop\n");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// A throwaway sshd setup: a config, its drop-in folder, and a fake sshd
    /// on PATH that answers `-T` with the first PermitRootLogin it reads (the
    /// drop-ins first when the config includes them), its keyword as older
    /// OpenSSH prints it or, with FAKE_SSHD_KEY, as newer does, and fails `-t`
    /// on BROKEN.
    struct FakeSshd {
        dir: tempfile::TempDir,
    }

    impl FakeSshd {
        fn new(config: &str) -> FakeSshd {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("sshd_config.d")).unwrap();
            std::fs::create_dir(dir.path().join("bin")).unwrap();
            std::fs::write(dir.path().join("sshd_config"), config).unwrap();
            let fake = format!(
                r#"#!/bin/sh
conf='{0}/sshd_config'; dir='{0}/sshd_config.d'
files() {{ if grep -Eqi '^[[:space:]]*Include[[:space:]].*sshd_config\.d/' "$conf"; then ls "$dir"/*.conf 2>/dev/null | sort; fi; echo "$conf"; }}
case "$1" in
  -t) if cat $(files) | grep -q BROKEN; then echo 'line 1: Bad configuration option: BROKEN' >&2; exit 255; fi ;;
  -T) v=$(cat $(files) | awk 'tolower($1)=="permitrootlogin"{{print $2; exit}}'); echo "${{FAKE_SSHD_KEY:-permitrootlogin}} ${{v:-prohibit-password}}" ;;
esac
"#,
                dir.path().display()
            );
            let bin = dir.path().join("bin/sshd");
            std::fs::write(&bin, fake).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            FakeSshd { dir }
        }

        fn sshd(&self) -> Sshd {
            Sshd {
                config: self.dir.path().join("sshd_config").display().to_string(),
                dropins: self.dir.path().join("sshd_config.d").display().to_string(),
                program: self.dir.path().join("bin/sshd").display().to_string(),
                reload: "true".into(),
            }
        }

        /// Runs the script for `mode`: (exit code, stdout, stderr).
        fn run(&self, mode: RootLogin) -> (i32, String, String) {
            self.run_with_key(mode, "permitrootlogin")
        }

        /// The same, with sshd -T printing its keyword as `key`.
        fn run_with_key(&self, mode: RootLogin, key: &str) -> (i32, String, String) {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(root_login_script(mode, &self.sshd()))
                .env("PATH", format!("{}:/usr/bin:/bin", self.dir.path().join("bin").display()))
                .env("FAKE_SSHD_KEY", key)
                .env_remove("YGG_CONN")
                .output()
                .unwrap();
            (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).trim().to_owned(), String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.dir.path().join(name)).ok()
        }
    }

    const WITH_DROPINS: &str = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n";

    #[test]
    fn root_that_may_not_sign_in_gets_key_only_sign_in_in_its_own_file() {
        let fake = FakeSshd::new(WITH_DROPINS);
        let (code, said, _) = fake.run(RootLogin::Enable);
        assert_eq!(code, 0);
        let file = format!("{}/sshd_config.d/{DROPIN}", fake.dir.path().display());
        assert_eq!(said, format!("SSHD changed no {file}"));
        assert_eq!(sshd_said(&said), SshdSaid::Changed { was: "no".into(), file: file.clone() });
        assert!(fake.read(&format!("sshd_config.d/{DROPIN}")).unwrap().contains("PermitRootLogin prohibit-password"));
        assert_eq!(fake.read("sshd_config").unwrap(), WITH_DROPINS, "the main file isn't touched");
        // Enabled already: nothing more to do.
        assert_eq!(fake.run(RootLogin::Enable).1, "SSHD kept prohibit-password");
        // Undone: as it was.
        assert_eq!(fake.run(RootLogin::Undo).1, "SSHD undone");
        assert!(fake.read(&format!("sshd_config.d/{DROPIN}")).is_none());
    }

    #[test]
    fn root_passwords_are_turned_off_only_when_asked_to_restrict() {
        let fake = FakeSshd::new("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n");
        assert_eq!(fake.run(RootLogin::Enable).1, "SSHD kept yes", "before the key works, root's password stays");
        let (code, said, _) = fake.run(RootLogin::Restrict);
        assert_eq!(code, 0);
        assert!(said.starts_with("SSHD changed yes "), "{said}");
        assert_eq!(fake.run(RootLogin::Restrict).1, "SSHD kept prohibit-password");
    }

    #[test]
    fn newer_openssh_prints_its_keywords_capitalised() {
        // OpenSSH 10.6 (Fedora 45): "PermitRootLogin yes", not "permitrootlogin yes".
        let fake = FakeSshd::new("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n");
        assert_eq!(fake.run_with_key(RootLogin::Enable, "PermitRootLogin").1, "SSHD kept yes");
        let (code, said, _) = fake.run_with_key(RootLogin::Restrict, "PermitRootLogin");
        assert_eq!(code, 0);
        assert!(said.starts_with("SSHD changed yes "), "{said}");
    }

    #[test]
    fn without_a_drop_in_folder_the_setting_goes_first_in_the_main_file_and_undoes_cleanly() {
        let original = "# a config without Include\nPermitRootLogin yes\nPasswordAuthentication no\n";
        let fake = FakeSshd::new(original);
        let (code, said, _) = fake.run(RootLogin::Restrict);
        assert_eq!(code, 0);
        assert!(said.ends_with("/sshd_config"), "{said}");
        let now = fake.read("sshd_config").unwrap();
        assert!(now.starts_with("# Added by Yggdrasil") && now.contains("PermitRootLogin prohibit-password\n# a config without Include"), "{now}");
        assert_eq!(fake.read("sshd_config.yggdrasil-before").as_deref(), Some(original), "the file as it was, kept beside it");
        assert_eq!(fake.run(RootLogin::Undo).1, "SSHD undone");
        assert_eq!(fake.read("sshd_config").as_deref(), Some(original), "undone: exactly as it was");
    }

    #[test]
    fn a_change_sshd_rejects_or_another_setting_overrides_is_undone() {
        let broken = FakeSshd::new("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nBROKEN\n");
        let (code, said, err) = broken.run(RootLogin::Enable);
        assert_eq!((code, said.as_str()), (3, ""));
        assert!(err.contains("sshd rejected the change") && err.contains("so it was undone"), "{err}");
        assert!(broken.read(&format!("sshd_config.d/{DROPIN}")).is_none());

        // A drop-in read before Yggdrasil's keeps root out: undone, and said why.
        let overridden = FakeSshd::new(WITH_DROPINS);
        std::fs::write(overridden.dir.path().join("sshd_config.d/00-a.conf"), "PermitRootLogin no\n").unwrap();
        let (code, _, err) = overridden.run(RootLogin::Enable);
        assert_eq!(code, 4);
        assert!(err.contains("Another sshd setting decides root sign-in (it stays no)"), "{err}");
        assert!(overridden.read(&format!("sshd_config.d/{DROPIN}")).is_none());
    }

    #[test]
    fn sudo_reads_the_password_and_the_script_never_sees_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // A stand-in sudo: takes the password from stdin, then runs what follows `--`.
        let sudo = dir.path().join("sudo");
        std::fs::write(&sudo, "#!/bin/sh\nIFS= read -r pw\n[ \"$pw\" = 'hunter2 x' ] || exit 1\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n").unwrap();
        std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = "echo \"conn=$YGG_CONN\"\necho 'it'\"'\"'s quoted'\nif IFS= read -r leftover; then echo \"saw: $leftover\"; else echo 'stdin empty'; fi\n";
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(sudo_command(script))
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .env("SSH_CONNECTION", "192.0.2.9 50000 192.0.2.10 22")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(b"hunter2 x\n")?;
                c.wait_with_output()
            })
            .unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "conn=192.0.2.9 50000 192.0.2.10 22\nit's quoted\nstdin empty\n");
    }

    #[test]
    fn hosts_are_sorted_by_the_key_they_use() {
        let tmp = tempfile::tempdir().unwrap();
        let ssh = tmp.path().join(".ssh");
        std::fs::create_dir(&ssh).unwrap();
        for name in ["yggdrasil-20261124", "yggdrasil-20261201"] {
            std::fs::write(ssh.join(format!("{name}.pub")), format!("{} {}\n", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr", fleet::comment(name))).unwrap();
        }
        let key = FleetKey {
            current: Key { name: "yggdrasil-20261201".into(), created_at: 2 },
            previous: Some(Key { name: "yggdrasil-20261124".into(), created_at: 1 }),
        };
        let host = |ip: &str, key: Option<PathBuf>| {
            let mut h = Host::new(ip.parse().unwrap());
            h.ssh_key = key;
            h
        };
        let hosts = [
            host("192.0.2.1", Some(ssh.join("yggdrasil-20261201"))),
            host("192.0.2.2", Some(ssh.join("yggdrasil-20261124"))),
            host("192.0.2.3", Some("/elsewhere/key".into())),
            host("192.0.2.4", None),
        ];
        let st = status_of(Some(&key), &hosts, &ssh).unwrap();
        assert_eq!(st.on_key, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(st.waiting, ["192.0.2.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(st.other.len(), 2);
        assert_eq!(st.key.unwrap().fingerprint, "SHA256:Ez1t/4nJMvaLAERRS1XYnCl7vzA/gp/AA5i8A2AhpPM");
        // No key yet: every host is on something else.
        let none = status_of(None, &hosts, &ssh).unwrap();
        assert!(none.key.is_none() && none.other.len() == 4);
    }

    #[test]
    fn hosts_follow_the_key_when_its_folder_moves() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ygg_store::Store::open(&tmp.path().join("db.redb")).unwrap();
        let (old, new) = (Path::new("/var/lib/yggdrasil/.ssh"), Path::new("/var/lib/ratatoskr/.ssh"));
        let put = |ip: &str, key: Option<PathBuf>| {
            let mut h = Host::new(ip.parse().unwrap());
            h.ssh_key = key;
            store.put_host(&h).unwrap();
        };
        put("192.0.2.1", Some(old.join("yggdrasil-20261201")));
        put("192.0.2.2", Some(old.join("yggdrasil-20261124")));
        put("192.0.2.3", Some(new.join("yggdrasil-20261201")));
        put("192.0.2.4", Some("/elsewhere/key".into()));
        put("192.0.2.5", None);
        // No key made yet: nothing to follow.
        assert_eq!(follow_moved_key_in(&store, new).unwrap(), 0);

        let key = FleetKey {
            current: Key { name: "yggdrasil-20261201".into(), created_at: 2 },
            previous: Some(Key { name: "yggdrasil-20261124".into(), created_at: 1 }),
        };
        store.put_setting(fleet::SETTING, &key).unwrap();
        assert_eq!(follow_moved_key_in(&store, new).unwrap(), 2, "the current and the previous key both move");
        let key_of = |ip: &str| store.host(ip.parse().unwrap()).unwrap().unwrap().ssh_key;
        assert_eq!(key_of("192.0.2.1"), Some(new.join("yggdrasil-20261201")));
        assert_eq!(key_of("192.0.2.2"), Some(new.join("yggdrasil-20261124")));
        assert_eq!(key_of("192.0.2.3"), Some(new.join("yggdrasil-20261201")));
        assert_eq!(key_of("192.0.2.4"), Some("/elsewhere/key".into()), "a key of the user's own stays");
        assert_eq!(key_of("192.0.2.5"), None);
        assert_eq!(follow_moved_key_in(&store, new).unwrap(), 0, "only once");
    }
}

