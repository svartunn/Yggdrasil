//! Runs `ansible-playbook` / `ansible` and streams their results.
//!
//! * Output comes from the `ansible.posix.jsonl` callback, parsed in [`crate::events`].
//! * Every run gets a record and an event log in the database. The log is
//!   flushed every couple of seconds, so most of it survives a crash.
//! * Prompted passwords reach Ansible only through this process's child
//!   environment, referenced by an `-e` template; they never touch disk or argv,
//!   and are redacted from every event.
//! * Host key checking stays on. Ansible never accepts new or changed keys.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Notify, mpsc};
use tracing::{info, warn};
use ygg_core::health::now_unix;
use ygg_core::run::{HostRecap, Outcome, RunEvent, RunId, RunKind, RunOptions, RunRecord, RunStatus};
use ygg_ipc::StartRun;

use crate::State;
use crate::events::{Parsed, Parser, classify_unreachable};
use crate::server::Peer;

const FLUSH_EVERY: Duration = Duration::from_secs(2);
const SSH_PASSWORD_ENV: &str = "YGG_SSH_PASSWORD";
const BECOME_PASSWORD_ENV: &str = "YGG_BECOME_PASSWORD";

/// Runs currently in progress.
#[derive(Default)]
pub struct Runner {
    live: Mutex<HashMap<RunId, Arc<Live>>>,
    /// Runs in progress of playbooks that reboot their hosts, with the hosts
    /// their limit named when they started: checks those hosts miss meanwhile
    /// are maintenance.
    rebooting: Mutex<std::collections::BTreeMap<RunId, Vec<IpAddr>>>,
}

impl Runner {
    /// The run in progress that may be rebooting this host (the first, if
    /// several are).
    pub fn rebooting(&self, ip: IpAddr) -> Option<RunId> {
        self.rebooting.lock().unwrap().iter().find(|(_, ips)| ips.contains(&ip)).map(|(id, _)| *id)
    }

    /// For tests: a run rebooting these hosts is in progress (`None`: it ended).
    #[cfg(test)]
    pub(crate) fn set_rebooting(&self, id: RunId, hosts: Option<Vec<IpAddr>>) {
        let mut map = self.rebooting.lock().unwrap();
        match hosts {
            Some(h) => map.insert(id, h),
            None => map.remove(&id),
        };
    }

    pub fn get(&self, id: RunId) -> Option<Arc<Live>> {
        self.live.lock().unwrap().get(&id).cloned()
    }

    /// How many runs are in progress.
    pub fn running(&self) -> usize {
        self.live.lock().unwrap().len()
    }

    /// Registers work the service does itself (an ABOM scan) as a live run,
    /// so it can be followed like any other.
    pub fn begin(&self, id: RunId) -> Arc<Live> {
        let live = Arc::new(Live::default());
        self.live.lock().unwrap().insert(id, live.clone());
        live
    }

    pub fn end(&self, id: RunId) {
        if let Some(live) = self.live.lock().unwrap().remove(&id) {
            live.finished.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Default)]
pub struct Live {
    inner: Mutex<LiveInner>,
    cancel: Notify,
    cancelled: AtomicBool,
    finished: AtomicBool,
}

#[derive(Default)]
struct LiveInner {
    backlog: Vec<RunEvent>,
    subscribers: Vec<mpsc::UnboundedSender<RunEvent>>,
}

impl Live {
    pub fn publish(&self, ev: RunEvent) {
        let mut inner = self.inner.lock().unwrap();
        inner.subscribers.retain(|s| s.send(ev.clone()).is_ok());
        inner.backlog.push(ev);
    }

    /// Everything so far, plus a channel for what comes next. Taken under one
    /// lock so nothing is missed or duplicated.
    pub fn subscribe(&self) -> (Vec<RunEvent>, mpsc::UnboundedReceiver<RunEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut inner = self.inner.lock().unwrap();
        inner.subscribers.push(tx);
        (inner.backlog.clone(), rx)
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::SeqCst) {
            self.cancel.notify_one();
        }
    }

    fn events_from(&self, start: usize) -> Vec<RunEvent> {
        self.inner.lock().unwrap().backlog.get(start..).map(<[_]>::to_vec).unwrap_or_default()
    }
}

/// Validates the request, records the run, starts Ansible, and returns the id.
/// If Ansible can't be started, the run is recorded as `Error` and the id is
/// still returned, so the caller sees why when it follows the run. The record
/// keeps the schedule or the device that started it (neither: someone on the
/// server itself). An extension's playbook needs the role its actions name,
/// and gets the extension's settings.
pub async fn start_as(state: &Arc<State>, mut req: StartRun, schedule: Option<u64>, by: &Peer) -> Result<RunId> {
    validate(&req)?;
    let (mut extension_settings, mut operator_vars) = (None, None);
    if let RunKind::Playbook { path } = &req.kind {
        let (root, store, playbook) = (state.paths.extensions.clone(), state.store.clone(), path.clone());
        let (access, settings) = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok((crate::extensions::run_access(&root, &playbook)?, crate::extensions::run_settings(&root, &store, &playbook)?))
        })
        .await??;
        if !by.allows(access) {
            bail!(by.refusal(access));
        }
        extension_settings = settings;
        if by.operator() {
            let listed = crate::server::listed_playbooks(state).await?;
            operator_vars = Some(operator_terms(&listed, path, &req.options)?);
        }
    }
    let started_by = by.device().map(str::to_owned);
    // The record keeps what was asked for; Ansible gets names turned into IPs,
    // an operator's variables marked unsafe, and an extension's settings
    // first, so the run's own -e can override one.
    let (asked_kind, asked_options) = (req.kind.clone(), req.options.clone());
    if let Some(vars) = operator_vars {
        req.options.extra_vars = vars;
    }
    if let Some(vars) = extension_settings {
        req.options.extra_vars.insert(0, vars);
    }
    let left_out = leave_out_unmonitored(state, &mut req).await?;
    let translated = by_name(state, &mut req).await?;
    let rebooting = match &req.kind {
        RunKind::Playbook { path } => rebooting_hosts(state, path, req.options.limit.as_deref()).await?,
        _ => Vec::new(),
    };

    let store = state.store.clone();
    let id = tokio::task::spawn_blocking(move || store.next_run_id()).await??;
    let mut record = RunRecord {
        id,
        kind: asked_kind,
        options: asked_options,
        started_at: now_unix(),
        finished_at: None,
        status: RunStatus::Running,
        exit_code: None,
        hosts: Default::default(),
        used_password: req.ssh_password.is_some(),
        used_become_password: req.become_password.is_some(),
        retry_of: req.retry_of,
        schedule,
        error: None,
        not_monitored: left_out,
        started_by,
    };
    save_record(state, &record).await?;
    info!(run = id, "starting {}", record.kind.label());

    let redact: Vec<String> = [&req.ssh_password, &req.become_password]
        .into_iter()
        .flatten()
        .map(|p| p.expose().to_owned())
        .collect();

    let child = command(&req).and_then(|mut c| {
        // Lets a playbook's own calls back into Yggdrasil (its ABOM scan) say which run they're from.
        c.env("YGG_RUN_ID", id.to_string());
        c.spawn().context("starting Ansible")
    });
    drop(req); // passwords live on only in the child's environment
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            record.status = RunStatus::Error;
            record.finished_at = Some(now_unix());
            record.error = Some(format!("{e:#}"));
            save_record(state, &record).await?;
            return Ok(id);
        }
    };

    let live = Arc::new(Live::default());
    if !record.not_monitored.is_empty() {
        live.publish(RunEvent::Output {
            line: format!("Not monitored, so left out: {}. Name them in the limit to include them.", record.not_monitored.join(", ")),
        });
    }
    if !translated.is_empty() {
        let names: Vec<String> = translated
            .iter()
            .map(|(name, ips)| format!("{name} → {}", ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")))
            .collect();
        live.publish(RunEvent::Output { line: format!("Targeting by name: {}", names.join("; ")) });
    }
    state.runner.live.lock().unwrap().insert(id, live.clone());
    if !rebooting.is_empty() {
        state.runner.rebooting.lock().unwrap().insert(id, rebooting);
    }
    let parser = Parser::new(redact).adhoc(matches!(record.kind, RunKind::AdHoc { .. }));
    tokio::spawn(drive(state.clone(), live, child, record, parser));
    Ok(id)
}

/// What an operator device may ask of a playbook run: one the Playbooks page
/// lists, setting only the playbook's own variables (its form's fields and the
/// variables its form documents), with every string in them passed marked
/// unsafe so it's never read as a template, and a limit that doesn't read a
/// file. Anything else in Ansible's extra variables (its connection settings,
/// a template) would run code on this server and the hosts. Answers the
/// variables rewritten so, for Ansible.
fn operator_terms(listed: &[ygg_ipc::PlaybookInfo], path: &Path, options: &RunOptions) -> Result<Vec<String>> {
    let real = path.canonicalize().ok();
    let Some(info) = listed.iter().find(|p| real.is_some() && p.path.canonicalize().ok() == real) else {
        bail!("{} isn't one of the playbooks here: an operator runs those the Playbooks page lists", path.display());
    };
    let name = info.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let own: Vec<&str> = info.fields.iter().map(|f| f.name.as_str()).chain(info.vars_help.iter().map(|v| v.name.as_str())).collect();
    let mut rewritten = Vec::new();
    for e in &options.extra_vars {
        let Ok(serde_json::Value::Object(vars)) = serde_json::from_str::<serde_json::Value>(e) else {
            bail!("an operator gives a playbook's variables as JSON, like {{\"name\": \"value\"}}, not {e}");
        };
        let mut out = serde_json::Map::new();
        for (key, value) in vars {
            if !own.contains(&key.as_str()) {
                let can = if own.is_empty() { "it has none".to_owned() } else { format!("its own are {}", own.join(", ")) };
                bail!("{key} isn't one of {name}'s variables, and an operator sets only those: {can}");
            }
            out.insert(key, unsafe_strings(value)?);
        }
        rewritten.push(serde_json::Value::Object(out).to_string());
    }
    if options.limit.as_deref().is_some_and(|l| l.contains('@')) {
        bail!("an operator's limit can't read a file (@): name the hosts or groups");
    }
    Ok(rewritten)
}

/// A value with every string in it marked unsafe for Ansible
/// (`{"__ansible_unsafe": "…"}`), so none is ever read as a template. One
/// already marked stays as it is.
fn unsafe_strings(value: serde_json::Value) -> Result<serde_json::Value> {
    use serde_json::Value;
    Ok(match value {
        Value::String(s) => serde_json::json!({ "__ansible_unsafe": s }),
        Value::Array(items) => Value::Array(items.into_iter().map(unsafe_strings).collect::<Result<_>>()?),
        Value::Object(map) if map.len() == 1 && map.get("__ansible_unsafe").is_some_and(Value::is_string) => Value::Object(map),
        Value::Object(map) => {
            if let Some(key) = map.keys().find(|k| k.starts_with("__ansible")) {
                bail!("{key} is Ansible's own: a value is text, numbers, lists and objects");
            }
            Value::Object(map.into_iter().map(|(k, v)| Ok((k, unsafe_strings(v)?))).collect::<Result<_>>()?)
        }
        other => other,
    })
}

/// The hosts a run of `path` may reboot: those its limit names (every host
/// without one), if the playbook declares `yggdrasil_reboots`; else none.
pub(crate) async fn rebooting_hosts(state: &Arc<State>, path: &Path, limit: Option<&str>) -> Result<Vec<IpAddr>> {
    let (store, path, limit) = (state.store.clone(), path.to_owned(), limit.map(str::to_owned));
    tokio::task::spawn_blocking(move || -> Result<_> {
        if !crate::playbooks::playbook_info(path).is_some_and(|p| p.reboots) {
            return Ok(Vec::new());
        }
        Ok(store.hosts()?.iter().filter(|h| limit.as_deref().is_none_or(|l| h.matches_pattern(l))).map(|h| h.ip).collect())
    })
    .await?
}

/// A run on the whole inventory (no limit, `all` or `*`) leaves out the hosts
/// that aren't monitored; one that names its hosts, groups or a pattern doesn't.
/// Returns who was left out.
async fn leave_out_unmonitored(state: &Arc<State>, req: &mut StartRun) -> Result<Vec<String>> {
    let whole = match &req.kind {
        RunKind::Playbook { .. } => ygg_core::run::whole_inventory(req.options.limit.as_deref()),
        RunKind::AdHoc { pattern, .. } => ygg_core::run::whole_inventory(Some(pattern)),
        _ => false,
    };
    if !whole {
        return Ok(Vec::new());
    }
    let store = state.store.clone();
    let off: Vec<ygg_core::Host> = tokio::task::spawn_blocking(move || store.hosts()).await??.into_iter().filter(|h| !h.monitored()).collect();
    if off.is_empty() {
        return Ok(Vec::new());
    }
    // Commas, not colons: an IPv6 address has colons of its own.
    let pattern = std::iter::once("all".to_owned()).chain(off.iter().map(|h| format!("!{}", h.ip))).collect::<Vec<_>>().join(",");
    match &mut req.kind {
        RunKind::AdHoc { pattern: p, .. } => *p = pattern,
        _ => req.options.limit = Some(pattern),
    }
    Ok(off.iter().map(ToString::to_string).collect())
}

/// Turns display names in the limit and the ad-hoc pattern into IPs (the
/// inventory knows hosts by IP), and says what it turned.
async fn by_name(state: &Arc<State>, req: &mut StartRun) -> Result<Vec<ygg_core::Translation>> {
    let store = state.store.clone();
    let (hosts, groups) = tokio::task::spawn_blocking(move || -> Result<_> {
        Ok((store.hosts()?, store.groups()?.into_iter().map(|g| g.name).collect::<Vec<_>>()))
    })
    .await??;
    let mut all = Vec::new();
    if let Some(limit) = req.options.limit.as_mut() {
        let (resolved, t) = ygg_core::resolve_pattern(limit, &hosts, &groups).map_err(anyhow::Error::msg)?;
        *limit = resolved;
        all.extend(t);
    }
    if let RunKind::AdHoc { pattern, .. } = &mut req.kind {
        let (resolved, t) = ygg_core::resolve_pattern(pattern, &hosts, &groups).map_err(anyhow::Error::msg)?;
        *pattern = resolved;
        all.extend(t);
    }
    Ok(all)
}

fn validate(req: &StartRun) -> Result<()> {
    // Values become argv entries (never a shell), but a leading `-` could still
    // be read as an option.
    let no_dash = |what: &str, v: &str| -> Result<()> {
        if v.starts_with('-') {
            bail!("{what} can't start with `-`: {v}");
        }
        Ok(())
    };
    match &req.kind {
        RunKind::Playbook { path } => {
            if !path.is_absolute() {
                bail!("playbook path must be absolute: {}", path.display());
            }
            if !path.is_file() {
                bail!("no such playbook: {}", path.display());
            }
        }
        RunKind::AdHoc { pattern, module, .. } => {
            if pattern.trim().is_empty() {
                bail!("ad-hoc runs need a host pattern");
            }
            no_dash("host pattern", pattern)?;
            if module.is_empty()
                || !module.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                bail!("invalid module name `{module}`");
            }
        }
        RunKind::AbomScan { .. } => bail!("ABOM scans aren't Ansible runs; ask for one with AbomScan"),
        RunKind::VulnCheck { .. } => bail!("vulnerability checks aren't Ansible runs; ask for one with VulnCheck"),
        RunKind::FleetKey { .. } => bail!("Yggdrasil's key isn't added to hosts by Ansible; ask with InstallFleetKey or RotateFleetKey"),
    }
    if let Some(limit) = &req.options.limit {
        no_dash("limit", limit)?;
    }
    Ok(())
}

/// The inventory script installed next to this binary, else whatever's on PATH.
pub fn inventory_script() -> PathBuf {
    sibling("yggdrasil-inventory")
}

/// A program installed next to this binary, else whatever's on PATH.
fn sibling(name: &str) -> PathBuf {
    std::env::current_exe()
        .ok()
        .map(|exe| exe.with_file_name(name))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

fn command(req: &StartRun) -> Result<Command> {
    let o = &req.options;
    let mut cmd;
    match &req.kind {
        RunKind::Playbook { path } => {
            cmd = Command::new("ansible-playbook");
            cmd.arg(path);
            // Relative roles/files resolve from the playbook's directory.
            cmd.current_dir(path.parent().unwrap_or(Path::new("/")));
        }
        RunKind::AdHoc { pattern, module, args } => {
            cmd = Command::new("ansible");
            cmd.arg(pattern).arg(format!("--module-name={module}"));
            if let Some(a) = args {
                cmd.arg(format!("--args={a}"));
            }
            if let Some(home) = std::env::var_os("HOME") {
                cmd.current_dir(home);
            }
            // Ad-hoc commands only use the stdout callback when told to.
            cmd.env("ANSIBLE_LOAD_CALLBACK_PLUGINS", "1");
        }
        RunKind::AbomScan { .. } | RunKind::VulnCheck { .. } | RunKind::FleetKey { .. } => bail!("Yggdrasil's own work isn't an Ansible run"),
    }

    if let Some(l) = &o.limit {
        cmd.arg(format!("--limit={l}"));
    }
    if !o.tags.is_empty() {
        cmd.arg(format!("--tags={}", o.tags.join(",")));
    }
    if !o.skip_tags.is_empty() {
        cmd.arg(format!("--skip-tags={}", o.skip_tags.join(",")));
    }
    for e in &o.extra_vars {
        cmd.arg(format!("--extra-vars={e}"));
    }
    if o.check {
        cmd.arg("--check");
    }
    if o.diff {
        cmd.arg("--diff");
    }
    if o.become_ {
        cmd.arg("--become");
    }
    if let Some(f) = o.forks.filter(|&f| f > 0) {
        cmd.arg(format!("--forks={f}"));
    }

    // The template is in argv; the password itself only in the child's environment.
    if let Some(p) = &req.ssh_password {
        cmd.env(SSH_PASSWORD_ENV, p.expose());
        cmd.arg(format!(
            "--extra-vars=ansible_password={{{{ lookup('ansible.builtin.env', '{SSH_PASSWORD_ENV}') }}}}"
        ));
    }
    if let Some(p) = &req.become_password {
        cmd.env(BECOME_PASSWORD_ENV, p.expose());
        cmd.arg(format!(
            "--extra-vars=ansible_become_password={{{{ lookup('ansible.builtin.env', '{BECOME_PASSWORD_ENV}') }}}}"
        ));
    }

    cmd.env("ANSIBLE_STDOUT_CALLBACK", "ansible.posix.jsonl")
        .env("ANSIBLE_INVENTORY", inventory_script())
        // Playbooks call back into Yggdrasil (an ABOM scan after bootstrap and
        // Docker actions) with the CLI installed next to this service.
        .env("YGG_CLI", sibling("yggdrasil"))
        .env("ANSIBLE_HOST_KEY_CHECKING", "True")
        .env("ANSIBLE_PYTHON_INTERPRETER", "auto_silent")
        .env("ANSIBLE_NOCOLOR", "1")
        .env("ANSIBLE_FORCE_COLOR", "0")
        .env("ANSIBLE_RETRY_FILES_ENABLED", "0")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own process group, so cancel reaches ssh children too.
        .process_group(0)
        .kill_on_drop(true);
    Ok(cmd)
}

async fn drive(state: Arc<State>, live: Arc<Live>, mut child: Child, mut record: RunRecord, mut parser: Parser) {
    let pid = child.id();
    let mut out = BufReader::new(child.stdout.take().expect("piped")).lines();
    let mut err = BufReader::new(child.stderr.take().expect("piped")).lines();
    let (mut out_done, mut err_done) = (false, false);
    let mut flush = tokio::time::interval(FLUSH_EVERY);
    let mut persisted = 0usize;

    // Ends when Ansible has closed both pipes. (The cancel and flush branches are
    // always ready, so `select!`'s `else` would never fire; check explicitly.)
    while !(out_done && err_done) {
        tokio::select! {
            line = out.next_line(), if !out_done => match line {
                Ok(Some(l)) => match parser.stdout_line(&l) {
                    Parsed::Events(evs) => for ev in evs {
                        apply(&mut record, &ev);
                        live.publish(ev);
                    },
                    Parsed::Stats(stats) => merge_stats(&mut record, stats),
                    Parsed::Nothing => {}
                },
                _ => out_done = true,
            },
            line = err.next_line(), if !err_done => match line {
                Ok(Some(l)) => if let Some(ev) = parser.stderr_line(&l) { live.publish(ev) },
                _ => err_done = true,
            },
            () = live.cancel.notified() => {
                info!(run = record.id, "cancelling");
                if let Some(pid) = pid {
                    tokio::spawn(stop_group(pid, live.clone()));
                }
            },
            _ = flush.tick() => persisted = flush_events(&state, &live, record.id, persisted).await,
        }
    }

    let exit = child.wait().await;
    state.runner.rebooting.lock().unwrap().remove(&record.id);
    live.finished.store(true, Ordering::SeqCst);
    record.finished_at = Some(now_unix());
    match exit {
        Ok(status) => {
            record.exit_code = status.code();
            record.status = if live.cancelled.load(Ordering::SeqCst) {
                RunStatus::Cancelled
            } else if status.success() {
                RunStatus::Succeeded
            } else if record.is_partial() {
                RunStatus::Partial
            } else {
                RunStatus::Failed
            };
        }
        Err(e) => {
            record.status = RunStatus::Error;
            record.error = Some(format!("waiting for Ansible: {e}"));
        }
    }

    flush_events(&state, &live, record.id, persisted).await;
    if let Err(e) = save_record(&state, &record).await {
        warn!(run = record.id, "saving run record: {e:#}");
    }
    info!(run = record.id, "{} (exit {:?})", record.status.label(), record.exit_code);
    live.publish(RunEvent::Finished { record: record.clone() });
    state.runner.live.lock().unwrap().remove(&record.id);
}

/// Live per-host bookkeeping; the final counts come from Ansible's stats.
fn apply(record: &mut RunRecord, ev: &RunEvent) {
    let RunEvent::HostResult { host, outcome, msg, .. } = ev else { return };
    let r = record.hosts.entry(host.clone()).or_default();
    match outcome {
        Outcome::Ok => r.ok += 1,
        Outcome::Changed => {
            r.ok += 1;
            r.changed += 1;
        }
        Outcome::Skipped => r.skipped += 1,
        Outcome::Failed => {
            r.failed += 1;
            r.last_error = msg.clone();
        }
        Outcome::Unreachable => {
            r.unreachable += 1;
            r.last_error = msg.clone();
            let (auth, host_key) = classify_unreachable(msg.as_deref().unwrap_or(""));
            r.auth_failed |= auth;
            r.host_key_problem |= host_key;
        }
    }
}

fn merge_stats(record: &mut RunRecord, stats: std::collections::BTreeMap<String, HostRecap>) {
    for (host, s) in stats {
        let r = record.hosts.entry(host).or_default();
        r.ok = s.ok;
        r.changed = s.changed;
        r.failed = s.failed;
        r.unreachable = s.unreachable;
        r.skipped = s.skipped;
        r.rescued = s.rescued;
        r.ignored = s.ignored;
    }
}

async fn flush_events(state: &Arc<State>, live: &Live, id: RunId, persisted: usize) -> usize {
    let new = live.events_from(persisted);
    if new.is_empty() {
        return persisted;
    }
    let n = new.len();
    let store = state.store.clone();
    let result =
        tokio::task::spawn_blocking(move || store.append_run_events(id, persisted as u64, &new)).await;
    match result {
        Ok(Ok(())) => persisted + n,
        Ok(Err(e)) => {
            warn!(run = id, "saving run log: {e:#}");
            persisted
        }
        Err(e) => {
            warn!(run = id, "saving run log: {e}");
            persisted
        }
    }
}

async fn save_record(state: &Arc<State>, record: &RunRecord) -> Result<()> {
    let store = state.store.clone();
    let record = record.clone();
    tokio::task::spawn_blocking(move || store.put_run(&record)).await??;
    Ok(())
}

/// Ctrl-C first (Ansible stops cleanly and still prints its recap), then
/// SIGTERM, then SIGKILL, to the whole process group.
async fn stop_group(pid: u32, live: Arc<Live>) {
    use rustix::process::{Pid, Signal, kill_process_group};
    let Some(pgid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else { return };
    for (signal, wait) in [(Signal::INT, 10), (Signal::TERM, 10), (Signal::KILL, 0)] {
        if live.finished.load(Ordering::SeqCst) {
            return;
        }
        let _ = kill_process_group(pgid, signal);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ygg_ipc::{PlaybookField, PlaybookInfo, VarHelp};

    #[test]
    fn an_operator_sets_only_a_playbooks_own_variables_and_never_a_template() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("say.yaml");
        std::fs::write(&path, "- hosts: all\n").unwrap();
        let field = PlaybookField { name: "message".into(), label: "Message".into(), help: String::new(), kind: String::new(), required: false, choices: vec![], show_if: None };
        let listed = [PlaybookInfo {
            path: path.clone(),
            title: None,
            fields: vec![field],
            asks_password: false,
            vars_help: vec![VarHelp { name: "targets".into(), help: String::new() }],
            builtin: false,
            extension: None,
            reboots: false,
            runs: vec![],
        }];
        let terms = |vars: &[&str], limit: Option<&str>| {
            let options = RunOptions { limit: limit.map(str::to_owned), extra_vars: vars.iter().map(|v| (*v).to_owned()).collect(), ..Default::default() };
            operator_terms(&listed, &path, &options).map_err(|e| e.to_string())
        };

        // Its form's fields and documented variables, every string in them marked unsafe, once.
        assert_eq!(
            terms(&[r#"{"message": "hi {{ x }}", "targets": ["a", {"b": "c"}, 3]}"#, r#"{"message": {"__ansible_unsafe": "kept"}}"#], Some("192.0.2.10")),
            Ok(vec![
                r#"{"message":{"__ansible_unsafe":"hi {{ x }}"},"targets":[{"__ansible_unsafe":"a"},{"b":{"__ansible_unsafe":"c"}},3]}"#.to_owned(),
                r#"{"message":{"__ansible_unsafe":"kept"}}"#.to_owned(),
            ])
        );
        // Anything else is refused, saying what it may set.
        let why = terms(&[r#"{"ansible_ssh_common_args": "-o ProxyCommand=id"}"#], None).unwrap_err();
        assert!(why.contains("ansible_ssh_common_args isn't one of say.yaml's variables") && why.ends_with("message, targets"), "{why}");
        assert!(terms(&["message=hi"], None).unwrap_err().contains("as JSON"));
        assert!(terms(&["@/etc/passwd"], None).unwrap_err().contains("as JSON"));
        assert!(terms(&[r#"{"message": {"__ansible_vault": "x"}}"#], None).unwrap_err().contains("__ansible_vault"));
        assert!(terms(&[], Some("@/etc/passwd")).unwrap_err().contains("can't read a file"));

        // Only a playbook the Playbooks page lists.
        let elsewhere = tmp.path().join("other.yaml");
        std::fs::write(&elsewhere, "- hosts: all\n").unwrap();
        let why = operator_terms(&listed, &elsewhere, &RunOptions::default()).unwrap_err().to_string();
        assert!(why.contains("isn't one of the playbooks here"), "{why}");
    }

    /// The Docker page's buttons (an operator's) send only what the Docker
    /// playbook's form names or documents.
    #[test]
    fn the_docker_pages_actions_are_an_operators() {
        use ygg_core::docker::{Action, ComposeProject, Target, extra_vars};
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
        let listed = crate::playbooks::find(std::slice::from_ref(&dir));
        let path = dir.join("docker-container-functions.yaml");
        let arr = ComposeProject { name: "arr".into(), working_dir: "/srv/arr".into(), config_files: vec!["/srv/arr/compose.yml".into()], last_seen: 0 };
        let (names, services) = (vec!["sonarr".to_owned(), "radarr".to_owned()], vec![(arr.clone(), vec!["sonarr".to_owned()])]);
        for (action, target) in [
            (Action::PullUp, Target::Project(&arr)),
            (Action::Update, Target::Services(&services)),
            (Action::Restart, Target::Container("plex")),
            (Action::Stop, Target::Containers(&names)),
            (Action::PruneImages, Target::Host),
        ] {
            let vars = extra_vars(action, &target).unwrap();
            let options = RunOptions { limit: Some("192.0.2.10".into()), extra_vars: vec![vars.clone()], ..Default::default() };
            assert!(operator_terms(&listed, &path, &options).is_ok(), "{vars}");
        }
    }
}
