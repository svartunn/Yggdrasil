//! Unix socket server: one task per connection, one JSON line per request.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};
use ygg_core::run::{RunEvent, RunId};
use ygg_core::{Host, validate_group_name};
use ygg_inventory::{Seed, dynamic_inventory, host_vars, import};
use ygg_inventory::seed::export;
use ygg_core::schedule::{Schedule, ScheduleId};
use ygg_ipc::{Access, Envelope, ImportSummary, MAX_LINE, PROTOCOL_VERSION, Request, Response, ScheduleView, SystemScheduleView, role_allows};
use ygg_core::device::Role;
use ygg_store::Store;

use crate::{State, devices, fleet, health, hostkeys, playbooks, runner};

/// Who's on the other end of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peer {
    /// A process on this machine running as the service's own user (the CLI on
    /// the server, Ansible's inventory lookups, playbook callbacks): anything goes.
    Local,
    /// A device through `yggdrasil bridge`, as the device list says.
    Device { name: String, role: Role },
}

impl Peer {
    /// A device that may run playbooks but isn't an admin's: it sets only a
    /// playbook's own variables.
    pub(crate) fn operator(&self) -> bool {
        matches!(self, Peer::Device { role, .. } if *role < Role::Admin)
    }

    pub(crate) fn allows(&self, access: Access) -> bool {
        match self {
            Peer::Local => true,
            Peer::Device { role, .. } => role_allows(*role, access),
        }
    }

    pub fn device(&self) -> Option<&str> {
        match self {
            Peer::Local => None,
            Peer::Device { name, .. } => Some(name),
        }
    }

    /// Why a request was turned down, in words.
    pub(crate) fn refusal(&self, access: Access) -> String {
        let Peer::Device { name, role } = self else { return "not allowed".into() };
        match access {
            Access::ServerOnly => "that can only be done on the server itself".into(),
            Access::Admin => format!("{name} is {} {}: that needs an admin device", article(*role), role.label()),
            Access::Operate => format!("{name} is {} {}: that needs an operator or admin device", article(*role), role.label()),
            Access::Read => "not allowed".into(),
        }
    }
}

fn article(r: Role) -> &'static str {
    if r == Role::Operator || r == Role::Admin { "an" } else { "a" }
}

/// Resolves when `peer` (a device) is revoked or its role changes, so its
/// connection closes and the next one gets what the list now says. Missed
/// news (a lagging receiver) closes it too: fail closed.
async fn revoked(rx: &mut tokio::sync::broadcast::Receiver<String>, peer: &Peer) {
    let Peer::Device { name, .. } = peer else { return std::future::pending().await };
    loop {
        match rx.recv().await {
            Ok(n) if &n == name => return,
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

/// The request's name, for the log ("StartRun"), without its contents.
fn op_name(req: &Request) -> String {
    let full = format!("{req:?}");
    full.split([' ', '(', '{']).next().unwrap_or("?").to_owned()
}

pub fn bind(socket: &Path) -> Result<UnixListener> {
    if socket.exists() {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            bail!("another yggdrasild is already listening on {}", socket.display());
        }
        fs::remove_file(socket).with_context(|| format!("removing stale {}", socket.display()))?;
    }
    let listener =
        UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn serve(listener: UnixListener, state: Arc<State>) -> Result<()> {
    let me = rustix::process::getuid().as_raw();
    loop {
        let (stream, _) = listener.accept().await?;
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == me => {}
            Ok(cred) => {
                warn!(uid = cred.uid(), "rejected connection from another user");
                continue;
            }
            Err(e) => {
                warn!("rejected connection without peer credentials: {e}");
                continue;
            }
        }
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(stream, state).await {
                debug!("connection ended: {e:#}");
            }
        });
    }
}

async fn connection(stream: UnixStream, state: Arc<State>) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut peer = Peer::Local;
    let mut first = true;
    let mut news = state.revoked.subscribe();
    loop {
        let mut line = Vec::new();
        let n = {
            let mut limited = (&mut reader).take(MAX_LINE as u64 + 1);
            tokio::select! {
                n = limited.read_until(b'\n', &mut line) => n?,
                () = revoked(&mut news, &peer) => return Ok(()),
            }
        };
        if n == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') {
            bail!("request too long or truncated");
        }
        let is_first = std::mem::replace(&mut first, false);

        let env = match serde_json::from_slice::<Envelope>(&line) {
            Err(e) => {
                send(&mut write, &Response::Error(format!("bad request: {e}"))).await?;
                continue;
            }
            Ok(env) if env.v != PROTOCOL_VERSION => {
                send(&mut write, &Response::Error(mismatch_message(env.v))).await?;
                continue;
            }
            Ok(env) => env,
        };

        // The bridge's greeting, and only as the very first line: from then on
        // this connection is the device its key belongs to. Anything else ends it.
        if let Request::Hello { key } = &env.req {
            if !is_first || peer != Peer::Local {
                send(&mut write, &Response::Error("the greeting only comes first".into())).await?;
                return Ok(());
            }
            let key = key.clone();
            match blocking(&state, move |s| devices::by_key(s, &key)).await {
                Ok(Some(d)) => {
                    debug!(device = %d.name, role = d.role.label(), "device connected");
                    peer = Peer::Device { name: d.name.clone(), role: d.role };
                    send(&mut write, &Response::Hello { device: d.name, role: d.role }).await?;
                    continue;
                }
                Ok(None) => {
                    warn!("a key that isn't a device tried to connect");
                    send(&mut write, &Response::Error("this key isn't a device here. On the server: yggdrasil devices add <name> --role viewer|operator|admin --key \"<its .pub>\"".into())).await?;
                }
                Err(e) => send(&mut write, &Response::Error(format!("{e:#}"))).await?,
            }
            return Ok(());
        }

        let access = env.req.access();
        if !peer.allows(access) {
            warn!(device = peer.device().unwrap_or("?"), op = %op_name(&env.req), "refused");
            send(&mut write, &Response::Error(peer.refusal(access))).await?;
            continue;
        }
        if let Some(device) = peer.device()
            && matches!(access, Access::Operate | Access::Admin)
        {
            info!(device, op = %op_name(&env.req), "device request");
        }

        match env.req {
            // The one streaming request: many responses, so it writes its own.
            Request::FollowRun { id } => {
                tokio::select! {
                    r = follow(&state, id, &mut write) => r?,
                    () = revoked(&mut news, &peer) => return Ok(()),
                }
            }
            req => {
                let response = tokio::select! {
                    r = handle(&state, &peer, req) => with_accepted(&state, r).await,
                    () = revoked(&mut news, &peer) => return Ok(()),
                };
                send(&mut write, &response).await?;
            }
        }
    }
}

/// Applies the accepted risks to what's handed out: health, vulnerabilities,
/// ABOM summaries and Docker images, however they were asked for (a list, a
/// check, a scan). What's stored is never changed, so an acceptance that's
/// taken back or runs out shows the alert again at once.
async fn with_accepted(state: &Arc<State>, mut r: Response) -> Response {
    if !matches!(r, Response::Health(_) | Response::Vulns(_) | Response::AbomList(_) | Response::Docker(_)) {
        return r;
    }
    // Group and every-host acceptances go by each host's groups and exposure.
    let (all, hosts) = match blocking(state, |s| Ok((accepted_list(s), s.hosts()?))).await {
        Ok(both) => both,
        Err(e) => return Response::Error(format!("reading the accepted risks: {e:#}")),
    };
    let acc = ygg_core::accept::Accepted::new(&all, ygg_core::health::now_unix(), &hosts);
    if acc.is_empty() {
        return r;
    }
    match &mut r {
        Response::Health(list) => list.iter_mut().for_each(|h| ygg_core::accept::apply_health(h, &acc)),
        Response::Vulns(list) => list.iter_mut().for_each(|v| ygg_core::accept::apply_vulns(v, &acc)),
        Response::AbomList(list) => list.iter_mut().for_each(|a| ygg_core::accept::apply_abom(a, &acc)),
        Response::Docker(list) => list.iter_mut().for_each(|d| ygg_core::accept::apply_docker(d, &acc)),
        _ => {}
    }
    r
}

/// On a server (`YGG_AUTHORIZED_KEYS` set), keeps the account's `authorized_keys`
/// matching the device list; elsewhere there's nothing to keep.
fn keep_authorized_keys(list: &[ygg_core::device::Device], socket: &Path) -> Result<()> {
    if let Some(file) = devices::authorized_keys_file() {
        devices::sync_authorized_keys(&file, list, &devices::bridge_command(socket)?)?;
    }
    Ok(())
}

/// Every accepted risk (none when nothing's been accepted).
pub fn accepted_list(s: &Store) -> Vec<ygg_core::accept::Acceptance> {
    s.setting(ygg_core::accept::SETTING).ok().flatten().unwrap_or_default()
}

/// Says which side is out of date and what fixes it. Clients recognise the
/// "protocol mismatch" prefix.
pub fn mismatch_message(client: u32) -> String {
    if client < PROTOCOL_VERSION {
        format!(
            "protocol mismatch: this program is older than the service (it speaks v{client}, the service v{PROTOCOL_VERSION}). \
             Close it and open it again; if that doesn't help, reinstall it."
        )
    } else {
        format!(
            "protocol mismatch: the service is older than this program (it speaks v{PROTOCOL_VERSION}, this program v{client}). \
             Update the server's yggdrasil packages (dnf upgrade), then restart it: systemctl restart yggdrasild."
        )
    }
}

async fn send(write: &mut (impl AsyncWriteExt + Unpin), response: &Response) -> Result<()> {
    let mut out = serde_json::to_vec(response)?;
    out.push(b'\n');
    write.write_all(&out).await?;
    Ok(())
}

/// Replays a run's events and, if it's still going, streams the rest.
/// Always ends with a `Finished` event (or an error).
async fn follow(state: &Arc<State>, id: RunId, write: &mut (impl AsyncWriteExt + Unpin)) -> Result<()> {
    if let Some(live) = state.runner.get(id) {
        let (backlog, mut rx) = live.subscribe();
        drop(live);
        for ev in backlog {
            let done = matches!(ev, RunEvent::Finished { .. });
            send(write, &Response::RunEvent(ev)).await?;
            if done {
                return Ok(());
            }
        }
        while let Some(ev) = rx.recv().await {
            let done = matches!(ev, RunEvent::Finished { .. });
            send(write, &Response::RunEvent(ev)).await?;
            if done {
                return Ok(());
            }
        }
        // Channel closed without a Finished; fall through to the stored record.
    }

    let (record, events) = blocking(state, move |s| Ok((s.run(id)?, s.run_events(id)?))).await?;
    let Some(record) = record else {
        return send(write, &Response::Error(format!("no run #{id}"))).await;
    };
    for ev in events {
        send(write, &Response::RunEvent(ev)).await?;
    }
    send(write, &Response::RunEvent(RunEvent::Finished { record })).await
}

/// Runs a synchronous store operation off the async threads.
async fn blocking<T, F>(state: &State, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T> + Send + 'static,
{
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || f(&store)).await?
}

async fn handle(state: &Arc<State>, peer: &Peer, req: Request) -> Response {
    let result: Result<Response> = async {
        Ok(match req {
            Request::Ping => Response::Pong {
                version: env!("CARGO_PKG_VERSION").into(),
                protocol: PROTOCOL_VERSION,
                build: ygg_core::BUILD_ID.into(),
            },
            Request::Hosts => Response::Hosts(blocking(state, |s| Ok(s.hosts()?)).await?),
            Request::Host { ip } => Response::Host(blocking(state, move |s| Ok(s.host(ip)?)).await?),
            Request::AddHost { host } => {
                if let Some(k) = &host.ssh_key {
                    devices::check_key_path(k)?;
                }
                blocking(state, move |s| add_host(s, &host)).await?;
                // Which hosts count may have changed.
                *state.trends.lock().unwrap() = None;
                Response::Done
            }
            Request::UpdateHost { host } => {
                if let Some(k) = &host.ssh_key {
                    devices::check_key_path(k)?;
                }
                let ip = host.ip;
                blocking(state, move |s| update_host(s, host)).await?;
                // Monitor and Runs on change what the Overview's figures count.
                *state.trends.lock().unwrap() = None;
                // A change of exposure re-ranks its vulnerabilities (no new scan needed).
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = crate::vulns::refresh(&st, Some(vec![ip]), false, &crate::vulns::quiet).await {
                        tracing::warn!("vulnerability refresh after editing {ip}: {e:#}");
                    }
                });
                Response::Done
            }
            Request::SetName { ip, name } => {
                blocking(state, move |s| {
                    let mut host = s.host(ip)?.with_context(|| format!("no host {ip}"))?;
                    host.name = name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
                    Ok(s.put_host(&host)?)
                })
                .await?;
                Response::Done
            }
            Request::RemoveHost { ip } => {
                *state.trends.lock().unwrap() = None;
                Response::Removed(
                    blocking(state, move |s| {
                        // Its own accepted risks go with it (a group's stay for the group).
                        let mut all = accepted_list(s);
                        let own = ygg_core::accept::Scope::Host(ip);
                        if all.iter().any(|a| a.scope == own) {
                            all.retain(|a| a.scope != own);
                            s.put_setting(ygg_core::accept::SETTING, &all)?;
                        }
                        Ok(s.remove_host(ip)?)
                    })
                    .await?,
                )
            }
            Request::ImportSeed { yaml } => {
                let r = blocking(state, move |s| Ok(import(&Seed::parse(&yaml)?, s)?)).await?;
                Response::Imported(ImportSummary {
                    added: r.hosts_added,
                    updated: r.hosts_updated,
                    groups: r.groups,
                    unnamed: r.unnamed,
                })
            }
            Request::ExportSeed => {
                let when = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
                let yaml = blocking(state, move |s| Ok(export(&s.hosts()?, &s.groups()?).to_yaml(&when)?)).await?;
                Response::Json(serde_json::Value::String(yaml))
            }
            Request::AnsibleList => Response::Json(
                blocking(state, |s| Ok(dynamic_inventory(&s.hosts()?, &s.groups()?))).await?,
            ),
            Request::AnsibleHost { host } => {
                let vars = match host.parse() {
                    Ok(ip) => blocking(state, move |s| Ok(s.host(ip)?)).await?.map(|h| host_vars(&h)),
                    Err(_) => None,
                };
                Response::Json(vars.unwrap_or_else(|| serde_json::json!({})))
            }
            Request::Health => Response::Health(blocking(state, |s| Ok(s.health_all()?)).await?),
            Request::HealthCheck { ip, ips } => Response::Health(health::run(state, &ip.into_iter().chain(ips).collect::<Vec<_>>()).await?),
            Request::HealthReport { ip, report } => Response::Health(vec![health::record(state, ip, report).await?]),
            Request::StartRun(start) => Response::RunStarted(runner::start_as(state, start, None, peer).await?),
            Request::FollowRun { .. } => unreachable!("handled in connection()"),
            Request::CancelRun { id } => {
                let live = state
                    .runner
                    .get(id)
                    .with_context(|| format!("run #{id} isn't running"))?;
                live.cancel();
                Response::Done
            }
            Request::Runs { limit } => {
                Response::Runs(blocking(state, move |s| Ok(s.runs(limit.clamp(1, 1000))?)).await?)
            }
            Request::Run { id } => Response::Run(blocking(state, move |s| Ok(s.run(id)?)).await?),
            Request::Playbooks => Response::Playbooks(listed_playbooks(state).await?),
            Request::Probes => Response::Probes(crate::probes::list(state).await?),
            Request::Probe { id } => Response::Probe(crate::probes::show(state, &id).await?.map(Box::new)),
            Request::CheckProbe { id } => Response::Readings(crate::probes::check(state, &id).await?),
            Request::CreateProbe { id, text } => Response::ProbeSaved { problems: crate::probes::save(state, &id, &text, true).await? },
            Request::SaveProbe { id, text } => Response::ProbeSaved { problems: crate::probes::save(state, &id, &text, false).await? },
            Request::DeleteProbe { id } => {
                crate::probes::delete(state, &id).await?;
                Response::Done
            }
            Request::ProbeHistory { id, value, since } => Response::ProbeHistory(crate::probes::history(state, &id, &value, since).await?),
            Request::SetProbeSchedule { id, schedule } => {
                crate::probes::set_schedule(state, &id, schedule).await?;
                Response::Done
            }
            Request::Extensions => Response::Extensions(crate::extensions::list(state).await?),
            Request::Certs => Response::Certs(crate::certs::list(state).await?),
            Request::WatchCert { name, port } => {
                crate::certs::watch(state, &name, port).await?;
                Response::Done
            }
            Request::UnwatchCert { name, port } => {
                crate::certs::unwatch(state, &name, port).await?;
                Response::Done
            }
            Request::CheckCerts => Response::Certs(crate::certs::check(state).await?),
            Request::Ca => Response::Ca(crate::ca::status(&state.paths.ca).await?),
            Request::CreateCa { name, domains } => Response::Ca(crate::ca::create(&state.paths.ca, &name, &domains).await?),
            Request::SignCsr { csr } => Response::Signed(crate::ca::sign(&state.paths.ca, &csr, peer.device()).await?),
            Request::ExtensionPage { id } => Response::ExtensionPage(crate::extensions::page(state, &id).await?.map(Box::new)),
            Request::SetExtensionSettings { id, settings } => {
                crate::extensions::set_settings(state, &id, settings).await?;
                Response::Done
            }
            Request::ExtensionSuggestions { id, hosts } => Response::ExtensionSuggestions(crate::extensions::suggestions(state, &id, hosts).await?),
            Request::CheckExtension { folder } => {
                let (id, problems) = crate::extensions::check(state, &folder, false).await?;
                Response::ExtensionChecked { id, problems }
            }
            Request::AddExtension { folder } => {
                let (id, problems) = crate::extensions::check(state, &folder, true).await?;
                Response::ExtensionChecked { id, problems }
            }
            Request::RemoveExtension { id } => {
                crate::extensions::remove(state, &id).await?;
                Response::Done
            }
            Request::PlaybookDirs => Response::PlaybookDirs(playbook_dirs(state).await?),
            Request::ReadPlaybook { path } => {
                let mut dirs = playbooks::all(&playbook_dirs(state).await?);
                let extensions = state.paths.extensions.clone();
                Response::PlaybookText(
                    tokio::task::spawn_blocking(move || {
                        dirs.extend(crate::extensions::playbook_dirs(&extensions));
                        playbooks::read(&dirs, &path)
                    })
                    .await??,
                )
            }
            Request::SavePlaybook { path, text, force } => {
                if playbooks::is_builtin(&path) {
                    bail!("{} comes with Yggdrasil, so it can't be changed here: copy it into your own playbook folder to make a version of your own", path.display());
                }
                from_extension(state, &path, "changed").await?;
                let dirs = playbook_dirs(state).await?;
                let (saved, problems) = tokio::task::spawn_blocking(move || -> Result<(bool, Vec<String>)> {
                    let real = playbooks::editable(&dirs, &path)?;
                    let problems = playbooks::check(&real, &text);
                    if problems.is_empty() || force {
                        playbooks::save(&real, &text)?;
                        tracing::info!(path = %real.display(), forced = !problems.is_empty(), "playbook edited");
                        Ok((true, problems))
                    } else {
                        Ok((false, problems))
                    }
                })
                .await??;
                Response::PlaybookSaved { saved, problems }
            }
            Request::CreatePlaybook { name, text } => {
                let file = ygg_core::playbook_file_name(&name).map_err(anyhow::Error::msg)?;
                let dirs = playbook_dirs(state).await?;
                let made = tokio::task::spawn_blocking(move || playbooks::create(&dirs, &file, &text)).await??;
                if let Ok(path) = &made {
                    tracing::info!(path = %path.display(), "playbook created");
                }
                let (path, problems) = match made {
                    Ok(path) => (Some(path), Vec::new()),
                    Err(problems) => (None, problems),
                };
                Response::PlaybookCreated { path, problems }
            }
            Request::DeletePlaybook { path } => {
                if playbooks::is_builtin(&path) {
                    bail!("{} comes with Yggdrasil, so it can't be deleted", path.display());
                }
                from_extension(state, &path, "deleted").await?;
                let dirs = playbook_dirs(state).await?;
                let gone = blocking(state, move |s| {
                    let real = playbooks::editable(&dirs, &path)?;
                    // A schedule runs it by its path: deleting it would break the schedule.
                    let using: Vec<String> = s
                        .schedules()?
                        .into_iter()
                        .filter(|v| v.steps.iter().any(|p| *p == real || *p == path || std::fs::canonicalize(p).is_ok_and(|p| p == real)))
                        .map(|v| v.name)
                        .collect();
                    if !using.is_empty() {
                        bail!("the schedule{} {} {} it: take it out of {} first", if using.len() == 1 { "" } else { "s" }, using.join(", "), if using.len() == 1 { "runs" } else { "run" }, if using.len() == 1 { "it" } else { "them" });
                    }
                    playbooks::delete(&dirs, &path)
                })
                .await?;
                tracing::info!(path = %gone.display(), "playbook deleted");
                Response::Done
            }
            Request::AppStatus => Response::AppStatus(Box::new(crate::status::collect(state).await?)),
            Request::AbomList => Response::AbomList(blocking(state, |s| Ok(s.abom_summaries()?)).await?),
            Request::AbomHost { ip } => {
                Response::Abom(blocking(state, move |s| Ok(s.abom(ip)?)).await?.map(Box::new))
            }
            Request::AbomScan { ip, parent } => {
                let list = crate::abom::scan(state, ip.map(|ip| vec![ip]), parent).await?;
                // Hosts whose packages changed (updates installed) get checked again, in the background.
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = crate::vulns::refresh(&st, ip.map(|ip| vec![ip]), false, &crate::vulns::quiet).await {
                        tracing::warn!("vulnerability refresh after a scan: {e:#}");
                    }
                });
                Response::AbomList(list)
            }
            Request::Trends => Response::Trends(Box::new(crate::health::trends(state).await?)),
            Request::MissedChecks { from, to } => {
                if to <= from {
                    bail!("the span ends before it starts");
                }
                Response::MissedChecks(Box::new(crate::health::missed(state, from, to).await?))
            }
            Request::Vulns => Response::Vulns(blocking(state, |s| Ok(s.vulns_all()?)).await?),
            Request::AppBom => Response::AppBom(Box::new(crate::vulns::app_bom(state).await)),
            Request::Setup => Response::Setup(setup_info(state).await?),
            Request::SystemSchedules => {
                let st = state.clone();
                let (timings, last_vuln) = blocking(state, |s| {
                    Ok((crate::schedules::system_timings(s), s.vulns_all()?.iter().map(|v| v.checked_at).max()))
                })
                .await?;
                let now = ygg_core::health::now_unix();
                let last_health = st.last_health_round.load(std::sync::atomic::Ordering::Relaxed);
                let running = st.scheduler.system_running.lock().unwrap().clone();
                Response::SystemSchedules(
                    ygg_core::schedule::SystemJob::ALL
                        .iter()
                        .map(|&job| {
                            let timing = timings.get(job).clone();
                            SystemScheduleView {
                                job,
                                next_fire: if timing.enabled { ygg_core::schedule::next_fire(&timing.cron, now).ok().flatten() } else { None },
                                last_ran: match job {
                                    ygg_core::schedule::SystemJob::Health => (last_health > 0).then_some(last_health),
                                    ygg_core::schedule::SystemJob::Vulns => last_vuln,
                                },
                                running: running.contains(&job),
                                timing,
                            }
                        })
                        .collect(),
                )
            }
            Request::SaveSystemSchedule { job, mut timing } => {
                timing.cron = timing.cron.split_whitespace().collect::<Vec<_>>().join(" ");
                ygg_core::schedule::parse_cron(&timing.cron).map_err(anyhow::Error::msg)?;
                blocking(state, move |s| {
                    let mut all = crate::schedules::system_timings(s);
                    all.set(job, timing);
                    Ok(s.put_setting(ygg_core::schedule::SYSTEM_SETTING, &all)?)
                })
                .await?;
                state.scheduler.system_changed.notify_waiters();
                Response::Done
            }
            Request::SearchRuns { text } => Response::RunIds(blocking(state, move |s| Ok(s.search_runs(&text)?)).await?),
            Request::SaveSetup { defaults } => {
                if let Some(u) = &defaults.login_user {
                    anyhow::ensure!(!u.trim().is_empty() && !u.contains(char::is_whitespace), "`{u}` isn't a user name");
                }
                for g in &defaults.groups {
                    ygg_core::validate_group_name(g).map_err(anyhow::Error::msg)?;
                }
                for n in &defaults.networks {
                    ygg_core::setup::parse_cidr(n).map_err(anyhow::Error::msg)?;
                }
                blocking(state, move |s| Ok(s.put_setting(ygg_core::setup::SETTING, &defaults)?)).await?;
                Response::Done
            }
            Request::VulnCheck { ip, ips } => Response::Vulns(crate::vulns::check(state, ygg_core::run::scan_hosts(ip, &ips)).await?),
            Request::Docker => Response::Docker(blocking(state, |s| Ok(s.docker_hosts()?)).await?),
            Request::ForgetCompose { ip, project } => {
                let _guard = state.abom_lock.lock().await;
                let p = project.clone();
                if !blocking(state, move |s| Ok(s.forget_compose(ip, &p)?)).await? {
                    anyhow::bail!("{project} on {ip} still has containers (or isn't known)");
                }
                Response::Done
            }
            Request::DockerImages { ip, checks } => {
                // Same lock as scans, so a scan can't overwrite this with older data.
                let _guard = state.abom_lock.lock().await;
                let now = ygg_core::health::now_unix();
                if !blocking(state, move |s| Ok(s.put_image_checks(ip, checks, now)?)).await? {
                    anyhow::bail!("no Docker data for {ip} yet; scan it first: yggdrasil abom scan {ip}");
                }
                Response::Done
            }
            Request::Schedules => {
                let list = blocking(state, |s| Ok(s.schedules()?)).await?;
                let now = ygg_core::health::now_unix();
                Response::Schedules(
                    list.into_iter()
                        .map(|schedule| ScheduleView {
                            next_fire: if schedule.enabled {
                                ygg_core::schedule::next_fire(&schedule.cron, now).ok().flatten()
                            } else {
                                None
                            },
                            running: state.scheduler.is_firing(schedule.id),
                            schedule,
                        })
                        .collect(),
                )
            }
            Request::SaveSchedule { schedule } => {
                let id = blocking(state, move |s| save_schedule(s, schedule)).await?;
                state.scheduler.changed.notify_one();
                Response::ScheduleSaved(id)
            }
            Request::DeleteSchedule { id } => {
                if !blocking(state, move |s| Ok(s.delete_schedule(id)?)).await? {
                    bail!("no schedule {id}");
                }
                state.scheduler.changed.notify_one();
                Response::Done
            }
            Request::RunScheduleNow { id } => {
                if state.scheduler.is_firing(id) {
                    bail!("it's still running from last time");
                }
                if blocking(state, move |s| Ok(s.schedule(id)?)).await?.is_none() {
                    bail!("no schedule {id}");
                }
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = crate::schedules::fire(&st, id).await {
                        tracing::warn!(schedule = id, "{e:#}");
                    }
                });
                Response::Done
            }
            Request::Accepted => Response::Accepted(blocking(state, |s| Ok(accepted_list(s))).await?),
            Request::Hello { .. } => bail!("the greeting only comes first"),
            Request::WhoAmI => Response::Me {
                device: peer.device().map(str::to_owned),
                role: match peer {
                    Peer::Local => Role::Admin,
                    Peer::Device { role, .. } => *role,
                },
            },
            Request::SshKeys => Response::SshKeys(tokio::task::spawn_blocking(devices::ssh_keys).await??),
            Request::Devices => Response::Devices(blocking(state, devices::list).await?),
            Request::AddDevice { name, role, key } => {
                let socket = state.paths.socket.clone();
                let list = blocking(state, move |s| {
                    let list = devices::add(s, &name, role, &key, ygg_core::health::now_unix())?;
                    info!(device = %name, role = role.label(), "device added");
                    keep_authorized_keys(&list, &socket)?;
                    Ok(list)
                })
                .await?;
                Response::Devices(list)
            }
            Request::SetDeviceRole { name, role } => {
                let (socket, n) = (state.paths.socket.clone(), name.clone());
                let list = blocking(state, move |s| {
                    let list = devices::set_role(s, &n, role)?;
                    keep_authorized_keys(&list, &socket)?;
                    Ok(list)
                })
                .await?;
                info!(device = %name, role = role.label(), by = peer.device().unwrap_or("the server"), "device role changed");
                // Its open connections close; the next ones get the new role.
                let _ = state.revoked.send(name);
                Response::Devices(list)
            }
            Request::RemoveDevice { name } => {
                let (socket, n) = (state.paths.socket.clone(), name.clone());
                let list = blocking(state, move |s| {
                    let list = devices::remove(s, &n)?;
                    keep_authorized_keys(&list, &socket)?;
                    Ok(list)
                })
                .await?;
                info!(device = %name, by = peer.device().unwrap_or("the server"), "device removed");
                let _ = state.revoked.send(name);
                Response::Devices(list)
            }
            Request::FleetKey => Response::FleetKey(fleet::status(state).await?),
            Request::MakeFleetKey => Response::FleetKey(fleet::make(state).await?),
            Request::InstallFleetKey { ips, password, via } => {
                Response::RunStarted(fleet::install(state, ips, password, via, peer.device().map(str::to_owned)).await?)
            }
            Request::RotateFleetKey => Response::RunStarted(fleet::rotate(state, peer.device().map(str::to_owned)).await?),
            Request::ScanHostKey { ip } => Response::HostKeys(hostkeys::scan(ip).await?),
            Request::ScanNetwork { range } => {
                let added: Vec<std::net::IpAddr> = blocking(state, |s| Ok(s.hosts()?.into_iter().map(|h| h.ip).collect())).await?;
                let own = setup_info(state).await?.own_addresses;
                let scan = hostkeys::scan_network(&range, &added, &own, &hostkeys::Tools::system()?).await?;
                info!(range = %scan.range, answered = scan.found.len(), by = peer.device().unwrap_or("the server"), "scanned a network for SSH");
                Response::NetworkScan(scan)
            }
            Request::TrustHostKey { ip, fingerprint } => {
                let scan = hostkeys::trust(state, ip, &fingerprint).await?;
                info!(%ip, by = peer.device().unwrap_or("the server"), "host key trusted");
                Response::HostKeys(scan)
            }
            Request::Accept { scope, key, what, reason, days, internet_facing } => {
                use ygg_core::accept::Scope;
                ygg_core::accept::validate(&key).map_err(anyhow::Error::msg)?;
                ygg_core::accept::validate_scope(&scope, &key).map_err(anyhow::Error::msg)?;
                let what = what.trim().to_owned();
                anyhow::ensure!(!what.is_empty() && what.len() <= 300 && !what.contains(char::is_control), "say what's accepted in a line (up to 300 characters)");
                let reason = reason.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
                if let Some(r) = &reason {
                    anyhow::ensure!(r.chars().count() <= ygg_core::accept::REASON_MAX, "the reason is longer than {} characters", ygg_core::accept::REASON_MAX);
                }
                anyhow::ensure!(days.is_none_or(|d| (1..=3650).contains(&d)), "accept it for 1 to 3650 days, or until revoked");
                // Only a group's or every host's can take in internet-facing hosts.
                let internet_facing = internet_facing && !matches!(scope, Scope::Host(_));
                let by = peer.device().unwrap_or("the server").to_owned();
                let list = blocking(state, move |s| {
                    match &scope {
                        Scope::Host(ip) => anyhow::ensure!(s.host(*ip)?.is_some(), "{ip} isn't in the inventory"),
                        // A typo would accept nothing, quietly.
                        Scope::Group(g) => anyhow::ensure!(s.hosts()?.iter().any(|h| h.groups.contains(g)), "no host is in a group called {g}"),
                        Scope::All => {}
                    }
                    let now = ygg_core::health::now_unix();
                    let mut all = accepted_list(s);
                    all.retain(|a| !(a.scope == scope && a.key == key));
                    tracing::info!(scope = %scope.describe(), key = %key, ?days, internet_facing, %by, "risk accepted");
                    all.push(ygg_core::accept::Acceptance {
                        scope,
                        internet_facing,
                        key,
                        what,
                        reason,
                        accepted_at: now,
                        expires_at: days.map(|d| now + u64::from(d) * 86_400),
                    });
                    s.put_setting(ygg_core::accept::SETTING, &all)?;
                    Ok(all)
                })
                .await?;
                Response::Accepted(list)
            }
            Request::Unaccept { scope, key } => {
                let by = peer.device().unwrap_or("the server").to_owned();
                let list = blocking(state, move |s| {
                    let mut all = accepted_list(s);
                    let before = all.len();
                    all.retain(|a| !(a.scope == scope && a.key == key));
                    anyhow::ensure!(all.len() < before, "nothing accepted as {key} for {}", scope.describe());
                    tracing::info!(scope = %scope.describe(), key = %key, %by, "accepted risk revoked");
                    s.put_setting(ygg_core::accept::SETTING, &all)?;
                    Ok(all)
                })
                .await?;
                Response::Accepted(list)
            }
            Request::SetPlaybookDirs { dirs } => {
                if let Some(bad) = dirs.iter().find(|d| !d.is_absolute()) {
                    bail!("playbook directory must be an absolute path: {}", bad.display());
                }
                blocking(state, move |s| Ok(s.put_setting(playbooks::DIRS_SETTING, &dirs)?)).await?;
                Response::Done
            }
        })
    }
    .await;
    result.unwrap_or_else(|e| Response::Error(format!("{e:#}")))
}

/// Refuses to change (`what`: "changed", "deleted") a playbook that comes with an extension.
async fn from_extension(state: &Arc<State>, path: &Path, what: &'static str) -> Result<()> {
    let (root, path) = (state.paths.extensions.clone(), path.to_path_buf());
    if let Some(name) = tokio::task::spawn_blocking(move || crate::extensions::owner(&root, &path)).await? {
        bail!("that playbook comes with the {name} extension, so it can't be {what} here");
    }
    Ok(())
}

/// Your playbook folders (Yggdrasil's own aren't among them: `playbooks::all` adds those).
async fn playbook_dirs(state: &Arc<State>) -> Result<Vec<PathBuf>> {
    blocking(state, |s| Ok(playbooks::own(s.setting(playbooks::DIRS_SETTING)?))).await
}

/// The playbooks the Playbooks page lists: the playbook folders' and the
/// loaded extensions'.
pub(crate) async fn listed_playbooks(state: &Arc<State>) -> Result<Vec<ygg_ipc::PlaybookInfo>> {
    let dirs = playbooks::all(&playbook_dirs(state).await?);
    let extensions = state.paths.extensions.clone();
    Ok(tokio::task::spawn_blocking(move || {
        let mut found = playbooks::find(&dirs);
        for p in &mut found {
            p.builtin = playbooks::is_builtin(&p.path);
        }
        found.extend(crate::extensions::playbooks(&extensions));
        found
    })
    .await?)
}

/// Replaces a host's details. The IP is the identity, so it must already exist;
/// changing an IP is a new host. Variables set elsewhere (e.g. the seed file)
/// are kept unless the update brings its own.
/// Saves a changed host, whole: its variables are the ones sent, so taking
/// off the last one (forwarded ports, "runs on") takes it off.
fn update_host(store: &Store, mut host: Host) -> Result<()> {
    let Some(existing) = store.host(host.ip)? else {
        bail!("no host {}; a new IP is added as a new host", host.ip);
    };
    for g in &host.groups {
        validate_group_name(g).map_err(anyhow::Error::msg)?;
    }
    // Turned back on: its checks count from now (the earlier ones are kept).
    host.note_monitoring(existing.monitored(), ygg_core::health::now_unix());
    Ok(store.put_host(&host)?)
}

/// Checks a schedule and saves it. Hosts named directly must be manageable
/// unattended; group members that aren't are skipped when it fires instead.
fn save_schedule(store: &Store, mut s: Schedule) -> Result<ScheduleId> {
    s.name = s.name.trim().to_owned();
    s.cron = s.cron.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.name.is_empty() {
        bail!("Enter a name for this schedule.");
    }
    ygg_core::schedule::parse_cron(&s.cron).map_err(anyhow::Error::msg)?;
    if s.steps.is_empty() {
        bail!("Pick at least one playbook to run.");
    }
    for step in &s.steps {
        if !step.is_file() {
            bail!("No such playbook: {}", step.display());
        }
    }
    if s.hosts.is_empty() && s.groups.is_empty() {
        bail!("Pick at least one host or group.");
    }
    let hosts = store.hosts()?;
    let health = store.health_all()?;
    for ip in &s.hosts {
        let h = hosts.iter().find(|h| &h.ip == ip).with_context(|| format!("No host {ip}."))?;
        if let Err(why) = ygg_core::schedule::unattended(h, health.iter().find(|r| r.ip == *ip)) {
            bail!("{h} can't run on a schedule: {why}.");
        }
    }
    for g in &s.groups {
        if !hosts.iter().any(|h| h.groups.contains(g)) {
            bail!("No hosts are in the group \"{g}\".");
        }
    }
    // Keep the run history; the window only edits the definition.
    if s.id != 0
        && let Some(old) = store.schedule(s.id)?
    {
        s.last_fired = old.last_fired;
        s.last_runs = old.last_runs;
        s.last_status = old.last_status;
        s.last_skipped = old.last_skipped;
    }
    Ok(store.put_schedule(&s)?)
}

fn add_host(store: &Store, host: &Host) -> Result<()> {
    if store.host(host.ip)?.is_some() {
        bail!("host {} already exists", host.ip);
    }
    for g in &host.groups {
        validate_group_name(g).map_err(anyhow::Error::msg)?;
    }
    Ok(store.put_host(host)?)
}

/// Saved defaults, plus what this machine can tell: the networks it's on
/// (from `ip -o addr`), its own addresses, and who the service runs as.
async fn setup_info(state: &Arc<State>) -> Result<ygg_core::setup::SetupInfo> {
    let defaults = blocking(state, |s| Ok(s.setting::<ygg_core::setup::SetupDefaults>(ygg_core::setup::SETTING)?)).await?.unwrap_or_default();
    let out = tokio::process::Command::new("ip").args(["-o", "addr", "show", "scope", "global"]).output().await;
    let (mut networks, mut own) = (Vec::new(), Vec::new());
    if let Ok(o) = out {
        // "2: enp9s0    inet 192.0.2.100/24 brd … scope global …"
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let Some(i) = f.iter().position(|w| *w == "inet" || *w == "inet6") else { continue };
            let Some((addr, len)) = f.get(i + 1).and_then(|a| a.split_once('/')) else { continue };
            let (Ok(ip), Ok(len)) = (addr.parse::<std::net::IpAddr>(), len.parse::<u8>()) else { continue };
            own.push(ip);
            let net = ygg_core::setup::network_of(ip, len);
            if !networks.contains(&net) {
                networks.push(net);
            }
        }
    }
    Ok(ygg_core::setup::SetupInfo {
        defaults,
        networks,
        own_addresses: own,
        local_user: std::env::var("USER").unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every settings key (any `…SETTING: &str = "…"` in the crates) is in
    /// docs/data.md's table, so the docs can't fall behind.
    #[test]
    fn every_setting_is_documented() {
        fn sources(dir: &Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() && p.file_name().is_some_and(|n| n != "target") {
                    sources(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(std::fs::read_to_string(&p).unwrap());
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        sources(crates, &mut files);
        let keys: Vec<String> = files
            .iter()
            .flat_map(|f| f.lines())
            .filter(|l| l.trim_start().starts_with("pub const") || l.trim_start().starts_with("const"))
            .filter(|l| l.contains("SETTING: &str = \""))
            .filter_map(|l| l.split('"').nth(1).map(str::to_owned))
            .collect();
        assert!(keys.len() >= 5, "found the settings: {keys:?}");
        let doc = include_str!("../../../docs/data.md");
        let missing: Vec<&String> = keys.iter().filter(|k| !doc.contains(&format!("| `{k}` |"))).collect();
        assert!(missing.is_empty(), "settings missing from docs/data.md: {missing:?}");
    }
    use std::path::PathBuf;
    use tokio::io::AsyncBufReadExt;

    /// A real service on a temporary socket, with a viewer and an operator device.
    async fn service() -> (tempfile::TempDir, PathBuf, Arc<State>) {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        devices::add(&store, "laptop", Role::Viewer, VIEWER_KEY, 1).unwrap();
        devices::add(&store, "desktop", Role::Operator, OPERATOR_KEY, 1).unwrap();
        let socket = tmp.path().join("ygg.sock");
        let state = Arc::new(State {
            store: Arc::new(store),
            health_lock: Default::default(),
            runner: Default::default(),
            paths: ygg_core::paths::Paths {
                treeroot: tmp.path().join("treeroot"),
                saplings: tmp.path().join("saplings"),
                database: tmp.path().join("db.redb"),
                socket: socket.clone(),
                probes: tmp.path().join("probes"),
                extensions: tmp.path().join("extensions"),
                ca: tmp.path().join("ca"),
            },
            started_at: 0,
            last_health_round: Default::default(),
            ansible: Default::default(),
            scheduler: Default::default(),
            abom_lock: Default::default(),
            vuln_lock: Default::default(),
            trends: Default::default(),
            revoked: tokio::sync::broadcast::channel(16).0,
            fleet_lock: Default::default(),
            fleet_tried: Default::default(),
            known_hosts_lock: Default::default(),
            // Scripts meant for a host run on this machine instead.
            reach: crate::reach::Reach::Local,
            probe_rounds: Default::default(),
        });
        let listener = bind(&socket).unwrap();
        tokio::spawn(serve(listener, state.clone()));
        (tmp, socket, state)
    }

    const VIEWER_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";
    const OPERATOR_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYs";

    struct Conn {
        r: BufReader<tokio::net::unix::OwnedReadHalf>,
        w: tokio::net::unix::OwnedWriteHalf,
    }

    impl Conn {
        async fn open(socket: &Path) -> Conn {
            let (r, w) = UnixStream::connect(socket).await.unwrap().into_split();
            Conn { r: BufReader::new(r), w }
        }

        /// Sends one request; the answer, or `None` when the service hangs up.
        async fn ask(&mut self, req: Request) -> Option<Response> {
            let mut line = serde_json::to_vec(&Envelope { v: PROTOCOL_VERSION, req }).unwrap();
            line.push(b'\n');
            if self.w.write_all(&line).await.is_err() {
                return None;
            }
            self.next().await
        }

        async fn next(&mut self) -> Option<Response> {
            let mut buf = String::new();
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), self.r.read_line(&mut buf)).await.expect("an answer in time").ok()?;
            (n > 0).then(|| serde_json::from_str(&buf).unwrap())
        }

        /// A connection that greets as the device with this key, as the bridge does.
        async fn device(socket: &Path, key: &str) -> (Conn, Option<Response>) {
            let mut c = Conn::open(socket).await;
            let hello = c.ask(Request::Hello { key: key.into() }).await;
            (c, hello)
        }
    }

    fn refused(r: Option<Response>) -> String {
        match r {
            Some(Response::Error(e)) => e,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A probe file: its header, then `body`.
    fn probe_file(name: &str, about: &str, body: &str) -> String {
        timed_probe_file(name, about, "20s", body)
    }

    fn timed_probe_file(name: &str, about: &str, timeout: &str, body: &str) -> String {
        format!("#!/bin/sh\n# ---\n# yggdrasil_probe: 1\n# name: {name}\n# about: {about}\n# every: 15m\n# timeout: {timeout}\n# interpreter: sh\n# ---\n{body}")
    }

    fn named(ip: &str, name: &str) -> Host {
        let mut h = Host::new(ip.parse().unwrap());
        h.name = Some(name.into());
        h
    }

    /// Puts a probe file in place and points it at `ips` (as the server itself, an admin).
    async fn probe_on(c: &mut Conn, state: &State, file: &str, text: &str, ips: &[&str]) {
        std::fs::create_dir_all(&state.paths.probes).unwrap();
        std::fs::write(state.paths.probes.join(file), text).unwrap();
        let id = file.rsplit_once('.').unwrap().0.to_owned();
        let schedule = ygg_core::probe::ProbeSchedule { hosts: ips.iter().map(|ip| ip.parse().unwrap()).collect(), ..Default::default() };
        assert!(matches!(c.ask(Request::SetProbeSchedule { id, schedule }).await, Some(Response::Done)));
    }

    fn readings(r: Option<Response>) -> Vec<ygg_core::probe::Reading> {
        match r {
            Some(Response::Readings(list)) => list,
            other => panic!("expected readings, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn check_now_reads_each_host_and_keeps_the_latest() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&named("192.0.2.10", "nas")).unwrap();
        // A setting full of shell characters arrives as it is, and never runs.
        let odd = "it's $(touch probe-ran-a-setting) `true`";
        state.store.put_host(&named("192.0.2.11", odd)).unwrap();
        let mut c = Conn::open(&socket).await;
        let body = "printf '{\"host\": \"%s\", \"name\": \"%s\"}\\n' \"$YGG_HOST\" \"$YGG_NAME\"\n";
        probe_on(&mut c, &state, "who.sh", &probe_file("Who", "Its own host.", body), &["192.0.2.10", "192.0.2.11"]).await;

        let mut got = readings(c.ask(Request::CheckProbe { id: "who".into() }).await);
        got.sort_by_key(|r| r.ip);
        assert_eq!(got.len(), 2);
        for (r, (ip, name)) in got.iter().zip([("192.0.2.10", "nas"), ("192.0.2.11", odd)]) {
            assert_eq!((r.probe.as_str(), r.ip.to_string(), r.error.as_deref()), ("who", ip.to_owned(), None));
            let values = r.values.as_ref().expect("it answered");
            assert_eq!((values["host"].as_str(), values["name"].as_str()), (Some(ip), Some(name)));
        }
        assert!(!std::path::Path::new("probe-ran-a-setting").exists(), "a setting was run");

        // The latest readings come with the probe.
        let Some(Response::Probe(Some(p))) = c.ask(Request::Probe { id: "who".into() }).await else { panic!("no probe") };
        assert_eq!(p.readings.len(), 2);
        assert_eq!(p.info.schedule.hosts.len(), 2, "its hosts come with it");
    }

    #[tokio::test]
    async fn a_failed_reading_says_why() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        for (file, timeout, body, why) in [
            ("exits.sh", "20s", "echo oops >&2; exit 3\n", "exited with 3"),
            ("slow.sh", "1s", "sleep 5\n", "longer than 1s"),
            ("chatty.sh", "20s", "echo not json\n", "JSON object"),
            ("twice.sh", "20s", "echo '{}'; echo '{}'\n", "JSON object"),
            ("big.sh", "20s", "head -c 70000 /dev/zero | tr '\\000' a\n", "64 KB"),
        ] {
            probe_on(&mut c, &state, file, &timed_probe_file(file, "It fails.", timeout, body), &["192.0.2.10"]).await;
            let id = file.trim_end_matches(".sh");
            let got = readings(c.ask(Request::CheckProbe { id: id.into() }).await);
            assert_eq!(got.len(), 1);
            assert!(got[0].values.is_none(), "{file}: a failed reading has no values");
            assert!(got[0].error.as_deref().is_some_and(|e| e.contains(why)), "{file}: {:?}", got[0].error);
        }
    }

    #[tokio::test]
    async fn a_python_probe_reads_its_settings() {
        let (_tmp, socket, state) = service().await;
        let odd = "it's \"quoted\" and $(not run)";
        state.store.put_host(&named("192.0.2.10", odd)).unwrap();
        let mut c = Conn::open(&socket).await;
        let body = "import json\nprint(json.dumps({'host': YGG['host'], 'name': YGG['name']}))\n";
        let text = probe_file("Who", "Its own host.", body).replace("interpreter: sh", "interpreter: python3").replace("#!/bin/sh", "#!/usr/bin/env python3");
        probe_on(&mut c, &state, "who.py", &text, &["192.0.2.10"]).await;
        let got = readings(c.ask(Request::CheckProbe { id: "who".into() }).await);
        let values = got[0].values.as_ref().unwrap_or_else(|| panic!("it didn't answer: {:?}", got[0].error));
        assert_eq!((values["host"].as_str(), values["name"].as_str()), (Some("192.0.2.10"), Some(odd)));
    }

    #[tokio::test]
    async fn a_probe_that_never_stops_printing_is_stopped_past_64_kb() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "flood.sh", &timed_probe_file("Flood", "It never stops.", "30s", "yes\n"), &["192.0.2.10"]).await;
        let started = std::time::Instant::now();
        let got = readings(c.ask(Request::CheckProbe { id: "flood".into() }).await);
        assert!(got[0].error.as_deref().is_some_and(|e| e.contains("64 KB")), "{:?}", got[0].error);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "stopped at once, not left to run for its 30 seconds");
    }

    /// Runs the probe scheduler once as if it were `now`, and waits for the rounds it starts.
    async fn tick(state: &Arc<State>, now: u64) -> usize {
        let rounds = crate::probes::tick(state, now).await.unwrap();
        let n = rounds.len();
        for r in rounds {
            r.await.unwrap();
        }
        n
    }

    #[tokio::test]
    async fn probes_run_on_their_own_schedule() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "up.sh", &probe_file("Up", "It answers.", "echo '{\"up\": 1}'\n"), &["192.0.2.10"]).await;
        probe_on(&mut c, &state, "lonely.sh", &probe_file("Lonely", "No hosts.", "echo '{}'\n"), &[]).await;

        let now = ygg_core::health::now_unix();
        assert_eq!(tick(&state, now).await, 1, "a probe with hosts that has never run is due; one with none never is");
        assert_eq!(state.store.readings("up").unwrap().len(), 1);
        assert_eq!(tick(&state, now + 60).await, 0, "not again before its 15 minutes");
        assert_eq!(tick(&state, now + 15 * 60 + 5).await, 1, "due again after them");

        // How often, set: every 5 minutes.
        let mut schedule = ygg_core::probe::ProbeSchedule { hosts: ["192.0.2.10".parse().unwrap()].into(), every_secs: Some(300), ..Default::default() };
        assert!(matches!(c.ask(Request::SetProbeSchedule { id: "up".into(), schedule: schedule.clone() }).await, Some(Response::Done)));
        let last = state.store.readings("up").unwrap()[0].at;
        assert_eq!(tick(&state, last + 299).await, 0);
        assert_eq!(tick(&state, last + 301).await, 1);

        // Off: it doesn't run on its own.
        schedule.off = true;
        assert!(matches!(c.ask(Request::SetProbeSchedule { id: "up".into(), schedule }).await, Some(Response::Done)));
        assert_eq!(tick(&state, now + 86_400).await, 0);

        // Each row says how its last round went.
        let list = probe_list(c.ask(Request::Probes).await);
        let up = list.iter().find(|p| p.id == "up").unwrap();
        assert_eq!(up.last_round.map(|r| (r.answered, r.of)), Some((1, 1)));
    }

    fn history(r: Option<Response>) -> Vec<ygg_core::probe::Point> {
        match r {
            Some(Response::ProbeHistory(points)) => points,
            other => panic!("expected history, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn only_a_readings_numbers_become_history() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        let body = "echo '{\"temp\": 31.5, \"model\": \"WD\", \"disks\": [1, 2], \"smart\": {\"ok\": 1}}'\n";
        probe_on(&mut c, &state, "disk.sh", &probe_file("Disk", "Its temperature.", body), &["192.0.2.10"]).await;
        readings(c.ask(Request::CheckProbe { id: "disk".into() }).await);
        let ask = |value: &str| Request::ProbeHistory { id: "disk".into(), value: value.into(), since: 0 };
        let temp = history(c.ask(ask("temp")).await);
        assert_eq!(temp.iter().map(|p| (p.ip.to_string(), p.value)).collect::<Vec<_>>(), [("192.0.2.10".to_owned(), 31.5)]);
        for kept_whole_only in ["model", "disks", "smart"] {
            assert!(history(c.ask(ask(kept_whole_only)).await).is_empty(), "{kept_whole_only} isn't a number");
        }
        // Every role may look.
        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert_eq!(history(viewer.ask(ask("temp")).await).len(), 1);
    }

    #[tokio::test]
    async fn old_readings_become_hourly_averages_then_go() {
        use ygg_core::probe::Reading;
        let (_tmp, socket, state) = service().await;
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        state.store.put_host(&Host::new(ip)).unwrap();
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "load.sh", &probe_file("Load", "A number.", "echo '{\"n\": 30}'\n"), &["192.0.2.10"]).await;
        let now = ygg_core::health::now_unix();
        let hour = |days_ago: u64| (now - days_ago * 86_400) / 3600 * 3600;
        let at = |t: u64, n: f64| Reading { probe: "load".into(), ip, at: t, took_ms: 1, values: Some(serde_json::json!({"n": n}).as_object().unwrap().clone()), error: None };
        // Two in one hour 40 days ago, one 400 days ago: older than a year.
        for r in [at(hour(400) + 60, 1.0), at(hour(40) + 60, 10.0), at(hour(40) + 120, 20.0)] {
            state.store.replace_readings("load", &[r]).unwrap();
        }
        // A round now rolls up what's past 30 days and drops what's past a year.
        readings(c.ask(Request::CheckProbe { id: "load".into() }).await);
        let points = history(c.ask(Request::ProbeHistory { id: "load".into(), value: "n".into(), since: 0 }).await);
        let got: Vec<(u64, f64)> = points.iter().map(|p| (p.at, p.value)).collect();
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0], (hour(40), 15.0), "the old hour, averaged");
        assert_eq!(got[1].1, 30.0, "today's reading, as it was");
    }

    fn saved(r: Option<Response>) -> Vec<String> {
        match r {
            Some(Response::ProbeSaved { problems }) => problems,
            other => panic!("expected a save, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn admins_write_edit_and_delete_their_probes() {
        let (_tmp, socket, state) = service().await;
        std::fs::create_dir_all(&state.paths.probes).unwrap();
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        let good = probe_file("Uptime", "Seconds since boot.", "echo '{\"up\": 1}'\n");
        let create = |text: &str| Request::CreateProbe { id: "uptime".into(), text: text.into() };

        assert_eq!(saved(c.ask(create(&good)).await), Vec::<String>::new());
        assert!(probe_list(c.ask(Request::Probes).await).iter().any(|p| p.id == "uptime" && p.problem.is_none()));
        assert!(refused(c.ask(create(&good)).await).contains("already"), "never over one of that name");

        // A broken edit isn't saved; the working version stays.
        let broken = probe_file("Uptime", "Seconds since boot.", "if then fi\n");
        let problems = saved(c.ask(Request::SaveProbe { id: "uptime".into(), text: broken }).await);
        assert!(problems.iter().any(|p| p.contains("syntax")), "{problems:?}");
        assert_eq!(std::fs::read_to_string(state.paths.probes.join("uptime.sh")).unwrap(), good);

        // A good one is, and the version before is kept beside it.
        let better = probe_file("Uptime", "Seconds since boot, rounded.", "echo '{\"up\": 2}'\n");
        assert!(saved(c.ask(Request::SaveProbe { id: "uptime".into(), text: better.clone() }).await).is_empty());
        assert_eq!(std::fs::read_to_string(state.paths.probes.join("uptime.sh")).unwrap(), better);
        assert_eq!(std::fs::read_to_string(state.paths.probes.join(".uptime.sh.previous")).unwrap(), good);

        // Deleting it forgets where it ran, its readings and its history; a hidden copy stays.
        let schedule = ygg_core::probe::ProbeSchedule { hosts: ["192.0.2.10".parse().unwrap()].into(), ..Default::default() };
        assert!(matches!(c.ask(Request::SetProbeSchedule { id: "uptime".into(), schedule }).await, Some(Response::Done)));
        readings(c.ask(Request::CheckProbe { id: "uptime".into() }).await);
        assert!(matches!(c.ask(Request::DeleteProbe { id: "uptime".into() }).await, Some(Response::Done)));
        assert!(!probe_list(c.ask(Request::Probes).await).iter().any(|p| p.id == "uptime"));
        assert!(state.paths.probes.join(".uptime.sh.deleted").exists());
        assert!(state.store.readings("uptime").unwrap().is_empty());
        assert!(state.store.probe_history("uptime", "up", 0).unwrap().is_empty());
        let schedules: std::collections::BTreeMap<String, ygg_core::probe::ProbeSchedule> =
            state.store.setting(ygg_core::probe::SCHEDULES_SETTING).unwrap().unwrap_or_default();
        assert!(!schedules.contains_key("uptime"));
    }

    #[tokio::test]
    async fn only_admins_write_probes_and_built_ins_stay_as_they_are() {
        let (_tmp, socket, state) = service().await;
        std::fs::create_dir_all(&state.paths.probes).unwrap();
        let good = probe_file("Uptime", "Seconds since boot.", "echo '{}'\n");
        for key in [VIEWER_KEY, OPERATOR_KEY] {
            let (mut c, _) = Conn::device(&socket, key).await;
            refused(c.ask(Request::CreateProbe { id: "uptime".into(), text: good.clone() }).await);
            refused(c.ask(Request::DeleteProbe { id: "health".into() }).await);
        }
        let mut c = Conn::open(&socket).await;
        assert!(refused(c.ask(Request::SaveProbe { id: "health".into(), text: good.clone() }).await).contains("built in"));
        assert!(refused(c.ask(Request::DeleteProbe { id: "abom".into() }).await).contains("built in"));
        for bad in ["../escape", "Disk Temp", ".hidden", "health", ""] {
            assert!(c.ask(Request::CreateProbe { id: bad.into(), text: good.clone() }).await.is_some_and(|r| matches!(r, Response::Error(_))), "{bad:?}");
        }
    }

    const ICON: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" stroke="currentColor" fill="none"/></svg>"#;

    /// A made-up extension's folder: its manifest (with `extra` lines at the
    /// top level), icon, probe and playbook.
    fn extension_folder(dir: &Path, id: &str, extra: &str) {
        std::fs::create_dir_all(dir.join("probes")).unwrap();
        std::fs::create_dir_all(dir.join("playbooks")).unwrap();
        let manifest = format!(
            "yggdrasil_extension: 1\nid: {id}\nname: Test game\nversion: 0.1.0\nauthor: Someone\nabout: A made-up game server.\n{extra}page:\n  - tiles:\n      - {{ label: Players, value: players.online, of: players.max }}\nactions:\n  - {{ label: Say, playbook: say.yaml }}\n"
        );
        std::fs::write(dir.join("extension.yaml"), manifest).unwrap();
        std::fs::write(dir.join("icon.svg"), ICON).unwrap();
        std::fs::write(dir.join("probes/players.sh"), probe_file("Players", "Who's on.", "echo '{\"online\": 1, \"max\": 10}'\n")).unwrap();
        std::fs::write(dir.join("playbooks/say.yaml"), "- name: Say something\n  hosts: all\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug: { msg: hello }\n").unwrap();
    }

    fn extensions_list(r: Option<Response>) -> Vec<ygg_ipc::ExtensionInfo> {
        match r {
            Some(Response::Extensions(list)) => list,
            other => panic!("expected the extensions, got {other:?}"),
        }
    }

    fn checked(r: Option<Response>) -> (Option<String>, Vec<String>) {
        match r {
            Some(Response::ExtensionChecked { id, problems }) => (id, problems),
            other => panic!("expected a check, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_good_extension_is_added_and_its_probes_and_playbooks_show() {
        let (tmp, socket, state) = service().await;
        let src = tmp.path().join("incoming/game");
        extension_folder(&src, "game", "");
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::CheckExtension { folder: src.clone() }).await), (Some("game".into()), vec![]));
        assert!(extensions_list(c.ask(Request::Extensions).await).is_empty(), "checking adds nothing");

        assert_eq!(checked(c.ask(Request::AddExtension { folder: src.clone() }).await).1, Vec::<String>::new());
        let list = extensions_list(c.ask(Request::Extensions).await);
        assert_eq!(
            list.iter().map(|e| (e.id.as_str(), e.name.as_str(), e.version.as_str(), e.problem.is_none())).collect::<Vec<_>>(),
            [("game", "Test game", "0.1.0", true)]
        );
        assert!(state.paths.extensions.join("game/extension.yaml").exists(), "it's copied in");

        // Its probe is listed under its name, read-only.
        let probes = probe_list(c.ask(Request::Probes).await);
        let players = probes.iter().find(|p| p.id == "game/players").expect("its probe");
        assert_eq!((players.source, players.extension.as_deref(), players.problem.as_deref()), (ygg_ipc::ProbeSource::Extension, Some("Test game"), None));
        let text = probe_file("Players", "Who's on.", "echo '{}'\n");
        assert!(refused(c.ask(Request::SaveProbe { id: "game/players".into(), text }).await).contains("Test game"));
        assert!(refused(c.ask(Request::DeleteProbe { id: "game/players".into() }).await).contains("Test game"));

        // So is its playbook.
        let Some(Response::Playbooks(playbooks)) = c.ask(Request::Playbooks).await else { panic!("no playbooks") };
        let say = playbooks.iter().find(|p| p.path.ends_with("say.yaml")).expect("its playbook");
        assert!(say.builtin, "read-only");
        assert_eq!(say.extension.as_deref(), Some("Test game"));

        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert_eq!(extensions_list(viewer.ask(Request::Extensions).await).len(), 1, "every role sees them");
    }

    #[tokio::test]
    async fn a_broken_or_newer_extension_says_why_and_shows_nothing() {
        let (tmp, socket, state) = service().await;
        let mut c = Conn::open(&socket).await;
        let root = state.paths.extensions.clone();
        let edit = |id: &str, from: &str, to: &str| {
            let file = root.join(id).join("extension.yaml");
            let text = std::fs::read_to_string(&file).unwrap();
            std::fs::write(&file, text.replace(from, to)).unwrap();
        };
        extension_folder(&root.join("newer"), "newer", "");
        edit("newer", "yggdrasil_extension: 1", "yggdrasil_extension: 2");
        extension_folder(&root.join("unknown"), "unknown", "colour: green\n");
        extension_folder(&root.join("scripted"), "scripted", "");
        std::fs::write(root.join("scripted/icon.svg"), r#"<svg viewBox="0 0 16 16"><script>alert(1)</script></svg>"#).unwrap();
        extension_folder(&root.join("missing"), "missing", "");
        edit("missing", "value: players.online", "value: nowhere.online");
        extension_folder(&root.join("wrong-name"), "other-id", "");
        extension_folder(&root.join("no-playbook"), "no-playbook", "");
        std::fs::remove_file(root.join("no-playbook/playbooks/say.yaml")).unwrap();
        extension_folder(&root.join("long-chart"), "long-chart", "");
        edit("long-chart", "page:\n", "page:\n  - chart: { label: Players, value: players.online, days: 400 }\n");

        let list = extensions_list(c.ask(Request::Extensions).await);
        let broken = [("newer", "newer Yggdrasil"), ("unknown", "colour"), ("scripted", "icon"), ("missing", "nowhere"), ("wrong-name", "folder"), ("no-playbook", "say.yaml"), ("long-chart", "400 days")];
        for (id, why) in broken {
            let e = list.iter().find(|e| e.id == id).unwrap_or_else(|| panic!("{id} isn't listed"));
            assert!(e.problem.as_deref().is_some_and(|p| p.contains(why)), "{id}: {:?}", e.problem);
        }
        assert!(probe_list(c.ask(Request::Probes).await).iter().all(|p| p.extension.is_none()), "nothing of a broken extension shows");
        let Some(Response::Playbooks(playbooks)) = c.ask(Request::Playbooks).await else { panic!("no playbooks") };
        assert!(playbooks.iter().all(|p| p.extension.is_none()), "{playbooks:?}");

        // Adding a broken one is refused with the reason, and nothing is copied in.
        let src = tmp.path().join("incoming/bad");
        extension_folder(&src, "bad", "colour: green\n");
        let (_, problems) = checked(c.ask(Request::AddExtension { folder: src }).await);
        assert!(problems.iter().any(|p| p.contains("colour")), "{problems:?}");
        assert!(!root.join("bad").exists());
    }

    #[tokio::test]
    async fn removing_an_extension_takes_its_probes_with_it() {
        let (tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let src = tmp.path().join("incoming/game");
        extension_folder(&src, "game", "");
        let mut c = Conn::open(&socket).await;
        assert!(checked(c.ask(Request::AddExtension { folder: src }).await).1.is_empty());
        let schedule = ygg_core::probe::ProbeSchedule { hosts: ["192.0.2.10".parse().unwrap()].into(), ..Default::default() };
        assert!(matches!(c.ask(Request::SetProbeSchedule { id: "game/players".into(), schedule }).await, Some(Response::Done)));
        assert_eq!(readings(c.ask(Request::CheckProbe { id: "game/players".into() }).await).len(), 1);

        assert!(matches!(c.ask(Request::RemoveExtension { id: "game".into() }).await, Some(Response::Done)));
        assert!(extensions_list(c.ask(Request::Extensions).await).is_empty());
        assert!(!probe_list(c.ask(Request::Probes).await).iter().any(|p| p.id.starts_with("game/")));
        assert!(state.store.readings("game/players").unwrap().is_empty());
        assert!(state.store.probe_history("game/players", "online", 0).unwrap().is_empty());
        let schedules: std::collections::BTreeMap<String, ygg_core::probe::ProbeSchedule> =
            state.store.setting(ygg_core::probe::SCHEDULES_SETTING).unwrap().unwrap_or_default();
        assert!(schedules.is_empty());
        assert!(state.paths.extensions.join(".game.removed").exists(), "a hidden copy stays");
    }

    #[tokio::test]
    async fn a_chart_gets_each_hours_average_with_gaps_where_readings_failed() {
        use ygg_core::probe::Reading;
        let (tmp, socket, state) = service().await;
        let (ip, other): (std::net::IpAddr, std::net::IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap());
        let src = tmp.path().join("incoming/game");
        extension_folder(&src, "game", "");
        let manifest = std::fs::read_to_string(src.join("extension.yaml")).unwrap();
        std::fs::write(src.join("extension.yaml"), manifest.replace("page:\n", "page:\n  - chart: { label: Players online, value: players.online }\n")).unwrap();
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::AddExtension { folder: src }).await).1, Vec::<String>::new());

        let hour = ygg_core::health::now_unix() / 3600 * 3600;
        let reading = |ip, at: u64, online: Option<f64>| Reading {
            probe: "game/players".into(),
            ip,
            at,
            took_ms: 1,
            values: online.map(|n| serde_json::json!({"online": n, "max": 10}).as_object().unwrap().clone()),
            error: online.is_none().then(|| "not answering".into()),
        };
        // Three hours ago two readings, then one that failed, then one; the
        // other host's only one is older than the chart's 7 days.
        for r in [
            reading(ip, hour - 3 * 3600 + 60, Some(2.0)),
            reading(ip, hour - 3 * 3600 + 120, Some(4.0)),
            reading(ip, hour - 2 * 3600 + 60, None),
            reading(ip, hour - 3600 + 60, Some(5.0)),
            reading(other, hour - 8 * 86_400, Some(9.0)),
        ] {
            state.store.replace_readings("game/players", &[r]).unwrap();
        }
        let Some(Response::ExtensionPage(Some(page))) = c.ask(Request::ExtensionPage { id: "game".into() }).await else { panic!("no page") };
        assert_eq!(page.charts.len(), 1, "{:?}", page.charts);
        let line = &page.charts[0];
        assert_eq!((line.value.as_str(), line.days, line.ip, line.step), ("players.online", 7, ip, 3600), "hourly over 7 days, as the probe runs every 15m");
        assert_eq!(line.points, [(hour - 3 * 3600, 3.0), (hour - 3600, 5.0)], "each hour's average, and nothing for the hour that failed");
    }

    #[tokio::test]
    async fn an_extensions_playbooks_run_for_the_roles_its_actions_name() {
        use ygg_core::run::{RunKind, RunOptions};
        use ygg_ipc::StartRun;
        let (tmp, socket, state) = service().await;
        let mut host = Host::new("192.0.2.10".parse().unwrap());
        host.groups.insert("lan".into());
        state.store.put_host(&host).unwrap();
        let src = tmp.path().join("incoming/game");
        extension_folder(&src, "game", "");
        std::fs::copy(src.join("playbooks/say.yaml"), src.join("playbooks/console.yaml")).unwrap();
        let manifest = std::fs::read_to_string(src.join("extension.yaml")).unwrap();
        std::fs::write(src.join("extension.yaml"), manifest.replace("actions:\n", "actions:\n  - { label: Console, playbook: console.yaml, role: admin }\n")).unwrap();
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::AddExtension { folder: src.clone() }).await).1, Vec::<String>::new());

        // Say is for operators and Console for admins, however the path names it;
        // a playbook of no extension is any operator's.
        let (root, playbooks) = (state.paths.extensions.clone(), state.paths.extensions.join("game/playbooks"));
        let access = |path: PathBuf| crate::extensions::run_access(&root, &path).unwrap();
        assert_eq!(access(playbooks.join("say.yaml")), Access::Operate);
        assert_eq!(access(playbooks.join("console.yaml")), Access::Admin);
        assert_eq!(access(playbooks.join("../playbooks/./console.yaml")), Access::Admin);
        assert_eq!(access(src.join("playbooks/console.yaml")), Access::Operate);
        let start = |path: PathBuf| {
            let options = RunOptions { limit: Some("192.0.2.10".into()), ..Default::default() };
            Request::StartRun(StartRun { kind: RunKind::Playbook { path }, options, ssh_password: None, become_password: None, retry_of: None })
        };
        let (mut operator, _) = Conn::device(&socket, OPERATOR_KEY).await;
        for path in [playbooks.join("console.yaml"), playbooks.join("../playbooks/./console.yaml")] {
            assert!(refused(operator.ask(start(path)).await).contains("needs an admin device"));
        }

        // An admin can put it in a schedule.
        let schedule = Schedule {
            id: 0,
            name: "Nightly console".into(),
            description: String::new(),
            cron: "0 4 * * *".into(),
            enabled: true,
            steps: vec![playbooks.join("console.yaml")],
            hosts: Default::default(),
            groups: ["lan".into()].into(),
            last_fired: None,
            last_runs: vec![],
            last_status: None,
            last_skipped: vec![],
        };
        assert!(matches!(c.ask(Request::SaveSchedule { schedule }).await, Some(Response::ScheduleSaved(_))));

        // Nothing of an extension that doesn't load runs, whoever asks: not
        // its playbooks once it breaks, nor the copy its removal keeps.
        let file = root.join("game/extension.yaml");
        std::fs::write(&file, std::fs::read_to_string(&file).unwrap().replace("name: Test game", "name: ''")).unwrap();
        assert!(refused(c.ask(start(playbooks.join("say.yaml"))).await).contains("isn't a playbook of an extension that loads"));
        assert!(matches!(c.ask(Request::RemoveExtension { id: "game".into() }).await, Some(Response::Done)));
        assert!(refused(c.ask(start(root.join(".game.removed/playbooks/say.yaml"))).await).contains("isn't a playbook of an extension that loads"));
    }

    #[tokio::test]
    async fn an_operator_runs_only_listed_playbooks_with_their_own_variables() {
        use ygg_core::run::{RunKind, RunOptions};
        use ygg_ipc::StartRun;
        let (tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let src = tmp.path().join("incoming/game");
        extension_folder(&src, "game", "");
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::AddExtension { folder: src.clone() }).await).1, Vec::<String>::new());
        let say = state.paths.extensions.join("game/playbooks/say.yaml");
        let start = |path: &Path, limit: &str, vars: &[&str]| {
            let options = RunOptions { limit: Some(limit.into()), extra_vars: vars.iter().map(|v| (*v).to_owned()).collect(), ..Default::default() };
            Request::StartRun(StartRun { kind: RunKind::Playbook { path: path.to_path_buf() }, options, ssh_password: None, become_password: None, retry_of: None })
        };
        let (mut operator, _) = Conn::device(&socket, OPERATOR_KEY).await;

        // Ansible's own settings, or a template, would run anything on this server.
        let why = refused(operator.ask(start(&say, "192.0.2.10", &[r#"{"ansible_ssh_common_args": "-o ProxyCommand=id"}"#])).await);
        assert!(why.contains("isn't one of say.yaml's variables, and an operator sets only those: it has none"), "{why}");
        assert!(refused(operator.ask(start(&say, "192.0.2.10", &["x={{ lookup('pipe', 'id') }}"])).await).contains("as JSON"));
        assert!(refused(operator.ask(start(&say, "@/etc/passwd", &[])).await).contains("can't read a file"));
        // Nor any file that isn't one of the playbooks here.
        let why = refused(operator.ask(start(&src.join("playbooks/say.yaml"), "192.0.2.10", &[])).await);
        assert!(why.contains("isn't one of the playbooks here"), "{why}");
        assert!(state.store.runs(10).unwrap().is_empty(), "nothing started");
    }

    #[tokio::test]
    async fn admins_watch_names_operators_check_them_and_everyone_sees_them() {
        let (_tmp, socket, _state) = service().await;
        let certs = |r: Option<Response>| match r {
            Some(Response::Certs(list)) => list,
            other => panic!("expected certificates, got {other:?}"),
        };
        let mut c = Conn::open(&socket).await;
        assert!(matches!(c.ask(Request::WatchCert { name: "Plex.Example.com".into(), port: 443 }).await, Some(Response::Done)));
        assert!(refused(c.ask(Request::WatchCert { name: "plex.example.com".into(), port: 443 }).await).contains("watched already"));
        assert!(refused(c.ask(Request::WatchCert { name: "-connect".into(), port: 443 }).await).contains("isn't a name"));
        let list = certs(c.ask(Request::Certs).await);
        assert_eq!(list.watched.iter().map(|w| (w.watch.label(), w.check.is_some())).collect::<Vec<_>>(), [("plex.example.com:443".to_owned(), false)]);

        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert_eq!(certs(viewer.ask(Request::Certs).await).watched.len(), 1, "every role sees them");
        refused(viewer.ask(Request::CheckCerts).await);
        let (mut operator, _) = Conn::device(&socket, OPERATOR_KEY).await;
        refused(operator.ask(Request::WatchCert { name: "nas.example.com".into(), port: 443 }).await);
        refused(operator.ask(Request::UnwatchCert { name: "plex.example.com".into(), port: 443 }).await);

        assert!(matches!(c.ask(Request::UnwatchCert { name: "plex.example.com".into(), port: 443 }).await, Some(Response::Done)));
        assert!(refused(c.ask(Request::UnwatchCert { name: "plex.example.com".into(), port: 443 }).await).contains("isn't watched"));
        assert!(certs(c.ask(Request::Certs).await).watched.is_empty());
    }

    #[tokio::test]
    async fn admins_make_and_use_the_ca_and_everyone_sees_it() {
        let (_tmp, socket, _state) = service().await;
        let mut c = Conn::open(&socket).await;
        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        let (mut operator, _) = Conn::device(&socket, OPERATOR_KEY).await;
        assert!(matches!(viewer.ask(Request::Ca).await, Some(Response::Ca(ygg_ipc::CaStatus { ca: None, .. }))), "none yet, and viewers may look");
        refused(operator.ask(Request::CreateCa { name: "Lab".into(), domains: vec!["example.lan".into()] }).await);
        let Some(Response::Ca(made)) = c.ask(Request::CreateCa { name: "Lab".into(), domains: vec!["example.lan".into()] }).await else { panic!("made") };
        let pem = made.ca.expect("made").pem;
        let Some(Response::Ca(seen)) = viewer.ask(Request::Ca).await else { panic!("seen") };
        assert_eq!(seen.ca.map(|ca| ca.pem), Some(pem), "its certificate, for everyone to trust");
        assert!(refused(operator.ask(Request::SignCsr { csr: "x".into() }).await).contains("admin"));
        assert!(refused(c.ask(Request::SignCsr { csr: "x".into() }).await).contains("isn't a certificate request"));
    }

    #[tokio::test]
    async fn only_the_server_itself_adds_or_removes_extensions() {
        let (tmp, socket, _state) = service().await;
        let src = tmp.path().join("incoming/game");
        extension_folder(&src, "game", "");
        for key in [VIEWER_KEY, OPERATOR_KEY] {
            let (mut c, _) = Conn::device(&socket, key).await;
            refused(c.ask(Request::CheckExtension { folder: src.clone() }).await);
            refused(c.ask(Request::AddExtension { folder: src.clone() }).await);
            refused(c.ask(Request::RemoveExtension { id: "game".into() }).await);
        }
    }

    /// The test extension with a setting its probes read and a probe that suggests it.
    async fn game_with_settings(tmp: &Path, c: &mut Conn) {
        let src = tmp.join("incoming/game");
        extension_folder(
            &src,
            "game",
            "hosts:\n  listening: [25575]\nsettings:\n  - { name: greeting, label: Greeting, required: true, suggest: find.greeting }\n  - { name: mode, label: Mode, choices: [quiet, loud] }\n",
        );
        let python = |name: &str, body: &str| {
            format!("# ---\n# yggdrasil_probe: 1\n# name: {name}\n# about: For the test.\n# every: 15m\n# timeout: 10s\n# interpreter: python3\n# ---\nimport json\n{body}")
        };
        std::fs::write(src.join("probes/find.py"), python("Find", "print(json.dumps({'greeting': 'hello'}))\n")).unwrap();
        std::fs::write(src.join("probes/echo.py"), python("Echo", "print(json.dumps({'greeting': YGG['greeting'], 'mode': YGG['mode']}))\n")).unwrap();
        assert_eq!(checked(c.ask(Request::AddExtension { folder: src }).await).1, Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_extensions_settings_reach_its_probes_and_its_page() {
        let (tmp, socket, state) = service().await;
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        state.store.put_host(&Host::new(ip)).unwrap();
        let mut c = Conn::open(&socket).await;
        game_with_settings(tmp.path(), &mut c).await;

        // Its page, before anything's set.
        let Some(Response::ExtensionPage(Some(page))) = c.ask(Request::ExtensionPage { id: "game".into() }).await else { panic!("no page") };
        assert_eq!((page.info.name.as_str(), page.manifest.settings.len(), page.readings.len()), ("Test game", 2, 0));
        assert!(page.info.icon.as_deref().is_some_and(|i| i.contains("<circle")), "{:?}", page.info.icon);
        assert!(matches!(c.ask(Request::ExtensionPage { id: "nope".into() }).await, Some(Response::ExtensionPage(None))));

        // Settings are checked: a required one, a choice, and only its own.
        let set = |values: &[(&str, &str)]| Request::SetExtensionSettings {
            id: "game".into(),
            settings: ygg_core::extension::ExtensionSettings {
                hosts: [ip].into(),
                values: values.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
                ..Default::default()
            },
        };
        assert!(refused(c.ask(set(&[])).await).contains("Greeting"));
        assert!(refused(c.ask(set(&[("greeting", "hi"), ("mode", "shouty")])).await).contains("quiet, loud"));
        assert!(refused(c.ask(set(&[("greeting", "hi"), ("colour", "green")])).await).contains("colour"));
        assert!(matches!(c.ask(set(&[("greeting", " hi "), ("mode", "loud")])).await, Some(Response::Done)));

        // Its probes run on its hosts (none of their own) with its settings.
        let probes = probe_list(c.ask(Request::Probes).await);
        let echo = probes.iter().find(|p| p.id == "game/echo").unwrap();
        assert!(echo.extension_hosts && echo.schedule.hosts.contains(&ip), "{echo:?}");
        let got = readings(c.ask(Request::CheckProbe { id: "game/echo".into() }).await);
        assert_eq!(got[0].values.as_ref().map(|v| serde_json::Value::Object(v.clone())), Some(serde_json::json!({"greeting": "hi", "mode": "loud"})));
        let Some(Response::ExtensionPage(Some(page))) = c.ask(Request::ExtensionPage { id: "game".into() }).await else { panic!("no page") };
        assert_eq!(page.settings.values.get("greeting").map(String::as_str), Some("hi"));
        assert!(page.readings.iter().any(|r| r.probe == "game/echo" && r.ip == ip));

        // Its playbooks get them too, each marked so Ansible never reads it as a template.
        let say = state.paths.extensions.join("game/playbooks/say.yaml");
        let given = crate::extensions::run_settings(&state.paths.extensions, &state.store, &say).unwrap();
        assert_eq!(given.as_deref(), Some(r#"{"greeting":{"__ansible_unsafe":"hi"},"mode":{"__ansible_unsafe":"loud"}}"#));
        let elsewhere = tmp.path().join("elsewhere.yaml");
        std::fs::write(&elsewhere, "- hosts: all\n").unwrap();
        assert_eq!(crate::extensions::run_settings(&state.paths.extensions, &state.store, &elsewhere).unwrap(), None, "any other playbook");

        // A probe that only suggests settings isn't scheduled.
        let find = probes.iter().find(|p| p.id == "game/find").unwrap();
        assert!(find.settings_only && !echo.settings_only);
        tick(&state, ygg_core::health::now_unix()).await;
        assert!(state.store.readings("game/find").unwrap().is_empty(), "it waits for Settings");
        assert!(!state.store.readings("game/players").unwrap().is_empty(), "the rest run on its hosts");

        // Removing it forgets its settings.
        assert!(matches!(c.ask(Request::RemoveExtension { id: "game".into() }).await, Some(Response::Done)));
        let all: std::collections::BTreeMap<String, ygg_core::extension::ExtensionSettings> =
            state.store.setting(ygg_core::extension::SETTINGS_SETTING).unwrap().unwrap_or_default();
        assert!(all.is_empty());
    }

    #[tokio::test]
    async fn settings_suggest_hosts_from_their_scans_and_values_from_its_probes() {
        let (tmp, socket, state) = service().await;
        let (ip, other): (std::net::IpAddr, std::net::IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap());
        state.store.put_host(&Host::new(ip)).unwrap();
        state.store.put_host(&Host::new(other)).unwrap();
        let scan = serde_json::json!({"ip": ip, "scanned_at": 1, "ports": [{"proto": "tcp", "port": 25575, "address": "0.0.0.0", "process": "java"}]});
        state.store.put_abom(&serde_json::from_value(scan).unwrap()).unwrap();
        let mut c = Conn::open(&socket).await;
        game_with_settings(tmp.path(), &mut c).await;

        let Some(Response::ExtensionSuggestions(s)) = c.ask(Request::ExtensionSuggestions { id: "game".into(), hosts: vec![] }).await else { panic!("no suggestions") };
        assert_eq!(s.hosts, [ygg_ipc::HostSuggestion { ip, why: "port 25575 is listening (java)".into() }]);
        assert!(s.values.is_empty(), "no hosts asked about, so no probe ran");

        let Some(Response::ExtensionSuggestions(s)) = c.ask(Request::ExtensionSuggestions { id: "game".into(), hosts: vec![ip] }).await else { panic!("no suggestions") };
        assert_eq!(s.values, [ygg_ipc::ValueSuggestion { setting: "greeting".into(), ip, value: "hello".into() }]);

        // Only admins set them or ask.
        let (mut operator, _) = Conn::device(&socket, OPERATOR_KEY).await;
        refused(operator.ask(Request::ExtensionSuggestions { id: "game".into(), hosts: vec![ip] }).await);
        refused(operator.ask(Request::SetExtensionSettings { id: "game".into(), settings: Default::default() }).await);
        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert!(matches!(viewer.ask(Request::ExtensionPage { id: "game".into() }).await, Some(Response::ExtensionPage(Some(_)))), "every role sees the page");
    }

    /// The Minecraft extension in the repository.
    fn minecraft() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/extensions/minecraft")
    }

    /// What a vanilla server answers to `tick query` (1.20.3 and newer), as
    /// one checked over RCON did: its messages run together.
    const TICK_QUERY: &str = "The game is running normallyTarget tick rate: 20.0 per second.\nAverage time per tick: 1.4ms (Target: 50.0ms)Percentiles: P50: 1.2ms P95: 2.6ms P99: 4.1ms. Sample: 100";

    /// A stand-in for a Minecraft server's RCON on 127.0.0.1, answering as
    /// vanilla does: it logs in with `password`, gives each command in
    /// `answers` its answer (anything else is a command it doesn't know, as
    /// `tick query` is to an older server), sends a long answer in pieces of
    /// 4096 bytes, and answers a type it doesn't know with "Unknown request".
    /// Like vanilla, it hangs up on a client that sends two packets at once. It
    /// keeps the commands it was sent.
    struct FakeRcon {
        port: u16,
        commands: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl FakeRcon {
        fn start(password: &str, answers: &[(&str, &str)]) -> FakeRcon {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
            let answers: Vec<(String, String)> = answers.iter().map(|(c, a)| ((*c).to_owned(), (*a).to_owned())).collect();
            let (password, kept) = (password.to_owned(), commands.clone());
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let _ = rcon_session(conn, &password, &answers, &kept);
                }
            });
            FakeRcon { port, commands }
        }

        fn commands(&self) -> Vec<String> {
            self.commands.lock().unwrap().clone()
        }
    }

    fn rcon_session(mut conn: std::net::TcpStream, password: &str, answers: &[(String, String)], kept: &std::sync::Mutex<Vec<String>>) -> std::io::Result<()> {
        use std::io::{Read, Write};
        fn send(conn: &mut std::net::TcpStream, id: i32, kind: i32, body: &[u8]) -> std::io::Result<()> {
            let mut packet = i32::try_from(body.len() + 10).unwrap().to_le_bytes().to_vec();
            packet.extend(id.to_le_bytes());
            packet.extend(kind.to_le_bytes());
            packet.extend(body);
            packet.extend([0, 0]);
            conn.write_all(&packet)
        }
        let mut logged_in = false;
        loop {
            let mut size = [0; 4];
            conn.read_exact(&mut size)?;
            let mut data = vec![0; usize::try_from(i32::from_le_bytes(size)).unwrap()];
            conn.read_exact(&mut data)?;
            // A second packet sent with it would arrive within moments.
            conn.set_read_timeout(Some(std::time::Duration::from_millis(20)))?;
            let two_at_once = conn.peek(&mut [0]).is_ok_and(|n| n > 0);
            conn.set_read_timeout(None)?;
            if two_at_once {
                kept.lock().unwrap().push("(two packets at once)".into());
                return Ok(());
            }
            let id = i32::from_le_bytes(data[..4].try_into().unwrap());
            let kind = i32::from_le_bytes(data[4..8].try_into().unwrap());
            let body = String::from_utf8_lossy(&data[8..]).trim_end_matches('\0').to_owned();
            match kind {
                3 => {
                    logged_in = body == password;
                    send(&mut conn, if logged_in { id } else { -1 }, 2, b"")?;
                }
                2 if !logged_in => send(&mut conn, -1, 2, b"")?,
                2 => {
                    kept.lock().unwrap().push(body.clone());
                    let answer = answers
                        .iter()
                        .find(|(command, _)| *command == body)
                        .map_or_else(|| format!("Unknown or incomplete command, see below for error{body}<--[HERE]"), |(_, answer)| answer.clone());
                    let mut pieces: Vec<&[u8]> = answer.as_bytes().chunks(4096).collect();
                    if pieces.is_empty() {
                        pieces.push(b"");
                    }
                    for piece in pieces {
                        send(&mut conn, id, 0, piece)?;
                    }
                }
                other => send(&mut conn, id, 0, format!("Unknown request {other:x}").as_bytes())?,
            }
        }
    }

    /// The Minecraft extension's players probe, read now on its host: its values, or why not.
    async fn minecraft_players(c: &mut Conn) -> Result<serde_json::Value, String> {
        let got = readings(c.ask(Request::CheckProbe { id: "minecraft/players".into() }).await);
        assert_eq!(got.len(), 1, "one host");
        match (&got[0].values, &got[0].error) {
            (Some(values), None) => Ok(serde_json::Value::Object(values.clone())),
            (_, error) => Err(error.clone().unwrap_or_default()),
        }
    }

    #[tokio::test]
    async fn the_minecraft_extension_reads_players_and_tick_time_over_rcon() {
        let (tmp, socket, state) = service().await;
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        state.store.put_host(&Host::new(ip)).unwrap();
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::AddExtension { folder: minecraft() }).await), (Some("minecraft".into()), vec![]), "it passes the checks");

        // The server's folder, with the password escaped as Java writes it.
        let server = tmp.path().join("server");
        std::fs::create_dir_all(&server).unwrap();
        let password = "pa:ss=word!";
        let write = |port: u16, extra: &str| {
            let text = format!("#Minecraft server properties\nenable-rcon=true\nrcon.port={port}\nrcon.password=pa\\:ss\\=word\\!\n{extra}");
            std::fs::write(server.join("server.properties"), &text).unwrap();
            text
        };
        let settings = ygg_core::extension::ExtensionSettings {
            hosts: [ip].into(),
            values: [("server_folder".to_owned(), server.display().to_string())].into(),
            ..Default::default()
        };
        assert!(matches!(c.ask(Request::SetExtensionSettings { id: "minecraft".into(), settings }).await, Some(Response::Done)));

        // A server of today, with ops seeing RCON commands in chat (the default).
        let rcon = FakeRcon::start(password, &[("list", "There are 2 of a max of 20 players online: Alex, Sam"), ("tick query", TICK_QUERY)]);
        write(rcon.port, "");
        let today = serde_json::json!({"online": 2, "max": 20, "names": ["Alex", "Sam"], "mspt": 1.4, "broadcast": true});
        assert_eq!(minecraft_players(&mut c).await, Ok(today));
        assert_eq!(rcon.commands(), ["list", "tick query"], "it only reads");

        // An older server, without tick query, colouring its answer; broadcasting off.
        let rcon = FakeRcon::start(password, &[("list", "There are 1/20 players online:\n\u{a7}aAlex\u{a7}r")]);
        write(rcon.port, "broadcast-rcon-to-ops=false\nserver-ip=127.0.0.1\n");
        let older = serde_json::json!({"online": 1, "max": 20, "names": ["Alex"], "mspt": null, "broadcast": false});
        assert_eq!(minecraft_players(&mut c).await, Ok(older));

        // A long list comes in pieces, asked for one packet at a time.
        let names: Vec<String> = (1..=400).map(|i| format!("player{i:03}")).collect();
        let long = format!("There are 400 of a max of 500 players online: {}", names.join(", "));
        let rcon = FakeRcon::start(password, &[("list", &long), ("tick query", TICK_QUERY)]);
        write(rcon.port, "");
        let many = minecraft_players(&mut c).await.unwrap();
        assert_eq!((&many["online"], &many["names"]), (&serde_json::json!(400), &serde_json::json!(names)));
        assert_eq!(rcon.commands(), ["list", "tick query"]);

        // Why it can't: the wrong password, a stopped server, RCON off, and a
        // server-ip that isn't this host's (RCON never leaves the host).
        let rcon = FakeRcon::start("another password", &[]);
        write(rcon.port, "");
        assert!(minecraft_players(&mut c).await.is_err_and(|e| e.contains("refused the password")));
        write(rcon.port, "server-ip=192.0.2.1\n");
        assert!(minecraft_players(&mut c).await.is_err_and(|e| e.ends_with("server-ip in server.properties, 192.0.2.1, isn't an address of this host")));
        let stopped = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        write(stopped, "");
        let why = minecraft_players(&mut c).await.unwrap_err();
        assert!(why.ends_with(&format!("not answering on port {stopped}")), "{why}");
        let last = write(stopped, "enable-rcon=false\n");
        assert!(minecraft_players(&mut c).await.is_err_and(|e| e.contains("enable-rcon=true")));

        // It never wrote to the server's folder.
        let files: Vec<_> = std::fs::read_dir(&server).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(files, ["server.properties"]);
        assert_eq!(std::fs::read_to_string(server.join("server.properties")).unwrap(), last);
    }

    #[tokio::test]
    async fn the_minecraft_extension_suggests_the_running_servers_folder() {
        use std::os::unix::process::CommandExt;
        let (tmp, socket, state) = service().await;
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        state.store.put_host(&Host::new(ip)).unwrap();
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::AddExtension { folder: minecraft() }).await).1, Vec::<String>::new());
        let server = tmp.path().join("server");
        std::fs::create_dir_all(&server).unwrap();
        std::fs::write(server.join("server.properties"), "enable-rcon=true\nrcon.port=25599\n").unwrap();

        // A Java process running in it, as the server does.
        let mut java = std::process::Command::new("sleep").arg("30").arg0("java").current_dir(&server).spawn().unwrap();
        let asked = c.ask(Request::ExtensionSuggestions { id: "minecraft".into(), hosts: vec![ip] }).await;
        java.kill().unwrap();
        java.wait().unwrap();
        let Some(Response::ExtensionSuggestions(s)) = asked else { panic!("no suggestions") };
        let folder = server.canonicalize().unwrap().display().to_string();
        assert_eq!(s.values, [ygg_ipc::ValueSuggestion { setting: "server_folder".into(), ip, value: folder.clone() }]);
        let found = state.store.readings("minecraft/find-server").unwrap();
        let values = found[0].values.as_ref().map(|v| serde_json::Value::Object(v.clone()));
        assert_eq!(values, Some(serde_json::json!({"folder": folder, "rcon": true, "port": 25599})));

        // One a launcher renamed is found by its program.
        let program = tmp.path().join("java");
        std::fs::copy(["/usr/bin/sleep", "/bin/sleep"].into_iter().find(|p| Path::new(p).exists()).expect("sleep"), &program).unwrap();
        let mut renamed = std::process::Command::new(&program).arg("30").arg0("minecraft-server").current_dir(&server).spawn().unwrap();
        let asked = c.ask(Request::ExtensionSuggestions { id: "minecraft".into(), hosts: vec![ip] }).await;
        renamed.kill().unwrap();
        renamed.wait().unwrap();
        let Some(Response::ExtensionSuggestions(s)) = asked else { panic!("no suggestions") };
        assert_eq!(s.values, [ygg_ipc::ValueSuggestion { setting: "server_folder".into(), ip, value: folder }]);
    }

    #[test]
    fn the_minecraft_scripts_share_their_common_code() {
        let part = |file: &str, start: &str, end: &str| {
            let text = std::fs::read_to_string(minecraft().join(file)).unwrap();
            let (start, end) = (text.find(start).unwrap_or_else(|| panic!("{file}: {start}")), text.find(end).unwrap_or_else(|| panic!("{file}: {end}")));
            text[start..end].to_owned()
        };
        let finding = |file: &str| part(file, "# ---- finding the server:", "# ---- end of finding the server ----");
        let client = |file: &str| part(file, "# ---- the RCON client:", "# ---- end of the RCON client ----");
        assert_eq!(finding("probes/find-server.py"), finding("probes/players.py"), "change all three, or none");
        assert_eq!(finding("probes/players.py"), finding("playbooks/files/rcon.py"), "change all three, or none");
        assert_eq!(client("probes/players.py"), client("playbooks/files/rcon.py"), "change both, or neither");
    }

    /// A stand-in for the RCON of a Minecraft server in a container: it
    /// answers a few commands, keeps them in `commands`, and says it's
    /// listening with a `ready` file, both in its folder.
    const FAKE_RCON_PY: &str = r#"# A stand-in for a Minecraft server's RCON: answers a few commands, one connection at a time.
import socket, struct, sys
port, password = int(sys.argv[1]), sys.argv[2]
answers = {
    "list": "There are 1 of a max of 10 players online: Alex",
    "tick query": "The game is running normallyTarget tick rate: 20.0 per second.\nAverage time per tick: 2.5ms (Target: 50.0ms)",
    "say hello from the host": "",
}
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen()
open("ready", "w").close()

def exactly(conn, size):
    data = b""
    while len(data) < size:
        more = conn.recv(size - len(data))
        if not more:
            raise EOFError
        data += more
    return data

def send(conn, ident, kind, body):
    data = struct.pack("<ii", ident, kind) + body.encode() + b"\0\0"
    conn.sendall(struct.pack("<i", len(data)) + data)

while True:
    conn, _ = listener.accept()
    authed = False
    try:
        while True:
            (size,) = struct.unpack("<i", exactly(conn, 4))
            data = exactly(conn, size)
            ident, kind = struct.unpack("<ii", data[:8])
            body = data[8:].rstrip(b"\0").decode()
            if kind == 3:
                authed = body == password
                send(conn, ident if authed else -1, 2, "")
            elif kind == 2 and authed:
                with open("commands", "a") as f:
                    f.write(body + "\n")
                send(conn, ident, 0, answers.get(body, "Unknown or incomplete command, see below for error"))
            else:
                send(conn, ident, 0, "Unknown request %x" % kind)
    except EOFError:
        conn.close()
"#;

    /// A server in a container, with mounts and a network of its own: its
    /// folder mounted elsewhere inside, RCON on its own 127.0.0.1 and not
    /// published. Made without root, in a user namespace of the test's own,
    /// where the scripts run as its root, as Yggdrasil's login is on a host.
    #[test]
    fn the_minecraft_scripts_reach_a_server_in_a_container() {
        let can = std::process::Command::new("sh").args(["-c", "command -v ip >/dev/null && unshare -Urn true"]).status();
        if !can.is_ok_and(|s| s.success()) {
            eprintln!("skipped: this machine can't make user namespaces (unshare -Urn), or has no `ip`");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let (server, inside) = (tmp.path().join("server"), tmp.path().join("inside"));
        std::fs::create_dir_all(&server).unwrap();
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::write(server.join("server.properties"), "enable-rcon=true\nrcon.port=25575\nrcon.password=s3cret\n").unwrap();
        std::fs::write(tmp.path().join("fake_rcon.py"), FAKE_RCON_PY).unwrap();
        let script = r#"
            set -e
            unshare -m -n bash -c 'mount --bind "$1/server" "$1/inside" && ip link set lo up && cd "$1/inside" && exec -a java python3 "$1/fake_rcon.py" 25575 s3cret' _ "$T" &
            fake=$!
            trap 'kill $fake' EXIT
            timeout 10 bash -c 'until [ -e "$1/server/ready" ]; do :; done' _ "$T"
            python3 "$X/probes/find-server.py"
            python3 "$X/probes/players.py" "$T/server"
            python3 - "$T/server" say "hello from the host" < "$X/playbooks/files/rcon.py"
        "#;
        let out = std::process::Command::new("unshare")
            .args(["-Ur", "bash", "-c", script])
            .env("T", tmp.path())
            .env("X", minecraft().canonicalize().unwrap())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        let lines: Vec<&str> = stdout.lines().collect();
        // Suggested: the host's copy of the folder the server works in.
        let found: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(found["folder"].as_str(), Some(server.canonicalize().unwrap().to_str().unwrap()), "{stdout}");
        // Read and sent over RCON inside the container's own network.
        let read: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(read, serde_json::json!({"online": 1, "max": 10, "names": ["Alex"], "mspt": 2.5, "broadcast": true}));
        let sent = std::fs::read_to_string(server.join("commands")).unwrap();
        assert_eq!(sent.lines().collect::<Vec<_>>(), ["list", "tick query", "say hello from the host"]);
    }

    /// How a run of one of the Minecraft extension's playbooks went on its host.
    #[derive(Debug, PartialEq)]
    struct Ran {
        ok: bool,
        changed: bool,
        /// Its Report line, as the run log shows it.
        report: String,
    }

    /// One of the Minecraft extension's playbooks, run for real on this machine
    /// (`-c local`) with the extension's setting and the form's fields as the
    /// service and the window pass them (each value marked unsafe), then the
    /// Extra variables line as typed, if any.
    fn minecraft_playbook(dir: &Path, file: &str, folder: &Path, fields: &[(&str, &str)], extra: Option<&str>) -> Ran {
        let settings = serde_json::json!({ "server_folder": { "__ansible_unsafe": folder.display().to_string() } });
        let typed: serde_json::Map<String, serde_json::Value> =
            fields.iter().map(|(name, value)| ((*name).to_owned(), serde_json::json!({ "__ansible_unsafe": value }))).collect();
        let out = std::process::Command::new("ansible-playbook")
            .arg(dir.join(file))
            .args(["-i", "localhost,", "-c", "local", "--limit=localhost"])
            .arg(format!("--extra-vars={settings}"))
            .arg(format!("--extra-vars={}", serde_json::Value::Object(typed)))
            .args(extra.map(|e| format!("--extra-vars={e}")))
            .current_dir(dir)
            .env("ANSIBLE_STDOUT_CALLBACK", "ansible.posix.jsonl")
            .env("ANSIBLE_NOCOLOR", "1")
            .env("ANSIBLE_RETRY_FILES_ENABLED", "0")
            .env("ANSIBLE_LOCALHOST_WARNING", "0")
            .env("ANSIBLE_PYTHON_INTERPRETER", "auto_silent")
            .output()
            .expect("ansible-playbook runs");
        let mut ran = Ran { ok: out.status.success(), changed: false, report: String::new() };
        for event in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()) {
            let host = &event["hosts"]["localhost"];
            match event["task"]["name"].as_str() {
                Some("rcon_answer : Report") => ran.report = host["msg"].as_str().unwrap_or_default().to_owned(),
                Some("Send it over RCON on the host") => ran.changed = host["changed"] == true,
                _ => {}
            }
        }
        ran
    }

    #[tokio::test]
    async fn the_minecraft_extensions_playbooks_send_their_commands_over_rcon() {
        let (tmp, socket, state) = service().await;
        let mut c = Conn::open(&socket).await;
        assert_eq!(checked(c.ask(Request::AddExtension { folder: minecraft() }).await).1, Vec::<String>::new(), "its playbooks pass the syntax check");
        let dir = state.paths.extensions.join("minecraft/playbooks");

        // Each shows its form, and Console is an admin's.
        let Some(Response::Playbooks(list)) = c.ask(Request::Playbooks).await else { panic!("no playbooks") };
        let form = |file: &str| -> Vec<String> {
            let p = list.iter().find(|p| p.path.ends_with(file)).unwrap_or_else(|| panic!("no {file}"));
            p.fields.iter().map(|f| f.name.clone()).collect()
        };
        for (file, fields, access) in [
            ("say.yaml", &["message"][..], Access::Operate),
            ("kick.yaml", &["player", "reason"], Access::Operate),
            ("whitelist-add.yaml", &["player"], Access::Operate),
            ("whitelist-remove.yaml", &["player"], Access::Operate),
            ("save.yaml", &[], Access::Operate),
            ("console.yaml", &["console_command"], Access::Admin),
        ] {
            assert_eq!(form(file), fields, "{file}");
            assert_eq!(crate::extensions::run_access(&state.paths.extensions, &dir.join(file)).unwrap(), access, "{file}");
        }

        // A server with RCON on, and one that's stopped.
        let odd = "Back in {{ 6 * 7 }} minutes, it's \"fine\" $(id)";
        let said = format!("say {odd}");
        let rcon = FakeRcon::start("s3cret", &[
            (said.as_str(), ""),
            ("kick Alex Taking a break", "Kicked Alex: Taking a break"),
            ("kick Nobody", "No player was found"),
            ("whitelist add Alex", "Added Alex to the whitelist"),
            ("whitelist remove Sam", "Player is not whitelisted"),
            ("say hello", ""),
            ("save-all flush", "Saving the game (this may take a moment!)Saved the game"),
            ("time set day", "Set the time to 1000"),
        ]);
        let (server, stopped) = (tmp.path().join("server"), tmp.path().join("stopped"));
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        for (folder, port) in [(&server, rcon.port), (&stopped, gone)] {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join("server.properties"), format!("enable-rcon=true\nrcon.port={port}\nrcon.password=s3cret\n")).unwrap();
        }

        let ran = |ok, changed, report: &str| Ran { ok, changed, report: report.to_owned() };
        /// A playbook, the server folder it's given, its form's fields, an
        /// Extra variables line, and how it should go.
        type Case<'a> = (&'a str, &'a Path, Vec<(&'a str, &'a str)>, Option<&'a str>, Ran);
        let cases: Vec<Case> = vec![
            // Text goes as it is: never a template, never through a shell.
            ("say.yaml", &server, vec![("message", odd)], None, ran(true, true, &format!("Said: {odd}"))),
            // An extra variable can't make an operator's Say into a console.
            ("say.yaml", &server, vec![("message", "hello")], Some(r#"{"rcon_words": ["op", "Mallory"]}"#), ran(true, true, "Said: hello")),
            ("kick.yaml", &server, vec![("player", "Alex"), ("reason", "Taking a break")], None, ran(true, true, "Kicked Alex: Taking a break")),
            ("kick.yaml", &server, vec![("player", "Nobody")], None, ran(false, false, "No player was found")),
            // A name that isn't one never reaches the server.
            ("kick.yaml", &server, vec![("player", "@a")], None, ran(false, false, "")),
            ("whitelist-add.yaml", &server, vec![("player", "Alex")], None, ran(true, true, "Added Alex to the whitelist")),
            ("whitelist-remove.yaml", &server, vec![("player", "Sam")], None, ran(true, false, "Player is not whitelisted")),
            ("save.yaml", &server, vec![], None, ran(true, true, "Saving the game (this may take a moment!)Saved the game")),
            ("console.yaml", &server, vec![("console_command", "time set day")], None, ran(true, true, "Set the time to 1000")),
            ("console.yaml", &server, vec![("console_command", "bogus")], None, ran(false, false, "Unknown or incomplete command, see below for errorbogus<--[HERE]")),
            ("save.yaml", &stopped, vec![], None, ran(false, false, &format!("Not sent: not answering on port {gone}"))),
        ];
        // Each is a few seconds of Ansible: run them side by side.
        std::thread::scope(|scope| {
            let runs: Vec<_> = cases.iter().map(|(file, folder, fields, extra, _)| scope.spawn(|| minecraft_playbook(&dir, file, folder, fields, *extra))).collect();
            for (run, (file, _, fields, _, want)) in runs.into_iter().zip(&cases) {
                assert_eq!(&run.join().unwrap(), want, "{file} {fields:?}");
            }
        });
        let mut sent = rcon.commands();
        sent.sort();
        let mut want = vec![said.as_str(), "say hello", "kick Alex Taking a break", "kick Nobody", "whitelist add Alex", "whitelist remove Sam", "save-all flush", "time set day", "bogus"];
        want.sort_unstable();
        assert_eq!(sent, want, "each sent once, one packet at a time");
    }

    #[tokio::test]
    async fn how_often_a_probe_runs_is_checked() {
        let (_tmp, socket, state) = service().await;
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "up.sh", &probe_file("Up", "It answers.", "echo '{}'\n"), &[]).await;
        for every in [30, 2 * 86_400] {
            let schedule = ygg_core::probe::ProbeSchedule { every_secs: Some(every), ..Default::default() };
            assert!(refused(c.ask(Request::SetProbeSchedule { id: "up".into(), schedule }).await).contains("between"), "{every}s");
        }
        // Its time limit (20s here) must fit: not every 10 seconds... and 1 minute is fine.
        let schedule = ygg_core::probe::ProbeSchedule { every_secs: Some(60), ..Default::default() };
        assert!(matches!(c.ask(Request::SetProbeSchedule { id: "up".into(), schedule }).await, Some(Response::Done)));
    }

    #[tokio::test]
    async fn checks_missed_while_a_run_reboots_the_host_are_maintenance() {
        use std::net::IpAddr;
        use ygg_core::health::ProbeReport;
        let (tmp, _socket, state) = service().await;
        let (a, b, c): (IpAddr, IpAddr, IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap(), "192.0.2.12".parse().unwrap());
        for (ip, group) in [(a, "lan"), (b, "lan"), (c, "dmz")] {
            let mut h = Host::new(ip);
            h.groups.insert(group.into());
            state.store.put_host(&h).unwrap();
        }
        // A playbook that says it reboots covers the hosts its limit names; one that doesn't, none.
        let reboots = tmp.path().join("reboot.yaml");
        std::fs::write(&reboots, "- name: Reboot\n  hosts: all\n  vars:\n    yggdrasil_reboots: true\n  tasks: []\n").unwrap();
        let quiet = tmp.path().join("quiet.yaml");
        std::fs::write(&quiet, "- name: Quiet\n  hosts: all\n  tasks: []\n").unwrap();
        assert_eq!(crate::runner::rebooting_hosts(&state, &reboots, Some("lan")).await.unwrap(), [a, b]);
        assert_eq!(crate::runner::rebooting_hosts(&state, &reboots, Some("all,!192.0.2.11")).await.unwrap(), [a, c]);
        assert_eq!(crate::runner::rebooting_hosts(&state, &reboots, None).await.unwrap(), [a, b, c]);
        assert!(crate::runner::rebooting_hosts(&state, &quiet, Some("lan")).await.unwrap().is_empty());
        assert!(crate::playbooks::playbook_info(reboots).unwrap().reboots);

        // While run 7 reboots a and b: a's missed check is maintenance, with
        // its run; c's isn't; an answered check never is.
        state.runner.set_rebooting(7, Some(vec![a, b]));
        let missed = || ProbeReport { connect_error: Some("Connection refused (os error 111)".into()), ..Default::default() };
        crate::health::record(&state, a, missed()).await.unwrap();
        crate::health::record(&state, c, missed()).await.unwrap();
        // b answers (refusing the key still answers).
        let answered = ProbeReport { latency_ms: Some(3), rc: Some(255), stderr: "root@192.0.2.11: Permission denied (publickey).".into(), ..Default::default() };
        crate::health::record(&state, b, answered).await.unwrap();
        let latest = |ip: IpAddr| {
            let rows = state.store.health_history_since(0).unwrap();
            rows.into_iter().rev().find(|(_, i, _)| *i == ip).map(|(_, _, s)| (s.up, s.maintenance, s.reason)).unwrap()
        };
        let refused = Some("Connection refused (os error 111)".to_owned());
        assert_eq!(latest(a), (false, Some(7), refused.clone()));
        assert_eq!(latest(c), (false, None, refused.clone()));
        assert_eq!(latest(b), (true, None, None));
        // Once the run is over, a's next miss counts again.
        state.runner.set_rebooting(7, None);
        crate::health::record(&state, a, missed()).await.unwrap();
        assert_eq!(latest(a), (false, None, refused));
    }

    #[tokio::test]
    async fn missed_checks_answer_by_host_with_maintenance_and_failed_runs() {
        use std::net::IpAddr;
        use ygg_core::health::{HostHealth, Status};
        use ygg_core::run::{HostRecap, Outcome, RunEvent, RunKind, RunRecord, RunStatus};
        let (tmp, socket, state) = service().await;
        let (a, b, off): (IpAddr, IpAddr, IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap(), "192.0.2.12".parse().unwrap());
        for ip in [a, b, off] {
            let mut h = Host::new(ip);
            h.set_monitored(ip != off);
            state.store.put_host(&h).unwrap();
        }
        let now = ygg_core::health::now_unix();
        let day = now - now % 86_400 - 86_400;
        let check = |ip, at: u64, status: Status, detail: Option<&str>| HostHealth {
            ip,
            status,
            detail: detail.map(str::to_owned),
            checked_at: at,
            last_seen: None,
            latency_ms: None,
            uptime_secs: None,
            load: None,
            cpus: None,
            container: None,
            memory: None,
            privilege: None,
            filesystems: vec![],
            accepted: None,
        };
        let s = &state.store;
        // a: answered, two misses, answered. b: a reboot by run 1, answered. off: missed, but not monitored.
        s.put_health(&check(a, day + 100, Status::Ok, None), None).unwrap();
        s.put_health(&check(a, day + 400, Status::Unreachable, Some("Connection timed out")), None).unwrap();
        s.put_health(&check(a, day + 700, Status::Unreachable, Some("No route to host")), None).unwrap();
        s.put_health(&check(a, day + 1000, Status::Ok, None), None).unwrap();
        s.put_health(&check(b, day + 400, Status::Unreachable, Some("Connection refused")), Some(1)).unwrap();
        s.put_health(&check(b, day + 700, Status::Ok, None), None).unwrap();
        s.put_health(&check(off, day + 400, Status::Unreachable, None), None).unwrap();

        // Run 1 rebooted b and succeeded; run 2 failed on a with a registry limit; run 3, a day later, isn't in the span.
        let playbook = tmp.path().join("full-update.yaml");
        std::fs::write(&playbook, "- name: Full update\n  hosts: all\n  vars:\n    yggdrasil_reboots: true\n  tasks: []\n").unwrap();
        let run = |id, at, status, failed: &[&str]| RunRecord {
            id,
            kind: RunKind::Playbook { path: playbook.clone() },
            options: Default::default(),
            started_at: at,
            finished_at: Some(at + 60),
            status,
            exit_code: None,
            hosts: failed.iter().map(|h| ((*h).to_owned(), HostRecap { failed: 1, ..Default::default() })).collect(),
            used_password: false,
            used_become_password: false,
            retry_of: None,
            schedule: None,
            error: None,
            not_monitored: vec![],
            started_by: None,
        };
        s.put_run(&run(1, day + 300, RunStatus::Succeeded, &[])).unwrap();
        s.put_run(&run(2, day + 5000, RunStatus::Partial, &["192.0.2.10"])).unwrap();
        s.put_run(&run(3, day + 90_000, RunStatus::Failed, &["192.0.2.10"])).unwrap();
        let failure = |msg: &str| RunEvent::HostResult { host: "192.0.2.10".into(), task: "Pull".into(), outcome: Outcome::Failed, msg: Some(msg.into()), output: None, action: None };
        s.append_run_events(2, 0, &[failure("error from registry: toomanyrequests\nmore"), failure("second")]).unwrap();

        let mut c = Conn::open(&socket).await;
        let Some(Response::MissedChecks(m)) = c.ask(Request::MissedChecks { from: day, to: day + 86_400 }).await else { panic!("no answer") };
        assert_eq!((m.checks, m.answered, m.maintenance), (5, 3, 1), "the host that isn't monitored doesn't count");
        assert_eq!(m.hosts.len(), 1);
        assert_eq!((m.hosts[0].ip, m.hosts[0].checks), (a, 2));
        assert_eq!(m.hosts[0].spans[0].reasons, ["Connection timed out", "No route to host"]);
        assert_eq!((m.maintenance_runs[0].run, m.maintenance_runs[0].title.as_str()), (Some(1), "Full update"));
        assert_eq!(m.maintenance_runs[0].hosts[0].ip, b);
        assert_eq!(m.failed_runs.len(), 1, "only failures started in the span");
        let f = &m.failed_runs[0];
        assert_eq!((f.id, f.title.as_str(), f.hosts.clone(), f.problem.as_deref()), (2, "Full update", vec!["192.0.2.10".to_owned()], Some("error from registry: toomanyrequests")));

        // Any role may ask; a span that ends before it starts is refused.
        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert!(matches!(viewer.ask(Request::MissedChecks { from: day, to: day + 3_600 }).await, Some(Response::MissedChecks(_))));
        assert!(refused(c.ask(Request::MissedChecks { from: day, to: day }).await).contains("ends before it starts"));
    }

    #[tokio::test]
    async fn probes_and_health_checks_never_wait_on_each_other() {
        let (_tmp, socket, state) = service().await;
        let ip = "127.0.0.1";
        state.store.put_host(&Host::new(ip.parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "stuck.sh", &timed_probe_file("Stuck", "It hangs.", "30s", "sleep 20\n"), &[ip]).await;
        probe_on(&mut c, &state, "up.sh", &probe_file("Up", "It answers.", "echo '{}'\n"), &[ip]).await;

        // A health round that never ends doesn't hold up a probe's round...
        let guard = state.health_lock.lock().await;
        let now = ygg_core::health::now_unix();
        let rounds = crate::probes::tick(&state, now).await.unwrap();
        assert_eq!(rounds.len(), 2);
        let started = std::time::Instant::now();
        while state.store.readings("up").unwrap().is_empty() {
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "a probe waited for the health round");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        drop(guard);

        // ...and a probe stuck past its time doesn't hold up a health round.
        assert!(state.probe_rounds.lock().unwrap().contains("stuck"), "it's still running");
        let started = std::time::Instant::now();
        crate::health::run(&state, &[ip.parse().unwrap()]).await.unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(15), "the health round waited for a probe");
        assert!(state.probe_rounds.lock().unwrap().contains("stuck"), "the probe was left to its own time limit");
    }

    #[tokio::test]
    async fn operators_check_probes_and_only_admins_pick_their_hosts() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut admin = Conn::open(&socket).await;
        probe_on(&mut admin, &state, "up.sh", &probe_file("Up", "It answers.", "echo '{}'\n"), &["192.0.2.10"]).await;
        let schedule = ygg_core::probe::ProbeSchedule::default();
        let (mut viewer, _) = Conn::device(&socket, VIEWER_KEY).await;
        refused(viewer.ask(Request::CheckProbe { id: "up".into() }).await);
        refused(viewer.ask(Request::SetProbeSchedule { id: "up".into(), schedule: schedule.clone() }).await);
        let (mut operator, _) = Conn::device(&socket, OPERATOR_KEY).await;
        assert_eq!(readings(operator.ask(Request::CheckProbe { id: "up".into() }).await).len(), 1);
        refused(operator.ask(Request::SetProbeSchedule { id: "up".into(), schedule }).await);
    }

    #[tokio::test]
    async fn one_round_of_a_probe_at_a_time() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "slow.sh", &probe_file("Slow", "It takes a while.", "sleep 2; echo '{}'\n"), &["192.0.2.10"]).await;
        let first = tokio::spawn({
            let socket = socket.clone();
            async move { Conn::open(&socket).await.ask(Request::CheckProbe { id: "slow".into() }).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(refused(c.ask(Request::CheckProbe { id: "slow".into() }).await).contains("already"));
        assert_eq!(readings(first.await.unwrap()).len(), 1, "the first round finishes");
    }

    #[tokio::test]
    async fn check_now_says_why_it_cant() {
        let (_tmp, socket, state) = service().await;
        state.store.put_host(&Host::new("192.0.2.10".parse().unwrap())).unwrap();
        let mut c = Conn::open(&socket).await;
        probe_on(&mut c, &state, "broken.sh", &probe_file("Broken", "It doesn't parse.", "if then fi\n"), &["192.0.2.10"]).await;
        probe_on(&mut c, &state, "lonely.sh", &probe_file("Lonely", "No hosts.", "echo '{}'\n"), &[]).await;
        assert!(refused(c.ask(Request::CheckProbe { id: "broken".into() }).await).contains("syntax"));
        assert!(refused(c.ask(Request::CheckProbe { id: "lonely".into() }).await).contains("hosts"));
        assert!(refused(c.ask(Request::CheckProbe { id: "health".into() }).await).contains("built in"));
        assert!(refused(c.ask(Request::CheckProbe { id: "nothing".into() }).await).contains("no probe"));
    }

    fn probe_list(r: Option<Response>) -> Vec<ygg_ipc::ProbeInfo> {
        match r {
            Some(Response::Probes(list)) => list,
            other => panic!("expected the probe list, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn probes_are_the_built_ins_then_your_probe_files() {
        let (_tmp, socket, state) = service().await;
        let dir = &state.paths.probes;
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("disk-temp.sh"), probe_file("Disk temperature", "Each drive's temperature.", "echo '{\"sda\": 31}'\n")).unwrap();
        std::fs::write(dir.join("no-header.sh"), "echo '{}'\n").unwrap();
        std::fs::write(dir.join("broken.sh"), probe_file("Broken", "It doesn't parse.", "if then fi\n")).unwrap();
        std::fs::write(dir.join("notes.txt"), "not a probe").unwrap();
        std::fs::write(dir.join(".disk-temp.sh.previous"), "an older version").unwrap();

        // Every role may look.
        let (mut c, _) = Conn::device(&socket, VIEWER_KEY).await;
        let list = probe_list(c.ask(Request::Probes).await);
        let ids: Vec<&str> = list.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["health", "abom", "broken", "disk-temp", "no-header"]);
        let (health, abom) = (&list[0], &list[1]);
        assert_eq!((health.source, health.job, health.on_runs), (ygg_ipc::ProbeSource::BuiltIn, Some(ygg_core::schedule::SystemJob::Health), false));
        assert_eq!((abom.source, abom.job, abom.on_runs), (ygg_ipc::ProbeSource::BuiltIn, Some(ygg_core::schedule::SystemJob::Vulns), true), "the ABOM scan is recorded on Runs");
        let disk = &list[3];
        assert_eq!(
            (disk.source, disk.name.as_str(), disk.about.as_str(), disk.every_secs, disk.timeout_secs, disk.problem.as_deref()),
            (ygg_ipc::ProbeSource::Yours, "Disk temperature", "Each drive's temperature.", Some(900), Some(20), None)
        );
        assert!(list[4].problem.as_deref().is_some_and(|p| p.contains("header")), "{:?}", list[4].problem);
        assert!(list[2].problem.as_deref().is_some_and(|p| p.contains("syntax")), "{:?}", list[2].problem);
    }

    #[tokio::test]
    async fn probe_files_are_read_again_when_they_change() {
        let (_tmp, socket, state) = service().await;
        let dir = &state.paths.probes;
        std::fs::create_dir_all(dir).unwrap();
        let mut c = Conn::open(&socket).await;
        assert_eq!(probe_list(c.ask(Request::Probes).await).len(), 2, "the built-ins only");

        std::fs::write(dir.join("uptime.sh"), probe_file("Uptime", "Seconds since boot.", "echo '{}'\n")).unwrap();
        let list = probe_list(c.ask(Request::Probes).await);
        assert_eq!((list.len(), list[2].problem.as_deref()), (3, None));

        // A broken edit shows as broken at once.
        std::fs::write(dir.join("uptime.sh"), probe_file("Uptime", "Seconds since boot.", "if then fi\n")).unwrap();
        assert!(probe_list(c.ask(Request::Probes).await)[2].problem.is_some());

        std::fs::remove_file(dir.join("uptime.sh")).unwrap();
        assert_eq!(probe_list(c.ask(Request::Probes).await).len(), 2);
    }

    #[tokio::test]
    async fn two_linux_scripts_cant_share_a_probe_name() {
        let (_tmp, socket, state) = service().await;
        let dir = &state.paths.probes;
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("players.sh"), probe_file("Players", "Who's online.", "echo '{}'\n")).unwrap();
        let python = probe_file("Players", "Who's online.", "print('{}')\n").replace("interpreter: sh", "interpreter: python3").replace("#!/bin/sh", "#!/usr/bin/env python3");
        std::fs::write(dir.join("players.py"), python).unwrap();
        let mut c = Conn::open(&socket).await;
        let list = probe_list(c.ask(Request::Probes).await);
        let players: Vec<&ygg_ipc::ProbeInfo> = list.iter().filter(|p| p.id == "players").collect();
        assert_eq!(players.len(), 2, "both are listed");
        for p in players {
            assert!(p.problem.as_deref().is_some_and(|e| e.contains("players.py") && e.contains("players.sh")), "{:?}", p.problem);
        }
    }

    #[tokio::test]
    async fn a_probe_shows_its_script() {
        let (_tmp, socket, state) = service().await;
        std::fs::create_dir_all(&state.paths.probes).unwrap();
        let text = probe_file("Uptime", "Seconds since boot.", "cut -d. -f1 /proc/uptime\n");
        std::fs::write(state.paths.probes.join("uptime.sh"), &text).unwrap();
        let (mut c, _) = Conn::device(&socket, VIEWER_KEY).await;
        let script = |r: Option<Response>| match r {
            Some(Response::Probe(Some(p))) => p.script,
            other => panic!("expected a probe, got {other:?}"),
        };
        assert_eq!(script(c.ask(Request::Probe { id: "uptime".into() }).await), text);
        assert_eq!(script(c.ask(Request::Probe { id: "health".into() }).await), ygg_core::health::PROBE);
        assert!(matches!(c.ask(Request::Probe { id: "nothing-here".into() }).await, Some(Response::Probe(None))));
    }

    #[tokio::test]
    async fn an_abom_scan_reaches_its_host_through_the_shared_way() {
        // The harness reaches hosts with the stand-in, so this scans this machine.
        let (_tmp, socket, state) = service().await;
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        state.store.put_host(&Host::new(ip)).unwrap();
        crate::abom::scan(&state, Some(vec![ip]), None).await.unwrap();
        let mut c = Conn::open(&socket).await;
        let Some(Response::Abom(Some(abom))) = c.ask(Request::AbomHost { ip }).await else { panic!("no ABOM for {ip}") };
        assert_eq!(abom.error, None, "the whole script ran to its end");
        assert!(abom.os.is_some(), "it read this machine's system");
    }

    #[tokio::test]
    async fn the_server_itself_may_do_anything() {
        let (_tmp, socket, _state) = service().await;
        let mut c = Conn::open(&socket).await;
        assert!(matches!(c.ask(Request::WhoAmI).await, Some(Response::Me { device: None, role: Role::Admin })));
        assert!(matches!(c.ask(Request::Devices).await, Some(Response::Devices(d)) if d.len() == 2));
    }

    #[tokio::test]
    async fn an_unknown_key_is_turned_away() {
        let (_tmp, socket, _state) = service().await;
        let stranger = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA0NdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";
        let (mut c, hello) = Conn::device(&socket, stranger).await;
        assert!(refused(hello).contains("isn't a device"));
        assert!(c.ask(Request::Hosts).await.is_none(), "and the connection is closed");
    }

    #[tokio::test]
    async fn a_viewer_reads_but_changes_nothing() {
        let (_tmp, socket, _state) = service().await;
        let (mut c, hello) = Conn::device(&socket, VIEWER_KEY).await;
        assert!(matches!(hello, Some(Response::Hello { ref device, role: Role::Viewer }) if device == "laptop"));
        assert!(matches!(c.ask(Request::WhoAmI).await, Some(Response::Me { device: Some(ref d), role: Role::Viewer }) if d == "laptop"));
        assert!(matches!(c.ask(Request::Hosts).await, Some(Response::Hosts(_))));
        assert!(refused(c.ask(Request::CancelRun { id: 9 }).await).contains("laptop is a viewer: that needs an operator"));
        assert!(refused(c.ask(Request::ExportSeed).await).contains("needs an admin"));
        let report = Request::DockerImages { ip: "192.0.2.1".parse().unwrap(), checks: vec![] };
        assert!(refused(c.ask(report).await).contains("only be done on the server itself"), "devices can't forge callbacks");
        assert!(refused(c.ask(Request::AddDevice { name: "x".into(), role: Role::Admin, key: OPERATOR_KEY.into() }).await).contains("server itself"));
        assert!(matches!(c.ask(Request::Hosts).await, Some(Response::Hosts(_))), "a refusal leaves the connection usable");
        // Yggdrasil's key: anyone may see it; only an admin makes, places or
        // rotates it, or trusts a host's key.
        assert!(matches!(c.ask(Request::FleetKey).await, Some(Response::FleetKey(_))));
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        for req in [
            Request::MakeFleetKey,
            Request::RotateFleetKey,
            Request::InstallFleetKey { ips: vec![ip], password: None, via: None },
            Request::ScanHostKey { ip },
            Request::TrustHostKey { ip, fingerprint: "SHA256:x".into() },
            Request::ScanNetwork { range: "192.0.2.0/24".into() },
        ] {
            assert!(refused(c.ask(req).await).contains("needs an admin"));
        }
    }

    #[tokio::test]
    async fn an_operator_operates_but_doesnt_administer() {
        let (_tmp, socket, _state) = service().await;
        let (mut c, _) = Conn::device(&socket, OPERATOR_KEY).await;
        // Past the role check: the service answers about the run itself.
        assert!(refused(c.ask(Request::CancelRun { id: 9 }).await).contains("run #9 isn't running"));
        assert!(refused(c.ask(Request::SetName { ip: "192.0.2.1".parse().unwrap(), name: None }).await).contains("needs an admin"));
        assert!(refused(c.ask(Request::RotateFleetKey).await).contains("needs an admin"));
    }

    #[tokio::test]
    async fn risks_are_accepted_for_a_group_or_every_host_but_host_problems_per_host() {
        use ygg_core::accept::Scope;
        let (_tmp, socket, _state) = service().await;
        let mut c = Conn::open(&socket).await;
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        let mut host = Host::new(ip);
        host.groups.insert("lan".into());
        assert!(matches!(c.ask(Request::AddHost { host }).await, Some(Response::Done)));
        let accept = |scope: Scope, key: &str| Request::Accept {
            scope,
            key: key.into(),
            what: "something".into(),
            reason: None,
            days: Some(30),
            internet_facing: true,
        };
        let Some(Response::Accepted(list)) = c.ask(accept(Scope::Group("lan".into()), "vuln:CVE-2026-1")).await else { panic!("accepted for lan") };
        assert_eq!((list[0].scope.clone(), list[0].internet_facing), (Scope::Group("lan".into()), true));
        assert!(refused(c.ask(accept(Scope::Group("lna".into()), "vuln:CVE-2026-1")).await).contains("no host is in a group called lna"));
        assert!(refused(c.ask(accept(Scope::All, "health:unreachable")).await).contains("one host at a time"));
        // Taken in for one host, internet_facing means nothing.
        let Some(Response::Accepted(list)) = c.ask(accept(Scope::Host(ip), "health:unreachable")).await else { panic!("accepted on the host") };
        assert!(list.iter().any(|a| a.scope == Scope::Host(ip) && !a.internet_facing));
        // Removing the host takes its own with it; the group's stays.
        assert!(matches!(c.ask(Request::RemoveHost { ip }).await, Some(Response::Removed(true))));
        let Some(Response::Accepted(list)) = c.ask(Request::Accepted).await else { panic!("the list") };
        assert_eq!(list.len(), 1);
        assert!(matches!(c.ask(Request::Unaccept { scope: Scope::Group("lan".into()), key: "vuln:CVE-2026-1".into() }).await, Some(Response::Accepted(l)) if l.is_empty()));
    }

    #[tokio::test]
    async fn a_device_cannot_greet_twice_or_rename_itself() {
        let (_tmp, socket, _state) = service().await;
        let (mut c, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert!(refused(c.ask(Request::Hello { key: OPERATOR_KEY.into() }).await).contains("only comes first"));
        assert!(c.ask(Request::Hosts).await.is_none(), "trying ends the connection");
        // Nor can a local connection greet after it has asked something.
        let mut local = Conn::open(&socket).await;
        local.ask(Request::Ping).await.unwrap();
        assert!(refused(local.ask(Request::Hello { key: VIEWER_KEY.into() }).await).contains("only comes first"));
    }

    #[tokio::test]
    async fn removing_a_device_closes_its_open_connections() {
        let (_tmp, socket, _state) = service().await;
        let (mut laptop, _) = Conn::device(&socket, VIEWER_KEY).await;
        assert!(laptop.ask(Request::Hosts).await.is_some());
        let mut server = Conn::open(&socket).await;
        assert!(matches!(server.ask(Request::RemoveDevice { name: "laptop".into() }).await, Some(Response::Devices(d)) if d.len() == 1));
        assert!(laptop.next().await.is_none(), "the laptop's open connection was closed");
        let (_, hello) = Conn::device(&socket, VIEWER_KEY).await;
        assert!(refused(hello).contains("isn't a device"), "and it can't come back");
    }

    #[test]
    fn mismatch_says_which_side_to_fix() {
        let old_client = mismatch_message(PROTOCOL_VERSION - 1);
        assert!(old_client.starts_with("protocol mismatch") && old_client.contains("Close it and open it again"));
        let old_service = mismatch_message(PROTOCOL_VERSION + 1);
        assert!(old_service.contains("systemctl restart yggdrasild"));
    }

    #[test]
    fn turning_monitoring_back_on_records_when() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        let mut h = Host::new("198.51.100.61".parse().unwrap());
        h.set_monitored(false);
        store.put_host(&h).unwrap();

        let mut renamed = h.clone();
        renamed.name = Some("off.example.lan".into());
        update_host(&store, renamed).unwrap();
        assert_eq!(store.host(h.ip).unwrap().unwrap().monitored_since(), None, "still off");

        let before = ygg_core::health::now_unix();
        let mut on = store.host(h.ip).unwrap().unwrap();
        on.set_monitored(true);
        update_host(&store, on).unwrap();
        let since = store.host(h.ip).unwrap().unwrap().monitored_since().expect("turned back on: recorded");
        assert!(since >= before);

        let mut again = store.host(h.ip).unwrap().unwrap();
        again.name = Some("on.example.lan".into());
        update_host(&store, again).unwrap();
        assert_eq!(store.host(h.ip).unwrap().unwrap().monitored_since(), Some(since), "other changes keep it");
    }

    #[test]
    fn an_update_saves_the_host_as_sent() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        let mut h = Host::new("198.51.100.60".parse().unwrap());
        ygg_core::vuln::Exposure::Ports(vec![443]).apply(&mut h);
        store.put_host(&h).unwrap();

        let mut changed = h.clone();
        changed.name = Some("nas.example.com".into());
        changed.groups.insert("storage".into());
        update_host(&store, changed).unwrap();
        let saved = store.host(h.ip).unwrap().unwrap();
        assert_eq!(saved.name.as_deref(), Some("nas.example.com"));
        assert!(saved.vars.contains_key("exposed_ports"), "its variables, as sent");

        // Back to internal: the forwarded ports, its only variable, go too.
        let mut internal = saved.clone();
        ygg_core::vuln::Exposure::Internal.apply(&mut internal);
        update_host(&store, internal).unwrap();
        let saved = store.host(h.ip).unwrap().unwrap();
        assert!(saved.vars.is_empty(), "{:?}", saved.vars);
        assert_eq!(ygg_core::vuln::Exposure::of(&saved), ygg_core::vuln::Exposure::Internal);

        assert!(update_host(&store, Host::new("10.9.9.9".parse().unwrap())).is_err(), "unknown IPs aren't created");
        let mut bad = Host::new(h.ip);
        bad.groups.insert("not-valid".into());
        assert!(update_host(&store, bad).is_err(), "group names are checked");
    }

    #[test]
    fn schedules_only_take_hosts_that_need_no_password() {
        use ygg_core::health::{HostHealth, Privilege, Status};
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        let playbook = tmp.path().join("install-available-updates.yaml");
        std::fs::write(&playbook, "- hosts: all\n  tasks: []\n").unwrap();

        let add = |ip: &str, user: &str, privilege: Option<Privilege>| {
            let mut h = Host::new(ip.parse().unwrap());
            h.ansible_user = Some(user.into());
            h.groups.insert("lan".into());
            store.put_host(&h).unwrap();
            store
                .put_health(&HostHealth {
                    ip: h.ip,
                    status: Status::Ok,
                    detail: None,
                    checked_at: 1,
                    last_seen: Some(1),
                    latency_ms: None,
                    uptime_secs: None,
                    load: None,
                    cpus: None,
                    container: None,
                    memory: None,
                    privilege,
                    filesystems: vec![],
                    accepted: None,
                }, None)
                .unwrap();
        };
        add("198.51.100.110", "root", Some(Privilege::Root));
        add("198.51.100.200", "ops", Some(Privilege::NeedsPassword));

        let good = Schedule {
            id: 0,
            name: " Sunday updates ".into(),
            description: String::new(),
            cron: "0  4 * * 0".into(),
            enabled: true,
            steps: vec![playbook.clone()],
            hosts: ["198.51.100.110".parse().unwrap()].into(),
            groups: Default::default(),
            last_fired: None,
            last_runs: vec![],
            last_status: None,
            last_skipped: vec![],
        };
        let err = |s: Schedule| save_schedule(&store, s).unwrap_err().to_string();

        assert!(err(Schedule { name: "  ".into(), ..good.clone() }).contains("name"));
        assert!(err(Schedule { cron: "0 4 * *".into(), ..good.clone() }).contains("5 fields"));
        assert!(err(Schedule { steps: vec![], ..good.clone() }).contains("playbook"));
        assert!(err(Schedule { steps: vec!["/nope.yml".into()], ..good.clone() }).contains("No such playbook"));
        assert!(err(Schedule { hosts: Default::default(), ..good.clone() }).contains("host or group"));
        let proxmox = err(Schedule { hosts: ["198.51.100.200".parse().unwrap()].into(), ..good.clone() });
        assert!(proxmox.contains("Needs a sudo password"), "{proxmox}");
        assert!(err(Schedule { hosts: Default::default(), groups: ["dmz".into()].into(), ..good.clone() }).contains("dmz"));

        // A group containing proxmox is fine: proxmox is skipped when it fires.
        let id = save_schedule(&store, Schedule { hosts: Default::default(), groups: ["lan".into()].into(), ..good.clone() }).unwrap();
        let saved = store.schedule(id).unwrap().unwrap();
        assert_eq!((saved.name.as_str(), saved.cron.as_str()), ("Sunday updates", "0 4 * * 0"), "tidied up");

        // Editing keeps its history.
        let mut fired = saved.clone();
        fired.last_runs = vec![7];
        store.put_schedule(&fired).unwrap();
        save_schedule(&store, Schedule { name: "Renamed".into(), last_runs: vec![], ..saved }).unwrap();
        assert_eq!(store.schedule(id).unwrap().unwrap().last_runs, [7]);
    }
}
