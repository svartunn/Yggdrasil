//! Health checks.
//!
//! Each check is a TCP connect to port 22 followed by one `ssh` command using the
//! system OpenSSH client, the host's configured user and key, and your normal
//! `known_hosts` with strict checking. Yggdrasil never reads the key itself, and
//! never accepts or updates host keys.

use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{error, info, warn};
use ygg_core::health::{HostHealth, PROBE, ProbeReport, Status, now_unix};
use ygg_core::paths::expand_tilde;
use ygg_core::Host;

use crate::State;

const TCP_TIMEOUT: Duration = Duration::from_secs(5);
const SSH_TIMEOUT: Duration = Duration::from_secs(25);
const PARALLEL: usize = 16;

/// Checks one host or all of them, stores the results, and returns them.
/// Checks the hosts in `only` (every host when it's empty).
pub async fn run(state: &Arc<State>, only: &[IpAddr]) -> Result<Vec<HostHealth>> {
    let wanted = only.to_vec();
    let _guard = state.health_lock.lock().await;
    let store = state.store.clone();
    let (hosts, previous) = tokio::task::spawn_blocking(move || -> Result<_> {
        let hosts: Vec<Host> = store.hosts()?.into_iter().filter(|h| wanted.is_empty() || wanted.contains(&h.ip)).collect();
        let previous: Vec<Option<HostHealth>> =
            hosts.iter().map(|h| store.health(h.ip)).collect::<Result<_, _>>()?;
        Ok((hosts, previous))
    })
    .await??;
    if !only.is_empty() && hosts.is_empty() {
        anyhow::bail!("no host {}", only.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "));
    }

    let limit = Arc::new(Semaphore::new(PARALLEL));
    let mut tasks = JoinSet::new();
    for (host, prev) in hosts.into_iter().zip(previous) {
        let limit = limit.clone();
        tasks.spawn(async move {
            let _permit = limit.acquire_owned().await;
            let result = check(&host, prev.as_ref()).await;
            (host, prev, result)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        let (host, prev, result) = joined?;
        log_change(&host, prev.as_ref(), &result);
        results.push(result);
    }
    results.sort_by_key(|h| h.ip);

    // A host one of Yggdrasil's runs may be rebooting: a missed check is maintenance.
    let rebooting: Vec<Option<u64>> = results.iter().map(|h| state.runner.rebooting(h.ip)).collect();
    let store = state.store.clone();
    let results = tokio::task::spawn_blocking(move || -> Result<Vec<HostHealth>> {
        let mut results = results;
        count_vm_use(&store, &mut results)?;
        results.iter().zip(rebooting).try_for_each(|(h, run)| store.put_health(h, run))?;
        Ok(results)
    })
    .await??;
    // Hosts still on Yggdrasil's old key that answered move to the new one.
    crate::fleet::after_health(state, &results);
    if only.is_empty() {
        state.last_health_round.store(now_unix(), std::sync::atomic::Ordering::Relaxed);
        // Once a round: checks older than 30 days become hourly summaries, and
        // summaries older than a year go.
        let store = state.store.clone();
        let now = now_unix();
        let (before, hourly_before) = (now.saturating_sub(ygg_core::history::KEEP_SECS), now.saturating_sub(ygg_core::history::KEEP_HOURLY_SECS));
        match tokio::task::spawn_blocking(move || store.roll_up_health_history(before, hourly_before)).await? {
            Ok((0, 0)) => {}
            Ok((rolled, dropped)) => tracing::debug!("health history: {rolled} checks rolled into hourly summaries, {dropped} summaries over a year old dropped"),
            Err(e) => tracing::warn!("rolling up health history: {e:#}"),
        }
    }
    Ok(results)
}

/// The environment's uptime and trends. The Overview asks every few seconds,
/// so they're worked out at most once a minute, and again after each round.
pub async fn trends(state: &Arc<State>) -> Result<ygg_core::history::Trends> {
    let now = now_unix();
    let round = state.last_health_round.load(std::sync::atomic::Ordering::Relaxed);
    if let Some((at, t)) = &*state.trends.lock().unwrap()
        && now.saturating_sub(*at) < 60
        && *at >= round
    {
        return Ok(t.clone());
    }
    let store = state.store.clone();
    let t = tokio::task::spawn_blocking(move || -> Result<_> {
        use ygg_core::history::{KEEP_HOURLY_SECS, KEEP_SECS};
        let mut samples = store.health_history_since(now.saturating_sub(KEEP_SECS))?;
        let mut hourly = store.health_hourly_since(now.saturating_sub(KEEP_HOURLY_SECS))?;
        let hosts = store.hosts()?;
        // Hosts not monitored are still checked and their history kept, but
        // left out of the figures.
        watched_only(&hosts, &mut samples, &mut hourly);
        let guests = ygg_core::guests(&hosts);
        let mut t = ygg_core::history::trends(&samples, &hourly, now, ygg_core::schedule::local_day_start, &guests);
        t.memory_load_since = store.setting(ygg_core::history::MEMORY_LOAD_SETTING)?;
        Ok(t)
    })
    .await??;
    *state.trends.lock().unwrap() = Some((now, t.clone()));
    Ok(t)
}

/// What the checks from `from` until before `to` missed, on the monitored
/// hosts as the uptime counts them: by host, maintenance by run (with its
/// title), and the runs that started then and ended partial, failed or in an
/// error, each with its first problem.
pub async fn missed(state: &Arc<State>, from: u64, to: u64) -> Result<ygg_core::missed::Missed> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || -> Result<_> {
        use ygg_core::history::HOUR;
        use ygg_core::run::RunStatus;
        let mut samples: Vec<_> = store.health_history_since(from)?.into_iter().filter(|(at, ..)| *at < to).collect();
        let mut hourly: Vec<_> = store.health_hourly_since(from.saturating_sub(HOUR))?.into_iter().filter(|(at, ..)| *at < to).collect();
        watched_only(&store.hosts()?, &mut samples, &mut hourly);
        let mut m = ygg_core::missed::missed(&samples, &hourly, from, to);
        for r in &mut m.maintenance_runs {
            r.title = match r.run {
                Some(id) => store.run(id)?.map_or_else(|| format!("Run #{id}"), |rec| run_title(&rec)),
                None => "Older than 30 days, so its run isn't kept".into(),
            };
        }
        for rec in store.runs_started(from, to)? {
            if !matches!(rec.status, RunStatus::Partial | RunStatus::Failed | RunStatus::Error) {
                continue;
            }
            let hosts: Vec<String> = rec.hosts.iter().filter(|(_, r)| r.failed > 0 || r.unreachable > 0).map(|(h, _)| h.clone()).collect();
            let problem = store
                .run_events(rec.id)?
                .into_iter()
                .find_map(|ev| match ev {
                    ygg_core::run::RunEvent::HostResult { outcome: ygg_core::run::Outcome::Failed | ygg_core::run::Outcome::Unreachable, msg: Some(m), .. } => {
                        Some(ygg_core::history::one_line(&m, ygg_core::history::REASON_CHARS))
                    }
                    _ => None,
                })
                .or_else(|| rec.error.as_deref().map(|e| ygg_core::history::one_line(e, ygg_core::history::REASON_CHARS)));
            m.failed_runs.push(ygg_core::missed::FailedRun { id: rec.id, title: run_title(&rec), status: rec.status, started_at: rec.started_at, hosts, problem });
        }
        m.failed_runs.sort_by_key(|r| r.id);
        Ok(m)
    })
    .await?
}

/// What a run is called: its playbook's title, else its label.
fn run_title(rec: &ygg_core::run::RunRecord) -> String {
    match &rec.kind {
        ygg_core::run::RunKind::Playbook { path } => crate::playbooks::playbook_info(path.clone()).and_then(|p| p.title).unwrap_or_else(|| rec.kind.label()),
        _ => rec.kind.label(),
    }
}

/// Keeps the checks that count in the figures: monitored hosts', from when
/// their monitoring was last turned back on (before, they weren't being
/// watched, and were often off with every check missed). Hours that began
/// before then are left out whole.
fn watched_only(hosts: &[Host], samples: &mut Vec<(u64, IpAddr, ygg_core::history::Sample)>, hourly: &mut Vec<(u64, IpAddr, ygg_core::history::Hourly)>) {
    let since: std::collections::BTreeMap<IpAddr, u64> = hosts.iter().filter(|h| h.monitored()).map(|h| (h.ip, h.monitored_since().unwrap_or(0))).collect();
    samples.retain(|(at, ip, _)| since.get(ip).is_some_and(|s| at >= s));
    hourly.retain(|(hour, ip, _)| since.get(ip).is_some_and(|s| hour >= s));
}

/// Stores a check done elsewhere (health-hosts-fallback.yaml) as if the
/// service had done it: same judging, same log line on a change.
pub async fn record(state: &Arc<State>, ip: IpAddr, report: ProbeReport) -> Result<HostHealth> {
    let _guard = state.health_lock.lock().await;
    let store = state.store.clone();
    let (host, prev) = tokio::task::spawn_blocking(move || -> Result<_> {
        let host = store.hosts()?.into_iter().find(|h| h.ip == ip);
        Ok((host, store.health(ip)?))
    })
    .await??;
    let Some(host) = host else { anyhow::bail!("no host {ip}") };
    let result = HostHealth::from_probe(ip, now_unix(), prev.as_ref(), &report);
    log_change(&host, prev.as_ref(), &result);
    let store = state.store.clone();
    let rebooting = state.runner.rebooting(ip);
    let result = tokio::task::spawn_blocking(move || -> Result<HostHealth> {
        let mut saved = [result];
        count_vm_use(&store, &mut saved)?;
        store.put_health(&saved[0], rebooting)?;
        let [saved] = saved;
        Ok(saved)
    })
    .await??;
    Ok(result)
}

/// For each host here running VMs: what its VMs actually use, from those VMs'
/// latest checks (this round's, else the last stored). A VM is a host whose
/// Runs on names it.
fn count_vm_use(store: &ygg_store::Store, results: &mut [HostHealth]) -> Result<()> {
    if !results.iter().any(|r| r.memory.is_some_and(|m| m.vms.unwrap_or(0) > 0)) {
        return Ok(());
    }
    let hosts = store.hosts()?;
    let latest: Vec<HostHealth> = results.to_vec();
    for r in results.iter_mut() {
        let Some(m) = r.memory.as_mut().filter(|m| m.vms.unwrap_or(0) > 0) else { continue };
        let guests: Vec<HostHealth> = hosts
            .iter()
            .filter(|h| h.ip != r.ip && h.runs_on().and_then(|on| ygg_core::find_host(&hosts, on)).is_some_and(|p| p.ip == r.ip))
            .filter_map(|h| latest.iter().find(|x| x.ip == h.ip).cloned().map(Ok).or_else(|| store.health(h.ip).transpose()))
            .collect::<Result<_, _>>()?;
        ygg_core::health::count_vm_use(m, &guests.iter().collect::<Vec<_>>());
    }
    Ok(())
}

fn log_change(host: &Host, prev: Option<&HostHealth>, now: &HostHealth) {
    if prev.map(|p| p.status) == Some(now.status) {
        return;
    }
    let detail = now.detail.as_deref().unwrap_or("");
    match now.status {
        Status::Ok => info!("{host}: ok {detail}"),
        Status::HostKeyChanged => error!("{host}: SSH HOST KEY CHANGED — {detail}"),
        s => warn!("{host}: {} {detail}", s.label()),
    }
}

async fn check(host: &Host, prev: Option<&HostHealth>) -> HostHealth {
    let checked_at = now_unix();
    HostHealth::from_probe(host.ip, checked_at, prev, &probe(host).await)
}

/// 1. Is anything listening on port 22? 2. Log in and run [`PROBE`].
async fn probe(host: &Host) -> ProbeReport {
    let mut r = ProbeReport::default();
    let started = Instant::now();
    match tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect(SocketAddr::new(host.ip, 22))).await
    {
        Ok(Ok(_)) => r.latency_ms = Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
        Ok(Err(e)) => r.connect_error = Some(e.to_string()),
        Err(_) => r.connect_error = Some("timed out connecting to port 22".into()),
    }
    if r.connect_error.is_some() {
        return r;
    }
    match tokio::time::timeout(SSH_TIMEOUT, ssh(host).output()).await {
        Ok(Ok(o)) => {
            r.rc = o.status.code();
            r.stdout = String::from_utf8_lossy(&o.stdout).into_owned();
            r.stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        }
        Ok(Err(e)) => r.error = Some(format!("running ssh: {e}")),
        Err(_) => r.error = Some("ssh timed out".into()),
    }
    r
}

fn ssh(host: &Host) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-n",
        "-T",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "LogLevel=ERROR",
        // Don't piggyback on Ansible's shared connections; we want a real login.
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
    ]);
    if let Some(key) = &host.ssh_key {
        cmd.arg("-i").arg(expand_tilde(key));
    }
    if let Some(user) = &host.ansible_user {
        cmd.arg("-l").arg(user);
    }
    cmd.arg("--").arg(host.ip.to_string()).arg(PROBE);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_turned_back_on_counts_from_then() {
        use ygg_core::history::{Hourly, Sample};
        let sample = |up| Sample { up, ..Sample::default() };
        let (always, back, off): (IpAddr, IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), "192.0.2.3".parse().unwrap());
        let mut hosts = vec![Host::new(always), Host::new(back), Host::new(off)];
        hosts[1].vars.insert(ygg_core::MONITORED_SINCE.into(), serde_json::json!(1000));
        hosts[2].set_monitored(false);
        let mut samples = vec![(500, always, sample(true)), (500, back, sample(false)), (1500, back, sample(true)), (1500, off, sample(true))];
        let mut hourly = vec![(0, always, Hourly::default()), (0, back, Hourly::default()), (3600, back, Hourly::default())];
        watched_only(&hosts, &mut samples, &mut hourly);
        let kept: Vec<(u64, IpAddr)> = samples.iter().map(|(t, ip, _)| (*t, *ip)).collect();
        assert_eq!(kept, [(500, always), (1500, back)], "before it came back, and hosts not monitored, are left out");
        let hours: Vec<(u64, IpAddr)> = hourly.iter().map(|(t, ip, _)| (*t, *ip)).collect();
        assert_eq!(hours, [(0, always), (3600, back)]);
    }
}
