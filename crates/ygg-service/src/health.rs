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

    let store = state.store.clone();
    let to_save = results.clone();
    tokio::task::spawn_blocking(move || to_save.iter().try_for_each(|h| store.put_health(h)))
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
        let watched: std::collections::BTreeSet<std::net::IpAddr> = hosts.iter().filter(|h| h.monitored()).map(|h| h.ip).collect();
        samples.retain(|(_, ip, _)| watched.contains(ip));
        hourly.retain(|(_, ip, _)| watched.contains(ip));
        let guests = ygg_core::guests(&hosts);
        Ok(ygg_core::history::trends(&samples, &hourly, now, ygg_core::schedule::local_day_start, &guests))
    })
    .await??;
    *state.trends.lock().unwrap() = Some((now, t.clone()));
    Ok(t)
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
    let saved = result.clone();
    tokio::task::spawn_blocking(move || store.put_health(&saved)).await??;
    Ok(result)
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
