//! Runs schedules at their times.
//!
//! A schedule's steps (playbooks) run in order, each on all its hosts at once.
//! Only hosts that can be managed unattended take part (key login, and root or
//! passwordless sudo); the rest are skipped and noted. If a step only partly
//! succeeds, the next step runs on just the hosts that succeeded, so a host
//! whose update failed isn't then rebooted. A failed step stops the schedule.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::Notify;
use tracing::{info, warn};
use ygg_core::health::now_unix;
use ygg_core::run::{RunKind, RunOptions, RunStatus};
use ygg_core::schedule::{ScheduleId, members, next_fire, unattended};
use ygg_ipc::StartRun;

use crate::{State, runner};

/// How often a step's run is checked for having finished.
const POLL: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct Scheduler {
    /// Schedules were saved or deleted: re-plan.
    pub changed: Notify,
    /// A built-in job's timing changed: both built-in loops re-plan.
    pub system_changed: Notify,
    /// Built-in jobs running right now.
    pub system_running: Mutex<HashSet<ygg_core::schedule::SystemJob>>,
    /// Schedules firing right now (a schedule never overlaps itself).
    firing: Mutex<HashSet<ScheduleId>>,
}

impl Scheduler {
    pub fn is_firing(&self, id: ScheduleId) -> bool {
        self.firing.lock().unwrap().contains(&id)
    }
}

/// Sleeps until the next schedule is due (at most a minute), fires anything
/// that came due, and repeats. Times missed while the service was stopped are
/// skipped, not caught up.
pub async fn run(state: Arc<State>) {
    let mut last = now_unix();
    loop {
        let store = state.store.clone();
        let schedules = match tokio::task::spawn_blocking(move || store.schedules()).await {
            Ok(Ok(s)) => s,
            other => {
                warn!("loading schedules: {other:?}");
                Vec::new()
            }
        };
        let now = now_unix();
        for s in schedules.iter().filter(|s| s.enabled) {
            if let Ok(Some(t)) = next_fire(&s.cron, last)
                && t <= now
            {
                let (state, id) = (state.clone(), s.id);
                tokio::spawn(async move {
                    if let Err(e) = fire(&state, id).await {
                        warn!(schedule = id, "{e:#}");
                    }
                });
            }
        }
        last = now;

        let soonest = schedules.iter().filter(|s| s.enabled).filter_map(|s| next_fire(&s.cron, now).ok().flatten()).min();
        let wait = soonest.map_or(60, |t| t.saturating_sub(now)).clamp(1, 60);
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(wait)) => {}
            () = state.scheduler.changed.notified() => {}
        }
    }
}

/// Runs a schedule now. Errors if it's already running or doesn't exist.
pub async fn fire(state: &Arc<State>, id: ScheduleId) -> Result<()> {
    if !state.scheduler.firing.lock().unwrap().insert(id) {
        bail!("schedule {id} is still running from last time");
    }
    let result = fire_inner(state, id).await;
    state.scheduler.firing.lock().unwrap().remove(&id);
    result
}

async fn fire_inner(state: &Arc<State>, id: ScheduleId) -> Result<()> {
    let store = state.store.clone();
    let (schedule, hosts, health) = tokio::task::spawn_blocking(move || -> Result<_> {
        let s = store.schedule(id)?.with_context(|| format!("no schedule {id}"))?;
        Ok((s, store.hosts()?, store.health_all()?))
    })
    .await??;

    let mut ips: Vec<IpAddr> = Vec::new();
    let mut skipped = Vec::new();
    for h in members(&schedule, &hosts) {
        match unattended(h, health.iter().find(|r| r.ip == h.ip)) {
            Ok(()) => ips.push(h.ip),
            Err(why) => {
                let who = h.name.as_deref().and_then(|n| n.split('.').next()).map_or_else(|| h.ip.to_string(), str::to_owned);
                skipped.push(format!("{who}: {why}"));
            }
        }
    }
    info!(schedule = id, hosts = ips.len(), skipped = skipped.len(), "firing \"{}\"", schedule.name);

    let mut record = schedule.clone();
    record.last_fired = Some(now_unix());
    record.last_runs.clear();
    record.last_skipped = skipped;
    record.last_status = Some(RunStatus::Running);
    save(state, &record).await?;

    let mut status = if ips.is_empty() { RunStatus::Error } else { RunStatus::Succeeded };
    for step in &schedule.steps {
        if ips.is_empty() {
            break;
        }
        let start = StartRun {
            kind: RunKind::Playbook { path: step.clone() },
            options: RunOptions {
                limit: Some(ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")),
                forks: (ips.len() > 5).then_some(ips.len() as u32),
                ..Default::default()
            },
            ssh_password: None,
            become_password: None,
            retry_of: None,
        };
        let run_id = runner::start_as(state, start, Some(id), &crate::server::Peer::Local).await?;
        record.last_runs.push(run_id);
        save(state, &record).await?;

        let run = loop {
            tokio::time::sleep(POLL).await;
            let store = state.store.clone();
            if let Some(r) = tokio::task::spawn_blocking(move || store.run(run_id)).await??
                && r.status != RunStatus::Running
            {
                break r;
            }
        };
        match run.status {
            RunStatus::Succeeded => {}
            RunStatus::Partial => {
                status = RunStatus::Partial;
                // Only hosts that came through this step go on to the next.
                ips.retain(|ip| run.hosts.get(&ip.to_string()).is_some_and(|h| h.failed == 0 && h.unreachable == 0));
            }
            other => {
                status = other;
                break;
            }
        }
    }

    record.last_status = Some(status);
    save(state, &record).await?;
    info!(schedule = id, "\"{}\" {}", schedule.name, status.label());
    Ok(())
}

/// Saves a schedule's run bookkeeping without touching what the user edits
/// (they may have changed it while it ran).
async fn save(state: &Arc<State>, record: &ygg_core::schedule::Schedule) -> Result<()> {
    let store = state.store.clone();
    let r = record.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut current = store.schedule(r.id)?.unwrap_or_else(|| r.clone());
        current.last_fired = r.last_fired;
        current.last_runs = r.last_runs;
        current.last_status = r.last_status;
        current.last_skipped = r.last_skipped;
        store.put_schedule(&current)?;
        Ok(())
    })
    .await??;
    Ok(())
}

/// The built-in jobs' timings: saved ones, else (on an install that hasn't
/// saved any) the old `YGG_HEALTH_INTERVAL` / `YGG_VULN_INTERVAL` settings.
pub fn system_timings(store: &ygg_store::Store) -> ygg_core::schedule::SystemSchedules {
    store
        .setting(ygg_core::schedule::SYSTEM_SETTING)
        .ok()
        .flatten()
        .unwrap_or_else(|| ygg_core::schedule::SystemSchedules::from_env(|k| std::env::var(k).ok()))
}

/// Runs one built-in job at its times, re-planning as soon as its timing is
/// saved. Missed times aren't caught up (like your own schedules).
pub async fn system(state: Arc<State>, job: ygg_core::schedule::SystemJob) {
    use ygg_core::schedule::SystemJob;
    let mut last = now_unix();
    loop {
        let store = state.store.clone();
        let timing = tokio::task::spawn_blocking(move || system_timings(&store).get(job).clone()).await.unwrap_or_else(|_| {
            ygg_core::schedule::SystemSchedules::default().get(job).clone()
        });
        let now = now_unix();
        if timing.enabled
            && let Ok(Some(t)) = next_fire(&timing.cron, last)
            && t <= now
        {
            state.scheduler.system_running.lock().unwrap().insert(job);
            let result = match job {
                SystemJob::Health => crate::health::run(&state, &[]).await.map(|_| ()),
                // The watched names' certificates are checked after it, every
                // day, whether or not the scan went well.
                SystemJob::Vulns => {
                    let scanned = crate::vulns::check(&state, None).await.map(|_| ());
                    let checked = crate::certs::check(&state).await.map(|_| ());
                    scanned.and(checked)
                }
            };
            state.scheduler.system_running.lock().unwrap().remove(&job);
            if let Err(e) = result {
                warn!("{} failed: {e:#}", job.label());
            }
        }
        last = now;
        let next = if timing.enabled { next_fire(&timing.cron, now).ok().flatten() } else { None };
        let wait = next.map_or(60, |t| t.saturating_sub(now_unix())).clamp(1, 60);
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(wait)) => {}
            () = state.scheduler.system_changed.notified() => {}
        }
    }
}

