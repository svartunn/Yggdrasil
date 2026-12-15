//! Scheduled tasks: playbooks Yggdrasil runs by itself, on a cron schedule,
//! against hosts and groups it can reach without anyone typing a password.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;

use chrono::{Local, TimeZone};
use croner::Cron;
use serde::{Deserialize, Serialize};

use crate::Host;
use crate::health::{HostHealth, Privilege, Status};
use crate::run::{RunId, RunStatus};

pub type ScheduleId = u64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    /// 0 for one that hasn't been saved yet.
    pub id: ScheduleId,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Standard 5-field cron (minute hour day-of-month month day-of-week), local time.
    pub cron: String,
    pub enabled: bool,
    /// Playbooks run in this order; a step only runs if the one before succeeded.
    pub steps: Vec<PathBuf>,
    /// Who it runs on: these hosts plus every member of these groups.
    #[serde(default)]
    pub hosts: BTreeSet<IpAddr>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
    /// Unix seconds of the last time it fired (scheduled or "Run now").
    #[serde(default)]
    pub last_fired: Option<u64>,
    /// The runs that firing produced, one per step that ran.
    #[serde(default)]
    pub last_runs: Vec<RunId>,
    #[serde(default)]
    pub last_status: Option<RunStatus>,
    /// Hosts left out of the last firing, with why ("proxmox: Needs a sudo password").
    #[serde(default)]
    pub last_skipped: Vec<String>,
}

/// Parses a cron expression; the error says what's wrong in plain words.
pub fn parse_cron(expr: &str) -> Result<Cron, String> {
    let expr = expr.trim();
    if expr.split_whitespace().count() != 5 {
        return Err("Use 5 fields: minute hour day-of-month month day-of-week (e.g. 0 4 * * 0).".into());
    }
    expr.parse::<Cron>().map_err(|e| format!("That isn't a valid cron expression: {e}"))
}

/// The next time it fires after `after` (Unix seconds), in local time.
pub fn next_fire(expr: &str, after: u64) -> Result<Option<u64>, String> {
    let cron = parse_cron(expr)?;
    let Some(start) = Local.timestamp_opt(after as i64, 0).single() else { return Ok(None) };
    Ok(cron.find_next_occurrence(&start, false).ok().map(|t| t.timestamp().max(0) as u64))
}

/// "Sun 23 Nov, 04:00" in local time.
pub fn local_time(ts: u64) -> String {
    Local.timestamp_opt(ts as i64, 0).single().map_or_else(String::new, |t| t.format("%a %-d %b, %H:%M").to_string())
}

/// Midnight, local time, of the day `ts` falls on.
pub fn local_day_start(ts: u64) -> u64 {
    Local
        .timestamp_opt(ts as i64, 0)
        .single()
        .and_then(|t| t.date_naive().and_hms_opt(0, 0, 0))
        .and_then(|d| Local.from_local_datetime(&d).earliest())
        .map_or(ts - ts % 86_400, |t| t.timestamp().max(0) as u64)
}

/// The start of the local day after the one starting at `day` (days are 23
/// to 25 hours long where clocks change).
pub fn local_day_end(day: u64) -> u64 {
    local_day_start(day + 26 * 3_600)
}

/// A local date's midnight: `2026-12-14`, `today` or `yesterday`.
pub fn local_date_start(date: &str, now: u64) -> Option<u64> {
    let today = local_day_start(now);
    match date.trim() {
        "today" => Some(today),
        "yesterday" => Some(local_day_start(today.saturating_sub(3_600))),
        d => {
            let midnight = chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok()?.and_hms_opt(0, 0, 0)?;
            Local.from_local_datetime(&midnight).earliest().map(|t| t.timestamp().max(0) as u64)
        }
    }
}

/// "14:05" in local time.
pub fn local_clock(ts: u64) -> String {
    Local.timestamp_opt(ts as i64, 0).single().map_or_else(String::new, |t| t.format("%H:%M").to_string())
}

/// "Sat 21 Nov" in local time.
pub fn local_day(ts: u64) -> String {
    Local.timestamp_opt(ts as i64, 0).single().map_or_else(String::new, |t| t.format("%a %-d %b").to_string())
}

/// "At 04:00 on Sunday" style reading of an expression.
pub fn describe(expr: &str) -> Result<String, String> {
    let d = parse_cron(expr)?.describe().trim_end_matches('.').to_owned();
    // "At every 5 minutes" → "Every 5 minutes"; a plain daily time → "Every day at 05:00".
    let d = match d.strip_prefix("At every ") {
        Some(rest) => format!("Every {rest}"),
        None => d,
    };
    let fields: Vec<&str> = expr.split_whitespace().collect();
    let daily = fields.len() == 5 && fields[2..] == ["*", "*", "*"] && fields[..2].iter().all(|f| f.chars().all(|c| c.is_ascii_digit()));
    Ok(match d.strip_prefix("At ") {
        Some(time) if daily => format!("Every day at {time}"),
        _ => d,
    })
}

/// Whether a host can be managed unattended (no password from anyone):
/// key login works and it either logs in as root or has passwordless sudo.
/// `Err` says why not.
pub fn unattended(host: &Host, health: Option<&HostHealth>) -> Result<(), String> {
    let Some(h) = health else { return Err("Not checked yet".into()) };
    match h.status {
        Status::AuthFailed => return Err("Key refused".into()),
        Status::Unreachable => return Err("Unreachable".into()),
        Status::HostKeyChanged => return Err("Host key changed".into()),
        Status::HostKeyUnknown => return Err("Unknown host key".into()),
        Status::Error => return Err("Last check failed".into()),
        Status::Ok | Status::Degraded => {}
    }
    let root = host.ansible_user.as_deref().unwrap_or("root") == "root";
    match h.privilege {
        _ if root => Ok(()),
        Some(Privilege::PasswordlessSudo) | Some(Privilege::Root) => Ok(()),
        Some(Privilege::NeedsPassword) => Err("Needs a sudo password".into()),
        None => Err("Sudo not checked yet".into()),
    }
}

/// The hosts a schedule covers right now (named hosts plus group members).
pub fn members<'a>(s: &Schedule, hosts: &'a [Host]) -> Vec<&'a Host> {
    hosts.iter().filter(|h| s.hosts.contains(&h.ip) || h.groups.iter().any(|g| s.groups.contains(g))).collect()
}

/// Yggdrasil's own recurring jobs, shown above your schedules ("Built in").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemJob {
    /// The health check of every host.
    Health,
    /// A full ABOM scan of every host, then the vulnerability check.
    Vulns,
}

impl SystemJob {
    pub const ALL: [SystemJob; 2] = [SystemJob::Health, SystemJob::Vulns];

    pub fn label(self) -> &'static str {
        match self {
            SystemJob::Health => "Health checks",
            SystemJob::Vulns => "Vulnerability check",
        }
    }

    pub fn about(self) -> &'static str {
        match self {
            SystemJob::Health => "Checks every host: reachable, disks, memory, load, login (one SSH login each, about a second).",
            SystemJob::Vulns => "A full ABOM scan of every host, then Fedora's advisories and OSV.dev, then the watched certificates (about a minute). Fills the Security page.",
        }
    }

    /// Its timing on a fresh install.
    pub fn default_cron(self) -> &'static str {
        match self {
            SystemJob::Health => "*/5 * * * *",
            SystemJob::Vulns => "0 5 * * *",
        }
    }

    /// The old environment setting it replaces (only read until timings are saved).
    pub fn env(self) -> &'static str {
        match self {
            SystemJob::Health => "YGG_HEALTH_INTERVAL",
            SystemJob::Vulns => "YGG_VULN_INTERVAL",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            SystemJob::Health => "health",
            SystemJob::Vulns => "vulns",
        }
    }
}

/// When a built-in job runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemTiming {
    pub enabled: bool,
    /// 5-field cron, local time, like your own schedules.
    pub cron: String,
}

/// Both built-in jobs' timings, stored under [`SYSTEM_SETTING`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSchedules {
    pub health: SystemTiming,
    pub vulns: SystemTiming,
}

pub const SYSTEM_SETTING: &str = "system_schedules";

impl Default for SystemSchedules {
    fn default() -> Self {
        let t = |j: SystemJob| SystemTiming { enabled: true, cron: j.default_cron().into() };
        SystemSchedules { health: t(SystemJob::Health), vulns: t(SystemJob::Vulns) }
    }
}

impl SystemSchedules {
    pub fn get(&self, job: SystemJob) -> &SystemTiming {
        match job {
            SystemJob::Health => &self.health,
            SystemJob::Vulns => &self.vulns,
        }
    }

    pub fn set(&mut self, job: SystemJob, timing: SystemTiming) {
        match job {
            SystemJob::Health => self.health = timing,
            SystemJob::Vulns => self.vulns = timing,
        }
    }

    /// For an install that hasn't saved timings yet: from the old environment
    /// settings (seconds between runs), so nothing changes on upgrade.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut s = SystemSchedules::default();
        for job in SystemJob::ALL {
            if let Some(secs) = get(job.env()).and_then(|v| v.trim().parse::<u64>().ok()) {
                s.set(job, from_interval(secs, job.default_cron()));
            }
        }
        s
    }
}

/// Seconds between runs as a timing: 0 = off; whole minutes or hours that
/// divide evenly become `*/n`; anything else keeps the default.
pub fn from_interval(secs: u64, default_cron: &str) -> SystemTiming {
    if secs == 0 {
        return SystemTiming { enabled: false, cron: default_cron.into() };
    }
    let cron = match (secs % 60, secs / 60) {
        (0, m) if m > 0 && m < 60 && 60 % m == 0 => format!("*/{m} * * * *"),
        (0, 60) => "0 * * * *".into(),
        (0, m) if m % 60 == 0 && m / 60 < 24 && 24 % (m / 60) == 0 => format!("0 */{} * * *", m / 60),
        _ => default_cron.into(),
    };
    SystemTiming { enabled: true, cron }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_date_is_its_midnight_and_a_day_ends_at_the_next() {
        let now = Local.with_ymd_and_hms(2026, 12, 15, 13, 30, 0).unwrap().timestamp() as u64;
        let midnight = |d: u32| Local.with_ymd_and_hms(2026, 12, d, 0, 0, 0).unwrap().timestamp() as u64;
        assert_eq!(local_date_start("2026-12-14", now), Some(midnight(14)));
        assert_eq!(local_date_start("today", now), Some(midnight(15)));
        assert_eq!(local_date_start("yesterday", now), Some(midnight(14)));
        assert_eq!(local_date_start("14 Dec", now), None);
        assert_eq!(local_day_end(midnight(14)), midnight(15));
    }

    #[test]
    fn built_in_timings() {
        assert_eq!(from_interval(300, "x").cron, "*/5 * * * *");
        assert_eq!(from_interval(3600, "x").cron, "0 * * * *");
        assert_eq!(from_interval(6 * 3600, "x").cron, "0 */6 * * *");
        assert_eq!(from_interval(86_400, "0 5 * * *").cron, "0 5 * * *", "daily: the default time");
        assert!(!from_interval(0, "x").enabled);
        let s = SystemSchedules::from_env(|k| (k == "YGG_HEALTH_INTERVAL").then(|| "600".into()));
        assert_eq!(s.health.cron, "*/10 * * * *");
        assert_eq!(s.vulns, SystemSchedules::default().vulns);
        for job in SystemJob::ALL {
            assert!(parse_cron(job.default_cron()).is_ok());
            assert!(describe(job.default_cron()).is_ok());
        }
        assert_eq!(describe("*/5 * * * *").unwrap(), "Every 5 minutes");
        assert_eq!(describe("0 5 * * *").unwrap(), "Every day at 05:00");
        assert!(describe("0 4 * * 0,3").unwrap().starts_with("At 04:00"), "other forms as they were");
    }

    fn health(status: Status, privilege: Option<Privilege>) -> HostHealth {
        HostHealth {
            ip: "10.0.0.1".parse().unwrap(),
            status,
            detail: None,
            checked_at: 0,
            last_seen: None,
            latency_ms: None,
            uptime_secs: None,
            load: None,
            cpus: None,
            container: None,
            memory: None,
            privilege,
            filesystems: vec![],
            accepted: None,
        }
    }

    #[test]
    fn cron() {
        assert!(parse_cron("0 4 * * 0").is_ok());
        assert!(parse_cron("0 4 * *").is_err(), "4 fields");
        assert!(parse_cron("61 4 * * 0").is_err(), "minute out of range");
        // 2026-11-18 12:00 local -> next "0 4 * * *" is 04:00 the next day.
        let noon = Local.with_ymd_and_hms(2026, 11, 18, 12, 0, 0).unwrap().timestamp() as u64;
        let next = next_fire("0 4 * * *", noon).unwrap().unwrap();
        assert_eq!(next, Local.with_ymd_and_hms(2026, 11, 19, 4, 0, 0).unwrap().timestamp() as u64);
        assert!(describe("0 4 * * 0").unwrap().contains("04:00") || describe("0 4 * * 0").unwrap().to_lowercase().contains("4"));
    }

    #[test]
    fn who_can_run_unattended() {
        let mut root = Host::new("10.0.0.1".parse().unwrap());
        root.ansible_user = Some("root".into());
        let mut user = root.clone();
        user.ansible_user = Some("ops".into());

        assert!(unattended(&root, Some(&health(Status::Ok, None))).is_ok(), "root with a working key");
        assert!(unattended(&root, Some(&health(Status::Degraded, None))).is_ok(), "low disk still logs in");
        assert_eq!(unattended(&root, None), Err("Not checked yet".into()));
        assert_eq!(unattended(&root, Some(&health(Status::AuthFailed, None))), Err("Key refused".into()));
        assert_eq!(
            unattended(&user, Some(&health(Status::Ok, Some(Privilege::NeedsPassword)))),
            Err("Needs a sudo password".into())
        );
        assert!(unattended(&user, Some(&health(Status::Ok, Some(Privilege::PasswordlessSudo)))).is_ok());
    }
}
