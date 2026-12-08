//! Probes (ADR 0011): what one reports, and where it runs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Host;

/// Settings key: each probe's schedule, by its name (`BTreeMap<String, ProbeSchedule>`).
pub const SCHEDULES_SETTING: &str = "probe_schedules";

/// The most a probe may print for one reading.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// Where and how often a probe runs: these hosts plus every member of these
/// groups. A new probe has none, since nothing is assumed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSchedule {
    #[serde(default)]
    pub hosts: BTreeSet<IpAddr>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
    /// How often it runs, in seconds; `None`: as its header suggests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_secs: Option<u64>,
    /// Turned off: it doesn't run on its own (Check now still does).
    #[serde(default)]
    pub off: bool,
}

/// How often a probe may run: between 1 minute and 24 hours.
pub const EVERY_RANGE: std::ops::RangeInclusive<u64> = 60..=86_400;

/// `30s`, `15m`, `1h`: in seconds.
pub fn parse_duration(text: &str) -> Option<u64> {
    let text = text.trim();
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = number.parse().ok()?;
    match unit.trim() {
        "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        _ => None,
    }
}

/// How a probe's last round went: when, and how many of its hosts answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastRound {
    /// When its last reading came in (Unix seconds).
    pub at: u64,
    pub answered: u32,
    pub of: u32,
}

impl LastRound {
    /// From a probe's latest readings, which are its last round's.
    pub fn of(readings: &[Reading]) -> Option<LastRound> {
        let at = readings.iter().map(|r| r.at).max()?;
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Some(LastRound { at, answered: count(readings.iter().filter(|r| r.values.is_some()).count()), of: count(readings.len()) })
    }
}

impl ProbeSchedule {
    /// The hosts it runs on, in the inventory's order.
    pub fn members<'a>(&self, hosts: &'a [Host]) -> Vec<&'a Host> {
        hosts.iter().filter(|h| self.hosts.contains(&h.ip) || h.groups.iter().any(|g| self.groups.contains(g))).collect()
    }
}

/// What one probe reported from one host at one time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reading {
    /// The probe's name in the list.
    pub probe: String,
    pub ip: IpAddr,
    /// When it finished (Unix seconds).
    pub at: u64,
    /// How long it took.
    pub took_ms: u64,
    /// What it printed, when it answered: one JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<serde_json::Map<String, serde_json::Value>>,
    /// Why it didn't answer, when it didn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The numbers in a reading's values, which are all its history keeps:
/// top-level JSON numbers only (text, lists and nested objects stay in the
/// latest reading).
pub fn numbers(values: &serde_json::Map<String, serde_json::Value>) -> BTreeMap<String, f64> {
    values.iter().filter_map(|(name, v)| v.as_f64().map(|n| (name.clone(), n))).collect()
}

/// One value on one host over one hour, summed so it can be averaged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Sum {
    pub sum: f64,
    pub count: u32,
}

/// A point on a value's history: one reading's number, or (past 30 days) an
/// hour's average, at the start of the hour.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Point {
    pub at: u64,
    pub ip: IpAddr,
    pub value: f64,
}
