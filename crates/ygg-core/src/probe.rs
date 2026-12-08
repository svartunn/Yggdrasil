//! Probes (ADR 0011): what one reports, and where it runs.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Host;

/// Settings key: each probe's schedule, by its name (`BTreeMap<String, ProbeSchedule>`).
pub const SCHEDULES_SETTING: &str = "probe_schedules";

/// The most a probe may print for one reading.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// Where a probe runs: these hosts plus every member of these groups. A new
/// probe has none, since nothing is assumed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSchedule {
    #[serde(default)]
    pub hosts: BTreeSet<IpAddr>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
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
