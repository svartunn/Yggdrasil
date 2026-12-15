//! Persistent state in a single redb file (pure Rust, ACID).
//!
//! Values are stored as JSON so records stay readable when debugging and
//! new optional fields can be added without migrations.
//! redb allows one process to open the file at a time; once the service exists,
//! it owns the database and everything else talks to the service.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle};
use serde::Serialize;
use serde::de::DeserializeOwned;
use ygg_core::abom::{Abom, AbomSummary};
use ygg_core::health::HostHealth;
use ygg_core::probe::{Point, Reading, Sum};
use ygg_core::run::{RunEvent, RunId, RunRecord, RunStatus};
use ygg_core::schedule::{Schedule, ScheduleId};
use ygg_core::{Group, Host};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const HOSTS: TableDefinition<&str, &[u8]> = TableDefinition::new("hosts");
const GROUPS: TableDefinition<&str, &[u8]> = TableDefinition::new("groups");
/// Latest health check result per host, keyed by IP.
const HEALTH: TableDefinition<&str, &[u8]> = TableDefinition::new("health");
/// Every health check, reduced (`history::Sample`), keyed by (checked at, IP);
/// kept `history::KEEP_SECS`. Time first, so pruning is one range.
const HEALTH_HISTORY: TableDefinition<(u64, &str), &[u8]> = TableDefinition::new("health_history");
/// Checks older than that, one `history::Hourly` per host per hour, keyed by
/// (hour start, IP); kept `history::KEEP_HOURLY_SECS`.
const HEALTH_HOURLY: TableDefinition<(u64, &str), &[u8]> = TableDefinition::new("health_hourly");

/// Run records, keyed by run id.
const RUNS: TableDefinition<u64, &[u8]> = TableDefinition::new("runs");
/// Run event logs, keyed by (run id, sequence number).
const RUN_EVENTS: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("run_events");
/// Small JSON settings, keyed by name.
const SETTINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("settings");
/// Scheduled tasks, keyed by schedule id.
const SCHEDULES: TableDefinition<u64, &[u8]> = TableDefinition::new("schedules");
/// Latest ABOM scan per host, keyed by IP.
const ABOM: TableDefinition<&str, &[u8]> = TableDefinition::new("abom");

/// Latest vulnerability check per host (`HostVulns`), keyed by IP.
const VULNS: TableDefinition<&str, &[u8]> = TableDefinition::new("vulns");
/// OSV.dev records already fetched (trimmed `OsvRecord`), keyed by id; refetched
/// only when OSV says they changed.
const OSV: TableDefinition<&str, &[u8]> = TableDefinition::new("osv");
/// (probe, ip) → `Reading` JSON: each probe's latest reading from each of its hosts.
const PROBE_READINGS: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("probe_readings");
/// (probe, at, ip) → `{name: number}`: every reading's numbers, kept 30 days.
const PROBE_HISTORY: TableDefinition<(&str, u64, &str), &[u8]> = TableDefinition::new("probe_history");
/// (probe, hour start, ip) → `{name: Sum}`: older readings, one per host per hour, kept a year.
const PROBE_HOURLY: TableDefinition<(&str, u64, &str), &[u8]> = TableDefinition::new("probe_hourly");

/// Bump when stored data needs migrating; `open` runs migrations up to this.
/// Kept under `schema` in `meta`. (Builds before the first release numbered it
/// 1–8 under `schema_version`; every one of those is this one's tables or
/// fewer, so `open` makes them this version.)
const SCHEMA_VERSION: u64 = 2;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database: {0}")]
    Db(#[from] redb::Error),
    #[error("corrupt record `{key}` in {table}: {source}")]
    Corrupt { table: String, key: String, source: serde_json::Error },
    #[error("database schema v{found} is newer than this build supports (v{SCHEMA_VERSION})")]
    TooNew { found: u64 },
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

// redb splits its errors into many types; funnel them all into `redb::Error`.
macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for Error {
            fn from(e: $t) -> Self { Error::Db(e.into()) }
        }
    )*};
}
from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreStats {
    pub schema_version: u64,
    pub hosts: u64,
    pub groups: u64,
    pub health_records: u64,
    pub runs: u64,
    pub run_events: u64,
}

pub struct Store {
    db: Database,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.exists()) {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let store = Self { db: Database::create(path)? };
        // Only the owner may read it, however it was created.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut meta = tx.open_table(META)?;
            let found = meta.get("schema")?.map(|v| v.value()).unwrap_or(0);
            if found > SCHEMA_VERSION {
                return Err(Error::TooNew { found });
            }
            // v1: every table. A new database, or one from a build before the
            // first release (`schema_version`, which only ever added tables),
            // gets the ones it lacks.
            tx.open_table(HOSTS)?;
            tx.open_table(GROUPS)?;
            tx.open_table(HEALTH)?;
            tx.open_table(RUNS)?;
            tx.open_table(RUN_EVENTS)?;
            tx.open_table(SETTINGS)?;
            tx.open_table(SCHEDULES)?;
            tx.open_table(ABOM)?;
            tx.open_table(VULNS)?;
            tx.open_table(OSV)?;
            tx.open_table(HEALTH_HISTORY)?;
            tx.open_table(HEALTH_HOURLY)?;
            // v2: probes' readings and their history.
            tx.open_table(PROBE_READINGS)?;
            tx.open_table(PROBE_HISTORY)?;
            tx.open_table(PROBE_HOURLY)?;
            meta.remove("schema_version")?;
            meta.insert("schema", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn put<T: Serialize>(&self, table: TableDefinition<&str, &[u8]>, key: &str, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec(value).expect("domain types always serialize");
        let tx = self.db.begin_write()?;
        tx.open_table(table)?.insert(key, bytes.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    fn get<T: DeserializeOwned>(&self, table: TableDefinition<&str, &[u8]>, key: &str) -> Result<Option<T>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(table)?;
        t.get(key)?
            .map(|v| decode(table.name(), key, v.value()))
            .transpose()
    }

    fn all<T: DeserializeOwned>(&self, table: TableDefinition<&str, &[u8]>) -> Result<Vec<T>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(table)?;
        let mut out = Vec::new();
        for entry in t.iter()? {
            let (k, v) = entry?;
            out.push(decode(table.name(), k.value(), v.value())?);
        }
        Ok(out)
    }

    fn delete(&self, table: TableDefinition<&str, &[u8]>, key: &str) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let existed = tx.open_table(table)?.remove(key)?.is_some();
        tx.commit()?;
        Ok(existed)
    }

    // ---- hosts ----

    pub fn put_host(&self, host: &Host) -> Result<()> {
        self.put(HOSTS, &host.inventory_name(), host)
    }

    pub fn host(&self, ip: IpAddr) -> Result<Option<Host>> {
        self.get(HOSTS, &ip.to_string())
    }

    /// All hosts, sorted by IP (numerically, so .9 comes before .10).
    pub fn hosts(&self) -> Result<Vec<Host>> {
        let mut hosts: Vec<Host> = self.all(HOSTS)?;
        hosts.sort_by_key(|h| h.ip);
        Ok(hosts)
    }

    /// Removes the host, its health record and history, and its ABOM.
    pub fn remove_host(&self, ip: IpAddr) -> Result<bool> {
        self.delete(HEALTH, &ip.to_string())?;
        let key = ip.to_string();
        let tx = self.db.begin_write()?;
        tx.open_table(HEALTH_HISTORY)?.retain(|(_, k), _| k != key.as_str())?;
        tx.open_table(HEALTH_HOURLY)?.retain(|(_, k), _| k != key.as_str())?;
        tx.open_table(PROBE_READINGS)?.retain(|(_, k), _| k != key.as_str())?;
        tx.open_table(PROBE_HISTORY)?.retain(|(_, _, k), _| k != key.as_str())?;
        tx.open_table(PROBE_HOURLY)?.retain(|(_, _, k), _| k != key.as_str())?;
        tx.commit()?;
        self.delete(ABOM, &ip.to_string())?;
        self.delete(VULNS, &ip.to_string())?;
        self.delete(HOSTS, &ip.to_string())
    }

    // ---- probes ----

    /// A probe's round: its readings take the place of every earlier one (so
    /// hosts it no longer runs on drop out), and their numbers join its history.
    pub fn replace_readings(&self, probe: &str, readings: &[Reading]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut latest = tx.open_table(PROBE_READINGS)?;
            let mut history = tx.open_table(PROBE_HISTORY)?;
            latest.retain(|(p, _), _| p != probe)?;
            for r in readings {
                let ip = r.ip.to_string();
                let bytes = serde_json::to_vec(r).expect("domain types always serialize");
                latest.insert((probe, ip.as_str()), bytes.as_slice())?;
                let numbers = r.values.as_ref().map(ygg_core::probe::numbers).unwrap_or_default();
                if !numbers.is_empty() {
                    let bytes = serde_json::to_vec(&numbers).expect("numbers always serialize");
                    history.insert((probe, r.at, ip.as_str()), bytes.as_slice())?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Everything kept about a probe: its readings and its history.
    pub fn forget_probe(&self, probe: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(PROBE_READINGS)?.retain(|(p, _), _| p != probe)?;
        tx.open_table(PROBE_HISTORY)?.retain(|(p, _, _), _| p != probe)?;
        tx.open_table(PROBE_HOURLY)?.retain(|(p, _, _), _| p != probe)?;
        tx.commit()?;
        Ok(())
    }

    /// A probe's history: numbers from before `before` become one sum per host
    /// per hour, and hours before `hourly_before` go (ADR 0004's spans).
    pub fn roll_up_probe_history(&self, probe: &str, before: u64, hourly_before: u64) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut raw = tx.open_table(PROBE_HISTORY)?;
            let mut hours: BTreeMap<(u64, String), BTreeMap<String, Sum>> = Default::default();
            for row in raw.range((probe, 0, "")..(probe, before, ""))? {
                let (k, v) = row?;
                let (_, at, ip) = k.value();
                let Ok(numbers) = serde_json::from_slice::<BTreeMap<String, f64>>(v.value()) else { continue };
                let hour = hours.entry((at / 3600 * 3600, ip.to_owned())).or_default();
                for (name, n) in numbers {
                    let s = hour.entry(name).or_default();
                    s.sum += n;
                    s.count += 1;
                }
            }
            let mut hourly = tx.open_table(PROBE_HOURLY)?;
            for ((at, ip), sums) in hours {
                let key = (probe, at, ip.as_str());
                let mut merged: BTreeMap<String, Sum> = hourly.get(key)?.and_then(|v| serde_json::from_slice(v.value()).ok()).unwrap_or_default();
                for (name, s) in sums {
                    let m = merged.entry(name).or_default();
                    m.sum += s.sum;
                    m.count += s.count;
                }
                let bytes = serde_json::to_vec(&merged).expect("sums always serialize");
                hourly.insert(key, bytes.as_slice())?;
            }
            raw.retain_in((probe, 0, "")..(probe, before, ""), |_, _| false)?;
            hourly.retain_in((probe, 0, "")..(probe, hourly_before, ""), |_, _| false)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// One of a probe's values since `since`, by time: hourly averages for the
    /// older part, then each reading's number.
    pub fn probe_history(&self, probe: &str, value: &str, since: u64) -> Result<Vec<Point>> {
        let tx = self.db.begin_read()?;
        let mut points = Vec::new();
        for row in tx.open_table(PROBE_HOURLY)?.range((probe, since / 3600 * 3600, "")..=(probe, u64::MAX, "\u{10FFFF}"))? {
            let (k, v) = row?;
            let (_, at, ip) = k.value();
            let sums: BTreeMap<String, Sum> = decode(PROBE_HOURLY.name(), ip, v.value())?;
            if let (Some(s), Ok(ip)) = (sums.get(value).filter(|s| s.count > 0), ip.parse()) {
                points.push(Point { at, ip, value: s.sum / f64::from(s.count) });
            }
        }
        for row in tx.open_table(PROBE_HISTORY)?.range((probe, since, "")..=(probe, u64::MAX, "\u{10FFFF}"))? {
            let (k, v) = row?;
            let (_, at, ip) = k.value();
            let numbers: BTreeMap<String, f64> = decode(PROBE_HISTORY.name(), ip, v.value())?;
            if let (Some(n), Ok(ip)) = (numbers.get(value), ip.parse()) {
                points.push(Point { at, ip, value: *n });
            }
        }
        points.sort_by_key(|p| (p.at, p.ip));
        Ok(points)
    }

    /// A probe's latest reading from each host, by host.
    pub fn readings(&self, probe: &str) -> Result<Vec<Reading>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(PROBE_READINGS)?;
        let mut out = Vec::new();
        for entry in t.range((probe, "")..)? {
            let (k, v) = entry?;
            let (p, ip) = k.value();
            if p != probe {
                break;
            }
            out.push(decode(PROBE_READINGS.name(), ip, v.value())?);
        }
        Ok(out)
    }

    // ---- health ----

    /// Stores the latest result and adds it to the history, together. A
    /// missed check during `maintenance` (a run rebooting the host) is
    /// recorded as such; an answered one isn't.
    pub fn put_health(&self, health: &HostHealth, maintenance: Option<ygg_core::run::RunId>) -> Result<()> {
        let key = health.ip.to_string();
        let mut sample = ygg_core::history::Sample::of(health);
        sample.maintenance = maintenance.filter(|_| !sample.up);
        let sample = serde_json::to_vec(&sample).expect("domain types always serialize");
        let record = serde_json::to_vec(health).expect("domain types always serialize");
        let tx = self.db.begin_write()?;
        {
            tx.open_table(HEALTH)?.insert(key.as_str(), record.as_slice())?;
            tx.open_table(HEALTH_HISTORY)?.insert((health.checked_at, key.as_str()), sample.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// History rows checked at or after `since`: (checked at, ip, sample).
    pub fn health_history_since(&self, since: u64) -> Result<Vec<(u64, IpAddr, ygg_core::history::Sample)>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(HEALTH_HISTORY)?;
        let mut out = Vec::new();
        for row in table.range((since, "")..)? {
            let (k, v) = row?;
            let (at, ip) = k.value();
            // A row that doesn't read (a newer format) is skipped, not fatal.
            if let (Ok(ip), Ok(s)) = (ip.parse(), serde_json::from_slice(v.value())) {
                out.push((at, ip, s));
            }
        }
        Ok(out)
    }

    /// Hourly summaries from `since` on: (hour start, ip, summary).
    pub fn health_hourly_since(&self, since: u64) -> Result<Vec<(u64, IpAddr, ygg_core::history::Hourly)>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(HEALTH_HOURLY)?;
        let mut out = Vec::new();
        for row in table.range((since, "")..)? {
            let (k, v) = row?;
            let (at, ip) = k.value();
            if let (Ok(ip), Ok(h)) = (ip.parse(), serde_json::from_slice(v.value())) {
                out.push((at, ip, h));
            }
        }
        Ok(out)
    }

    /// Rolls checks from before `before` into hourly summaries (merging into an
    /// hour already summarised), drops those checks, and drops summaries from
    /// before `hourly_before`. Returns (checks rolled up, summaries dropped).
    pub fn roll_up_health_history(&self, before: u64, hourly_before: u64) -> Result<(u64, u64)> {
        use ygg_core::history::Hourly;
        let tx = self.db.begin_write()?;
        let (mut rolled, mut dropped) = (0, 0);
        {
            let mut raw = tx.open_table(HEALTH_HISTORY)?;
            let mut old = Vec::new();
            for row in raw.range((0, "")..(before, ""))? {
                let (k, v) = row?;
                let (at, ip) = k.value();
                if let (Ok(ip), Ok(s)) = (ip.parse(), serde_json::from_slice(v.value())) {
                    old.push((at, ip, s));
                }
            }
            let mut hourly = tx.open_table(HEALTH_HOURLY)?;
            for ((at, ip), h) in ygg_core::history::roll_up(&old) {
                let key = ip.to_string();
                let mut merged: Hourly = hourly.get((at, key.as_str()))?.and_then(|v| serde_json::from_slice(v.value()).ok()).unwrap_or_default();
                merged.merge(&h);
                let bytes = serde_json::to_vec(&merged).expect("domain types always serialize");
                hourly.insert((at, key.as_str()), bytes.as_slice())?;
            }
            raw.retain_in((0, "")..(before, ""), |_, _| {
                rolled += 1;
                false
            })?;
            hourly.retain_in((0, "")..(hourly_before, ""), |_, _| {
                dropped += 1;
                false
            })?;
        }
        tx.commit()?;
        Ok((rolled, dropped))
    }

    pub fn health(&self, ip: IpAddr) -> Result<Option<HostHealth>> {
        self.get(HEALTH, &ip.to_string())
    }

    /// Latest result for every host, sorted by IP.
    pub fn health_all(&self) -> Result<Vec<HostHealth>> {
        let mut all: Vec<HostHealth> = self.all(HEALTH)?;
        all.sort_by_key(|h| h.ip);
        Ok(all)
    }

    // ---- runs ----

    /// Allocates the next run id (1, 2, 3, ...).
    pub fn next_run_id(&self) -> Result<RunId> {
        let tx = self.db.begin_write()?;
        let id = {
            let mut meta = tx.open_table(META)?;
            let id = meta.get("next_run_id")?.map(|v| v.value()).unwrap_or(1);
            meta.insert("next_run_id", id + 1)?;
            id
        };
        tx.commit()?;
        Ok(id)
    }

    pub fn put_run(&self, run: &RunRecord) -> Result<()> {
        let bytes = serde_json::to_vec(run).expect("domain types always serialize");
        let tx = self.db.begin_write()?;
        tx.open_table(RUNS)?.insert(run.id, bytes.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    pub fn run(&self, id: RunId) -> Result<Option<RunRecord>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(RUNS)?;
        t.get(id)?.map(|v| decode("runs", &id.to_string(), v.value())).transpose()
    }

    /// Most recent runs first.
    pub fn runs(&self, limit: usize) -> Result<Vec<RunRecord>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(RUNS)?;
        let mut out = Vec::new();
        for entry in t.iter()?.rev().take(limit) {
            let (k, v) = entry?;
            out.push(decode("runs", &k.value().to_string(), v.value())?);
        }
        Ok(out)
    }

    /// Runs started from `from` until before `to`, oldest first.
    pub fn runs_started(&self, from: u64, to: u64) -> Result<Vec<RunRecord>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(RUNS)?;
        let mut out = Vec::new();
        // Newest first; ids follow start times, give or take runs started together.
        for entry in t.iter()?.rev() {
            let (k, v) = entry?;
            let r: RunRecord = decode("runs", &k.value().to_string(), v.value())?;
            if r.started_at + 3_600 < from {
                break;
            }
            if (from..to).contains(&r.started_at) {
                out.push(r);
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Appends events to a run's log, numbering them from `first_seq`.
    pub fn append_run_events(&self, id: RunId, first_seq: u64, events: &[RunEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(RUN_EVENTS)?;
            for (i, ev) in events.iter().enumerate() {
                let bytes = serde_json::to_vec(ev).expect("domain types always serialize");
                t.insert((id, first_seq + i as u64), bytes.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn run_events(&self, id: RunId) -> Result<Vec<RunEvent>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(RUN_EVENTS)?;
        let mut out = Vec::new();
        for entry in t.range((id, 0)..=(id, u64::MAX))? {
            let (k, v) = entry?;
            let (_, seq) = k.value();
            out.push(decode("run_events", &format!("{id}/{seq}"), v.value())?);
        }
        Ok(out)
    }

    /// Runs whose log, name or limit contains `needle` (any case), newest first.
    pub fn search_runs(&self, needle: &str) -> Result<Vec<RunId>> {
        let needle = needle.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        let has = |t: &str| t.to_lowercase().contains(&needle);
        let mut found = std::collections::BTreeSet::new();
        let tx = self.db.begin_read()?;
        for entry in tx.open_table(RUNS)?.iter()? {
            let (k, v) = entry?;
            let Ok(r) = serde_json::from_slice::<RunRecord>(v.value()) else { continue };
            if has(&r.kind.label()) || r.options.limit.as_deref().is_some_and(has) || r.options.extra_vars.iter().any(|e| has(e)) {
                found.insert(k.value());
            }
        }
        for entry in tx.open_table(RUN_EVENTS)?.iter()? {
            let (k, v) = entry?;
            let (run, _) = k.value();
            if found.contains(&run) {
                continue;
            }
            let Ok(ev) = serde_json::from_slice::<RunEvent>(v.value()) else { continue };
            let hit = match &ev {
                RunEvent::PlayStart { name } | RunEvent::TaskStart { name } => has(name),
                RunEvent::HostResult { host, task, msg, output, .. } => {
                    has(host) || has(task) || msg.as_deref().is_some_and(has) || output.as_deref().is_some_and(has)
                }
                RunEvent::Output { line } => has(line),
                RunEvent::Finished { .. } => false,
            };
            if hit {
                found.insert(run);
            }
        }
        Ok(found.into_iter().rev().collect())
    }

    /// Marks runs left `Running` by a previous service process as errored.
    /// Called once at startup. Returns how many were fixed up.
    pub fn mark_interrupted_runs(&self, now: u64) -> Result<usize> {
        let interrupted: Vec<RunRecord> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(RUNS)?;
            let mut v = Vec::new();
            for entry in t.iter()? {
                let (k, val) = entry?;
                let run: RunRecord = decode("runs", &k.value().to_string(), val.value())?;
                if run.status == RunStatus::Running {
                    v.push(run);
                }
            }
            v
        };
        for mut run in interrupted.iter().cloned() {
            run.status = RunStatus::Error;
            run.finished_at = Some(now);
            run.error = Some("the service stopped while this run was in progress".into());
            self.put_run(&run)?;
        }
        Ok(interrupted.len())
    }

    /// Marks finished runs where only some hosts failed as `Partial` (runs from
    /// before that status existed were all called `Failed`). Returns how many changed.
    pub fn reclassify_partial_runs(&self) -> Result<usize> {
        let partial: Vec<RunRecord> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(RUNS)?;
            let mut v = Vec::new();
            for entry in t.iter()? {
                let (k, val) = entry?;
                let run: RunRecord = decode("runs", &k.value().to_string(), val.value())?;
                if run.status == RunStatus::Failed && run.is_partial() {
                    v.push(run);
                }
            }
            v
        };
        for mut run in partial.iter().cloned() {
            run.status = RunStatus::Partial;
            self.put_run(&run)?;
        }
        Ok(partial.len())
    }

    // ---- ABOM ----

    pub fn put_abom(&self, abom: &Abom) -> Result<()> {
        self.put(ABOM, &abom.ip.to_string(), abom)
    }

    pub fn abom(&self, ip: IpAddr) -> Result<Option<Abom>> {
        self.get(ABOM, &ip.to_string())
    }

    /// Every host whose latest ABOM found Docker.
    pub fn docker_hosts(&self) -> Result<Vec<ygg_core::docker::DockerHost>> {
        let all: Vec<Abom> = self.all(ABOM)?;
        let mut out: Vec<_> = all
            .into_iter()
            .filter_map(|a| {
                // A host the latest scan didn't reach shows why, beside what Docker had then.
                let scan_error = a.unreached.map(|u| u.error).or(a.error);
                Some(ygg_core::docker::DockerHost { ip: a.ip, scanned_at: a.scanned_at, scan_error, docker: a.docker? })
            })
            .filter(|h| !h.docker.unused())
            .collect();
        out.sort_by_key(|h| h.ip);
        Ok(out)
    }

    /// Stops remembering a Compose project that has no containers left.
    /// Returns whether it was forgotten.
    pub fn forget_compose(&self, ip: IpAddr, project: &str) -> Result<bool> {
        let Some(mut abom) = self.abom(ip)? else { return Ok(false) };
        let Some(docker) = &mut abom.docker else { return Ok(false) };
        if docker.containers_of(project).next().is_some() {
            return Ok(false);
        }
        let before = docker.projects.len();
        docker.projects.retain(|p| p.name != project);
        let forgot = docker.projects.len() != before;
        if forgot {
            self.put_abom(&abom)?;
        }
        Ok(forgot)
    }

    /// Stores what health-docker-containers.yaml found about a host's images,
    /// replacing the last check. `false` if the host has no Docker data yet.
    pub fn put_image_checks(&self, ip: IpAddr, checks: Vec<ygg_core::docker::ImageCheck>, at: u64) -> Result<bool> {
        let Some(mut abom) = self.abom(ip)? else { return Ok(false) };
        let Some(docker) = &mut abom.docker else { return Ok(false) };
        docker.images = checks;
        docker.images_checked_at = Some(at);
        self.put_abom(&abom)?;
        Ok(true)
    }

    /// Every host's latest scan, without package lists, sorted by IP.
    pub fn abom_summaries(&self) -> Result<Vec<AbomSummary>> {
        let all: Vec<Abom> = self.all(ABOM)?;
        let mut out: Vec<AbomSummary> = all.iter().map(Abom::summary).collect();
        out.sort_by_key(|a| a.ip);
        Ok(out)
    }

    // ---- schedules ----

    /// Saves a schedule, giving it an id if it's new (id 0). Returns the id.
    pub fn put_schedule(&self, schedule: &Schedule) -> Result<ScheduleId> {
        let tx = self.db.begin_write()?;
        let id = {
            let mut s = schedule.clone();
            if s.id == 0 {
                let mut meta = tx.open_table(META)?;
                s.id = meta.get("next_schedule_id")?.map(|v| v.value()).unwrap_or(1);
                meta.insert("next_schedule_id", s.id + 1)?;
            }
            let bytes = serde_json::to_vec(&s).expect("domain types always serialize");
            tx.open_table(SCHEDULES)?.insert(s.id, bytes.as_slice())?;
            s.id
        };
        tx.commit()?;
        Ok(id)
    }

    pub fn schedule(&self, id: ScheduleId) -> Result<Option<Schedule>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SCHEDULES)?;
        t.get(id)?.map(|v| decode("schedules", &id.to_string(), v.value())).transpose()
    }

    /// All schedules, oldest first.
    pub fn schedules(&self) -> Result<Vec<Schedule>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SCHEDULES)?;
        let mut out = Vec::new();
        for entry in t.iter()? {
            let (k, v) = entry?;
            out.push(decode("schedules", &k.value().to_string(), v.value())?);
        }
        Ok(out)
    }

    pub fn delete_schedule(&self, id: ScheduleId) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let existed = tx.open_table(SCHEDULES)?.remove(id)?.is_some();
        tx.commit()?;
        Ok(existed)
    }

    // ---- status ----

    /// Row counts and schema version, for the app status page.
    pub fn stats(&self) -> Result<StoreStats> {
        let tx = self.db.begin_read()?;
        Ok(StoreStats {
            schema_version: tx.open_table(META)?.get("schema")?.map(|v| v.value()).unwrap_or(0),
            hosts: tx.open_table(HOSTS)?.len()?,
            groups: tx.open_table(GROUPS)?.len()?,
            health_records: tx.open_table(HEALTH)?.len()?,
            runs: tx.open_table(RUNS)?.len()?,
            run_events: tx.open_table(RUN_EVENTS)?.len()?,
        })
    }

    // ---- settings ----

    // ---- vulnerabilities ----

    pub fn put_vulns(&self, v: &ygg_core::vuln::HostVulns) -> Result<()> {
        self.put(VULNS, &v.ip.to_string(), v)
    }

    pub fn vulns(&self, ip: IpAddr) -> Result<Option<ygg_core::vuln::HostVulns>> {
        self.get(VULNS, &ip.to_string())
    }

    /// Every host's latest check, sorted by IP.
    pub fn vulns_all(&self) -> Result<Vec<ygg_core::vuln::HostVulns>> {
        let mut all: Vec<ygg_core::vuln::HostVulns> = self.all(VULNS)?;
        all.sort_by_key(|v| v.ip);
        Ok(all)
    }

    /// The cached OSV.dev records among `ids`.
    pub fn osv_records(&self, ids: &[String]) -> Result<Vec<ygg_core::vuln::OsvRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(OSV)?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(v) = table.get(id.as_str())?
                && let Ok(r) = serde_json::from_slice(v.value())
            {
                out.push(r);
            }
        }
        Ok(out)
    }

    /// Stores fetched OSV.dev records, all in one write.
    pub fn put_osv_records(&self, records: &[ygg_core::vuln::OsvRecord]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(OSV)?;
            for r in records {
                let bytes = serde_json::to_vec(r).expect("domain types always serialize");
                table.insert(r.id.as_str(), bytes.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn setting<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        self.get(SETTINGS, key)
    }

    pub fn put_setting<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.put(SETTINGS, key, value)
    }

    // ---- groups ----

    pub fn put_group(&self, group: &Group) -> Result<()> {
        self.put(GROUPS, &group.name, group)
    }

    pub fn group(&self, name: &str) -> Result<Option<Group>> {
        self.get(GROUPS, name)
    }

    /// All groups, sorted by name.
    pub fn groups(&self) -> Result<Vec<Group>> {
        self.all(GROUPS) // redb iterates keys in order
    }
}

fn decode<T: DeserializeOwned>(table: &str, key: &str, bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|source| Error::Corrupt { table: table.into(), key: key.into(), source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_from_an_earlier_build_opens_as_this_version() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db.redb");
        // As a pre-release build left it: the old key, number 8, and a host.
        {
            let db = Database::create(&path).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(META).unwrap().insert("schema_version", 8u64).unwrap();
            tx.open_table(HOSTS).unwrap().insert("192.0.2.10", br#"{"ip":"192.0.2.10"}"#.as_slice()).unwrap();
            tx.commit().unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.stats().unwrap().schema_version, SCHEMA_VERSION);
        assert_eq!(store.hosts().unwrap().len(), 1, "nothing lost");
        drop(store);
        // As schema 1 left it (the first release): it gains probes' readings.
        {
            let db = Database::create(&path).unwrap();
            let tx = db.begin_write().unwrap();
            tx.delete_table(PROBE_READINGS).unwrap();
            tx.open_table(META).unwrap().insert("schema", 1u64).unwrap();
            tx.commit().unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.stats().unwrap().schema_version, 2);
        let reading = Reading { probe: "uptime".into(), ip: "192.0.2.10".parse().unwrap(), at: 1, took_ms: 2, values: None, error: Some("exited with 1".into()) };
        store.replace_readings("uptime", std::slice::from_ref(&reading)).unwrap();
        assert_eq!(store.readings("uptime").unwrap(), [reading]);
        assert_eq!(store.hosts().unwrap().len(), 1, "nothing lost");
        drop(store);
        // One from a newer build is refused, never read as this version.
        {
            let db = Database::create(&path).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(META).unwrap().insert("schema", 3u64).unwrap();
            tx.commit().unwrap();
        }
        assert!(matches!(Store::open(&path), Err(Error::TooNew { found: 3 })));
    }

    #[test]
    fn hosts_and_groups_persist() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sub/ygg.redb");
        {
            let store = Store::open(&path).unwrap();
            for ip in ["198.51.100.110", "198.51.100.9", "10.0.0.1"] {
                let mut h = Host::new(ip.parse().unwrap());
                h.groups.insert("lan".into());
                store.put_host(&h).unwrap();
            }
            store.put_group(&Group { name: "lan".into(), ..Default::default() }).unwrap();
        }

        // Reopen to prove it hit disk.
        let store = Store::open(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let ips: Vec<String> = store.hosts().unwrap().iter().map(|h| h.ip.to_string()).collect();
        assert_eq!(ips, ["10.0.0.1", "198.51.100.9", "198.51.100.110"]);
        assert_eq!(store.groups().unwrap().len(), 1);

        assert!(store.remove_host("10.0.0.1".parse().unwrap()).unwrap());
        assert!(!store.remove_host("10.0.0.1".parse().unwrap()).unwrap());
        assert!(store.host("10.0.0.1".parse().unwrap()).unwrap().is_none());
    }

    #[test]
    fn runs_and_events() {
        use ygg_core::run::{RunKind, RunOptions};
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();

        let mut ids = Vec::new();
        for _ in 0..3 {
            let id = store.next_run_id().unwrap();
            ids.push(id);
            store
                .put_run(&RunRecord {
                    id,
                    kind: RunKind::Playbook { path: "/x/playbook.yml".into() },
                    options: RunOptions::default(),
                    started_at: 0,
                    finished_at: None,
                    status: RunStatus::Running,
                    exit_code: None,
                    hosts: Default::default(),
                    used_password: false,
                    used_become_password: false,
                    retry_of: None,
                    schedule: None,
                    error: None,
                    not_monitored: Vec::new(),
                    started_by: None,
                })
                .unwrap();
        }
        assert_eq!(ids, [1, 2, 3]);
        let newest: Vec<RunId> = store.runs(2).unwrap().iter().map(|r| r.id).collect();
        assert_eq!(newest, [3, 2]);

        let ev = |n: &str| RunEvent::TaskStart { name: n.into() };
        store.append_run_events(2, 0, &[ev("a"), ev("b")]).unwrap();
        store.append_run_events(2, 2, &[ev("c")]).unwrap();
        store.append_run_events(3, 0, &[ev("other run")]).unwrap();
        assert_eq!(store.run_events(2).unwrap(), [ev("a"), ev("b"), ev("c")]);
        // Searching logs: any case, newest first; the run's name counts too.
        store
            .append_run_events(1, 0, &[RunEvent::Output { line: "Couldn't reach OSV.dev".into() }])
            .unwrap();
        assert_eq!(store.search_runs("osv.DEV").unwrap(), [1]);
        assert_eq!(store.search_runs("other").unwrap(), [3]);
        assert_eq!(store.search_runs("playbook.yml").unwrap(), [3, 2, 1], "the playbook's name");
        assert!(store.search_runs("  ").unwrap().is_empty());

        let stats = store.stats().unwrap();
        assert_eq!((stats.schema_version, stats.runs, stats.run_events), (SCHEMA_VERSION, 3, 5));

        // A finished "failed" run where only one of two hosts failed becomes partial.
        let mut mixed = store.run(1).unwrap().unwrap();
        mixed.status = RunStatus::Failed;
        mixed.hosts.insert("a".into(), Default::default());
        mixed.hosts.insert("b".into(), ygg_core::run::HostRecap { failed: 1, ..Default::default() });
        store.put_run(&mixed).unwrap();
        assert_eq!(store.reclassify_partial_runs().unwrap(), 1);
        assert_eq!(store.run(1).unwrap().unwrap().status, RunStatus::Partial);
        assert_eq!(store.reclassify_partial_runs().unwrap(), 0, "only once");
        // Put it back to running for the next check.
        mixed.status = RunStatus::Running;
        store.put_run(&mixed).unwrap();

        assert_eq!(store.mark_interrupted_runs(99).unwrap(), 3);
        assert_eq!(store.run(1).unwrap().unwrap().status, RunStatus::Error);
        assert_eq!(store.mark_interrupted_runs(99).unwrap(), 0);
    }

    #[test]
    fn schedules_crud() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        let mut s = Schedule {
            id: 0,
            name: "Weekly updates".into(),
            description: String::new(),
            cron: "0 4 * * 0".into(),
            enabled: true,
            steps: vec!["/pb/install-available-updates.yaml".into()],
            hosts: Default::default(),
            groups: ["lan".to_string()].into(),
            last_fired: None,
            last_runs: vec![],
            last_status: None,
            last_skipped: vec![],
        };
        let id = store.put_schedule(&s).unwrap();
        assert_eq!(id, 1);
        s.id = id;
        s.name = "Sunday updates".into();
        assert_eq!(store.put_schedule(&s).unwrap(), 1, "saving again keeps the id");
        assert_eq!(store.schedules().unwrap().len(), 1);
        assert_eq!(store.schedule(1).unwrap().unwrap().name, "Sunday updates");
        assert!(store.delete_schedule(1).unwrap());
        assert!(store.schedules().unwrap().is_empty());
        assert_eq!(store.put_schedule(&Schedule { id: 0, ..s }).unwrap(), 2, "ids aren't reused");
    }

    #[test]
    fn health_history_is_kept_pruned_and_removed_with_the_host() {
        use ygg_core::health::{HostHealth, Status};
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        store.put_host(&Host::new(ip)).unwrap();
        let check = |at: u64, status: Status| HostHealth {
            ip,
            status,
            detail: None,
            checked_at: at,
            last_seen: None,
            latency_ms: Some(12),
            uptime_secs: None,
            load: None,
            cpus: None,
            container: None,
            memory: None,
            privilege: None,
            filesystems: vec![],
            accepted: None,
        };
        for (at, status) in [(100, Status::Ok), (200, Status::Unreachable), (300, Status::Ok)] {
            store.put_health(&check(at, status), None).unwrap();
        }
        assert_eq!(store.health(ip).unwrap().unwrap().checked_at, 300, "the latest result is still the record");
        let all = store.health_history_since(0).unwrap();
        assert_eq!(all.iter().map(|(at, _, s)| (*at, s.up)).collect::<Vec<_>>(), [(100, true), (200, false), (300, true)]);
        // The missed one keeps why.
        assert_eq!(all.iter().map(|(_, _, s)| s.reason.as_deref()).collect::<Vec<_>>(), [None, Some("Unreachable"), None]);
        assert_eq!(store.health_history_since(150).unwrap().len(), 2);
        // Checks before 250 become one summary for hour 0; none are old enough to drop yet.
        assert_eq!(store.roll_up_health_history(250, 0).unwrap(), (2, 0));
        assert_eq!(store.health_history_since(0).unwrap().len(), 1);
        let hourly = store.health_hourly_since(0).unwrap();
        assert_eq!(hourly.iter().map(|(at, _, h)| (*at, h.checks, h.up)).collect::<Vec<_>>(), [(0, 2, 1)]);
        // Rolling up the last one merges into the same hour.
        assert_eq!(store.roll_up_health_history(400, 0).unwrap(), (1, 0));
        assert_eq!(store.health_hourly_since(0).unwrap()[0].2.checks, 3);
        // A year later, the summary goes too.
        assert_eq!(store.roll_up_health_history(400, 1).unwrap(), (0, 1));
        // An answered check is never maintenance; a missed one can be.
        store.put_health(&check(500, Status::Ok), Some(3)).unwrap();
        store.put_health(&check(510, Status::Unreachable), Some(3)).unwrap();
        let last: Vec<Option<u64>> = store.health_history_since(500).unwrap().iter().map(|(_, _, s)| s.maintenance).collect();
        assert_eq!(last, [None, Some(3)]);
        store.roll_up_health_history(600, 0).unwrap();
        store.remove_host(ip).unwrap();
        assert!(store.health_history_since(0).unwrap().is_empty() && store.health_hourly_since(0).unwrap().is_empty());
    }

}
