//! Health check history, for the Overview's uptime and trends. Two tiers:
//! every check reduced to a `Sample` for 30 days, then one `Hourly` summary
//! per host per hour for a year. The latest full result still lives in the
//! `health` table; this keeps only what the graphs need.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::health::{HostHealth, Status};

/// How long every check is kept.
pub const KEEP_SECS: u64 = 30 * 86_400;
/// How long the hourly summaries are kept.
pub const KEEP_HOURLY_SECS: u64 = 365 * 86_400;
/// How far back the fleet's lines reach.
pub const TREND_SECS: u64 = 7 * 86_400;
pub const HOUR: u64 = 3_600;
/// Setting: when this server first counted a VM host's memory by what its VMs
/// use (`Trends::memory_load_since`). Points before it count what they hold.
pub const MEMORY_LOAD_SETTING: &str = "memory_load_since";

/// Days in the daily uptime strip.
pub const DAYS_SHOWN: u64 = 90;
/// The uptime windows: 24 hours, 7 days, 30 days, a year.
pub const UPTIME_WINDOWS: [u64; 4] = [86_400, 7 * 86_400, 30 * 86_400, 365 * 86_400];

/// The longest reason a missed check keeps, in characters.
pub const REASON_CHARS: usize = 200;

/// One check, reduced to what the graphs draw.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// The host answered: SSH reached it, whatever it then said.
    pub up: bool,
    /// 1-minute load as a % of the CPUs (`None` for containers).
    #[serde(default)]
    pub load: Option<u32>,
    /// Memory in use, %: what's actually used (a VM host's VMs at what they
    /// use, not what they hold). Before `Trends::memory_load_since`, what the
    /// host reported.
    #[serde(default)]
    pub mem: Option<u8>,
    /// The fullest filesystem that counts (not under /mnt), %.
    #[serde(default)]
    pub disk: Option<u8>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    /// CPUs (not for containers, which share their host's): weights the
    /// fleet's CPU figure.
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Memory, MB: weights the fleet's memory figure.
    #[serde(default)]
    pub mem_mb: Option<u32>,
    /// Why it wasn't answered: the check's error, one line of at most
    /// `REASON_CHARS`. `None` when it was answered, and for checks from
    /// before reasons were kept. The hourly summaries don't keep it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Missed while one of Yggdrasil's runs of a playbook that reboots its
    /// hosts was in progress on this host: that run. Planned, so it's left out
    /// of uptime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<crate::run::RunId>,
}

/// `text`'s first line that isn't blank, trimmed, at most `max` characters
/// (cut ones end in "…").
pub fn one_line(text: &str, max: usize) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    if line.chars().count() <= max {
        return line.to_owned();
    }
    let mut cut: String = line.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// Whether a check reached the host: anything but "nothing answering" and
/// "the check itself failed".
pub fn answered(status: Status) -> bool {
    !matches!(status, Status::Unreachable | Status::Error)
}

impl Sample {
    pub fn of(h: &HostHealth) -> Sample {
        let mem_total = h.memory.filter(|m| m.total_kb > 0);
        // Rounded, so 0.1 of 6 GB reads 2%, not 0%.
        let mem = mem_total.map(|m| ((m.load_kb() * 100 + m.total_kb / 2) / m.total_kb).min(100) as u8);
        let disk = h.filesystems.iter().filter(|f| !crate::health::is_mnt(&f.mount)).map(|f| f.use_percent).max();
        let load = h.load_percent().map(|[one, ..]| one);
        let up = answered(h.status);
        Sample {
            up,
            load,
            mem,
            disk,
            latency_ms: h.latency_ms,
            cpus: load.and(h.cpus),
            mem_mb: mem_total.map(|m| (m.total_kb / 1024) as u32),
            reason: (!up).then(|| {
                let status = if h.status == Status::Unreachable { "Unreachable" } else { "The check failed" };
                one_line(h.detail.as_deref().filter(|d| !d.trim().is_empty()).unwrap_or(status), REASON_CHARS)
            }),
            maintenance: None,
        }
    }
}

/// One host's checks in one hour, as sums and counts so two parts of the same
/// hour merge exactly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Hourly {
    /// Checks that count: all but maintenance.
    pub checks: u32,
    /// Checks the host answered.
    pub up: u32,
    /// Checks missed during maintenance, counted apart from `checks`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub maintenance: u32,
    #[serde(default)]
    pub load_sum: u64,
    #[serde(default)]
    pub load_n: u32,
    #[serde(default)]
    pub mem_sum: u64,
    #[serde(default)]
    pub mem_n: u32,
    #[serde(default)]
    pub latency_sum: u64,
    #[serde(default)]
    pub latency_n: u32,
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub mem_mb: Option<u32>,
}

impl Hourly {
    pub fn add(&mut self, s: &Sample) {
        if s.maintenance.is_some() {
            self.maintenance += 1;
        } else {
            self.checks += 1;
            self.up += u32::from(s.up);
        }
        if let Some(v) = s.load {
            self.load_sum += u64::from(v);
            self.load_n += 1;
        }
        if let Some(v) = s.mem {
            self.mem_sum += u64::from(v);
            self.mem_n += 1;
        }
        if let Some(v) = s.latency_ms {
            self.latency_sum += u64::from(v);
            self.latency_n += 1;
        }
        self.cpus = s.cpus.or(self.cpus);
        self.mem_mb = s.mem_mb.or(self.mem_mb);
    }

    pub fn merge(&mut self, o: &Hourly) {
        self.checks += o.checks;
        self.up += o.up;
        self.maintenance += o.maintenance;
        self.load_sum += o.load_sum;
        self.load_n += o.load_n;
        self.mem_sum += o.mem_sum;
        self.mem_n += o.mem_n;
        self.latency_sum += o.latency_sum;
        self.latency_n += o.latency_n;
        self.cpus = self.cpus.or(o.cpus);
        self.mem_mb = self.mem_mb.or(o.mem_mb);
    }

    fn avg(sum: u64, n: u32) -> Option<f32> {
        (n > 0).then(|| sum as f32 / n as f32)
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Samples grouped into hourly summaries: what pruning stores once samples
/// are 30 days old, and what the trends are worked out from.
pub fn roll_up(samples: &[(u64, IpAddr, Sample)]) -> BTreeMap<(u64, IpAddr), Hourly> {
    let mut out: BTreeMap<(u64, IpAddr), Hourly> = BTreeMap::new();
    for (at, ip, s) in samples {
        out.entry((at - at % HOUR, *ip)).or_default().add(s);
    }
    out
}

/// One day of the whole fleet's checks.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Day {
    /// The day's start (local midnight), Unix seconds.
    pub at: u64,
    /// Checks that count (all but maintenance), and how many were answered.
    pub checks: u32,
    pub up: u32,
    /// Checks missed during maintenance: not in `checks`.
    #[serde(default)]
    pub maintenance: u32,
}

/// One hour of the whole fleet.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FleetHour {
    pub at: u64,
    /// Hosts checked that hour, and how many answered every check.
    pub hosts: u32,
    pub answered_all: u32,
    /// Average load as a share of all the fleet's CPUs, %.
    pub cpu: Option<f32>,
    /// Average memory in use as a share of all the fleet's memory, %.
    pub mem: Option<f32>,
    /// The median of the hosts' average latency, ms.
    pub latency_ms: Option<f32>,
}

/// One host's uptime over each of `UPTIME_WINDOWS`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostUptime {
    pub ip: IpAddr,
    pub uptime: [Option<f32>; 4],
}

/// What the Overview draws: the environment as a whole.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trends {
    /// The oldest check kept: history starts here.
    pub since: Option<u64>,
    /// Share of all checks, of all hosts, answered over each of `UPTIME_WINDOWS`.
    pub uptime: [Option<f32>; 4],
    /// Each host's, to name the lowest.
    pub hosts: Vec<HostUptime>,
    /// The last `DAYS_SHOWN` days, oldest first, every day present (no checks: 0).
    pub days: Vec<Day>,
    /// Hourly over the last `TREND_SECS`, oldest first; hours without checks are missing.
    pub hours: Vec<FleetHour>,
    /// Since when memory has counted a VM host's VMs at what they use (before:
    /// what they hold). Set by the service.
    #[serde(default)]
    pub memory_load_since: Option<u64>,
}

/// The Overview's trends from the last 30 days of samples and the year of
/// hourly summaries before them. `day_start` gives a time's local midnight.
/// `guests` (VMs and containers on a host in the inventory) count for uptime
/// and latency but not the fleet's CPU and memory, which their host's include.
pub fn trends(
    samples: &[(u64, IpAddr, Sample)],
    hourly: &[(u64, IpAddr, Hourly)],
    now: u64,
    day_start: impl Fn(u64) -> u64,
    guests: &std::collections::BTreeSet<IpAddr>,
) -> Trends {
    let mut buckets = roll_up(samples);
    for (at, ip, h) in hourly {
        buckets.entry((*at, *ip)).or_default().merge(h);
    }
    let since = samples.iter().map(|(at, ..)| *at).chain(hourly.iter().map(|(at, ..)| *at)).min();

    let share = |up: u32, checks: u32| (checks > 0).then(|| up as f32 / checks as f32);
    let window = |from: u64, ip: Option<IpAddr>| {
        let (up, checks) = buckets
            .iter()
            .filter(|((at, host), _)| *at + HOUR > from && ip.is_none_or(|ip| ip == *host))
            .fold((0, 0), |(u, c), (_, h)| (u + h.up, c + h.checks));
        share(up, checks)
    };
    let uptime = UPTIME_WINDOWS.map(|w| window(now.saturating_sub(w), None));
    let mut ips: Vec<IpAddr> = buckets.keys().map(|(_, ip)| *ip).collect();
    ips.sort();
    ips.dedup();
    let hosts = ips.into_iter().map(|ip| HostUptime { ip, uptime: UPTIME_WINDOWS.map(|w| window(now.saturating_sub(w), Some(ip))) }).collect();

    // Days, oldest first, each starting at local midnight.
    let mut starts: Vec<u64> = Vec::new();
    let mut t = now;
    for _ in 0..DAYS_SHOWN {
        let d = day_start(t);
        starts.push(d);
        t = d.saturating_sub(1);
    }
    starts.reverse();
    let mut days: Vec<Day> = starts.iter().map(|at| Day { at: *at, checks: 0, up: 0, maintenance: 0 }).collect();
    for ((at, _), h) in buckets.iter().filter(|((at, _), _)| *at >= starts[0]) {
        let i = starts.partition_point(|d| *d <= *at).saturating_sub(1);
        days[i].checks += h.checks;
        days[i].up += h.up;
        days[i].maintenance += h.maintenance;
    }

    // The fleet, hour by hour.
    let from = now.saturating_sub(TREND_SECS);
    let mut by_hour: BTreeMap<u64, Vec<(bool, &Hourly)>> = BTreeMap::new();
    for ((at, ip), h) in buckets.iter().filter(|((at, _), _)| *at + HOUR > from) {
        by_hour.entry(*at).or_default().push((guests.contains(ip), h));
    }
    let hours = by_hour
        .into_iter()
        .map(|(at, hs)| {
            let weighted = |pick: &dyn Fn(&Hourly) -> Option<(f32, f32)>| {
                let (sum, weight) = hs.iter().filter(|(guest, _)| !guest).filter_map(|(_, h)| pick(h)).fold((0.0, 0.0), |(s, w), (v, wt)| (s + v * wt, w + wt));
                (weight > 0.0).then(|| sum / weight)
            };
            let mut lat: Vec<f32> = hs.iter().filter_map(|(_, h)| Hourly::avg(h.latency_sum, h.latency_n)).collect();
            lat.sort_by(f32::total_cmp);
            FleetHour {
                at,
                hosts: hs.len() as u32,
                answered_all: hs.iter().filter(|(_, h)| h.up == h.checks).count() as u32,
                cpu: weighted(&|h| Some((Hourly::avg(h.load_sum, h.load_n)?, h.cpus? as f32))),
                mem: weighted(&|h| Some((Hourly::avg(h.mem_sum, h.mem_n)?, h.mem_mb? as f32))),
                latency_ms: lat.get(lat.len() / 2).copied(),
            }
        })
        .collect();

    Trends { since, uptime, hosts, days, hours, memory_load_since: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(up: bool, load: u32, cpus: u32, mem: u8, mem_mb: u32) -> Sample {
        Sample { up, load: Some(load), mem: Some(mem), disk: Some(50), latency_ms: Some(10), cpus: Some(cpus), mem_mb: Some(mem_mb), ..Sample::default() }
    }

    /// Days of exactly 86,400 seconds, starting at 0 (no time zone).
    fn utc_day(t: u64) -> u64 {
        t - t % 86_400
    }

    #[test]
    fn fleet_figures_are_weighted_and_uptime_spans_both_tiers() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        // Midday, so two hours ago is the same day.
        let now = 400 * 86_400 + 12 * HOUR;
        let hour = now - 2 * HOUR;
        let samples = vec![
            // A 2-CPU host at 100% and an 8-CPU host at 0%: the fleet is 20% busy, not 50%.
            (hour, a, s(true, 100, 2, 50, 1_000)),
            (hour + 60, b, s(true, 0, 8, 10, 9_000)),
            // b misses a check later that hour.
            (hour + 360, b, s(false, 0, 8, 10, 9_000)),
        ];
        // 40 days ago, from the hourly tier: one hour, 10 checks, all answered.
        let mut old = Hourly::default();
        for _ in 0..10 {
            old.add(&s(true, 10, 2, 50, 1_000));
        }
        let hourly = vec![(now - 40 * 86_400, a, old)];
        let t = trends(&samples, &hourly, now, utc_day, &Default::default());
        // As a guest of a host, b's CPU and memory are its host's: only a's count.
        let on_a = trends(&samples, &hourly, now, utc_day, &[b].into());
        assert_eq!(on_a.hours.last().unwrap().cpu, Some(100.0));

        let h = t.hours.last().unwrap();
        assert_eq!((h.hosts, h.answered_all), (2, 1));
        assert!((h.cpu.unwrap() - 20.0).abs() < 0.01, "{:?}", h.cpu);
        // Memory: 50% of 1 GB and 10% of 9 GB = 14% of 10 GB.
        assert!((h.mem.unwrap() - 14.0).abs() < 0.01, "{:?}", h.mem);
        assert_eq!(t.uptime[0], Some(2.0 / 3.0), "24 hours: 2 of 3 checks");
        assert_eq!(t.uptime[3], Some(12.0 / 13.0), "a year: both tiers");
        assert_eq!(t.uptime[2], Some(2.0 / 3.0), "30 days: the hourly row is older");
        assert_eq!(t.since, Some(now - 40 * 86_400));
        assert_eq!(t.days.len(), DAYS_SHOWN as usize);
        assert_eq!((t.days.last().unwrap().checks, t.days.last().unwrap().up), (3, 2));
        assert_eq!(t.days.iter().map(|d| d.checks).sum::<u32>(), 13, "the old hour lands in its day");
        assert_eq!(t.hosts.iter().find(|u| u.ip == b).unwrap().uptime[0], Some(0.5));
    }

    #[test]
    fn maintenance_is_left_out_of_uptime_and_counted_apart() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let now = 400 * 86_400 + 12 * HOUR;
        let rebooting = |run| Sample { reason: Some("Connection refused".into()), maintenance: Some(run), ..Sample::default() };
        let samples = vec![
            // a: answered, then two checks missed while run 7 rebooted it, then answered.
            (now - 3 * HOUR, a, s(true, 10, 2, 50, 1_000)),
            (now - 3 * HOUR + 300, a, rebooting(7)),
            (now - 3 * HOUR + 600, a, rebooting(7)),
            (now - 3 * HOUR + 900, a, s(true, 10, 2, 50, 1_000)),
            // b: one ordinary miss.
            (now - 2 * HOUR, b, s(true, 0, 8, 10, 9_000)),
            (now - 2 * HOUR + 300, b, Sample { reason: Some("No route to host".into()), ..Sample::default() }),
        ];
        let t = trends(&samples, &[], now, utc_day, &Default::default());
        assert_eq!(t.uptime[0], Some(3.0 / 4.0), "4 checks count, 3 answered; maintenance is in neither");
        assert_eq!(t.hosts.iter().find(|u| u.ip == a).unwrap().uptime[0], Some(1.0), "a missed only during maintenance");
        let today = t.days.last().unwrap();
        assert_eq!((today.checks, today.up, today.maintenance), (4, 3, 2));
        // Hourly summaries keep the count, and merge it.
        let mut h = Hourly::default();
        h.add(&rebooting(7));
        let mut other = Hourly::default();
        other.add(&rebooting(8));
        h.merge(&other);
        assert_eq!((h.checks, h.up, h.maintenance), (0, 0, 2));
        // A day of nothing but maintenance has no checks that count.
        let only = trends(&[(now - HOUR, a, rebooting(9))], &[], now, utc_day, &Default::default());
        let d = only.days.last().unwrap();
        assert_eq!((d.checks, d.maintenance), (0, 1));
        // Rows and samples from before read as before, and an ordinary row stays as it was.
        let old: Hourly = serde_json::from_str(r#"{"checks": 12, "up": 11}"#).unwrap();
        assert_eq!(old.maintenance, 0);
        assert!(!serde_json::to_string(&old).unwrap().contains("maintenance"));
    }

    #[test]
    fn hourly_rows_merge_exactly() {
        let mut one = Hourly::default();
        one.add(&s(true, 10, 4, 20, 100));
        let mut two = Hourly::default();
        two.add(&s(false, 30, 4, 40, 100));
        one.merge(&two);
        assert_eq!((one.checks, one.up, one.load_sum, one.load_n, one.mem_sum), (2, 1, 40, 2, 60));
    }

    #[test]
    fn a_container_has_no_load_or_cpus_and_unreachable_is_down() {
        use crate::health::{Filesystem, Memory};
        let mut h = HostHealth {
            ip: "192.0.2.2".parse().unwrap(),
            status: Status::Degraded,
            detail: None,
            checked_at: 1,
            last_seen: Some(1),
            latency_ms: Some(7),
            uptime_secs: None,
            load: Some([2.0, 1.0, 1.0]),
            cpus: Some(4),
            container: Some("lxc".into()),
            memory: Some(Memory { total_kb: 2048, available_kb: 512, ..Default::default() }),
            privilege: None,
            filesystems: vec![
                Filesystem { mount: "/".into(), size_kb: 1, used_kb: 1, avail_kb: 0, use_percent: 91 },
                Filesystem { mount: "/mnt/media".into(), size_kb: 1, used_kb: 1, avail_kb: 0, use_percent: 99 },
            ],
            accepted: None,
        };
        let sample = Sample::of(&h);
        assert_eq!((sample.up, sample.load, sample.cpus, sample.mem, sample.mem_mb, sample.disk), (true, None, None, Some(75), Some(2), Some(91)));
        h.status = Status::Unreachable;
        assert!(!Sample::of(&h).up);
    }

    #[test]
    fn a_missed_check_keeps_its_reason_and_an_answered_one_none() {
        let mut h = HostHealth {
            ip: "192.0.2.2".parse().unwrap(),
            status: Status::Unreachable,
            detail: Some("\n  Connection timed out  \nssh: more detail".into()),
            checked_at: 1,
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
        assert_eq!(Sample::of(&h).reason.as_deref(), Some("Connection timed out"), "its first line");
        h.detail = Some("x".repeat(500));
        let long = Sample::of(&h).reason.unwrap();
        assert_eq!((long.chars().count(), long.ends_with('…')), (REASON_CHARS, true));
        h.detail = None;
        assert_eq!(Sample::of(&h).reason.as_deref(), Some("Unreachable"), "no detail: its status");
        // Answered: no reason, and none stored.
        h.status = Status::Ok;
        h.detail = Some("fine".into());
        let ok = Sample::of(&h);
        assert_eq!(ok.reason, None);
        assert!(!serde_json::to_string(&ok).unwrap().contains("reason"));
        // A check stored before reasons were kept reads as before.
        let old: Sample = serde_json::from_str(r#"{"up": false, "load": null, "mem": null, "disk": null, "latency_ms": null}"#).unwrap();
        assert_eq!((old.up, old.reason), (false, None));
        // The hourly summaries keep counts only.
        let missed = Sample { reason: Some("No route to host".into()), ..Sample::default() };
        let rolled = roll_up(&[(7_200, h.ip, missed.clone()), (7_260, h.ip, missed)]);
        let hour = rolled[&(7_200, h.ip)];
        assert_eq!((hour.checks, hour.up), (2, 0));
        assert!(!serde_json::to_string(&hour).unwrap().contains("No route"));
    }
}
