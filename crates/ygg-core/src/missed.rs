//! What a span of health checks missed, for the Overview's popover and
//! `yggdrasil health missed`: which hosts, when and why, the checks missed
//! while one of Yggdrasil's runs rebooted a host (maintenance), and the runs
//! that failed.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::history::{HOUR, Hourly, Sample};
use crate::run::{RunId, RunStatus};

/// A span's missed checks, across the monitored hosts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Missed {
    pub from: u64,
    pub to: u64,
    /// Checks that count (all but maintenance), and how many were answered.
    pub checks: u32,
    pub answered: u32,
    /// Checks missed during maintenance: not in `checks`.
    pub maintenance: u32,
    /// The hosts that missed checks, the most first.
    pub hosts: Vec<HostSpans>,
    /// Maintenance, by run, oldest first.
    pub maintenance_runs: Vec<Maintenance>,
    /// Runs that started in the span and ended partial, failed or in an error.
    #[serde(default)]
    pub failed_runs: Vec<FailedRun>,
    /// Part of the span is older than the 30 days every check is kept: there,
    /// spans are whole hours, without reasons or runs.
    #[serde(default)]
    pub partly_hourly: bool,
}

/// One host's spans of missed checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostSpans {
    pub ip: IpAddr,
    /// Checks missed in all its spans.
    pub checks: u32,
    pub spans: Vec<Span>,
}

/// Back-to-back missed checks: ended by an answered one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Span {
    /// The first and last missed check, Unix seconds. From the hourly
    /// summaries: the first hour's start and the last one's end.
    pub from: u64,
    pub to: u64,
    pub checks: u32,
    /// Its distinct reasons, in the order they came.
    pub reasons: Vec<String>,
}

/// The checks one run's reboots caused to be missed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Maintenance {
    /// `None` for hours older than 30 days, which don't keep their run.
    pub run: Option<RunId>,
    /// Its playbook's title (filled in by the service).
    pub title: String,
    pub hosts: Vec<HostSpans>,
}

/// A run that started in the span and didn't succeed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FailedRun {
    pub id: RunId,
    pub title: String,
    pub status: RunStatus,
    pub started_at: u64,
    /// The hosts that failed or couldn't be reached, as the run names them.
    pub hosts: Vec<String>,
    /// Its first problem, one line, as `yggdrasil runs show` lists them.
    pub problem: Option<String>,
}

impl FailedRun {
    /// "partial, failed on nas", "failed on nas", "error": its status and where,
    /// with each host named by `name`.
    pub fn outcome(&self, name: impl Fn(&str) -> String) -> String {
        let on: Vec<String> = self.hosts.iter().map(|h| name(h)).collect();
        match (self.status, on.is_empty()) {
            (_, true) => self.status.label().to_owned(),
            (RunStatus::Failed, false) => format!("failed on {}", on.join(", ")),
            (s, false) => format!("{}, failed on {}", s.label(), on.join(", ")),
        }
    }
}

/// Growing spans: back-to-back checks merge; anything else ends them.
#[derive(Default)]
struct Spans {
    done: Vec<Span>,
    open: Option<Span>,
}

impl Spans {
    fn add(&mut self, from: u64, to: u64, checks: u32, reason: Option<&str>) {
        let s = self.open.get_or_insert_with(|| Span { from, to, checks: 0, reasons: Vec::new() });
        s.to = to;
        s.checks += checks;
        if let Some(r) = reason
            && !s.reasons.iter().any(|x| x == r)
        {
            s.reasons.push(r.to_owned());
        }
    }

    fn close(&mut self) {
        self.done.extend(self.open.take());
    }

    fn finish(mut self) -> Vec<Span> {
        self.close();
        self.done
    }
}

/// One host's checks, missed and during maintenance, in time order.
#[derive(Default)]
struct HostSpansBuilder {
    missed: Spans,
    /// By run; the open one is the run of the last check.
    maintenance: BTreeMap<Option<RunId>, Spans>,
    last_run: Option<Option<RunId>>,
}

impl HostSpansBuilder {
    fn answered(&mut self) {
        self.missed.close();
        self.end_maintenance();
    }

    fn missed(&mut self, from: u64, to: u64, checks: u32, reason: Option<&str>) {
        self.end_maintenance();
        self.missed.add(from, to, checks, reason);
    }

    fn maintenance(&mut self, run: Option<RunId>, from: u64, to: u64, checks: u32, reason: Option<&str>) {
        self.missed.close();
        if self.last_run != Some(run) {
            self.end_maintenance();
        }
        self.last_run = Some(run);
        self.maintenance.entry(run).or_default().add(from, to, checks, reason);
    }

    fn end_maintenance(&mut self) {
        if let Some(run) = self.last_run.take()
            && let Some(s) = self.maintenance.get_mut(&run)
        {
            s.close();
        }
    }
}

/// A span's missed checks from the last 30 days' checks (`samples`) and the
/// hourly summaries before them (`hourly`), both for the monitored hosts.
/// Checks from `from` until before `to`; an hour counts if it overlaps. Run
/// titles and failed runs are the service's to fill in.
pub fn missed(samples: &[(u64, IpAddr, Sample)], hourly: &[(u64, IpAddr, Hourly)], from: u64, to: u64) -> Missed {
    let mut out = Missed { from, to, ..Missed::default() };
    let mut by_host: BTreeMap<IpAddr, HostSpansBuilder> = BTreeMap::new();

    // The hourly summaries are older than the checks, so they come first.
    let mut hours: Vec<&(u64, IpAddr, Hourly)> = hourly.iter().filter(|(at, ..)| *at + HOUR > from && *at < to).collect();
    hours.sort_by_key(|(at, ip, _)| (*ip, *at));
    for (at, ip, h) in hours {
        out.checks += h.checks;
        out.answered += h.up;
        out.maintenance += h.maintenance;
        out.partly_hourly = true;
        let b = by_host.entry(*ip).or_default();
        let lost = h.checks - h.up.min(h.checks);
        // An hour can't say in what order its checks came: an hour with no
        // misses ends a span, one with some carries it on.
        if h.maintenance > 0 {
            b.maintenance(None, *at, at + HOUR, h.maintenance, None);
        }
        if lost > 0 {
            b.missed(*at, at + HOUR, lost, None);
        } else if h.maintenance == 0 {
            b.answered();
        }
    }

    let mut checks: Vec<&(u64, IpAddr, Sample)> = samples.iter().filter(|(at, ..)| (from..to).contains(at)).collect();
    checks.sort_by_key(|(at, ip, _)| (*ip, *at));
    for (at, ip, s) in checks {
        let b = by_host.entry(*ip).or_default();
        match s.maintenance {
            Some(run) => {
                out.maintenance += 1;
                b.maintenance(Some(run), *at, *at, 1, s.reason.as_deref());
            }
            None => {
                out.checks += 1;
                if s.up {
                    out.answered += 1;
                    b.answered();
                } else {
                    b.missed(*at, *at, 1, s.reason.as_deref());
                }
            }
        }
    }

    let mut runs: BTreeMap<Option<RunId>, Vec<HostSpans>> = BTreeMap::new();
    for (ip, b) in by_host {
        let spans = b.missed.finish();
        if !spans.is_empty() {
            out.hosts.push(HostSpans { ip, checks: spans.iter().map(|s| s.checks).sum(), spans });
        }
        for (run, s) in b.maintenance {
            let spans = s.finish();
            runs.entry(run).or_default().push(HostSpans { ip, checks: spans.iter().map(|s| s.checks).sum(), spans });
        }
    }
    out.hosts.sort_by(|a, b| b.checks.cmp(&a.checks).then(a.ip.cmp(&b.ip)));
    out.maintenance_runs = runs.into_iter().map(|(run, hosts)| Maintenance { run, title: String::new(), hosts }).collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up() -> Sample {
        Sample { up: true, ..Sample::default() }
    }

    fn down(why: &str) -> Sample {
        Sample { reason: Some(why.into()), ..Sample::default() }
    }

    fn rebooting(run: RunId) -> Sample {
        Sample { reason: Some("Connection refused".into()), maintenance: Some(run), ..Sample::default() }
    }

    #[test]
    fn spans_merge_back_to_back_misses_and_end_at_an_answered_check() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap());
        let at = |m: u64| 1_000_000 + m * 300;
        let samples = vec![
            (at(0), a, up()),
            (at(1), a, down("Connection timed out")),
            (at(2), a, down("No route to host")),
            (at(3), a, down("Connection timed out")),
            (at(4), a, up()),
            (at(5), a, down("Connection timed out")),
            (at(6), a, up()),
            // b: a reboot by run 12 (two checks), then answered, then one miss.
            (at(1), b, rebooting(12)),
            (at(2), b, rebooting(12)),
            (at(3), b, up()),
            (at(4), b, down("ssh timed out")),
            // Outside the span: left out.
            (at(40), a, down("later")),
        ];
        let m = missed(&samples, &[], at(0), at(10));
        assert_eq!((m.checks, m.answered, m.maintenance), (9, 4, 2), "a: 7 checks, 3 answered; b: 2 and 1, besides its 2 during maintenance");
        assert_eq!(m.hosts.iter().map(|h| (h.ip, h.checks)).collect::<Vec<_>>(), [(a, 4), (b, 1)], "the most first");
        let spans = &m.hosts[0].spans;
        assert_eq!(spans.len(), 2);
        assert_eq!((spans[0].from, spans[0].to, spans[0].checks), (at(1), at(3), 3));
        assert_eq!(spans[0].reasons, ["Connection timed out", "No route to host"], "distinct, in order");
        assert_eq!((spans[1].from, spans[1].checks), (at(5), 1));
        assert_eq!(m.hosts[1].spans[0].reasons, ["ssh timed out"]);
        // Maintenance names its run, and isn't a miss.
        assert_eq!(m.maintenance_runs.len(), 1);
        let r = &m.maintenance_runs[0];
        assert_eq!((r.run, r.hosts[0].ip, r.hosts[0].checks), (Some(12), b, 2));
        assert_eq!((r.hosts[0].spans[0].from, r.hosts[0].spans[0].to), (at(1), at(2)));
        assert!(!m.partly_hourly);
    }

    #[test]
    fn hours_older_than_the_checks_answer_whole_hour_spans_without_reasons() {
        let a: IpAddr = "192.0.2.10".parse().unwrap();
        let hour = |checks, up, maintenance| Hourly { checks, up, maintenance, ..Hourly::default() };
        let start = 500 * HOUR;
        let hourly = vec![
            (start, a, hour(12, 12, 0)),
            (start + HOUR, a, hour(12, 10, 0)),
            (start + 2 * HOUR, a, hour(12, 11, 0)),
            (start + 3 * HOUR, a, hour(12, 12, 0)),
            (start + 4 * HOUR, a, hour(10, 10, 2)),
        ];
        let m = missed(&[], &hourly, start, start + 24 * HOUR);
        assert!(m.partly_hourly);
        assert_eq!((m.checks, m.answered, m.maintenance), (58, 55, 2));
        let s = &m.hosts[0].spans;
        assert_eq!(s.len(), 1, "back-to-back hours with misses are one span");
        assert_eq!((s[0].from, s[0].to, s[0].checks, s[0].reasons.len()), (start + HOUR, start + 3 * HOUR, 3, 0));
        assert_eq!(m.maintenance_runs[0].run, None, "an hour doesn't keep its run");
        assert_eq!(m.maintenance_runs[0].hosts[0].spans[0].from, start + 4 * HOUR);
    }
}
