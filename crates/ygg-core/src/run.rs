//! Ansible runs: what was asked for, what happened, and the event stream.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub type RunId = u64;

/// What to run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunKind {
    /// `ansible-playbook <path>`
    Playbook { path: PathBuf },
    /// `ansible <pattern> -m <module> [-a <args>]`
    AdHoc { pattern: String, module: String, args: Option<String> },
    /// An ABOM scan, done by Yggdrasil itself over SSH (not Ansible).
    AbomScan {
        /// One host, or every host (with `ips` empty too).
        #[serde(default)]
        ip: Option<IpAddr>,
        /// The run whose playbook asked for it (first-time-server-setup.yaml's first scan,
        /// docker-container-functions.yaml's refresh).
        #[serde(default)]
        parent: Option<ScanParent>,
        /// Several hosts (then `ip` is empty): a selection's security scan. See `scan_hosts`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ips: Vec<IpAddr>,
    },
    /// A vulnerability check (an ABOM scan, then OSV.dev and Fedora's
    /// advisories), done by Yggdrasil itself.
    VulnCheck {
        /// One host, or every host (with `ips` empty too).
        #[serde(default)]
        ip: Option<IpAddr>,
        /// Several hosts (then `ip` is empty). See `scan_hosts`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ips: Vec<IpAddr>,
    },
    /// Yggdrasil's own key put on hosts, or rotated (docs/adr/0006), done by
    /// Yggdrasil itself over SSH.
    FleetKey {
        action: FleetAction,
        /// The hosts it was for.
        #[serde(default)]
        ips: Vec<IpAddr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetAction {
    /// Put the key on hosts (logging in with their key, or a typed password once).
    Install,
    /// Move hosts from the previous key to the current one.
    Rotate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanParent {
    pub run: RunId,
    /// The parent's playbook file name.
    pub playbook: String,
}

impl ScanParent {
    /// The first scan of a new host, from the init playbook.
    pub fn is_init(&self) -> bool {
        // bootstrap.yml was its name until 2026-11-20; older runs still carry it.
        matches!(self.playbook.as_str(), "first-time-server-setup.yaml" | "bootstrap.yml")
    }
}

impl RunKind {
    /// Short label for listings: the playbook file name, or `module pattern`.
    pub fn label(&self) -> String {
        match self {
            RunKind::Playbook { path } => path
                .file_name()
                .map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()),
            RunKind::AdHoc { pattern, module, .. } => format!("{module} @ {pattern}"),
            RunKind::AbomScan { parent: Some(p), .. } if p.is_init() => "ABOM init scan".into(),
            RunKind::AbomScan { parent: Some(p), .. } if p.playbook == "Vulnerability check" => format!("ABOM scan for vulnerability check #{}", p.run),
            RunKind::AbomScan { parent: Some(p), .. } => format!("ABOM scan after {}", p.playbook),
            RunKind::AbomScan { .. } => "ABOM scan".into(),
            RunKind::VulnCheck { .. } => "Vulnerability check".into(),
            RunKind::FleetKey { action: FleetAction::Install, .. } => "Add Yggdrasil's key".into(),
            RunKind::FleetKey { action: FleetAction::Rotate, .. } => "Rotate Yggdrasil's key".into(),
        }
    }

    /// What an ABOM scan covers: `Some(None)` every host, `Some(Some(ips))`
    /// those; `None` for runs that aren't ABOM scans.
    pub fn scan_target(&self) -> Option<Option<Vec<IpAddr>>> {
        match self {
            RunKind::AbomScan { ip, ips, .. } => Some(scan_hosts(*ip, ips)),
            _ => None,
        }
    }
}

/// The hosts a scan or vulnerability check is for, from its `ip` and `ips`:
/// `None` means every host.
pub fn scan_hosts(ip: Option<IpAddr>, ips: &[IpAddr]) -> Option<Vec<IpAddr>> {
    if ips.is_empty() { ip.map(|ip| vec![ip]) } else { Some(ips.to_vec()) }
}

/// `scan_hosts` the other way: `ip` for one host, `ips` for several, neither
/// for every host (`None`).
pub fn scan_fields(hosts: Option<&[IpAddr]>) -> (Option<IpAddr>, Vec<IpAddr>) {
    match hosts {
        Some([one]) => (Some(*one), Vec::new()),
        Some(many) => (None, many.to_vec()),
        None => (None, Vec::new()),
    }
}

/// Options shared by playbook and ad-hoc runs. Passwords are deliberately not
/// here: they're never stored.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunOptions {
    /// `-l`
    #[serde(default)]
    pub limit: Option<String>,
    /// `-t`
    #[serde(default)]
    pub tags: Vec<String>,
    /// `--skip-tags`
    #[serde(default)]
    pub skip_tags: Vec<String>,
    /// `-e`, each as given (`key=value` or JSON)
    #[serde(default)]
    pub extra_vars: Vec<String>,
    /// `--check`
    #[serde(default)]
    pub check: bool,
    /// `--diff`
    #[serde(default)]
    pub diff: bool,
    /// `-b`
    #[serde(default, rename = "become")]
    pub become_: bool,
    /// `--forks`: how many hosts Ansible works on at once (its default is 5).
    /// Bulk actions set it to the number of hosts so they all go together.
    #[serde(default)]
    pub forks: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Succeeded,
    /// Some hosts succeeded and some failed or were unreachable.
    Partial,
    Failed,
    Cancelled,
    /// Couldn't start, or the service stopped mid-run.
    Error,
}

impl RunStatus {
    pub fn label(self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::Succeeded => "succeeded",
            RunStatus::Partial => "partial",
            RunStatus::Failed => "failed",
            RunStatus::Cancelled => "cancelled",
            RunStatus::Error => "error",
        }
    }
}

/// Per-host totals, like Ansible's PLAY RECAP, plus why a host couldn't be reached.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostRecap {
    pub ok: u32,
    pub changed: u32,
    pub failed: u32,
    pub unreachable: u32,
    pub skipped: u32,
    pub rescued: u32,
    pub ignored: u32,
    /// SSH refused the key (and any password). A password retry may help.
    #[serde(default)]
    pub auth_failed: bool,
    /// Host key changed or unknown. Never retried with a password.
    #[serde(default)]
    pub host_key_problem: bool,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub id: RunId,
    pub kind: RunKind,
    pub options: RunOptions,
    /// Unix seconds.
    pub started_at: u64,
    #[serde(default)]
    pub finished_at: Option<u64>,
    pub status: RunStatus,
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Keyed by inventory hostname (the IP).
    #[serde(default)]
    pub hosts: BTreeMap<String, HostRecap>,
    /// A prompted SSH password was supplied (the password itself is never stored).
    #[serde(default)]
    pub used_password: bool,
    /// A prompted sudo password was supplied (never stored either), so a retry
    /// asks for it again.
    #[serde(default)]
    pub used_become_password: bool,
    /// This run retried the given run's failed hosts.
    #[serde(default)]
    pub retry_of: Option<RunId>,
    /// Started by this schedule (not by a person).
    #[serde(default)]
    pub schedule: Option<u64>,
    /// Why the run couldn't start or finish, if it didn't get that far.
    #[serde(default)]
    pub error: Option<String>,
    /// A whole-inventory run's hosts that aren't monitored: a scan still tries
    /// them but doesn't count them; a playbook leaves them out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_monitored: Vec<String>,
    /// The device that started it from elsewhere (docs/adr/0001); none when it
    /// was started on the server itself or by a schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
}

/// A host pattern that means the whole inventory: none, `all` or `*`. Runs
/// like that leave out (playbooks) or don't count (scans) hosts not monitored.
pub fn whole_inventory(pattern: Option<&str>) -> bool {
    pattern.map(str::trim).is_none_or(|p| p.is_empty() || p == "all" || p == "*")
}

impl RunRecord {
    /// At least one host came through cleanly and at least one didn't.
    pub fn is_partial(&self) -> bool {
        let bad = |h: &HostRecap| h.failed > 0 || h.unreachable > 0;
        self.hosts.values().any(bad) && self.hosts.values().any(|h| !bad(h))
    }

    /// Hosts whose key was refused and that are safe to retry with a password
    /// (host key fine).
    pub fn auth_failed_hosts(&self) -> Vec<String> {
        self.hosts
            .iter()
            .filter(|(_, r)| r.auth_failed && !r.host_key_problem)
            .map(|(h, _)| h.clone())
            .collect()
    }

    pub fn host_key_problem_hosts(&self) -> Vec<String> {
        self.hosts.iter().filter(|(_, r)| r.host_key_problem).map(|(h, _)| h.clone()).collect()
    }

    /// What a retry would run on, if this run can be retried: a playbook or
    /// command that ended partial, failed or in an error. `None` also when
    /// every host that went wrong needs something else first: a host key
    /// verified, or (with no password used) the key refused, which "Retry with
    /// password" is for, since trying the key again only adds refused sign-ins.
    pub fn retry_on(&self) -> Option<RetryOn> {
        let kind = matches!(self.kind, RunKind::Playbook { .. } | RunKind::AdHoc { .. });
        if !kind || !matches!(self.status, RunStatus::Partial | RunStatus::Failed | RunStatus::Error) {
            return None;
        }
        let wrong: Vec<(&String, &HostRecap)> =
            self.hosts.iter().filter(|(_, r)| r.failed > 0 || r.unreachable > 0 || r.auth_failed || r.host_key_problem).collect();
        // Stopped part-way, or failed before any host did: it never said which hosts.
        if self.status == RunStatus::Error || wrong.is_empty() {
            return Some(RetryOn::Everything);
        }
        let hosts: Vec<String> = wrong
            .into_iter()
            .filter(|(_, r)| !r.host_key_problem && !(r.auth_failed && !self.used_password))
            .map(|(h, _)| h.clone())
            .collect();
        (!hosts.is_empty()).then_some(RetryOn::Hosts(hosts))
    }
}

/// What a retry runs on (`RunRecord::retry_on`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryOn {
    /// Everything the run was for, with its own limit.
    Everything,
    /// These hosts (inventory names, i.e. IPs): the ones that failed or were unreachable.
    Hosts(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Changed,
    Failed,
    Unreachable,
    Skipped,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Changed => "changed",
            Outcome::Failed => "failed",
            Outcome::Unreachable => "unreachable",
            Outcome::Skipped => "skipped",
        }
    }
}

/// Whether a result's `msg` is the point of the task (a `debug` report), so it's
/// worth showing even when the task succeeded.
pub fn is_report(action: Option<&str>) -> bool {
    matches!(action, Some("debug" | "ansible.builtin.debug" | ABOM_SCAN_ACTION))
}

/// The `action` of an ABOM scan's per-host results (their `msg` sums up the scan).
pub const ABOM_SCAN_ACTION: &str = "yggdrasil.abom_scan";

/// What the runner streams to clients and keeps as the run's log.
// `Finished` carries the whole record; there's one per run, so its size doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RunEvent {
    PlayStart {
        name: String,
    },
    TaskStart {
        name: String,
    },
    HostResult {
        host: String,
        task: String,
        outcome: Outcome,
        #[serde(default)]
        msg: Option<String>,
        /// stdout/stderr excerpt for command-style modules.
        #[serde(default)]
        output: Option<String>,
        /// The module that ran (`ansible.builtin.debug`, `command`, ...).
        #[serde(default)]
        action: Option<String>,
    },
    /// A line Ansible printed outside the JSON stream (warnings, errors).
    Output {
        line: String,
    },
    /// Always the last event of a run.
    Finished {
        record: RunRecord,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_no_limit_all_or_star_is_the_whole_inventory() {
        for whole in [None, Some(""), Some(" all "), Some("*")] {
            assert!(whole_inventory(whole), "{whole:?}");
        }
        for named in [Some("lan"), Some("all:!db"), Some("192.0.2.1"), Some("web*")] {
            assert!(!whole_inventory(named), "{named:?}");
        }
    }

    #[test]
    fn scan_labels_say_what_asked_for_them() {
        let scan = |playbook: Option<&str>| RunKind::AbomScan {
            ip: None,
            parent: playbook.map(|p| ScanParent { run: 3, playbook: p.into() }),
            ips: Vec::new(),
        };
        assert_eq!(scan(None).label(), "ABOM scan");
        assert_eq!(scan(Some("first-time-server-setup.yaml")).label(), "ABOM init scan");
        assert_eq!(scan(Some("bootstrap.yml")).label(), "ABOM init scan");
        assert_eq!(scan(Some("docker-container-functions.yaml")).label(), "ABOM scan after docker-container-functions.yaml");
        assert_eq!(scan(None).scan_target(), Some(None));
        assert_eq!(RunKind::Playbook { path: "/x.yml".into() }.scan_target(), None);
    }

    fn record(hosts: &[(&str, u32, u32)]) -> RunRecord {
        RunRecord {
            id: 1,
            kind: RunKind::AdHoc { pattern: "all".into(), module: "ping".into(), args: None },
            options: RunOptions::default(),
            started_at: 0,
            finished_at: Some(1),
            status: RunStatus::Failed,
            exit_code: Some(2),
            hosts: hosts
                .iter()
                .map(|(h, failed, unreachable)| (h.to_string(), HostRecap { ok: 1, failed: *failed, unreachable: *unreachable, ..Default::default() }))
                .collect(),
            used_password: false,
            used_become_password: false,
            retry_of: None,
            schedule: None,
            error: None,
            not_monitored: Vec::new(),
            started_by: None,
        }
    }

    #[test]
    fn a_scan_or_check_records_one_host_several_or_all() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        assert_eq!(scan_fields(None), (None, vec![]));
        assert_eq!(scan_fields(Some(&[a])), (Some(a), vec![]));
        assert_eq!(scan_fields(Some(&[a, b])), (None, vec![a, b]));
        for hosts in [None, Some(vec![a]), Some(vec![a, b])] {
            let (ip, ips) = scan_fields(hosts.as_deref());
            assert_eq!(scan_hosts(ip, &ips), hosts);
        }
        // Records from before `ips` read as they did, and one host is still written without it.
        let old: RunKind = serde_json::from_str(r#"{"type":"vuln_check","ip":"192.0.2.1"}"#).unwrap();
        assert_eq!(old, RunKind::VulnCheck { ip: Some(a), ips: vec![] });
        assert!(!serde_json::to_string(&old).unwrap().contains("ips"));
        let several = RunKind::AbomScan { ip: None, parent: None, ips: vec![a, b] };
        assert_eq!(several.scan_target(), Some(Some(vec![a, b])));
    }

    #[test]
    fn a_retry_runs_on_the_hosts_that_went_wrong() {
        let hosts = |on: Option<RetryOn>| match on {
            Some(RetryOn::Hosts(h)) => h,
            other => panic!("expected hosts, got {other:?}"),
        };
        let mut r = record(&[("a", 0, 0), ("b", 1, 0), ("c", 0, 1)]);
        r.status = RunStatus::Partial;
        assert_eq!(hosts(r.retry_on()), ["b", "c"], "failed and unreachable, not the one that was fine");

        // A host key problem needs verifying first; a refused key needs a password.
        r.hosts.get_mut("b").unwrap().host_key_problem = true;
        r.hosts.get_mut("c").unwrap().auth_failed = true;
        assert_eq!(r.retry_on(), None, "nothing a plain retry can fix");
        r.used_password = true;
        assert_eq!(hosts(r.retry_on()), ["c"], "with the password asked again, a refused host is worth retrying");

        // No word on which hosts: everything again.
        let mut r = record(&[]);
        assert_eq!(r.retry_on(), Some(RetryOn::Everything), "failed before any host ran");
        r = record(&[("a", 0, 0), ("b", 1, 0)]);
        r.status = RunStatus::Error;
        assert_eq!(r.retry_on(), Some(RetryOn::Everything), "stopped part-way (the service restarted)");

        // Not for runs that worked, were stopped on purpose or are scans.
        for status in [RunStatus::Succeeded, RunStatus::Cancelled, RunStatus::Running] {
            r.status = status;
            assert_eq!(r.retry_on(), None, "{status:?}");
        }
        r.status = RunStatus::Failed;
        r.kind = RunKind::AbomScan { ip: None, parent: None, ips: Vec::new() };
        assert_eq!(r.retry_on(), None, "scans have their own buttons");
    }

    #[test]
    fn partial_means_some_but_not_all_hosts_failed() {
        assert!(record(&[("a", 0, 0), ("b", 1, 0)]).is_partial(), "one failed, one fine");
        assert!(record(&[("a", 0, 0), ("b", 0, 1)]).is_partial(), "unreachable counts as not fine");
        assert!(!record(&[("a", 1, 0), ("b", 0, 1)]).is_partial(), "every host failed: failed, not partial");
        assert!(!record(&[("a", 0, 0), ("b", 0, 0)]).is_partial(), "nothing failed");
        assert!(!record(&[]).is_partial());
    }
}
