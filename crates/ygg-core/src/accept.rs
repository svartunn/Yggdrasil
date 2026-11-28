//! Accepted risks: an alert you've looked at and decided to live with, with an
//! optional reason and an optional end date. While it holds, the thing doesn't
//! alert, doesn't count against the host, and shows as accepted.
//!
//! An acceptance is for one host, for every host in a group, or for every host
//! (docs/adr/0007). A group's or every host's covers hosts added later too, but
//! not internet-facing ones unless it says so, so a new exposed machine never
//! inherits one without anyone deciding.
//!
//! The data underneath never changes: the service applies acceptances to what
//! it hands out (health, vulnerabilities, ABOM summaries, Docker images), so
//! taking one back, or letting it expire, brings the alert back by itself.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Host;
use crate::abom::AbomSummary;
use crate::docker::DockerHost;
use crate::health::{DISK_WARN_PERCENT, HostHealth, Status, is_mnt};
use crate::vuln::{HostVulns, INTERNET_FACING};

/// Where the list is kept (the settings table).
pub const SETTING: &str = "accepted_risks";
/// Longest reason kept.
pub const REASON_MAX: usize = 500;

/// Which hosts an acceptance covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// One host.
    Host(IpAddr),
    /// Every host in this group, the ones put in it later too.
    Group(String),
    /// Every host, the ones added later too.
    All,
}

impl Scope {
    /// "lan" → "every host in lan"; for people.
    pub fn describe(&self) -> String {
        match self {
            Scope::Host(ip) => ip.to_string(),
            Scope::Group(g) => format!("every host in {g}"),
            Scope::All => "every host".to_owned(),
        }
    }
}

/// One accepted risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Stored", into = "Stored")]
pub struct Acceptance {
    pub scope: Scope,
    /// A group's or every host's acceptance covers internet-facing hosts too.
    /// Off (the default), they still alert. Always off for one host.
    pub internet_facing: bool,
    /// What's accepted: `disk:/`, `health:unreachable`, `finding:no-firewall`,
    /// `vuln:CVE-2026-1234`, `image:radarr`. See [`validate`].
    pub key: String,
    /// What it was when accepted, for people: "/ 100% full".
    pub what: String,
    pub reason: Option<String>,
    pub accepted_at: u64,
    /// When it stops holding; `None` until it's taken back.
    pub expires_at: Option<u64>,
}

/// How an acceptance is kept and sent: one of `ip`, `group` or `all`. Ones from
/// before groups have only `ip`, so they read as they are.
#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    all: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    internet_facing: bool,
    key: String,
    what: String,
    #[serde(default)]
    reason: Option<String>,
    accepted_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
}

impl TryFrom<Stored> for Acceptance {
    type Error = String;

    fn try_from(s: Stored) -> Result<Self, String> {
        let scope = match (s.ip, s.group, s.all) {
            (Some(ip), None, false) => Scope::Host(ip),
            (None, Some(g), false) => Scope::Group(g),
            (None, None, true) => Scope::All,
            _ => return Err(format!("accepted risk {}: exactly one of ip, group or all", s.key)),
        };
        let internet_facing = s.internet_facing && !matches!(scope, Scope::Host(_));
        Ok(Acceptance { scope, internet_facing, key: s.key, what: s.what, reason: s.reason, accepted_at: s.accepted_at, expires_at: s.expires_at })
    }
}

impl From<Acceptance> for Stored {
    fn from(a: Acceptance) -> Self {
        let (ip, group, all) = match a.scope {
            Scope::Host(ip) => (Some(ip), None, false),
            Scope::Group(g) => (None, Some(g), false),
            Scope::All => (None, None, true),
        };
        Stored { ip, group, all, internet_facing: a.internet_facing, key: a.key, what: a.what, reason: a.reason, accepted_at: a.accepted_at, expires_at: a.expires_at }
    }
}

impl Acceptance {
    pub fn active(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|e| now < e)
    }

    /// Whether it covers this host (by its groups and exposure), alerting or not.
    pub fn covers_host(&self, host: &Host) -> bool {
        let exposed_ok = self.internet_facing || !host.groups.contains(INTERNET_FACING);
        match &self.scope {
            Scope::Host(ip) => *ip == host.ip,
            Scope::Group(g) => host.groups.contains(g) && exposed_ok,
            Scope::All => exposed_ok,
        }
    }
}

/// Whether this kind of thing can be accepted for a group or every host. Host
/// problems can't: the Monitored switch covers hosts that are often off, and a
/// refused key or unknown host key deserves a look on each host.
pub fn groupable(key: &str) -> bool {
    !key.starts_with("health:")
}

/// Whether `scope` may be used for `key`: host problems one host at a time, and
/// a group named properly (and not the internet-facing mark, which only
/// "Include internet-facing hosts" covers).
pub fn validate_scope(scope: &Scope, key: &str) -> Result<(), String> {
    match scope {
        Scope::Host(_) => Ok(()),
        _ if !groupable(key) => Err("Host problems are accepted one host at a time.".into()),
        Scope::Group(g) if g == INTERNET_FACING => {
            Err("Internet-facing hosts aren't a group to accept for: accept for every host and tick \"Include internet-facing hosts\".".into())
        }
        Scope::Group(g) => crate::validate_group_name(g),
        Scope::All => Ok(()),
    }
}

/// A full disk, by its mount point.
pub fn disk(mount: &str) -> String {
    format!("disk:{mount}")
}

/// A host-wide problem. `None` for the ones that can't be accepted: healthy,
/// a full disk (accepted per disk instead) and a changed host key, which may
/// be someone in the middle.
pub fn health(status: Status) -> Option<String> {
    let word = match status {
        Status::Unreachable => "unreachable",
        Status::AuthFailed => "auth-failed",
        Status::HostKeyUnknown => "host-key-unknown",
        Status::Error => "error",
        Status::Ok | Status::Degraded | Status::HostKeyChanged => return None,
    };
    Some(format!("health:{word}"))
}

/// An ABOM finding, by its [`crate::abom::Finding::key`].
pub fn finding(key: &str) -> String {
    format!("finding:{key}")
}

/// A vulnerability (every package it's in on the host), by its id.
pub fn vuln(id: &str) -> String {
    format!("vuln:{id}")
}

/// A newer image for a container, by the container's name.
pub fn image(container: &str) -> String {
    format!("image:{container}")
}

/// Whether a key names something that can be accepted.
pub fn validate(key: &str) -> Result<(), String> {
    let Some((kind, rest)) = key.split_once(':') else {
        return Err(format!("`{key}` isn't kind:name (disk:/, health:unreachable, finding:…, vuln:…, image:…)"));
    };
    if rest.trim().is_empty() || rest.len() > 200 || rest.contains(char::is_control) {
        return Err(format!("`{key}`: the part after `{kind}:` is empty, too long or has control characters"));
    }
    match kind {
        "disk" if rest.starts_with('/') => Ok(()),
        "disk" => Err(format!("`{key}`: a disk is its mount point, like disk:/")),
        "health" if rest == "host-key-changed" => Err(
            "A changed host key can't be accepted: it may be someone in the middle. Check the host, then update known_hosts.".into(),
        ),
        "health" if ["unreachable", "auth-failed", "host-key-unknown", "error"].contains(&rest) => Ok(()),
        "health" => Err(format!("`{key}`: health problems are unreachable, auth-failed, host-key-unknown or error")),
        "finding" | "vuln" | "image" => Ok(()),
        _ => Err(format!("`{kind}` isn't a kind that can be accepted (disk, health, finding, vuln, image)")),
    }
}

/// The acceptances that hold at one moment, to look things up in. Group and
/// every-host acceptances are matched against the inventory given.
pub struct Accepted<'a> {
    holding: Vec<&'a Acceptance>,
    hosts: &'a [Host],
}

impl<'a> Accepted<'a> {
    pub fn new(all: &'a [Acceptance], now: u64, hosts: &'a [Host]) -> Self {
        Accepted { holding: all.iter().filter(|a| a.active(now)).collect(), hosts }
    }

    /// What covers this thing on this host: the host's own acceptance first,
    /// then a group's, then every host's. Hosts not in the inventory (Yggdrasil
    /// itself) only have their own.
    pub fn get(&self, ip: IpAddr, key: &str) -> Option<&'a Acceptance> {
        let mut wider: Option<&'a Acceptance> = None;
        let host = self.hosts.iter().find(|h| h.ip == ip);
        for a in self.holding.iter().copied().filter(|a| a.key == key) {
            match &a.scope {
                Scope::Host(h) if *h == ip => return Some(a),
                Scope::Host(_) => {}
                Scope::Group(_) if wider.is_none_or(|w| w.scope == Scope::All) && host.is_some_and(|h| a.covers_host(h)) => wider = Some(a),
                Scope::All if wider.is_none() && host.is_some_and(|h| a.covers_host(h)) => wider = Some(a),
                _ => {}
            }
        }
        wider
    }

    pub fn covers(&self, ip: IpAddr, key: &str) -> bool {
        self.get(ip, key).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.holding.is_empty()
    }
}

/// What's alerting on one host that could be accepted, as (key, what it is),
/// leaving out what's accepted already. Pass what the service handed out.
pub fn candidates(
    ip: IpAddr,
    checked: Option<&HostHealth>,
    abom: Option<&AbomSummary>,
    vulns: Option<&HostVulns>,
    docker: Option<&DockerHost>,
    acc: &Accepted,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if let Some(h) = checked {
        if h.status == Status::Degraded {
            for f in h.filesystems.iter().filter(|f| f.use_percent >= DISK_WARN_PERCENT && !is_mnt(&f.mount)) {
                out.push((disk(&f.mount), format!("{} {}% full", f.mount, f.use_percent)));
            }
        } else if let Some(k) = health(h.status) {
            out.push((k, describe_status(h.status).to_owned()));
        }
    }
    if let Some(a) = abom {
        out.extend(a.open.iter().map(|f| (finding(&f.key), f.text.clone())));
    }
    if let Some(v) = vulns {
        // One per id, with every package it's in.
        for f in v.findings.iter().filter(|f| f.counts()) {
            let key = vuln(&f.id);
            match out.iter_mut().find(|(k, _)| *k == key) {
                Some((_, what)) => what.insert_str(what.find(" (").unwrap_or(what.len()), &format!(", {}", f.package)),
                None => out.push((key, format!("{} in {} ({})", f.id, f.package, f.severity.label()))),
            }
        }
    }
    if let Some(d) = docker {
        out.extend(d.docker.outdated().into_iter().map(|(c, _)| (image(&c.name), format!("Newer image for {}", c.name))));
    }
    out.retain(|(k, _)| !acc.covers(ip, k));
    out
}

/// A host's state in a word or two, as the window's Status column says it.
pub fn describe_status(status: Status) -> &'static str {
    match status {
        Status::Ok => "Healthy",
        Status::Degraded => "Low on disk",
        Status::Unreachable => "Unreachable",
        Status::HostKeyChanged => "Host key changed",
        Status::HostKeyUnknown => "Unknown host key",
        Status::AuthFailed => "Key refused",
        Status::Error => "Check failed",
    }
}

/// "30d", "90d", "1y", "2w", "45" (days) or "never" as days; `None` for never.
pub fn parse_duration(s: &str) -> Result<Option<u32>, String> {
    let s = s.trim().to_ascii_lowercase();
    if s == "never" {
        return Ok(None);
    }
    let (n, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s.as_str(), "d"),
    };
    let n: u32 = n.parse().map_err(|_| format!("`{s}` isn't a length like 30d, 90d, 1y or never"))?;
    let days = match unit {
        "d" => n,
        "w" => n * 7,
        "m" => n * 30,
        "y" => n * 365,
        _ => return Err(format!("`{s}` isn't a length like 30d, 90d, 1y or never")),
    };
    if (1..=3650).contains(&days) { Ok(Some(days)) } else { Err("between 1 day and 10 years, or never".into()) }
}

/// A health result with its accepted problems cleared: a host whose every
/// problem is accepted counts as healthy, and remembers what it was in
/// `accepted`. With only some full disks accepted, the rest still show.
pub fn apply_health(h: &mut HostHealth, acc: &Accepted) {
    match h.status {
        Status::Degraded => {
            let full: Vec<_> = h.filesystems.iter().filter(|f| f.use_percent >= DISK_WARN_PERCENT && !is_mnt(&f.mount)).collect();
            let open: Vec<String> = full
                .iter()
                .filter(|f| !acc.covers(h.ip, &disk(&f.mount)))
                .map(|f| format!("{} {}% full", f.mount, f.use_percent))
                .collect();
            if full.is_empty() || open.len() == full.len() {
                return;
            }
            if open.is_empty() {
                h.accepted = Some(crate::health::AcceptedProblem { status: h.status, detail: h.detail.take() });
                h.status = Status::Ok;
            } else {
                h.detail = Some(open.join(", "));
            }
        }
        s => {
            if health(s).is_some_and(|k| acc.covers(h.ip, &k)) {
                h.accepted = Some(crate::health::AcceptedProblem { status: s, detail: h.detail.take() });
                h.status = Status::Ok;
            }
        }
    }
}

/// Accepted vulnerabilities stop counting (and so alerting); they stay listed.
pub fn apply_vulns(v: &mut HostVulns, acc: &Accepted) {
    for f in &mut v.findings {
        f.accepted = acc.covers(v.ip, &vuln(&f.id));
    }
}

/// Accepted findings leave the open list and the count.
pub fn apply_abom(a: &mut AbomSummary, acc: &Accepted) {
    let before = a.open.len();
    a.open.retain(|f| !acc.covers(a.ip, &finding(&f.key)));
    a.accepted = before - a.open.len();
    a.warnings = a.warnings.saturating_sub(a.accepted);
}

/// An accepted newer image is no longer outdated.
pub fn apply_docker(d: &mut DockerHost, acc: &Accepted) {
    for i in &mut d.docker.images {
        i.accepted = acc.covers(d.ip, &image(&i.container));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::Filesystem;

    fn ip() -> IpAddr {
        "192.0.2.10".parse().unwrap()
    }

    fn accepted(key: &str, expires_at: Option<u64>) -> Acceptance {
        Acceptance { scope: Scope::Host(ip()), internet_facing: false, key: key.into(), what: String::new(), reason: None, accepted_at: 0, expires_at }
    }

    fn host(ip: &str, groups: &[&str]) -> Host {
        let mut h = Host::new(ip.parse().unwrap());
        h.groups = groups.iter().map(|g| (*g).to_owned()).collect();
        h
    }

    fn full_disks(mounts: &[&str]) -> HostHealth {
        let fs = |m: &&str| Filesystem { mount: (*m).into(), size_kb: 100, used_kb: 100, avail_kb: 0, use_percent: 100 };
        HostHealth {
            ip: ip(),
            status: Status::Degraded,
            detail: Some(mounts.iter().map(|m| format!("{m} 100% full")).collect::<Vec<_>>().join(", ")),
            filesystems: mounts.iter().map(fs).collect(),
            ..HostHealth::unchecked(ip())
        }
    }

    #[test]
    fn lengths_read_as_days() {
        assert_eq!(parse_duration("30d"), Ok(Some(30)));
        assert_eq!(parse_duration("1y"), Ok(Some(365)));
        assert_eq!(parse_duration("2w"), Ok(Some(14)));
        assert_eq!(parse_duration("45"), Ok(Some(45)));
        assert_eq!(parse_duration("Never"), Ok(None));
        assert!(parse_duration("0d").is_err());
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn keys_are_checked() {
        assert!(validate("disk:/").is_ok());
        assert!(validate("health:unreachable").is_ok());
        assert!(validate("vuln:CVE-2026-1").is_ok());
        assert!(validate("disk:boot").is_err());
        assert!(validate("health:host-key-changed").unwrap_err().contains("someone in the middle"));
        assert!(validate("health:sad").is_err());
        assert!(validate("nope:x").is_err());
        assert!(validate("vuln:").is_err());
        assert_eq!(health(Status::HostKeyChanged), None);
    }

    #[test]
    fn an_accepted_full_disk_makes_the_host_healthy_until_it_expires() {
        let all = [accepted("disk:/", Some(100))];
        let mut h = full_disks(&["/"]);
        apply_health(&mut h, &Accepted::new(&all, 50, &[]));
        assert_eq!(h.status, Status::Ok);
        assert_eq!(h.accepted.as_ref().map(|a| a.status), Some(Status::Degraded));

        let mut later = full_disks(&["/"]);
        apply_health(&mut later, &Accepted::new(&all, 100, &[]));
        assert_eq!((later.status, later.accepted), (Status::Degraded, None), "expired: it alerts again");
    }

    #[test]
    fn another_disk_filling_still_alerts() {
        let all = [accepted("disk:/", None)];
        let mut h = full_disks(&["/", "/var"]);
        apply_health(&mut h, &Accepted::new(&all, 0, &[]));
        assert_eq!(h.status, Status::Degraded);
        assert_eq!(h.detail.as_deref(), Some("/var 100% full"));
    }

    #[test]
    fn host_problems_are_accepted_by_kind() {
        let all = [accepted("health:unreachable", None)];
        let mut h = HostHealth { status: Status::Unreachable, ..HostHealth::unchecked(ip()) };
        apply_health(&mut h, &Accepted::new(&all, 0, &[]));
        assert_eq!(h.status, Status::Ok);
        let mut other = HostHealth { status: Status::AuthFailed, ..HostHealth::unchecked(ip()) };
        apply_health(&mut other, &Accepted::new(&all, 0, &[]));
        assert_eq!(other.status, Status::AuthFailed, "only the kind accepted");
    }

    fn wide(scope: Scope, internet_facing: bool) -> Acceptance {
        Acceptance { scope, internet_facing, ..accepted("vuln:CVE-2026-1", None) }
    }

    #[test]
    fn a_group_acceptance_covers_its_hosts_but_not_exposed_ones_unless_ticked() {
        let hosts = [host("192.0.2.10", &["lan"]), host("192.0.2.11", &["lan", INTERNET_FACING]), host("192.0.2.12", &["games"])];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let all = [wide(Scope::Group("lan".into()), false)];
        let acc = Accepted::new(&all, 0, &hosts);
        assert!(acc.covers(ip("192.0.2.10"), "vuln:CVE-2026-1"));
        assert!(!acc.covers(ip("192.0.2.11"), "vuln:CVE-2026-1"), "internet-facing: not unless ticked");
        assert!(!acc.covers(ip("192.0.2.12"), "vuln:CVE-2026-1"), "another group");
        assert!(!acc.covers(ip("192.0.2.10"), "vuln:CVE-2026-2"), "another vulnerability");
        assert!(!acc.covers(ip("198.51.100.1"), "vuln:CVE-2026-1"), "not in the inventory");

        let ticked = [wide(Scope::Group("lan".into()), true)];
        assert!(Accepted::new(&ticked, 0, &hosts).covers(ip("192.0.2.11"), "vuln:CVE-2026-1"));

        let everywhere = [wide(Scope::All, false)];
        let acc = Accepted::new(&everywhere, 0, &hosts);
        assert!(acc.covers(ip("192.0.2.12"), "vuln:CVE-2026-1"));
        assert!(!acc.covers(ip("192.0.2.11"), "vuln:CVE-2026-1"));
    }

    #[test]
    fn the_hosts_own_acceptance_wins_then_a_groups() {
        let hosts = [host("192.0.2.10", &["lan"])];
        let own = Acceptance { reason: Some("own".into()), ..accepted("vuln:CVE-2026-1", None) };
        let group = Acceptance { reason: Some("group".into()), ..wide(Scope::Group("lan".into()), false) };
        let every = Acceptance { reason: Some("all".into()), ..wide(Scope::All, false) };
        let all = [every.clone(), group.clone(), own];
        let reason = |all: &[Acceptance]| Accepted::new(all, 0, &hosts).get(ip(), "vuln:CVE-2026-1").and_then(|a| a.reason.clone());
        assert_eq!(reason(&all).as_deref(), Some("own"));
        assert_eq!(reason(&[every.clone(), group]).as_deref(), Some("group"));
        assert_eq!(reason(&[every]).as_deref(), Some("all"));
    }

    #[test]
    fn host_problems_stay_per_host() {
        assert!(validate_scope(&Scope::Group("lan".into()), "health:unreachable").is_err());
        assert!(validate_scope(&Scope::All, "health:auth-failed").is_err());
        assert!(validate_scope(&Scope::Host(ip()), "health:unreachable").is_ok());
        for key in ["disk:/", "finding:no-firewall", "vuln:CVE-2026-1", "image:radarr"] {
            assert!(validate_scope(&Scope::Group("lan".into()), key).is_ok(), "{key}");
        }
        assert!(validate_scope(&Scope::Group(INTERNET_FACING.into()), "vuln:CVE-2026-1").is_err());
        assert!(validate_scope(&Scope::Group("all".into()), "vuln:CVE-2026-1").is_err(), "Ansible's own group");
    }

    #[test]
    fn stored_ones_from_before_groups_still_read() {
        let old = r#"{"ip":"192.0.2.10","key":"disk:/","what":"/ 100% full","reason":null,"accepted_at":5,"expires_at":null}"#;
        let a: Acceptance = serde_json::from_str(old).unwrap();
        assert_eq!((a.scope.clone(), a.internet_facing), (Scope::Host(ip()), false));
        assert_eq!(serde_json::to_value(&a).unwrap()["ip"], "192.0.2.10");

        let g = wide(Scope::Group("lan".into()), true);
        let json = serde_json::to_string(&g).unwrap();
        assert!(json.contains(r#""group":"lan""#) && json.contains(r#""internet_facing":true"#) && !json.contains("\"ip\""), "{json}");
        assert_eq!(serde_json::from_str::<Acceptance>(&json).unwrap(), g);
        assert!(serde_json::to_string(&wide(Scope::All, false)).unwrap().contains(r#""all":true"#));
        assert!(serde_json::from_str::<Acceptance>(r#"{"ip":"192.0.2.10","all":true,"key":"k","what":"w","accepted_at":0}"#).is_err(), "one scope only");
    }
}
