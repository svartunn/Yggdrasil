//! Domain types shared by every Yggdrasil crate. No I/O lives here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub mod abom;
pub mod accept;
pub mod appbom;
pub mod ca;
pub mod cert;
pub mod device;
pub mod docker;
pub mod extension;
pub mod fleet;
pub mod health;
pub mod history;
pub mod hostkey;
pub mod missed;
pub mod paths;
pub mod probe;
pub mod run;
pub mod schedule;
pub mod setup;
pub mod vuln;

/// Fingerprint of the source this binary was built from (12 hex digits).
/// Binaries built from the same code have the same one; see `build.rs`.
pub const BUILD_ID: &str = env!("YGG_BUILD_ID");

/// What `--version` says: "0.1.0 (build 1a2b3c4d5e6f)".
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (build ", env!("YGG_BUILD_ID"), ")");

/// Arbitrary Ansible variables (host vars or group vars).
pub type Vars = BTreeMap<String, serde_json::Value>;

/// A managed machine. The IP is the real Ansible inventory hostname;
/// `name` is the DNS-like display name shown as `name (ip)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub ip: IpAddr,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ansible_user: Option<String>,
    #[serde(default)]
    pub ssh_key: Option<PathBuf>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
    #[serde(default)]
    pub vars: Vars,
}

impl Host {
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            name: None,
            ansible_user: None,
            ssh_key: None,
            groups: BTreeSet::new(),
            vars: Vars::new(),
        }
    }

    /// Key used for storage and as the Ansible inventory hostname.
    pub fn inventory_name(&self) -> String {
        self.ip.to_string()
    }

    /// Whether it counts in the Overview's health and performance figures
    /// (`monitor`; on unless set to false). It's health-checked either way.
    pub fn monitored(&self) -> bool {
        match self.vars.get(MONITOR) {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::String(s)) => !matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "no" | "off" | "0"),
            _ => true,
        }
    }

    /// When monitoring was last turned back on, if it ever was off: its
    /// checks count in the figures from then on.
    pub fn monitored_since(&self) -> Option<u64> {
        match self.vars.get(MONITORED_SINCE)? {
            serde_json::Value::Number(n) => n.as_u64(),
            serde_json::Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    /// Records `now` as when monitoring came back on, if this change turned it
    /// on (`was` is whether it was monitored before).
    pub fn note_monitoring(&mut self, was: bool, now: u64) {
        if !was && self.monitored() {
            self.vars.insert(MONITORED_SINCE.to_owned(), serde_json::Value::from(now));
        }
    }

    /// Monitored is the default, so it's stored only when off.
    pub fn set_monitored(&mut self, on: bool) {
        if on {
            self.vars.remove(MONITOR);
        } else {
            self.vars.insert(MONITOR.to_owned(), serde_json::Value::Bool(false));
        }
    }

    /// What it runs on (`runs_on`): another host's name or IP for a VM or
    /// container, or a place outside the inventory ("a hosting provider").
    pub fn runs_on(&self) -> Option<&str> {
        self.vars.get(RUNS_ON)?.as_str().map(str::trim).filter(|s| !s.is_empty())
    }
}

/// Inventory variable: `false` leaves a host out of the Overview's health and
/// performance figures (it's still health-checked and its history kept).
pub const MONITOR: &str = "monitor";

/// Inventory variable: when monitoring was last turned back on (Unix seconds).
/// Its checks from before then are left out of the figures, since it wasn't
/// being watched; they're kept. Set by the service, never by hand.
pub const MONITORED_SINCE: &str = "monitored_since";

/// Inventory variable naming what a host runs on, by name or IP. A guest's CPU
/// and memory are part of its host's, so fleet totals count the host only.
pub const RUNS_ON: &str = "runs_on";

/// The host `key` names: its IP, its full name, or its short name when no
/// other host shares it (any case).
pub fn find_host<'a>(hosts: &'a [Host], key: &str) -> Option<&'a Host> {
    let key = key.trim();
    if let Some(h) = hosts.iter().find(|h| h.ip.to_string() == key || h.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(key))) {
        return Some(h);
    }
    let short = |h: &Host| h.name.as_deref().and_then(|n| n.split('.').next()).map(str::to_ascii_lowercase);
    let mut by_short = hosts.iter().filter(|h| short(h).as_deref() == Some(&key.to_ascii_lowercase()));
    match (by_short.next(), by_short.next()) {
        (Some(h), None) => Some(h),
        _ => None,
    }
}

/// Hosts that run on another host in the inventory: their CPU and memory are
/// already in that host's figures.
pub fn guests(hosts: &[Host]) -> BTreeSet<IpAddr> {
    hosts
        .iter()
        .filter(|h| h.runs_on().and_then(|on| find_host(hosts, on)).is_some_and(|parent| parent.ip != h.ip))
        .map(|h| h.ip)
        .collect()
}

/// Displays as `plex.example.lan (192.0.2.10)`, or just the IP when unnamed.
impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{name} ({})", self.ip),
            None => write!(f, "{}", self.ip),
        }
    }
}

/// An Ansible group. Host membership is stored on the host (`Host::groups`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub children: BTreeSet<String>,
    #[serde(default)]
    pub vars: Vars,
}

impl Host {
    /// Whether an Ansible host pattern (as given to `-l` or an ad-hoc command)
    /// selects this host: `all`/`*`, IPs, names, groups and `*` wildcards,
    /// separated by `,` or `:`, with `!term` excluding and `&term` intersecting.
    pub fn matches_pattern(&self, pattern: &str) -> bool {
        let pattern = pattern.trim();
        // A bare IPv6 address contains colons; don't split it.
        if pattern.parse::<IpAddr>().is_ok() {
            return self.matches_term(pattern);
        }
        let (mut included, mut excluded, mut intersect_ok) = (false, false, true);
        for term in pattern.split([',', ':']).map(str::trim).filter(|t| !t.is_empty()) {
            if let Some(t) = term.strip_prefix('!') {
                excluded |= self.matches_term(t);
            } else if let Some(t) = term.strip_prefix('&') {
                intersect_ok &= self.matches_term(t);
            } else {
                included |= self.matches_term(term);
            }
        }
        included && intersect_ok && !excluded
    }

    fn matches_term(&self, term: &str) -> bool {
        if term == "all" || term == "*" {
            return true;
        }
        let ip = self.ip.to_string();
        let mut candidates = std::iter::once(ip.as_str())
            .chain(self.name.as_deref())
            .chain(self.groups.iter().map(String::as_str));
        if term.contains('*') {
            candidates.any(|c| glob(term, c))
        } else {
            candidates.any(|c| c == term)
        }
    }
}

/// `*`-only glob: `192.0.2.*`, `*.example.lan`.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) || text.len() < first.len() + last.len() || !text.ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

/// A name in a host pattern turned into IPs: `("plex", [192.0.2.10])`.
pub type Translation = (String, Vec<IpAddr>);

/// Rewrites a host pattern (`-l`, or an ad-hoc pattern) for Ansible, whose
/// inventory knows hosts only by IP. Display names become IPs: the full name
/// (`plex.example.lan`) or the part before its first dot (`plex`), any case,
/// and `*` wildcards over names (`*.example.lan`), with `!` and `&` kept.
/// Groups, IPs, IP wildcards and `all` are left alone, and so is anything it
/// doesn't recognise (Ansible reports those). Also returns what it translated.
pub fn resolve_pattern(pattern: &str, hosts: &[Host], groups: &[String]) -> Result<(String, Vec<Translation>), String> {
    let pattern = pattern.trim();
    if pattern.parse::<IpAddr>().is_ok() {
        return Ok((pattern.to_owned(), Vec::new()));
    }
    let is_group = |t: &str| groups.iter().any(|g| g == t) || hosts.iter().any(|h| h.groups.contains(t));
    let short = |n: &str| n.split('.').next().unwrap_or(n).to_ascii_lowercase();
    let mut out = Vec::new();
    let mut done = Vec::new();
    for term in pattern.split([',', ':']).map(str::trim).filter(|t| !t.is_empty()) {
        let (prefix, body) = match term.chars().next() {
            Some(c @ ('!' | '&')) => (c.to_string(), &term[1..]),
            _ => (String::new(), term),
        };
        let keep = body == "all" || body == "*" || body.parse::<IpAddr>().is_ok() || is_group(body);
        let matched: Vec<&Host> = if keep {
            Vec::new()
        } else if body.contains('*') {
            // A wildcard Ansible can match itself (IPs, groups) stays as it is.
            let theirs = hosts.iter().any(|h| glob(body, &h.ip.to_string()) || h.groups.iter().any(|g| glob(body, g)))
                || groups.iter().any(|g| glob(body, g));
            if theirs {
                Vec::new()
            } else {
                let b = body.to_ascii_lowercase();
                hosts.iter().filter(|h| h.name.as_deref().is_some_and(|n| glob(&b, &n.to_ascii_lowercase()))).collect()
            }
        } else {
            let exact: Vec<&Host> = hosts.iter().filter(|h| h.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(body))).collect();
            if !exact.is_empty() || body.contains('.') {
                exact
            } else {
                let by_short: Vec<&Host> =
                    hosts.iter().filter(|h| h.name.as_deref().is_some_and(|n| short(n) == body.to_ascii_lowercase())).collect();
                if by_short.len() > 1 {
                    let names: Vec<String> = by_short.iter().map(|h| h.name.clone().unwrap_or_default()).collect();
                    return Err(format!("`{body}` could be {}: use the full name", names.join(" or ")));
                }
                by_short
            }
        };
        if matched.is_empty() {
            out.push(term.to_owned());
            continue;
        }
        let ips: Vec<IpAddr> = matched.iter().map(|h| h.ip).collect();
        match prefix.as_str() {
            "&" if ips.len() > 1 => {
                return Err(format!("`&{body}` matches {} hosts; `&` needs one host or a group", ips.len()));
            }
            _ => out.extend(ips.iter().map(|ip| format!("{prefix}{ip}"))),
        }
        done.push((term.to_owned(), ips));
    }
    Ok((out.join(","), done))
}

/// The file a new playbook's name becomes: its words, lowercase, joined by
/// hyphens ("Restart Plex server" → `restart-plex-server.yaml`).
pub fn playbook_file_name(name: &str) -> Result<String, String> {
    let words: Vec<String> = name.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_ascii_lowercase).collect();
    if words.is_empty() {
        return Err("Enter a name with letters or numbers in it.".into());
    }
    let stem = words.join("-");
    if stem.len() > 64 {
        return Err("Use a shorter name: the file name can be 64 characters at most.".into());
    }
    Ok(format!("{stem}.yaml"))
}

/// Rejects group names Ansible would choke on or that collide with its built-ins.
pub fn validate_group_name(name: &str) -> Result<(), String> {
    if name == "all" || name == "ungrouped" {
        return Err(format!("`{name}` is reserved by Ansible"));
    }
    let mut chars = name.chars();
    let ok_first = chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !ok_first || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!(
            "group `{name}` must start with a letter or `_` and contain only letters, digits and `_`"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playbook_names_become_hyphenated_file_names() {
        assert_eq!(playbook_file_name("Restart Plex server").as_deref(), Ok("restart-plex-server.yaml"));
        assert_eq!(playbook_file_name("  Backup DB (nightly) ").as_deref(), Ok("backup-db-nightly.yaml"));
        assert_eq!(playbook_file_name("check_for_updates").as_deref(), Ok("check-for-updates.yaml"));
        assert!(playbook_file_name("  !!! ").is_err(), "no letters or numbers");
        assert!(playbook_file_name(&"word ".repeat(20)).is_err(), "too long for a file name");
    }

    #[test]
    fn names_in_patterns_become_ips() {
        let host = |ip: &str, name: &str, groups: &[&str]| {
            let mut h = Host::new(ip.parse().unwrap());
            h.name = Some(name.into());
            h.groups = groups.iter().map(|g| (*g).to_owned()).collect();
            h
        };
        let hosts = vec![
            host("198.51.100.110", "plex.example.com", &["lan"]),
            host("203.0.113.35", "vps.example.com", &["remote"]),
            host("198.51.100.202", "vps.example.net", &["lan"]),
            host("198.51.100.225", "gameserver.example.net", &["lan"]),
        ];
        let groups = vec!["servers".to_owned()];
        let r = |p: &str| resolve_pattern(p, &hosts, &groups);
        assert_eq!(r("plex.example.com").unwrap().0, "198.51.100.110");
        assert_eq!(r("PLEX").unwrap().0, "198.51.100.110", "short name, any case");
        assert_eq!(r("*.example.net").unwrap().0, "198.51.100.202,198.51.100.225");
        assert_eq!(r("lan,!gameserver").unwrap().0, "lan,!198.51.100.225");
        assert_eq!(r("lan:&plex").unwrap().0, "lan,&198.51.100.110");
        assert_eq!(r("servers").unwrap().0, "servers", "groups stay");
        assert_eq!(r("198.51.100.*").unwrap().0, "198.51.100.*", "IP wildcards stay");
        assert_eq!(r("all").unwrap().0, "all");
        assert_eq!(r("nosuchhost").unwrap().0, "nosuchhost", "unknown: Ansible says so");
        assert!(r("vps").unwrap_err().contains("vps.example.com or vps.example.net"));
        assert!(r("&*.example.net").unwrap_err().contains("matches 2 hosts"));
        assert_eq!(r("plex,gameserver").unwrap().1.len(), 2, "reports what it translated");
    }

    #[test]
    fn display_shows_name_then_ip() {
        let mut h = Host::new("198.51.100.110".parse().unwrap());
        assert_eq!(h.to_string(), "198.51.100.110");
        h.name = Some("plex.example.com".into());
        assert_eq!(h.to_string(), "plex.example.com (198.51.100.110)");
    }

    #[test]
    fn host_patterns() {
        let mut plex = Host::new("198.51.100.110".parse().unwrap());
        plex.name = Some("plex.example.com".into());
        plex.groups.insert("lan".into());
        let yes = |p: &str| assert!(plex.matches_pattern(p), "{p:?} should match");
        let no = |p: &str| assert!(!plex.matches_pattern(p), "{p:?} shouldn't match");

        yes("all");
        yes("*");
        yes("198.51.100.110");
        yes("plex.example.com");
        yes("lan");
        yes("198.51.100.*");
        yes("*.example.com");
        yes("198.51.100.50,198.51.100.110");
        yes("lan:!198.51.100.50");
        yes("all:&lan");
        no("198.51.100.11");
        no("198.51.100.50");
        no("remote");
        no("lan:!198.51.100.110");
        no("all:!lan");
        no("all:&remote");
        no("10.*");
    }

    #[test]
    fn group_names() {
        assert!(validate_group_name("lan").is_ok());
        assert!(validate_group_name("all").is_err());
        assert!(validate_group_name("my-group").is_err());
        assert!(validate_group_name("1st").is_err());
    }

    #[test]
    fn guests_are_found_by_name_short_name_or_ip() {
        let host = |ip: &str, name: &str, on: Option<&str>| {
            let mut h = Host::new(ip.parse().unwrap());
            h.name = Some(name.into());
            if let Some(on) = on {
                h.vars.insert(RUNS_ON.into(), on.into());
            }
            h
        };
        let hosts = [
            host("192.0.2.1", "pve.example.lan", None),
            host("192.0.2.2", "web.example.lan", Some("pve")),
            host("192.0.2.3", "db.example.lan", Some("192.0.2.1")),
            host("192.0.2.4", "vps.example.com", Some("a hosting provider")),
            host("192.0.2.5", "nas.example.lan", Some("nas.example.lan")),
        ];
        let g = guests(&hosts);
        assert_eq!(g.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>(), ["192.0.2.2", "192.0.2.3"], "outside the inventory or itself: its own machine");
        assert_eq!(find_host(&hosts, "PVE.example.lan").map(|h| h.ip.to_string()).as_deref(), Some("192.0.2.1"));
    }


    #[test]
    fn monitored_unless_turned_off() {
        let mut h = Host::new("192.0.2.9".parse().unwrap());
        assert!(h.monitored(), "on by default");
        h.set_monitored(false);
        assert!(!h.monitored());
        assert_eq!(h.vars.get(MONITOR), Some(&serde_json::Value::Bool(false)));
        h.set_monitored(true);
        assert!(h.monitored() && !h.vars.contains_key(MONITOR), "on is the default, so nothing's stored");

        // Turning it back on records when; anything else doesn't.
        let mut h = Host::new("192.0.2.1".parse().unwrap());
        h.note_monitoring(true, 100);
        assert_eq!(h.monitored_since(), None, "was on, still on");
        h.set_monitored(false);
        h.note_monitoring(true, 200);
        assert_eq!(h.monitored_since(), None, "turned off");
        h.set_monitored(true);
        h.note_monitoring(false, 300);
        assert_eq!(h.monitored_since(), Some(300), "back on");
        // Hand-written inventories may say it as text.
        h.vars.insert(MONITOR.into(), "no".into());
        assert!(!h.monitored());
    }

}
