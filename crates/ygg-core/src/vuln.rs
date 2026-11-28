//! Vulnerabilities: Critical and High ones in what each host has installed,
//! from Fedora's own security advisories (Fedora hosts) or OSV.dev (Debian and
//! Ubuntu hosts). What the Security page's Vulnerabilities tab and the security
//! alerts show. The checking itself is the service's (`ygg-service/src/vulns.rs`).

use std::cmp::Ordering;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Host;
use crate::abom::Port;

/// The group that marks a host as reachable from the internet (port forward,
/// tunnel, or a public address). Plain Ansible group, so `-l internet_facing` works.
pub const INTERNET_FACING: &str = "internet_facing";
/// Host variable listing the forwarded ports; absent = every listening port.
pub const EXPOSED_PORTS: &str = "exposed_ports";
/// A High with a fix waiting this long becomes an alert, even inside.
pub const HIGH_ALERT_DAYS: u64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fix {
    /// A fixed version is out: installing updates fixes it.
    UpdateReady,
    /// The fix is installed but not running yet (the kernel): reboot.
    NeedsReboot,
    /// Nothing released yet. Listed, but doesn't count (unless it's a 10.0).
    NoFix,
    /// An appliance (TrueNAS): its distro has fixed it, but its packages only
    /// change with the vendor's next release. Listed, doesn't count (unless a 10.0).
    VendorRelease,
}

impl Fix {
    pub fn label(self) -> &'static str {
        match self {
            Fix::UpdateReady => "Update ready",
            Fix::NeedsReboot => "Installed, needs reboot",
            Fix::NoFix => "No fix yet",
            Fix::VendorRelease => "Waits for a TrueNAS release",
        }
    }
}

/// How reachable the vulnerable thing is, most urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// The vulnerable package is what listens on an exposed port.
    ExposedService,
    /// Something else on a host the internet can reach.
    ExposedHost,
    Internal,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::ExposedService => "Exposed service",
            Tier::ExposedHost => "Exposed host",
            Tier::Internal => "Internal",
        }
    }
}

/// A host's reachability from the internet, from its inventory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "ports")]
pub enum Exposure {
    Internal,
    /// Only these ports reach it (port forwards).
    Ports(Vec<u16>),
    /// Everything it listens on is reachable.
    Public,
}

impl Exposure {
    pub fn of(host: &Host) -> Exposure {
        if !host.groups.contains(INTERNET_FACING) {
            return Exposure::Internal;
        }
        match host.vars.get(EXPOSED_PORTS) {
            Some(serde_json::Value::Array(a)) if !a.is_empty() => {
                let mut ports: Vec<u16> =
                    a.iter().filter_map(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok())).filter_map(|p| u16::try_from(p).ok()).collect();
                ports.sort_unstable();
                ports.dedup();
                if ports.is_empty() { Exposure::Public } else { Exposure::Ports(ports) }
            }
            _ => Exposure::Public,
        }
    }

    /// Writes it onto the host: the `internet_facing` group, plus
    /// `exposed_ports` for port forwards.
    pub fn apply(&self, host: &mut Host) {
        host.vars.remove(EXPOSED_PORTS);
        match self {
            Exposure::Internal => {
                host.groups.remove(INTERNET_FACING);
            }
            Exposure::Public => {
                host.groups.insert(INTERNET_FACING.to_owned());
            }
            Exposure::Ports(p) => {
                host.groups.insert(INTERNET_FACING.to_owned());
                host.vars.insert(EXPOSED_PORTS.to_owned(), serde_json::json!(p));
            }
        }
    }

    /// What can be reached from the internet, after "From the internet:".
    pub fn describe(&self) -> String {
        match self {
            Exposure::Internal => "Nothing (internal only)".into(),
            Exposure::Public => "Every open port".into(),
            Exposure::Ports(p) => {
                format!("Only port{} {} (forwarded)", if p.len() == 1 { "" } else { "s" }, p.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
            }
        }
    }

    /// Whether this listening port can be reached from the internet.
    pub fn reaches(&self, port: &Port) -> bool {
        match self {
            Exposure::Internal => false,
            Exposure::Public => !port.local_only(),
            Exposure::Ports(p) => !port.local_only() && p.contains(&port.port),
        }
    }
}

/// How reachable a package is: the exposed ports it listens on decide.
pub fn tier(exposure: &Exposure, ports: &[Port], owns: impl Fn(&Port) -> bool) -> (Tier, Vec<u16>) {
    let mut exposed: Vec<u16> = ports.iter().filter(|p| owns(p) && exposure.reaches(p)).map(|p| p.port).collect();
    exposed.sort_unstable();
    exposed.dedup();
    let t = if !exposed.is_empty() {
        Tier::ExposedService
    } else if *exposure == Exposure::Internal {
        Tier::Internal
    } else {
        Tier::ExposedHost
    };
    (t, exposed)
}

/// One vulnerability in one package on one host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// `CVE-2026-1234`; a Fedora advisory that names no CVE goes by its own
    /// id (`FEDORA-2026-1028a81d8a`).
    pub id: String,
    /// Other names for it: the advisory or OSV record, further CVEs.
    #[serde(default)]
    pub aliases: Vec<String>,
    pub severity: Severity,
    /// CVSS 3 base score, when the record has a vector.
    #[serde(default)]
    pub score: Option<f32>,
    /// Who rated it: "Fedora", "Ubuntu", "Debian" or "CVSS" (score only).
    pub rated_by: String,
    #[serde(default)]
    pub summary: String,
    /// The package as the source names it (binary for Fedora, source package for Debian/Ubuntu).
    pub package: String,
    pub installed: String,
    #[serde(default)]
    pub fixed: Option<String>,
    pub fix: Fix,
    pub tier: Tier,
    /// The exposed ports this package listens on (for `ExposedService`).
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Unix seconds it was first found on this host (kept across checks).
    pub first_seen: u64,
    /// Where to read about it.
    #[serde(default)]
    pub url: String,
    /// An accepted risk on this host (set by the service, never stored):
    /// listed, but it doesn't count or alert.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accepted: bool,
}

impl Finding {
    /// Counts toward totals and alerts: a fix exists, or it scores a full 10.0.
    pub fn counts(&self) -> bool {
        // An accepted risk never counts, whatever it scores.
        !self.accepted && (!matches!(self.fix, Fix::NoFix | Fix::VendorRelease) || self.score.is_some_and(|s| s >= 10.0))
    }

    /// A security alert: a Critical that counts; a High that counts in an
    /// exposed service, or that's been waiting a week.
    pub fn alerts(&self, now: u64) -> bool {
        self.counts()
            && match self.severity {
                Severity::Critical => true,
                Severity::High => {
                    self.tier == Tier::ExposedService || now.saturating_sub(self.first_seen) >= HIGH_ALERT_DAYS * 86_400
                }
            }
    }

    /// Same vulnerability, same package: the key `first_seen` is kept by.
    pub fn key(&self) -> (String, String) {
        (self.id.clone(), self.package.clone())
    }
}

/// One host's latest check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostVulns {
    pub ip: IpAddr,
    pub checked_at: u64,
    /// "Fedora advisories" or "OSV.dev (Debian:13)"; `None` when the host's
    /// system isn't one the check covers.
    #[serde(default)]
    pub source: Option<String>,
    /// Why it couldn't be checked (no scan yet, OSV.dev unreachable, …).
    #[serde(default)]
    pub error: Option<String>,
    /// What it couldn't look at, and why.
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// A fingerprint of what was checked (packages, running kernel, Fedora's
    /// advisories, exposure, listening ports). A scan that changes none of it
    /// doesn't need another check.
    #[serde(default)]
    pub checked_digest: String,
}

impl HostVulns {
    /// Keeps `first_seen` from the last check for what's still there.
    pub fn carry_first_seen(&mut self, earlier: &HostVulns) {
        for f in &mut self.findings {
            if let Some(e) = earlier.findings.iter().find(|e| e.key() == f.key()) {
                f.first_seen = f.first_seen.min(e.first_seen);
            }
        }
    }
}

/// What's kept of an OSV.dev record (the full ones are large).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsvRecord {
    pub id: String,
    /// OSV's `modified`: refetched when the batch query reports a newer one.
    pub modified: String,
    /// The CVEs it's about (`upstream`, or `aliases`).
    #[serde(default)]
    pub cves: Vec<String>,
    #[serde(default)]
    pub summary: String,
    /// Ubuntu's priority ("high"), when it has one.
    #[serde(default)]
    pub vendor_rating: Option<String>,
    /// The highest CVSS 3 base score among its vectors.
    #[serde(default)]
    pub score: Option<f32>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
}

/// One package in one release the record applies to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsvAffected {
    pub ecosystem: String,
    pub package: String,
    /// The version that fixes it, if released.
    #[serde(default)]
    pub fixed: Option<String>,
    /// Debian's urgency ("low", "unimportant", "not yet assigned", …).
    #[serde(default)]
    pub urgency: Option<String>,
}

impl OsvRecord {
    pub fn affected(&self, ecosystem: &str, package: &str) -> Option<&OsvAffected> {
        self.affected.iter().find(|a| a.ecosystem == ecosystem && a.package == package)
    }

    /// The id to show: its first CVE, else its own.
    pub fn display_id(&self) -> &str {
        self.cves.first().map_or(&self.id, String::as_str)
    }
}

/// OSV.dev's name for a host's release: `Debian:13`, `Ubuntu:24.04:LTS`.
pub fn osv_ecosystem(os_id: &str, version_id: &str) -> Option<String> {
    match os_id {
        "debian" if !version_id.is_empty() => Some(format!("Debian:{}", version_id.split('.').next().unwrap_or(version_id))),
        "ubuntu" => {
            let (year, month) = version_id.split_once('.')?;
            let lts = month == "04" && year.parse::<u32>().ok()? % 2 == 0;
            Some(if lts { format!("Ubuntu:{version_id}:LTS") } else { format!("Ubuntu:{version_id}") })
        }
        _ => None,
    }
}

/// A vendor's rating, else the CVSS score: Critical, High, or `None` (not
/// something we list). A vendor that rates it lower wins over a high score.
pub fn rate(vendor: Option<&str>, score: Option<f32>) -> Option<Severity> {
    match vendor.map(str::to_ascii_lowercase).as_deref() {
        Some("critical") => Some(Severity::Critical),
        Some("high" | "important") => Some(Severity::High),
        Some("medium" | "moderate" | "low" | "negligible" | "unimportant" | "none") => None,
        // Not rated ("not yet assigned", absent): go by the score.
        _ => match score {
            Some(s) if s >= 9.0 => Some(Severity::Critical),
            Some(s) if s >= 7.0 => Some(Severity::High),
            _ => None,
        },
    }
}

/// CVSS 3.0/3.1 base score from a vector (`CVSS:3.1/AV:N/AC:L/…`). `None`
/// for anything else (CVSS 4 vectors need lookup tables; they're skipped).
pub fn cvss3_score(vector: &str) -> Option<f32> {
    let mut parts = vector.split('/');
    if !matches!(parts.next()?, "CVSS:3.0" | "CVSS:3.1") {
        return None;
    }
    let mut m = std::collections::HashMap::new();
    for p in parts {
        let (k, v) = p.split_once(':')?;
        m.insert(k, v);
    }
    let w = |k: &str, table: &[(&str, f64)]| table.iter().find(|(v, _)| Some(v) == m.get(k)).map(|(_, x)| *x);
    let changed = *m.get("S")? == "C";
    let av = w("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let ac = w("AC", &[("L", 0.77), ("H", 0.44)])?;
    let pr = match *m.get("PR")? {
        "N" => 0.85,
        "L" if changed => 0.68,
        "L" => 0.62,
        "H" if changed => 0.5,
        "H" => 0.27,
        _ => return None,
    };
    let ui = w("UI", &[("N", 0.85), ("R", 0.62)])?;
    let cia = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let (c, i, a) = (w("C", &cia)?, w("I", &cia)?, w("A", &cia)?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploit = 8.22 * av * ac * pr * ui;
    let base = if changed { (1.08 * (impact + exploit)).min(10.0) } else { (impact + exploit).min(10.0) };
    Some(roundup(base) as f32)
}

/// CVSS 3.1's Roundup: the smallest one-decimal number at least `x`.
fn roundup(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 { i as f64 / 100_000.0 } else { ((i / 10_000) + 1) as f64 / 10.0 }
}

/// RPM's version comparison (`rpmvercmp`) on full `[epoch:]version-release`.
pub fn rpm_cmp(a: &str, b: &str) -> Ordering {
    let split = |s: &str| -> (u64, String, String) {
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, s),
        };
        let (v, r) = rest.rsplit_once('-').unwrap_or((rest, ""));
        (epoch, v.to_owned(), r.to_owned())
    };
    let (ea, va, ra) = split(a);
    let (eb, vb, rb) = split(b);
    ea.cmp(&eb).then_with(|| rpmvercmp(&va, &vb)).then_with(|| rpmvercmp(&ra, &rb))
}

fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    let sep = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    loop {
        while a.first().is_some_and(|&c| sep(c)) {
            a = &a[1..];
        }
        while b.first().is_some_and(|&c| sep(c)) {
            b = &b[1..];
        }
        // `~` sorts before everything, even the end.
        match (a.first() == Some(&b'~'), b.first() == Some(&b'~')) {
            (true, true) => {
                a = &a[1..];
                b = &b[1..];
                continue;
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // `^` sorts after the end but before anything else.
        match (a.first() == Some(&b'^'), b.first() == Some(&b'^')) {
            (true, true) => {
                a = &a[1..];
                b = &b[1..];
                continue;
            }
            (true, false) => return if b.is_empty() { Ordering::Greater } else { Ordering::Less },
            (false, true) => return if a.is_empty() { Ordering::Less } else { Ordering::Greater },
            _ => {}
        }
        if a.is_empty() || b.is_empty() {
            break;
        }
        let numeric = a[0].is_ascii_digit();
        let take = |s: &[u8]| -> usize {
            s.iter().take_while(|c| if numeric { c.is_ascii_digit() } else { c.is_ascii_alphabetic() }).count()
        };
        let (la, lb) = (take(a), take(b));
        if lb == 0 {
            // Different kinds of segment: a number is newer than letters.
            return if numeric { Ordering::Greater } else { Ordering::Less };
        }
        let (sa, sb) = (&a[..la], &b[..lb]);
        let ord = if numeric {
            let trim = |s: &[u8]| s.iter().position(|&c| c != b'0').map_or(&s[s.len()..], |i| &s[i..]).to_vec();
            let (ta, tb) = (trim(sa), trim(sb));
            ta.len().cmp(&tb.len()).then_with(|| ta.cmp(&tb))
        } else {
            sa.cmp(sb)
        };
        if ord != Ordering::Equal {
            return ord;
        }
        a = &a[la..];
        b = &b[lb..];
    }
    // Whichever still has something left is newer.
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

/// Debian's version comparison (`dpkg --compare-versions`) on
/// `[epoch:]upstream[-revision]`.
pub fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    let split = |s: &str| -> (u64, String, String) {
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, s),
        };
        let (u, r) = rest.rsplit_once('-').unwrap_or((rest, ""));
        (epoch, u.to_owned(), r.to_owned())
    };
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb).then_with(|| verrevcmp(&ua, &ub)).then_with(|| verrevcmp(&ra, &rb))
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    // `~` first (before even the end), then the end, then letters, then the rest.
    let order = |c: Option<u8>| -> i32 {
        match c {
            None => 0,
            Some(b'~') => -1,
            Some(c) if c.is_ascii_digit() => 0,
            Some(c) if c.is_ascii_alphabetic() => i32::from(c),
            Some(c) => i32::from(c) + 256,
        }
    };
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let (ac, bc) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = i32::from(a[i]) - i32::from(b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// `kernel-core-7.3.3-100.fc43.x86_64` → (`kernel-core`, `7.3.3-100.fc43`).
pub fn split_nevra(nevra: &str) -> Option<(&str, &str)> {
    let without_arch = nevra.rsplit_once('.').map_or(nevra, |(n, _)| n);
    let (rest, _release) = without_arch.rsplit_once('-')?;
    let (name, _version) = rest.rsplit_once('-')?;
    Some((name, &without_arch[name.len() + 1..]))
}

/// Fedora kernel packages: the ones that are about the running kernel.
pub fn is_rpm_kernel(name: &str) -> bool {
    name == "kernel" || name.starts_with("kernel-core") || name.starts_with("kernel-modules")
}

/// Debian/Ubuntu source packages that build a kernel image (`linux`,
/// `linux-signed`, `linux-signed-amd64`, `linux-hwe-6.8`, …), as opposed to
/// `linux-base` or `linux-firmware`.
pub fn is_deb_kernel(source: &str) -> bool {
    source == "linux"
        || source.starts_with("linux-signed")
        || source.starts_with("linux-hwe")
        || source.starts_with("linux-lowlatency")
        || source.starts_with("linux-aws")
        || source.starts_with("linux-azure")
        || source.starts_with("linux-gcp")
        || source.starts_with("linux-oracle")
        || source.starts_with("linux-kvm")
        || source.starts_with("linux-oem")
}

/// Fedora's running kernel in package terms: `7.2.15-100.fc43.x86_64` →
/// `7.2.15-100.fc43`. (Debian and Ubuntu names don't carry the package
/// version; the scan asks dpkg instead, see `Abom::running_kernel_package`.)
pub fn rpm_running_kernel(uname_r: &str) -> &str {
    uname_r.rsplit_once('.').filter(|(_, arch)| matches!(*arch, "x86_64" | "aarch64" | "ppc64le" | "s390x")).map_or(uname_r, |(v, _)| v)
}

/// Whether a kernel source package at `version` is the running kernel, whose
/// image package's source version is `running`. Ubuntu: exactly the same
/// (`6.8.0-151.151`). Debian builds the image from `linux-signed-*`
/// (`6.12.57+1`) and the rest from `linux` (`6.12.57-1`): same upstream part.
pub fn is_running_kernel(version: &str, running: &str) -> bool {
    if version == running {
        return true;
    }
    // Ubuntu's revision carries the kernel's ABI (`-151.151`): nothing else matches.
    let ubuntu_style = running.split_once('-').is_some_and(|(_, rev)| rev.contains('.'));
    let upstream = |v: &str| v.split(['-', '+', '~']).next().unwrap_or(v).to_owned();
    !ubuntu_style && upstream(version) == upstream(running)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss3_scores_match_the_calculator() {
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        assert_eq!(cvss3_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"), Some(5.5));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), Some(5.9));
        assert_eq!(cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), Some(7.8));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), None);
        assert_eq!(cvss3_score("nonsense"), None);
    }

    #[test]
    fn vendors_outrank_scores() {
        assert_eq!(rate(Some("critical"), None), Some(Severity::Critical));
        assert_eq!(rate(Some("Important"), Some(5.0)), Some(Severity::High), "Fedora's Important is High");
        assert_eq!(rate(Some("medium"), Some(9.8)), None, "the vendor rated it lower");
        assert_eq!(rate(Some("not yet assigned"), Some(9.1)), Some(Severity::Critical), "unrated: the score decides");
        assert_eq!(rate(None, Some(7.0)), Some(Severity::High));
        assert_eq!(rate(None, Some(6.9)), None);
        assert_eq!(rate(None, None), None);
    }

    #[test]
    fn rpm_versions_compare_like_rpm() {
        use Ordering::*;
        assert_eq!(rpm_cmp("7.3.3-100.fc43", "7.2.15-100.fc43"), Greater);
        assert_eq!(rpm_cmp("9.9p1-5.fc43", "9.9p1-3.fc43"), Greater);
        assert_eq!(rpm_cmp("1.0-1", "1.0-1"), Equal);
        assert_eq!(rpm_cmp("1.0~rc1-1", "1.0-1"), Less);
        assert_eq!(rpm_cmp("1.0^git1-1", "1.0-1"), Greater);
        assert_eq!(rpm_cmp("1:1.0-1", "2.0-1"), Greater, "epoch first");
        assert_eq!(rpm_cmp("1.10-1", "1.9-1"), Greater);
        assert_eq!(rpm_cmp("1.0a-1", "1.0-1"), Greater);
        assert_eq!(rpm_cmp("1.001-1", "1.1-1"), Equal);
    }

    #[test]
    fn dpkg_versions_compare_like_dpkg() {
        use Ordering::*;
        assert_eq!(dpkg_cmp("6.8.0-151.151", "6.8.0-149.149"), Greater);
        assert_eq!(dpkg_cmp("1.0~rc1-1", "1.0-1"), Less);
        assert_eq!(dpkg_cmp("1:1.0-1", "2.0-1"), Greater);
        assert_eq!(dpkg_cmp("3.0.15-1~deb12u1", "3.0.15-1"), Less);
        assert_eq!(dpkg_cmp("2.3.2-1build1.1", "2.3.2-1build1"), Greater);
        assert_eq!(dpkg_cmp("1.2", "1.2"), Equal);
        assert_eq!(dpkg_cmp("1.2a", "1.2"), Greater);
        assert_eq!(dpkg_cmp("6.12.117-1", "6.12.116+1"), Greater);
    }

    #[test]
    fn nevra_and_kernels() {
        assert_eq!(split_nevra("kernel-core-7.3.3-100.fc43.x86_64"), Some(("kernel-core", "7.3.3-100.fc43")));
        assert_eq!(split_nevra("openssh-server-9.9p1-5.fc43.x86_64"), Some(("openssh-server", "9.9p1-5.fc43")));
        assert!(is_rpm_kernel("kernel-modules-extra") && !is_rpm_kernel("kernel-headers"));
        assert!(is_deb_kernel("linux-signed-amd64") && is_deb_kernel("linux") && !is_deb_kernel("linux-firmware"));
        assert_eq!(rpm_running_kernel("7.2.15-100.fc43.x86_64"), "7.2.15-100.fc43");
        assert_eq!(rpm_running_kernel("7.2.15-100.fc43"), "7.2.15-100.fc43");
        // Ubuntu: every 6.8.0 kernel shares the upstream part, so only an exact match.
        assert!(is_running_kernel("6.8.0-151.151", "6.8.0-151.151"));
        assert!(!is_running_kernel("6.8.0-149.149", "6.8.0-151.151"));
        // Debian: linux 6.12.57-1 is the running linux-signed-amd64 6.12.57+1.
        assert!(is_running_kernel("6.12.57-1", "6.12.57+1"));
        assert!(!is_running_kernel("6.12.48-1", "6.12.57+1"));
    }

    fn finding(sev: Severity, fix: Fix, tier: Tier, score: Option<f32>, first_seen: u64) -> Finding {
        Finding {
            id: "CVE-1".into(),
            aliases: vec![],
            severity: sev,
            score,
            rated_by: "CVSS".into(),
            summary: String::new(),
            package: "openssh".into(),
            installed: "1".into(),
            fixed: None,
            fix,
            tier,
            ports: vec![],
            first_seen,
            url: String::new(),
            accepted: false,
        }
    }

    #[test]
    fn osv_ecosystems() {
        assert_eq!(osv_ecosystem("debian", "13").as_deref(), Some("Debian:13"));
        assert_eq!(osv_ecosystem("ubuntu", "24.04").as_deref(), Some("Ubuntu:24.04:LTS"));
        assert_eq!(osv_ecosystem("ubuntu", "25.10").as_deref(), Some("Ubuntu:25.10"));
        assert_eq!(osv_ecosystem("fedora", "43"), None);
    }

    #[test]
    fn what_counts_and_what_alerts() {
        let day = 86_400;
        let now = 100 * day;
        let crit = finding(Severity::Critical, Fix::UpdateReady, Tier::Internal, Some(9.8), now);
        assert!(crit.counts() && crit.alerts(now), "a fixable Critical alerts at once");
        let high = finding(Severity::High, Fix::UpdateReady, Tier::Internal, Some(7.5), now);
        assert!(high.counts() && !high.alerts(now), "an inside High waits");
        assert!(high.alerts(now + 7 * day), "…a week");
        let exposed = finding(Severity::High, Fix::UpdateReady, Tier::ExposedService, None, now);
        assert!(exposed.alerts(now), "a High in an exposed service alerts at once");
        let reboot = finding(Severity::Critical, Fix::NeedsReboot, Tier::ExposedHost, None, now);
        assert!(reboot.alerts(now));
        let nofix = finding(Severity::Critical, Fix::NoFix, Tier::ExposedService, Some(9.8), now);
        assert!(!nofix.counts() && !nofix.alerts(now), "no fix: listed, not counted");
        let ten = finding(Severity::Critical, Fix::NoFix, Tier::Internal, Some(10.0), now);
        assert!(ten.counts() && ten.alerts(now), "except a 10.0");
    }

    #[test]
    fn exposure_lives_in_groups_and_vars() {
        let mut h = Host::new("10.0.0.1".parse().unwrap());
        assert_eq!(Exposure::of(&h), Exposure::Internal);
        Exposure::Public.apply(&mut h);
        assert!(h.groups.contains(INTERNET_FACING));
        assert_eq!(Exposure::of(&h), Exposure::Public);
        Exposure::Ports(vec![32400, 443]).apply(&mut h);
        assert_eq!(Exposure::of(&h), Exposure::Ports(vec![443, 32400]));
        Exposure::Internal.apply(&mut h);
        assert!(!h.groups.contains(INTERNET_FACING) && !h.vars.contains_key(EXPOSED_PORTS));

        let port = |n: u16, addr: &str, owner: &str| Port {
            proto: "tcp".into(),
            port: n,
            address: addr.into(),
            process: None,
            owner: Some(owner.into()),
            owner_source: Some(owner.into()),
        };
        let ports = [port(22, "0.0.0.0", "openssh-server"), port(32400, "0.0.0.0", "plexmediaserver"), port(631, "127.0.0.1", "cups")];
        let owns = |name: &'static str| move |p: &Port| p.owner.as_deref() == Some(name);
        assert_eq!(tier(&Exposure::Public, &ports, owns("openssh-server")), (Tier::ExposedService, vec![22]));
        assert_eq!(tier(&Exposure::Ports(vec![32400]), &ports, owns("openssh-server")), (Tier::ExposedHost, vec![]));
        assert_eq!(tier(&Exposure::Public, &ports, owns("cups")), (Tier::ExposedHost, vec![]), "loopback isn't reachable");
        assert_eq!(tier(&Exposure::Internal, &ports, owns("openssh-server")), (Tier::Internal, vec![]));
    }
}
