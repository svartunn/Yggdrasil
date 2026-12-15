//! Health check results. Only the latest result per host is kept.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A filesystem at or above this percentage marks the host as degraded.
pub const DISK_WARN_PERCENT: u8 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// SSH works and nothing looks wrong.
    Ok,
    /// SSH works but something needs attention (e.g. a full disk).
    Degraded,
    /// Nothing answering on the SSH port.
    Unreachable,
    /// The host presented a different key than `known_hosts` has. Possible MITM.
    HostKeyChanged,
    /// `known_hosts` has no key for this host yet.
    HostKeyUnknown,
    /// The port answers but the key was refused.
    AuthFailed,
    /// Anything else.
    Error,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Degraded => "degraded",
            Status::Unreachable => "unreachable",
            Status::HostKeyChanged => "HOST KEY CHANGED",
            Status::HostKeyUnknown => "host key unknown",
            Status::AuthFailed => "auth failed",
            Status::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Filesystem {
    pub mount: String,
    pub size_kb: u64,
    pub used_kb: u64,
    /// Space actually available to normal users (excludes root-reserved blocks,
    /// so it can be well below size − used).
    #[serde(default)]
    pub avail_kb: u64,
    pub use_percent: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostHealth {
    pub ip: IpAddr,
    pub status: Status,
    /// Human-readable reason when status isn't `Ok`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Unix seconds.
    pub checked_at: u64,
    /// Unix seconds of the most recent `Ok`/`Degraded` result.
    #[serde(default)]
    pub last_seen: Option<u64>,
    /// Time to open a TCP connection to port 22.
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub uptime_secs: Option<u64>,
    #[serde(default)]
    pub load: Option<[f32; 3]>,
    /// Logical CPUs (`nproc`).
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Container type (`lxc`, `docker`, ...) from `systemd-detect-virt -c`;
    /// `None` for a VM or bare metal. A container's /proc/loadavg is its host's.
    #[serde(default)]
    pub container: Option<String>,
    #[serde(default)]
    pub memory: Option<Memory>,
    /// Whether the login user can act as root without a password (needed for
    /// anything unattended, like schedules).
    #[serde(default)]
    pub privilege: Option<Privilege>,
    #[serde(default)]
    pub filesystems: Vec<Filesystem>,
    /// Set by the service on what it hands out (never stored): every problem
    /// this check found is an accepted risk, so `status` reads `Ok`; this is
    /// what it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<AcceptedProblem>,
}

/// A host's problem as found, when it's been accepted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcceptedProblem {
    pub status: Status,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    /// Logs in as root.
    Root,
    /// `sudo -n` works: sudo without a password.
    PasswordlessSudo,
    /// sudo asks for a password (or isn't allowed at all).
    NeedsPassword,
}

impl HostHealth {
    /// Load averages (1, 5, 15 min) as a percentage of the CPUs: 100% means
    /// every CPU busy; above 100% means work is queueing. `None` for a
    /// container, whose load average is its host's.
    pub fn load_percent(&self) -> Option<[u32; 3]> {
        if self.container.is_some() {
            return None;
        }
        let (load, cpus) = (self.load?, self.cpus.filter(|&c| c > 0)?);
        Some(load.map(|l| (l / cpus as f32 * 100.0).round().max(0.0) as u32))
    }

    /// `45% (4 CPUs)`, from the 1-minute load; `— (lxc container)` for a container.
    pub fn load_display(&self) -> Option<String> {
        if let Some(kind) = &self.container {
            return Some(format!("— ({kind} container)"));
        }
        let [pct, ..] = self.load_percent()?;
        let cpus = self.cpus?;
        Some(format!("{pct}% ({cpus} CPU{})", if cpus == 1 { "" } else { "s" }))
    }
}

/// From `/proc/meminfo`. "Used" is total minus available (what `free` calls
/// available), so reclaimable cache doesn't count as used, and ZFS's cache
/// (which the kernel doesn't count as available) doesn't either.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    /// `MemTotal`: what Linux has to hand out, after the firmware and the
    /// kernel have reserved theirs.
    pub total_kb: u64,
    pub available_kb: u64,
    /// The RAM installed: the pages present in /proc/zoneinfo, which leaves out
    /// only the few MB the firmware keeps. Not for containers, which see their host's.
    #[serde(default)]
    pub installed_kb: Option<u64>,
    /// ZFS's cache (ARC) above its minimum: given back when programs need it.
    #[serde(default)]
    pub zfs_cache_kb: Option<u64>,
    /// What the host's VMs (QEMU/KVM) hold: the host counts it as used,
    /// whatever the VMs do with it. Their proportional share where the check
    /// can read it (so memory they share is counted once), else resident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vms_kb: Option<u64>,
    /// How many VMs that is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vms: Option<u32>,
    /// What those VMs actually use: each that's a host here at what its own
    /// check says it uses, the rest at what they hold. Filled in by the
    /// service from the VMs' latest checks (`count_vm_use`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vms_used_kb: Option<u64>,
    /// How many of the VMs count at what they hold (not a host here, or no reading).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vms_unmeasured: Option<u32>,
}

impl Memory {
    /// What the host itself reports as used: VMs count at what they hold.
    pub fn used_kb(&self) -> u64 {
        let free = self.available_kb.saturating_add(self.zfs_cache_kb.unwrap_or(0)).min(self.total_kb);
        self.total_kb - free
    }

    /// What's actually in use: like `used_kb`, but the host's VMs count at
    /// what they use rather than what they hold. Never more than `used_kb`.
    pub fn load_kb(&self) -> u64 {
        match (self.vms_kb, self.vms_used_kb) {
            (Some(held), Some(using)) => self.used_kb().saturating_sub(held) + using.min(held),
            _ => self.used_kb(),
        }
    }

    /// `41 / 126 GB`, `0.9 / 7.6 GB`: what's actually in use (`load_kb`).
    pub fn display_gb(&self) -> String {
        format!("{} / {} GB", gb(self.load_kb()), gb(self.total_kb))
    }

    /// What the host itself reports as used, %: what can actually run out,
    /// since memory a VM holds isn't free for anything else.
    pub fn used_percent(&self) -> u8 {
        if self.total_kb == 0 {
            return 0;
        }
        ((self.used_kb() as f64 / self.total_kb as f64) * 100.0).round().min(100.0) as u8
    }

    /// For a host running VMs: what they reserve and what they use, and what
    /// the host itself reports. "3 VMs reserve 92 GB and use 30 GB of it. The
    /// host reports 108 GB in use, counting what its VMs reserve."
    pub fn vm_note(&self) -> Option<String> {
        let (held, n, using) = (self.vms_kb?, self.vms?, self.vms_used_kb?);
        if held == 0 || n == 0 {
            return None;
        }
        let vms = if n == 1 { "1 VM reserves".to_owned() } else { format!("{n} VMs reserve") };
        let mut note = format!("{vms} {} GB and use {} GB of it.", gb(held), gb(using.min(held)));
        match self.vms_unmeasured.unwrap_or(0) {
            0 => {}
            1 => note.push_str(" 1 isn't a host in Yggdrasil, so it counts at what it reserves."),
            u => note.push_str(&format!(" {u} aren't hosts in Yggdrasil, so they count at what they reserve.")),
        }
        note.push_str(&format!(" The host reports {} GB in use, counting what its VMs reserve.", gb(self.used_kb())));
        Some(note)
    }
}

/// Fills in what a host's VMs actually use (`vms_used_kb`) from its guests'
/// latest checks: each that's a VM (not a container) with a memory reading
/// counts at what it uses, and whatever the host's VMs hold beyond those
/// guests' size (VMs that aren't hosts here, and QEMU's own overhead) counts
/// as it is.
pub fn count_vm_use(m: &mut Memory, guests: &[&HostHealth]) {
    m.vms_used_kb = None;
    m.vms_unmeasured = None;
    let (Some(held), Some(n)) = (m.vms_kb, m.vms) else { return };
    if held == 0 || n == 0 {
        return;
    }
    let measured: Vec<Memory> =
        guests.iter().filter(|g| g.container.is_none()).filter_map(|g| g.memory).filter(|g| g.total_kb > 0).take(n as usize).collect();
    let inside: u64 = measured.iter().map(Memory::used_kb).sum();
    let size: u64 = measured.iter().map(|g| g.total_kb).sum();
    m.vms_used_kb = Some((inside + held.saturating_sub(size)).min(held));
    m.vms_unmeasured = Some(n - measured.len() as u32);
}

/// KiB → gigabytes (1024-based, as `free -g` counts): one decimal below 10.
pub fn gb(kb: u64) -> String {
    let g = kb as f64 / (1024.0 * 1024.0);
    if g < 10.0 { format!("{g:.1}") } else { format!("{g:.0}") }
}

/// Mounts under `/mnt` are collected and shown in the detail view, but left
/// out of the summary and never mark a host degraded.
pub fn is_mnt(mount: &str) -> bool {
    mount == "/mnt" || mount.starts_with("/mnt/")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `42s`, `5m`, `3h`, `2d` — for "checked 5m ago".
pub fn short_duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

/// The same, spelled out for sentences: "45 seconds", "14 minutes", "1 hour", "3 days".
pub fn long_duration(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s < 60 => (s, "second"),
        s if s < 3600 => (s / 60, "minute"),
        s if s < 86_400 => (s / 3600, "hour"),
        s => (s / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

// ---- the probe: one SSH login that collects everything ----
//
// Used by the service's own check and by health-hosts-fallback.yaml (which runs
// the same command through Ansible and reports back), so both give the same
// result from the same output.

/// What runs on the remote host. Wrapped in `sh -c '...'` so it works whatever
/// the login shell is.
/// [`PROBE`] in short, for the window's Health check buttons; `yggdrasil
/// health probe` prints all of it.
pub const PROBE_RUNS: &str = "cat /proc/loadavg, df -P and more";

pub const PROBE: &str = "sh -c 'cat /proc/uptime; echo @@; cat /proc/loadavg; echo @@; \
LC_ALL=C df -P -k -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null; echo @@; \
grep -E \"^(MemTotal|MemAvailable):\" /proc/meminfo; echo @@; \
nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo; echo @@; \
systemd-detect-virt -c 2>/dev/null; echo @@; \
if [ \"$(id -u)\" = 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo nopasswd; else echo password; fi; echo @@; \
echo $(awk \"/^ +present / {s += \\$2} END {print s}\" /proc/zoneinfo 2>/dev/null) $(getconf PAGESIZE 2>/dev/null); echo @@; \
grep -E \"^(size|c_min) \" /proc/spl/kstat/zfs/arcstats 2>/dev/null; echo @@; \
n=0; t=0; for d in /proc/[0-9]*; do { read -r c < $d/comm; } 2>/dev/null || continue; case $c in kvm|qemu-kvm|qemu-system-*) \
k=$(awk \"/^Pss:/ {print \\$2; exit}\" $d/smaps_rollup 2>/dev/null); [ -n \"$k\" ] || k=$(awk \"/^VmRSS:/ {print \\$2; exit}\" $d/status 2>/dev/null); \
n=$((n + 1)); t=$((t + ${k:-0}));; esac; done; echo $n $t; true'";

/// What one check saw, before it's judged: from the service's own TCP connect
/// and `ssh`, or from health-hosts-fallback.yaml (`yggdrasil health report`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProbeReport {
    /// How long the TCP connect to the SSH port took.
    #[serde(default)]
    pub latency_ms: Option<u32>,
    /// The SSH port didn't take a connection: unreachable.
    #[serde(default)]
    pub connect_error: Option<String>,
    /// Couldn't run the check at all (ssh missing, timed out): an error.
    #[serde(default)]
    pub error: Option<String>,
    /// The probe's exit code; 255 is ssh itself failing (`stderr` says why).
    #[serde(default)]
    pub rc: Option<i32>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

impl HostHealth {
    /// A result with nothing in it yet (an error until judged).
    pub fn unchecked(ip: IpAddr) -> HostHealth {
        HostHealth {
            ip,
            status: Status::Error,
            detail: None,
            checked_at: 0,
            last_seen: None,
            latency_ms: None,
            uptime_secs: None,
            load: None,
            cpus: None,
            container: None,
            memory: None,
            privilege: None,
            filesystems: Vec::new(),
            accepted: None,
        }
    }

    /// Judges one check: unreachable, a login problem (by ssh's own words), or
    /// the probe's numbers with the host degraded when a disk outside `/mnt`
    /// is at least [`DISK_WARN_PERCENT`] full.
    pub fn from_probe(ip: IpAddr, checked_at: u64, prev: Option<&HostHealth>, r: &ProbeReport) -> HostHealth {
        let mut h = HostHealth { checked_at, last_seen: prev.and_then(|p| p.last_seen), latency_ms: r.latency_ms, ..HostHealth::unchecked(ip) };
        let fail = |mut h: HostHealth, status: Status, detail: String| {
            h.status = status;
            h.detail = Some(detail);
            h
        };
        if let Some(e) = &r.connect_error {
            return fail(h, Status::Unreachable, e.clone());
        }
        if let Some(e) = &r.error {
            return fail(h, Status::Error, e.clone());
        }
        if r.rc == Some(255) {
            let (status, msg) = classify_ssh_error(&r.stderr);
            return fail(h, status, msg);
        }
        // Nothing it can read (a login shell that printed nothing, a report
        // without the probe's output): not a healthy host.
        if !r.stdout.contains("@@") {
            let why = r.stderr.lines().rev().find(|l| !l.trim().is_empty()).map_or("it printed nothing".to_owned(), |l| l.trim().to_owned());
            return fail(h, Status::Error, format!("the health check's output couldn't be read: {why}"));
        }
        // Through a terminal (Ansible's raw) lines end in \r\n.
        parse_probe(&r.stdout.replace("\r\n", "\n"), &mut h);
        let full: Vec<String> = h
            .filesystems
            .iter()
            .filter(|f| f.use_percent >= DISK_WARN_PERCENT && !is_mnt(&f.mount))
            .map(|f| format!("{} {}% full", f.mount, f.use_percent))
            .collect();
        if full.is_empty() {
            h.status = Status::Ok;
        } else {
            h.status = Status::Degraded;
            h.detail = Some(full.join(", "));
        }
        h.last_seen = Some(h.checked_at);
        h
    }
}

pub fn classify_ssh_error(stderr: &str) -> (Status, String) {
    let last_line = || {
        stderr
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty() && !l.starts_with('@'))
            .unwrap_or("ssh failed")
            .to_owned()
    };
    if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
        (
            Status::HostKeyChanged,
            "host presented a different key than known_hosts; verify it before reconnecting".into(),
        )
    } else if stderr.contains("host key is known") || stderr.contains("Host key verification failed")
    {
        (Status::HostKeyUnknown, "host key not trusted yet; verify it from Edit in the window, or with yggdrasil inventory hostkey".into())
    } else if stderr.contains("Permission denied") {
        (Status::AuthFailed, last_line())
    } else if ["No route to host", "Connection timed out", "Connection refused"]
        .iter()
        .any(|s| stderr.contains(s))
    {
        (Status::Unreachable, last_line())
    } else {
        (Status::Error, last_line())
    }
}

pub fn parse_probe(stdout: &str, h: &mut HostHealth) {
    let mut sections = stdout.split("@@\n");

    h.uptime_secs = sections
        .next()
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<f64>().ok())
        .map(|s| s as u64);

    h.load = sections.next().and_then(|s| {
        let v: Vec<f32> = s.split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect();
        <[f32; 3]>::try_from(v).ok()
    });

    if let Some(df) = sections.next() {
        for line in df.lines().skip(1) {
            // Filesystem 1024-blocks Used Available Capacity Mounted-on (mount may contain spaces)
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 {
                continue;
            }
            let (Ok(size_kb), Ok(used_kb), Ok(avail_kb)) =
                (cols[1].parse::<u64>(), cols[2].parse::<u64>(), cols[3].parse::<u64>())
            else {
                continue;
            };
            let Ok(use_percent) = cols[4].trim_end_matches('%').parse::<u8>() else { continue };
            let mount = cols[5..].join(" ");
            if size_kb == 0 || h.filesystems.iter().any(|f| f.mount == mount) {
                continue;
            }
            h.filesystems.push(Filesystem { mount, size_kb, used_kb, avail_kb, use_percent });
        }
    }

    // "MemTotal:       16318492 kB"
    if let Some(meminfo) = sections.next() {
        let field = |name: &str| {
            meminfo
                .lines()
                .find(|l| l.starts_with(name))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        };
        if let (Some(total_kb), Some(available_kb)) = (field("MemTotal:"), field("MemAvailable:")) {
            h.memory = Some(Memory { total_kb, available_kb, ..Default::default() });
        }
    }

    h.cpus = sections.next().and_then(|s| s.trim().parse::<u32>().ok()).filter(|&n| n > 0);

    // "lxc", "docker", ...; "none" (or nothing, without systemd) means not a container.
    h.container = sections
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "none" && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .map(str::to_owned);

    h.privilege = match sections.next().map(str::trim) {
        Some("root") => Some(Privilege::Root),
        Some("nopasswd") => Some(Privilege::PasswordlessSudo),
        Some("password") => Some(Privilege::NeedsPassword),
        _ => None,
    };

    // "33521664 4096": pages present (all zones) and the page size in bytes.
    // (Counting memory blocks instead overcounts: they're up to 2 GiB each, and
    // a block only partly backed by RAM still counts whole.)
    let installed = sections.next().and_then(|s| {
        let mut f = s.split_whitespace();
        let pages: u64 = f.next()?.parse().ok()?;
        let size: u64 = f.next().and_then(|p| p.parse().ok()).unwrap_or(4096);
        (pages > 0).then(|| pages * size / 1024)
    });
    // "size  4  27845632000" and "c_min  4  1073741824", in bytes.
    let zfs = sections.next().and_then(|s| {
        let value = |name: &str| s.lines().find(|l| l.split_whitespace().next() == Some(name)).and_then(|l| l.split_whitespace().nth(2)?.parse::<u64>().ok());
        Some(value("size")?.saturating_sub(value("c_min").unwrap_or(0)) / 1024)
    });
    // "3 96468992": VMs (QEMU/KVM processes) and the KB they hold.
    let vms = sections.next().and_then(|s| {
        let mut f = s.split_whitespace();
        Some((f.next()?.parse::<u32>().ok()?, f.next()?.parse::<u64>().ok()?))
    });
    if let Some(m) = h.memory.as_mut() {
        // A container sees its host's memory blocks, not its own.
        m.installed_kb = installed.filter(|_| h.container.is_none());
        m.zfs_cache_kb = zfs.filter(|kb| *kb > 0);
        if let Some((n, kb)) = vms {
            (m.vms, m.vms_kb) = (Some(n), Some(kb));
        }
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn durations_are_spelled_out_for_sentences() {
        assert_eq!(long_duration(45), "45 seconds");
        assert_eq!(long_duration(60), "1 minute");
        assert_eq!(long_duration(14 * 60 + 5), "14 minutes");
        assert_eq!(long_duration(3 * 86_400), "3 days");
        assert_eq!(short_duration(14 * 60), "14m", "tables keep the short form");
    }

    fn blank() -> HostHealth {
        HostHealth {
            ip: "10.0.0.1".parse().unwrap(),
            status: Status::Error,
            detail: None,
            checked_at: 0,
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
        }
    }

    #[test]
    fn parses_probe_output() {
        let out = "12345.67 99999.00\n@@\n0.52 0.40 0.31 1/234 5678\n@@\n\
Filesystem     1024-blocks     Used Available Capacity Mounted on\n\
/dev/sda2         51290592 20480000  28176128      43% /\n\
/dev/sdb1        103081248 103081248        0     100% /mnt/my data\n@@\n\
MemTotal:       16318492 kB\n\
MemAvailable:    6118492 kB\n@@\n4\n@@\nnone\n@@\nnopasswd\n";
        let mut h = blank();
        parse_probe(out, &mut h);
        assert_eq!(h.memory, Some(Memory { total_kb: 16318492, available_kb: 6118492, ..Default::default() }));
        assert_eq!(h.memory.unwrap().used_percent(), 63);
        assert_eq!(h.memory.unwrap().display_gb(), "9.7 / 16 GB");
        assert_eq!(h.uptime_secs, Some(12345));
        assert_eq!(h.load, Some([0.52, 0.40, 0.31]));
        assert_eq!(h.cpus, Some(4));
        assert_eq!(h.load_percent(), Some([13, 10, 8]));
        assert_eq!(h.load_display().as_deref(), Some("13% (4 CPUs)"));
        assert_eq!(h.container, None, "`none` means not a container");
        assert_eq!(h.privilege, Some(Privilege::PasswordlessSudo));

        // An LXC container sees its host's load average: no percentage.
        let lxc = out.replace("@@\nnone\n", "@@\nlxc\n").replace("@@\n4\n", "@@\n1\n");
        assert!(lxc.contains("@@\nlxc\n"));
        let mut c = blank();
        parse_probe(&lxc, &mut c);
        assert_eq!(c.container.as_deref(), Some("lxc"));
        assert_eq!(c.load_percent(), None);
        assert_eq!(c.load_display().as_deref(), Some("— (lxc container)"));
        assert_eq!(h.filesystems.len(), 2);
        assert_eq!(h.filesystems[1].mount, "/mnt/my data");
        assert_eq!(h.filesystems[1].use_percent, 100);
        assert_eq!(h.filesystems[0].avail_kb, 28176128);
    }

    #[test]
    fn judges_a_probe_the_same_whichever_way_it_ran() {
        let ip = "10.0.0.1".parse().unwrap();
        let out = "100.0 1.0\n@@\n0.10 0.10 0.10 1/2 3\n@@\n\
Filesystem     1024-blocks     Used Available Capacity Mounted on\n\
/dev/sda2         1000 950  50      95% /\n\
/dev/sdb1         1000 990  10      99% /mnt/media\n@@\n\
MemTotal:       2000 kB\nMemAvailable:    1000 kB\n@@\n2\n@@\nnone\n@@\nroot\n";
        let direct = ProbeReport { latency_ms: Some(3), rc: Some(0), stdout: out.into(), ..Default::default() };
        // Ansible's raw runs it through a terminal: \r\n line ends.
        let via_ansible = ProbeReport { stdout: out.replace('\n', "\r\n"), ..direct.clone() };
        let a = HostHealth::from_probe(ip, 7, None, &direct);
        let b = HostHealth::from_probe(ip, 7, None, &via_ansible);
        assert_eq!(a, b);
        assert_eq!(a.status, Status::Degraded);
        assert_eq!(a.detail.as_deref(), Some("/ 95% full"), "/mnt never counts");
        assert_eq!(a.privilege, Some(Privilege::Root));
        assert_eq!(a.last_seen, Some(7));

        let prev = HostHealth { last_seen: Some(5), ..a.clone() };
        let refused = ProbeReport { connect_error: Some("Connection refused (os error 111)".into()), ..Default::default() };
        let r = HostHealth::from_probe(ip, 9, Some(&prev), &refused);
        assert_eq!((r.status, r.last_seen), (Status::Unreachable, Some(5)), "keeps when it was last seen");

        let denied = ProbeReport { rc: Some(255), stderr: "Failed to connect to the host via ssh: root@10.0.0.1: Permission denied (publickey).".into(), ..Default::default() };
        assert_eq!(HostHealth::from_probe(ip, 9, None, &denied).status, Status::AuthFailed);
        let timed_out = ProbeReport { error: Some("ssh timed out".into()), ..Default::default() };
        assert_eq!(HostHealth::from_probe(ip, 9, None, &timed_out).status, Status::Error);
        let empty = HostHealth::from_probe(ip, 9, None, &ProbeReport { rc: Some(0), ..Default::default() });
        assert_eq!((empty.status, empty.detail.as_deref()), (Status::Error, Some("the health check's output couldn't be read: it printed nothing")), "nothing to read isn't healthy");
    }

    #[test]
    fn classifies_ssh_failures() {
        let changed = "@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@\nHost key verification failed.\n";
        assert_eq!(classify_ssh_error(changed).0, Status::HostKeyChanged);
        let unknown = "No ED25519 host key is known for 10.0.0.1 and you have requested strict checking.\nHost key verification failed.\n";
        assert_eq!(classify_ssh_error(unknown).0, Status::HostKeyUnknown);
        let denied = "root@10.0.0.1: Permission denied (publickey,password).\n";
        assert_eq!(classify_ssh_error(denied), (Status::AuthFailed, denied.trim().into()));
    }

    #[test]
    fn installed_memory_and_zfs_cache() {
        let out = "100.0 50.0\n@@\n0.5 0.4 0.3 1/100 42\n@@\nFilesystem 1024-blocks Used Available Capacity Mounted on\n@@\n\
MemTotal:       32222952 kB\nMemAvailable:    2055208 kB\n@@\n12\n@@\nnone\n@@\nroot\n@@\n\
8355840 4096\n@@\nsize                            4    25769803776\nc_min                           4    1073741824\n";
        let mut h = blank();
        parse_probe(out, &mut h);
        let m = h.memory.unwrap();
        assert_eq!(m.installed_kb, Some(8355840 * 4), "pages present × 4 KiB");
        assert_eq!(gb(m.installed_kb.unwrap()), "32", "31.9 GiB reads as 32");
        assert_eq!(m.zfs_cache_kb, Some(23 * 1024 * 1024), "24 GiB of cache, 1 GiB of it the minimum");
        // 1.96 GiB available + 23 GiB of cache: about 7.8 GiB in use, not 28.8.
        assert_eq!(m.used_kb(), 32222952 - 2055208 - 23 * 1024 * 1024);
        // Older output, without the two sections, still reads.
        let old = out.split("@@\n8355840").next().unwrap();
        let mut h = blank();
        parse_probe(old, &mut h);
        assert_eq!(h.memory.map(|m| (m.installed_kb, m.zfs_cache_kb)), Some((None, None)));
    }

    #[test]
    fn a_vm_host_counts_its_vms_at_what_they_use() {
        let gib = 1024 * 1024;
        // 126 GiB host: 108 in use, 92 of it held by 3 VMs.
        let out = format!(
            "100.0 50.0\n@@\n0.5 0.4 0.3 1/100 42\n@@\nFilesystem 1024-blocks Used Available Capacity Mounted on\n@@\n\
MemTotal:       {} kB\nMemAvailable:    {} kB\n@@\n24\n@@\nnone\n@@\nroot\n@@\n\n@@\n\n@@\n3 {}\n",
            126 * gib,
            18 * gib,
            92 * gib
        );
        let mut h = blank();
        parse_probe(&out, &mut h);
        let mut m = h.memory.unwrap();
        assert_eq!((m.vms, m.vms_kb), (Some(3), Some(92 * gib)));
        assert_eq!(m.load_kb(), m.used_kb(), "not counted yet: what the host reports");

        // Two of the VMs are hosts here: 32 and 48 GiB, using 6 and 10. The third
        // (12 GiB held) isn't, so it counts at what it holds. A container doesn't count.
        let guest = |total: u64, used: u64, container: Option<&str>| HostHealth {
            memory: Some(Memory { total_kb: total * gib, available_kb: (total - used) * gib, ..Default::default() }),
            container: container.map(Into::into),
            ..blank()
        };
        let (a, b, ct, down) = (guest(32, 6, None), guest(48, 10, None), guest(8, 4, Some("lxc")), HostHealth { memory: None, ..blank() });
        count_vm_use(&mut m, &[&a, &b, &ct, &down]);
        assert_eq!(m.vms_used_kb, Some((6 + 10 + 12) * gib));
        assert_eq!(m.vms_unmeasured, Some(1));
        assert_eq!(m.load_kb(), (108 - 92 + 28) * gib, "the host's own 16 GiB, plus what the VMs use");
        assert_eq!(m.used_percent(), 86, "what the host reports stays as it was");
        assert_eq!(m.display_gb(), "44 / 126 GB");
        let note = m.vm_note().unwrap();
        assert!(note.starts_with("3 VMs reserve 92 GB and use 28 GB of it. 1 isn't a host in Yggdrasil"), "{note}");
        assert!(note.ends_with("The host reports 108 GB in use, counting what its VMs reserve."), "{note}");
        assert!((crate::history::Sample::of(&HostHealth { memory: Some(m), ..blank() }).mem.unwrap() as i32 - 35).abs() <= 1, "history records what's in use");

        // Never more than the host reports, and no VMs: nothing changes.
        let greedy = guest(200, 199, None);
        count_vm_use(&mut m, &[&greedy]);
        assert_eq!(m.vms_used_kb, Some(92 * gib), "capped at what the VMs hold");
        let mut plain = Memory { total_kb: 8 * gib, available_kb: 4 * gib, vms: Some(0), vms_kb: Some(0), ..Default::default() };
        count_vm_use(&mut plain, &[&a]);
        assert_eq!((plain.vms_used_kb, plain.load_kb(), plain.vm_note()), (None, 4 * gib, None));
    }
}
