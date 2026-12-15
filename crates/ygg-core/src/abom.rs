//! ABOM: what's on each machine (kernel, OS, every installed package, open
//! ports), gathered by an on-demand scan. Much bigger than a health check, so
//! it isn't part of one.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// What an ABOM scan runs, in short (the script is ygg-service's
/// `abom::SCRIPT`), for the window's Security scan buttons: on hosts with
/// these package managers ("rpm", "dpkg"; `None` where it isn't known).
pub fn scan_runs<'a>(managers: impl IntoIterator<Item = Option<&'a str>>) -> String {
    let (mut rpm, mut dpkg) = (false, false);
    for m in managers {
        match m {
            Some("rpm") => rpm = true,
            Some("dpkg") => dpkg = true,
            _ => (rpm, dpkg) = (true, true),
        }
    }
    let packages = match (rpm, dpkg) {
        (true, false) => "rpm -qa",
        (false, true) => "dpkg-query -W",
        _ => "rpm -qa or dpkg-query -W",
    };
    format!("{packages}, ss -tulnp, sshd -T and more")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Abom {
    pub ip: IpAddr,
    /// Unix seconds.
    pub scanned_at: u64,
    /// Why the scan didn't complete; the other fields hold whatever it got.
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    /// "Fedora Linux 43 (Server Edition)", from /etc/os-release.
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub kernel: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    /// What `systemd-detect-virt` says: "none" (physical), "kvm", "lxc", ...
    #[serde(default)]
    pub virtualization: Option<String>,
    /// "dpkg" or "rpm".
    #[serde(default)]
    pub package_manager: Option<String>,
    #[serde(default)]
    pub packages: Vec<Package>,
    #[serde(default)]
    pub ports: Vec<Port>,
    /// Newest kernel installed in /boot (compare with `kernel`, the running one).
    #[serde(default)]
    pub kernel_installed: Option<String>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub firewall: Option<Firewall>,
    /// TLS certificates served on this host's own listening ports.
    #[serde(default)]
    pub certs: Vec<Cert>,
    /// What the scan couldn't look at, and why ("not root: firewall rules not readable").
    #[serde(default)]
    pub notes: Vec<String>,
    /// Docker, when it's installed.
    #[serde(default)]
    pub docker: Option<crate::docker::Docker>,
    /// `ID` and `VERSION_ID` from /etc/os-release ("debian", "13"): which
    /// vulnerability data applies.
    #[serde(default)]
    pub os_id: Option<String>,
    #[serde(default)]
    pub os_version_id: Option<String>,
    /// Fedora's pending security advisories (Critical and Important), from
    /// `dnf advisory`; `None` where they weren't collected (not dnf, not root).
    #[serde(default)]
    pub advisories: Option<Vec<Advisory>>,
    /// Debian/Ubuntu: the source version of the running kernel's image
    /// package (`linux-image-$(uname -r)`), so old kernels still installed
    /// aren't checked as if they were running.
    #[serde(default)]
    pub running_kernel_package: Option<String>,
    /// A newer scan that didn't reach the host: everything else is from the
    /// last scan that did (`scanned_at`), kept rather than emptied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreached: Option<Unreached>,
}

/// A scan that didn't reach the host (it's off, or SSH refused it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unreached {
    /// Unix seconds.
    pub at: u64,
    pub error: String,
}

/// One pending Fedora security advisory: an update that fixes something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// `FEDORA-2026-1028a81d8a`
    pub id: String,
    /// "Critical" or "Important".
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub issued: String,
    /// CVEs its references name.
    #[serde(default)]
    pub cves: Vec<String>,
    /// The fixed packages it would install over what's here (`name-version-release.arch`).
    #[serde(default)]
    pub packages: Vec<String>,
}

/// The SSH server's settings that matter for who can log in, and how.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SshConfig {
    /// "sshd -T" (the real effective settings) or "config files" (read without root).
    pub source: String,
    pub permit_root_login: Option<String>,
    pub password_authentication: Option<String>,
    pub kbd_interactive_authentication: Option<String>,
    pub pubkey_authentication: Option<String>,
    pub permit_empty_passwords: Option<String>,
    pub x11_forwarding: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Keyboard-interactive asks for the password only through PAM. `None` in
    /// scans from before it was recorded (counted as on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_pam: Option<String>,
    /// Where PasswordAuthentication's value comes from: the file and line that
    /// set it ("/etc/ssh/sshd_config.d/50-cloud-init.conf, line 3"), or empty
    /// when no line does and OpenSSH's default applies. `None` when the scan
    /// couldn't tell (the files weren't readable, or scans from before it was
    /// recorded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_set_by: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Firewall {
    /// "firewalld", "ufw", "nftables", "pve-firewall", "iptables", or "none".
    pub kind: String,
    /// What's allowed through, where the scan could read it (root only).
    #[serde(default)]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cert {
    pub port: u16,
    pub subject: String,
    pub issuer: String,
    /// Unix seconds.
    pub not_after: u64,
}

impl Cert {
    /// The name it was issued for: "C=US, CN=nas, O=Home" -> "nas".
    pub fn name(&self) -> &str {
        common_name(&self.subject)
    }

    pub fn self_signed(&self) -> bool {
        self.subject == self.issuer
    }

    /// Who issued it, in words: "Self-signed" when it signed itself, else the
    /// issuer's organization ("Let's Encrypt", not its intermediate "YE2"),
    /// else the issuer's name.
    pub fn issued_by(&self) -> String {
        if self.self_signed() {
            return "Self-signed".into();
        }
        dn_part(&self.issuer, "O").unwrap_or_else(|| common_name(&self.issuer)).to_owned()
    }
}

/// One part of a distinguished name ("O", "CN") in either OpenSSL style
/// ("O=Let's Encrypt" or "O = Let's Encrypt"), when it's there.
pub fn dn_part<'a>(dn: &'a str, key: &str) -> Option<&'a str> {
    dn.split(',')
        .map(str::trim)
        .find_map(|part| part.strip_prefix(key)?.trim_start().strip_prefix('=').map(str::trim))
        .filter(|v| !v.is_empty())
}

/// The CN of a distinguished name in either OpenSSL style ("CN=nas" or
/// "CN = nas"), or the whole thing when there's no CN.
pub fn common_name(dn: &str) -> &str {
    dn_part(dn, "CN").unwrap_or(dn.trim())
}

/// "4 Mar 2027", in local time.
pub fn date(unix: u64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(unix as i64, 0).single().map_or_else(String::new, |t| t.format("%-d %b %Y").to_string())
}

/// Something in a scan worth knowing about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// What it is, the same from scan to scan (`no-firewall`, `cert-expiring-443`):
    /// what an accepted risk names.
    #[serde(default)]
    pub key: String,
    /// Needs looking at (gold), or just good to know (quiet).
    pub warn: bool,
    pub text: String,
}

/// How soon an expiring certificate becomes a finding.
pub const CERT_WARN_DAYS: u64 = 30;

/// `yes`/`no`-style setting is on.
fn on(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

impl Abom {
    /// What the scan turned up, worst first. `now` is Unix seconds.
    pub fn findings(&self, now: u64) -> Vec<Finding> {
        let mut out = Vec::new();
        let warn = |key: &str, t: String| Finding { key: key.to_owned(), warn: true, text: t };
        let info = |key: &str, t: String| Finding { key: key.to_owned(), warn: false, text: t };

        if let Some(ssh) = &self.ssh {
            let password = on(&ssh.password_authentication);
            // Keyboard-interactive asks for the password through PAM; without PAM it can't.
            let pam = ssh.use_pam.as_deref().is_none_or(|v| !v.eq_ignore_ascii_case("no"));
            let keyboard = on(&ssh.kbd_interactive_authentication) && pam;
            let passwords = password || keyboard;
            if on(&ssh.permit_empty_passwords) {
                out.push(warn("ssh-empty-passwords", "SSH allows logins with empty passwords".into()));
            }
            if on(&ssh.permit_root_login) && passwords {
                out.push(warn("ssh-root-password", "SSH lets root sign in with a password".into()));
            }
            if passwords {
                // Which setting allows it (PasswordAuthentication no isn't enough
                // on its own), and where it comes from when the scan could tell.
                let password_why = match ssh.password_set_by.as_deref() {
                    Some("") => "PasswordAuthentication is yes: no line sets it (commented-out ones don't count), so OpenSSH's default applies".to_owned(),
                    Some(at) => format!("PasswordAuthentication is yes in {at}"),
                    None => "PasswordAuthentication is yes".to_owned(),
                };
                let why = match (password, keyboard) {
                    (true, true) if ssh.password_set_by.is_some() => format!("{password_why}; KbdInteractiveAuthentication is yes too"),
                    (true, true) => "PasswordAuthentication and KbdInteractiveAuthentication are yes".to_owned(),
                    (true, false) => password_why,
                    _ => "KbdInteractiveAuthentication is yes, and PAM asks for the password".to_owned(),
                };
                out.push(warn("ssh-passwords", format!("SSH allows password logins, not just keys ({why})")));
            }
        }

        match &self.firewall {
            Some(f) if f.kind == "none" => out.push(warn("no-firewall", "No firewall is running".into())),
            Some(f) => out.push(info("firewall", format!("Firewall: {}", f.kind))),
            None => {}
        }

        let container = self.virtualization.as_deref().is_some_and(is_container);
        if let (Some(running), Some(installed)) = (&self.kernel, &self.kernel_installed)
            && !container
            && running != installed
        {
            out.push(warn("kernel-reboot", format!("Running kernel {running}, but {installed} is installed: reboot to use it")));
        }

        for c in &self.certs {
            let who = if c.subject.is_empty() { format!("port {}", c.port) } else { format!("{} (port {})", c.name(), c.port) };
            if c.not_after <= now {
                out.push(warn(&format!("cert-expired-{}", c.port), format!("Certificate for {who} has expired")));
            } else if c.not_after - now < CERT_WARN_DAYS * 86_400 {
                out.push(warn(&format!("cert-expiring-{}", c.port), format!("Certificate for {who} expires in {} days", (c.not_after - now) / 86_400)));
            }
        }
        out.sort_by_key(|f| !f.warn);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub arch: String,
    /// The source package it was built from, and its version (dpkg only:
    /// Debian and Ubuntu file vulnerabilities under source packages).
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub source_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Port {
    /// "tcp" or "udp".
    pub proto: String,
    pub port: u16,
    /// What it's bound to: "0.0.0.0", "::", "127.0.0.1", "*", ...
    pub address: String,
    /// The program listening, when the scan could see it (needs root).
    #[serde(default)]
    pub process: Option<String>,
    /// The package that program comes from, and its source package (needs root).
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub owner_source: Option<String>,
}

impl Port {
    /// Bound to loopback only, so nothing else on the network can reach it.
    pub fn local_only(&self) -> bool {
        let a = self.address.trim_matches(['[', ']']);
        a.starts_with("127.") || a == "::1" || a.contains("%lo")
    }
}

/// An ABOM without its package list: what the overview needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbomSummary {
    pub ip: IpAddr,
    pub scanned_at: u64,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub kernel: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub virtualization: Option<String>,
    /// "dpkg" or "rpm".
    #[serde(default)]
    pub package_manager: Option<String>,
    pub packages: usize,
    #[serde(default)]
    pub ports: Vec<Port>,
    /// Findings that need looking at (computed when summarised).
    #[serde(default)]
    pub warnings: usize,
    /// The findings to look at (the ones counted in `warnings`); the service
    /// leaves out the accepted ones.
    #[serde(default)]
    pub open: Vec<Finding>,
    /// How many findings are accepted risks (set by the service).
    #[serde(default)]
    pub accepted: usize,
    /// The scan included the security checks (older scans didn't).
    #[serde(default)]
    pub security: bool,
    /// A newer scan that didn't reach the host; the rest is from `scanned_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreached: Option<Unreached>,
}

impl Abom {
    /// The scan to keep, given the one stored before: a scan that didn't
    /// reach the host (an error, and not even its name) keeps the last one
    /// that did, with this one's time and error beside it. Any other scan
    /// replaces it.
    pub fn or_earlier(self, earlier: Option<Abom>) -> Abom {
        match (&self.error, earlier) {
            (Some(error), Some(mut earlier)) if self.hostname.is_none() && earlier.hostname.is_some() => {
                earlier.unreached = Some(Unreached { at: self.scanned_at, error: error.clone() });
                earlier
            }
            _ => self,
        }
    }

    pub fn summary(&self) -> AbomSummary {
        let open: Vec<Finding> = self.findings(crate::health::now_unix()).into_iter().filter(|f| f.warn).collect();
        AbomSummary {
            ip: self.ip,
            scanned_at: self.scanned_at,
            error: self.error.clone(),
            hostname: self.hostname.clone(),
            os: self.os.clone(),
            kernel: self.kernel.clone(),
            arch: self.arch.clone(),
            virtualization: self.virtualization.clone(),
            package_manager: self.package_manager.clone(),
            packages: self.packages.len(),
            ports: self.ports.clone(),
            warnings: open.len(),
            open,
            accepted: 0,
            security: self.ssh.is_some() || self.firewall.is_some(),
            unreached: self.unreached.clone(),
        }
    }
}

impl AbomSummary {
    /// The command it updates with, as playbooks' `runs` lines name it: "dnf"
    /// on rpm hosts, "apt" on dpkg ones.
    pub fn updates_with(&self) -> Option<&'static str> {
        match self.package_manager.as_deref()? {
            "rpm" => Some("dnf"),
            "dpkg" => Some("apt"),
            _ => None,
        }
    }

    /// Ports reachable from the network (not loopback-only).
    pub fn exposed(&self) -> usize {
        self.ports.iter().filter(|p| !p.local_only()).count()
    }
}

/// Kinds `systemd-detect-virt` reports for containers (they share the host's kernel).
const CONTAINERS: &[&str] =
    &["lxc", "lxc-libvirt", "docker", "podman", "openvz", "systemd-nspawn", "rkt", "wsl", "proot", "pouch"];

impl Abom {
    /// A container: it runs its host's kernel.
    pub fn is_container(&self) -> bool {
        self.virtualization.as_deref().is_some_and(is_container)
    }
}

/// Whether this kind of machine is a container (as opposed to a VM or physical).
pub fn is_container(virt: &str) -> bool {
    CONTAINERS.contains(&virt)
}

/// "LXC container", "VM (KVM)", "Physical", from `systemd-detect-virt`'s answer.
pub fn machine_kind(virt: &str) -> String {
    match virt {
        "none" => "Physical".into(),
        "lxc" | "lxc-libvirt" => "LXC container".into(),
        "kvm" | "qemu" => "VM (KVM)".into(),
        "vmware" => "VM (VMware)".into(),
        "microsoft" => "VM (Hyper-V)".into(),
        "oracle" => "VM (VirtualBox)".into(),
        "xen" => "VM (Xen)".into(),
        "amazon" => "VM (AWS)".into(),
        "google" => "VM (Google Cloud)".into(),
        v if is_container(v) => format!("Container ({v})"),
        v => format!("VM ({v})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_that_doesnt_reach_the_host_keeps_the_last_one_that_did() {
        let bash = Package { name: "bash".into(), version: "5.3".into(), arch: "x86_64".into(), source: None, source_version: None };
        let good = Abom { scanned_at: 100, hostname: Some("media".into()), packages: vec![bash], ..base() };
        let off = |at: u64| Abom { scanned_at: at, error: Some("No route to host".into()), ..base() };

        let kept = off(200).or_earlier(Some(good.clone()));
        assert_eq!((kept.scanned_at, kept.packages.len(), kept.error.as_deref()), (100, 1, None), "the last scan that reached it");
        assert_eq!(kept.unreached, Some(Unreached { at: 200, error: "No route to host".into() }));
        assert_eq!(kept.summary().unreached.map(|u| u.at), Some(200));
        // Still off: the newest miss, the same data.
        let again = off(300).or_earlier(Some(kept));
        assert_eq!((again.scanned_at, again.unreached.as_ref().map(|u| u.at)), (100, Some(300)));

        // Back: the new scan, nothing missed.
        let back = Abom { scanned_at: 400, ..good.clone() }.or_earlier(Some(again));
        assert_eq!((back.scanned_at, back.unreached), (400, None));
        // Reached but partway (it has a name): what it got replaces the old one.
        let partway = Abom { scanned_at: 500, hostname: Some("media".into()), error: Some("the scan stopped partway".into()), ..base() };
        assert_eq!(partway.clone().or_earlier(Some(good)), partway);
        // Never reached: nothing to keep.
        assert_eq!(off(600).or_earlier(None), off(600));
        assert_eq!(off(700).or_earlier(Some(off(600))), off(700));
    }

    #[test]
    fn a_scan_names_the_package_list_its_hosts_have() {
        assert_eq!(scan_runs([Some("rpm"), Some("rpm")]), "rpm -qa, ss -tulnp, sshd -T and more");
        assert_eq!(scan_runs([Some("dpkg")]), "dpkg-query -W, ss -tulnp, sshd -T and more");
        assert_eq!(scan_runs([Some("rpm"), None]), "rpm -qa or dpkg-query -W, ss -tulnp, sshd -T and more", "one not scanned yet could be either");
        let summary = |m: &str| AbomSummary { package_manager: Some(m.into()), ..base().summary() };
        assert_eq!((summary("rpm").updates_with(), summary("dpkg").updates_with(), summary("apk").updates_with()), (Some("dnf"), Some("apt"), None));
    }

    fn base() -> Abom {
        Abom {
            ip: "10.0.0.1".parse().unwrap(),
            scanned_at: 0,
            error: None,
            hostname: None,
            os: None,
            kernel: Some("7.2.15".into()),
            arch: None,
            virtualization: Some("kvm".into()),
            package_manager: None,
            packages: vec![],
            ports: vec![],
            kernel_installed: Some("7.2.15".into()),
            ssh: None,
            firewall: None,
            certs: vec![],
            notes: vec![],
            docker: None,
            os_id: None,
            os_version_id: None,
            advisories: None,
            running_kernel_package: None,
            unreached: None,
        }
    }

    #[test]
    fn findings() {
        let now = 1_000_000_000;
        assert!(base().findings(now).is_empty());

        let mut a = base();
        a.ssh = Some(SshConfig {
            permit_root_login: Some("prohibit-password".into()),
            password_authentication: Some("no".into()),
            ..Default::default()
        });
        assert!(a.findings(now).is_empty(), "root with keys only is fine");
        a.ssh.as_mut().unwrap().password_authentication = Some("yes".into());
        a.ssh.as_mut().unwrap().permit_root_login = Some("yes".into());
        let f = a.findings(now);
        assert!(f.iter().any(|f| f.text == "SSH lets root sign in with a password"));
        assert!(f.iter().any(|f| f.text == "SSH allows password logins, not just keys (PasswordAuthentication is yes)"));
        // Where it comes from, when the scan could tell: a line, or OpenSSH's default.
        let why = |set_by: &str| {
            let mut a = a.clone();
            a.ssh.as_mut().unwrap().password_set_by = Some(set_by.into());
            a.findings(now).into_iter().find(|f| f.key == "ssh-passwords").map(|f| f.text).unwrap_or_default()
        };
        assert_eq!(why(""), "SSH allows password logins, not just keys (PasswordAuthentication is yes: no line sets it (commented-out ones don't count), so OpenSSH's default applies)");
        assert_eq!(why("/etc/ssh/sshd_config.d/50-cloud-init.conf, line 1"), "SSH allows password logins, not just keys (PasswordAuthentication is yes in /etc/ssh/sshd_config.d/50-cloud-init.conf, line 1)");

        // Keyboard-interactive is a password login only through PAM.
        let ssh = |kbd: &str, pam: Option<&str>| {
            let mut a = base();
            a.ssh = Some(SshConfig {
                password_authentication: Some("no".into()),
                kbd_interactive_authentication: Some(kbd.into()),
                use_pam: pam.map(Into::into),
                ..Default::default()
            });
            a.findings(now).into_iter().find(|f| f.key == "ssh-passwords").map(|f| f.text)
        };
        assert_eq!(ssh("no", Some("yes")), None);
        assert_eq!(ssh("yes", Some("no")), None, "no PAM: keyboard-interactive can't ask for a password");
        assert!(ssh("yes", Some("yes")).is_some_and(|t| t.contains("KbdInteractiveAuthentication is yes")));
        assert!(ssh("yes", None).is_some(), "older scans didn't record PAM: counted as on");

        let mut a = base();
        a.kernel_installed = Some("7.3.4".into());
        assert_eq!(a.findings(now)[0].text, "Running kernel 7.2.15, but 7.3.4 is installed: reboot to use it");
        a.virtualization = Some("lxc".into());
        assert!(a.findings(now).is_empty(), "containers use the host's kernel");

        let mut a = base();
        a.firewall = Some(Firewall { kind: "none".into(), details: vec![] });
        assert!(a.findings(now)[0].warn);
        a.firewall = Some(Firewall { kind: "firewalld".into(), details: vec![] });
        assert!(!a.findings(now)[0].warn, "a running firewall is just noted");

        let mut a = base();
        let cert = |days: i64| Cert { port: 443, subject: "CN = nas".into(), issuer: String::new(), not_after: (now as i64 + days * 86_400) as u64 };
        a.certs = vec![cert(90), cert(10), cert(-1)];
        let texts: Vec<String> = a.findings(now).into_iter().map(|f| f.text).collect();
        assert!(texts.contains(&"Certificate for nas (port 443) expires in 10 days".to_owned()));
        assert!(texts.contains(&"Certificate for nas (port 443) has expired".to_owned()));
        assert_eq!(texts.len(), 2, "a cert with 90 days left isn't a finding");

        assert_eq!(common_name("C=US, CN=my-desktop, O=Home"), "my-desktop");
        assert_eq!(common_name("CN = nas"), "nas");
        assert_eq!(common_name("O = Home"), "O = Home");

        // Who issued it, in words.
        let by = |subject: &str, issuer: &str| Cert { port: 443, subject: subject.into(), issuer: issuer.into(), not_after: 0 }.issued_by();
        assert_eq!(by("CN = plex.example.com", "C = US, O = Let's Encrypt, CN = YE2"), "Let's Encrypt", "the organization, not its intermediate");
        assert_eq!(by("CN=nas.example.lan", "CN=Home Lab CA"), "Home Lab CA", "no organization: its name");
        assert_eq!(by("CN = nas", "CN = nas"), "Self-signed");
        assert_eq!(by("CN = x", "OU = Lab, CN = Lab CA"), "Lab CA", "OU isn't O");
    }

    #[test]
    fn machine_kinds() {
        assert_eq!(machine_kind("none"), "Physical");
        assert_eq!(machine_kind("lxc"), "LXC container");
        assert_eq!(machine_kind("kvm"), "VM (KVM)");
        assert_eq!(machine_kind("docker"), "Container (docker)");
        assert!(is_container("lxc") && !is_container("kvm") && !is_container("none"));
    }

    #[test]
    fn local_only_ports() {
        let p = |a: &str| Port { proto: "tcp".into(), port: 1, address: a.into(), process: None, owner: None, owner_source: None };
        assert!(p("127.0.0.1").local_only());
        assert!(p("127.0.0.53%lo").local_only());
        assert!(p("[::1]").local_only());
        assert!(p("::1").local_only());
        assert!(!p("0.0.0.0").local_only());
        assert!(!p("*").local_only());
        assert!(!p("[::]").local_only());
        assert!(!p("198.51.100.110").local_only());
    }
}
