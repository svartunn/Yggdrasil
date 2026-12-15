//! Certificates the server watches by name (docs/workflows/certificates.md):
//! the names and ports an admin lists, and what each check found.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::abom::{CERT_WARN_DAYS, Cert};

/// The setting that holds the watched names: `[Watched]`.
pub const WATCH_SETTING: &str = "cert_watch";

/// The setting that holds each watched name's latest check: `[Checked]`.
pub const RESULTS_SETTING: &str = "cert_watch_results";

/// The port a name is watched on when none is given.
pub const DEFAULT_PORT: u16 = 443;

/// A name (or address) and port whose certificate the server checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Watched {
    pub name: String,
    pub port: u16,
}

impl Watched {
    /// `plex.example.com`, `plex.example.com:8443`, `192.0.2.10:443`,
    /// `[2001:db8::1]:443`: a DNS name or an IP, and a port (443 when left out).
    pub fn parse(given: &str) -> Result<Watched, String> {
        let given = given.trim();
        let (name, port) = if let Some(rest) = given.strip_prefix('[') {
            let (ip, after) = rest.split_once(']').ok_or_else(|| format!("{given} has a [ without its ]"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => Some(p),
                None if after.is_empty() => None,
                None => return Err(format!("{given} has something after its ] that isn't :port")),
            };
            (ip, port)
        } else if given.parse::<IpAddr>().is_ok() {
            (given, None)
        } else {
            match given.rsplit_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (given, None),
            }
        };
        let port = match port {
            None => DEFAULT_PORT,
            Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("{p} isn't a port (1 to 65535)"))?,
        };
        Self::new(name, port)
    }

    /// A name and a port, checked: an IP, or a DNS name of letters, digits,
    /// hyphens and dots that doesn't start with a hyphen.
    pub fn new(name: &str, port: u16) -> Result<Watched, String> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.parse::<IpAddr>().is_err() && !is_dns_name(&name) {
            return Err(format!("{name:?} isn't a name to look up (like plex.example.com) or an IP address"));
        }
        if port == 0 {
            return Err("a port is 1 to 65535".into());
        }
        Ok(Watched { name, port })
    }

    /// Whether it's an IP address rather than a name.
    pub fn is_ip(&self) -> bool {
        self.name.parse::<IpAddr>().is_ok()
    }

    /// `plex.example.com:443`, `[2001:db8::1]:443`.
    pub fn label(&self) -> String {
        match self.name.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => format!("[{}]:{}", self.name, self.port),
            _ => format!("{}:{}", self.name, self.port),
        }
    }
}

/// A DNS name: labels of letters, digits and hyphens, none starting with a
/// hyphen, joined by dots.
pub fn is_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// What one check of a watched name found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Checked {
    pub name: String,
    pub port: u16,
    /// Unix seconds.
    pub checked_at: u64,
    /// The certificate it was served (its `port` is the watched port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Cert>,
    /// Why it isn't trusted, when it isn't: openssl's verdict ("self-signed
    /// certificate", "hostname mismatch").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted: Option<String>,
    /// Why it couldn't be checked ("Connection refused").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Checked {
    pub fn watched(&self) -> Watched {
        Watched { name: self.name.clone(), port: self.port }
    }

    /// What needs looking at, worst first, or `None`: couldn't connect,
    /// expired, not trusted, or under 30 days left.
    pub fn problem(&self, now: u64) -> Option<String> {
        if let Some(e) = &self.error {
            return Some(format!("can't be checked: {e}"));
        }
        let cert = self.cert.as_ref()?;
        if cert.not_after <= now {
            return Some("has expired".into());
        }
        if let Some(why) = &self.untrusted {
            return Some(format!("isn't trusted: {why}"));
        }
        let left = cert.not_after - now;
        (left < CERT_WARN_DAYS * 86_400).then(|| format!("expires in {} days", left / 86_400))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_watched_name_is_a_name_or_ip_and_a_port() {
        let w = |s: &str| Watched::parse(s).map(|w| w.label());
        assert_eq!(w("Plex.Example.com"), Ok("plex.example.com:443".into()));
        assert_eq!(w("plex.example.com:8443"), Ok("plex.example.com:8443".into()));
        assert_eq!(w("192.0.2.10"), Ok("192.0.2.10:443".into()));
        assert_eq!(w("192.0.2.10:993"), Ok("192.0.2.10:993".into()));
        assert_eq!(w("2001:db8::1"), Ok("[2001:db8::1]:443".into()));
        assert_eq!(w("[2001:db8::1]:8443"), Ok("[2001:db8::1]:8443".into()));
        for bad in ["", "-connect", "a b", "plex.example.com:0", "plex.example.com:99999", "plex..example.com", "[2001:db8::1", "x/y"] {
            assert!(Watched::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_check_says_what_needs_looking_at() {
        let now = 1_000_000_000;
        let cert = |days: i64| Cert { port: 443, subject: "CN = plex.example.com".into(), issuer: "CN = YE2".into(), not_after: (now as i64 + days * 86_400) as u64 };
        let check = |cert: Option<Cert>, untrusted: Option<&str>, error: Option<&str>| Checked {
            name: "plex.example.com".into(),
            port: 443,
            checked_at: now,
            cert,
            untrusted: untrusted.map(Into::into),
            error: error.map(Into::into),
        };
        assert_eq!(check(Some(cert(90)), None, None).problem(now), None);
        assert_eq!(check(Some(cert(10)), None, None).problem(now).as_deref(), Some("expires in 10 days"));
        assert_eq!(check(Some(cert(-1)), Some("certificate has expired"), None).problem(now).as_deref(), Some("has expired"));
        assert_eq!(check(Some(cert(90)), Some("self-signed certificate"), None).problem(now).as_deref(), Some("isn't trusted: self-signed certificate"));
        assert_eq!(check(None, None, Some("Connection refused")).problem(now).as_deref(), Some("can't be checked: Connection refused"));
    }
}
