//! Nothing about anyone's setup is assumed. New hosts' login user, key,
//! groups and the networks they live on are always asked for, with
//! suggestions: your saved defaults (`yggdrasil setup`, empty on a fresh
//! install), what your hosts already use, your keys, and the networks the
//! machine running Yggdrasil is on.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Host;

/// The `settings` key the defaults are stored under.
pub const SETTING: &str = "setup_defaults";

/// What you chose as defaults for new hosts. Each one is offered first when
/// asking; none is ever used without asking.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SetupDefaults {
    #[serde(default)]
    pub login_user: Option<String>,
    /// A private key path (`~/.ssh/homelab`).
    #[serde(default)]
    pub ssh_key: Option<PathBuf>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Your home networks, as CIDR (`192.0.2.0/24`): what lock-downs allow.
    #[serde(default)]
    pub networks: Vec<String>,
}

/// Everything a form or prompt can suggest, gathered by the service.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SetupInfo {
    pub defaults: SetupDefaults,
    /// Networks the machine running the service is on (`192.0.2.0/24`).
    #[serde(default)]
    pub networks: Vec<String>,
    /// The service's own addresses (to check a lock-down keeps it in).
    #[serde(default)]
    pub own_addresses: Vec<IpAddr>,
    /// The account the service runs as.
    #[serde(default)]
    pub local_user: String,
}

/// Values in use across the inventory, most used first: ("root", 9).
pub fn in_use(hosts: &[Host], pick: impl Fn(&Host) -> Vec<String>) -> Vec<(String, usize)> {
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for h in hosts {
        for v in pick(h) {
            *count.entry(v).or_default() += 1;
        }
    }
    let mut out: Vec<(String, usize)> = count.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// Login users in use.
pub fn users_in_use(hosts: &[Host]) -> Vec<(String, usize)> {
    in_use(hosts, |h| h.ansible_user.clone().into_iter().collect())
}

/// Key paths in use.
pub fn keys_in_use(hosts: &[Host]) -> Vec<(String, usize)> {
    in_use(hosts, |h| h.ssh_key.iter().map(|k| k.display().to_string()).collect())
}

/// Groups in use (the exposure group isn't one you'd type).
pub fn groups_in_use(hosts: &[Host]) -> Vec<(String, usize)> {
    in_use(hosts, |h| h.groups.iter().filter(|g| *g != crate::vuln::INTERNET_FACING).cloned().collect())
}

/// `192.0.2.0/24` → (address, prefix length), checked.
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (addr, len) = s.trim().split_once('/').ok_or_else(|| format!("`{s}` isn't a network like 192.0.2.0/24"))?;
    let ip: IpAddr = addr.parse().map_err(|_| format!("`{addr}` isn't an IP address"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len: u8 = len.parse().ok().filter(|l| *l <= max).ok_or_else(|| format!("`/{len}` isn't a prefix length (0–{max})"))?;
    Ok((ip, len))
}

/// Whether `ip` is inside the network `cidr`.
pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Ok((net, len)) = parse_cidr(cidr) else { return false };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// The network an address/prefix is in: `192.0.2.100/24` → `192.0.2.0/24`.
pub fn network_of(ip: IpAddr, len: u8) -> String {
    match ip {
        IpAddr::V4(a) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len.min(32))) };
            format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) };
            format!("{}/{len}", std::net::Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        assert!(cidr_contains("192.0.2.0/24", "192.0.2.100".parse().unwrap()));
        assert!(!cidr_contains("192.0.2.0/24", "198.51.100.1".parse().unwrap()));
        assert!(cidr_contains("0.0.0.0/0", "203.0.113.9".parse().unwrap()));
        assert!(cidr_contains("2001:db8::/32", "2001:db8::1".parse().unwrap()));
        assert_eq!(network_of("192.0.2.100".parse().unwrap(), 24), "192.0.2.0/24");
        assert!(parse_cidr("192.0.2.0").is_err() && parse_cidr("192.0.2.0/33").is_err() && parse_cidr("x/8").is_err());
    }

    #[test]
    fn what_is_in_use() {
        let host = |ip: &str, user: &str| {
            let mut h = Host::new(ip.parse().unwrap());
            h.ansible_user = Some(user.into());
            h.groups.insert("lan".into());
            h.groups.insert(crate::vuln::INTERNET_FACING.into());
            h
        };
        let hosts = [host("192.0.2.1", "root"), host("192.0.2.2", "admin"), host("192.0.2.3", "root")];
        assert_eq!(users_in_use(&hosts), [("root".to_owned(), 2), ("admin".to_owned(), 1)]);
        assert_eq!(groups_in_use(&hosts), [("lan".to_owned(), 3)], "the exposure group isn't offered");
    }
}
