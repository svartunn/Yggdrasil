//! SSH host keys: what `ssh-keyscan` says a machine offers, what a known_hosts
//! file trusts for it, and whether trusting one is safe. The service uses it for
//! a new host (docs/adr/0006), the window for a new server. A key already
//! trusted is never replaced: a changed key stays refused everywhere.

/// Host key types, strongest first (what `ssh-keyscan` is asked for, in order).
pub const TYPES: [&str; 5] = ["ssh-ed25519", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "ssh-rsa"];

/// One key: `TYPE` and its base64.
pub type Key = (String, String);

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// It's trusted already.
    Already,
    /// The machine now offers a different key of a type that's trusted: refused.
    Changed(Key),
    Add,
}

/// What trusting `chosen` means, given what's trusted and what the machine offers.
pub fn decide(trusted: &[Key], offered: &[Key], chosen: &Key) -> Decision {
    if trusted.contains(chosen) {
        return Decision::Already;
    }
    // Any trusted key of a type the machine offers must still be what it offers:
    // otherwise it (or something pretending to be it) has changed.
    for old in trusted {
        if offered.iter().any(|k| k.0 == old.0 && k.1 != old.1) || old.0 == chosen.0 {
            return Decision::Changed(old.clone());
        }
    }
    Decision::Add
}

/// `ssh-keyscan` output (`host TYPE BASE64` lines, `#` comments) as keys,
/// checked, strongest first.
pub fn parse_keyscan(text: &str) -> Vec<Key> {
    let mut keys: Vec<Key> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let (_host, kind, blob) = (parts.next()?, parts.next()?, parts.next()?);
            valid(kind, blob).then(|| (kind.to_owned(), blob.to_owned()))
        })
        .collect();
    keys.sort_by_key(|k| TYPES.iter().position(|t| *t == k.0));
    keys.dedup();
    keys
}

/// `ssh-keygen -F <host>` output as the keys it trusts. Revoked and CA lines
/// (`@revoked`, `@cert-authority`) aren't trust in a key, so they're left out.
pub fn parse_found(text: &str) -> Vec<Key> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            if parts.first().is_some_and(|p| p.starts_with('@')) {
                return None;
            }
            let (kind, blob) = (parts.get(1)?, parts.get(2)?);
            valid(kind, blob).then(|| (kind.to_string(), blob.to_string()))
        })
        .collect()
}

/// A host key of a type we know, whose data says it's that type.
pub fn valid(kind: &str, blob: &str) -> bool {
    if !TYPES.contains(&kind) {
        return false;
    }
    let Some(data) = crate::device::base64_decode(blob) else { return false };
    let len = data.get(..4).map_or(0, |b| u32::from_be_bytes(b.try_into().unwrap_or_default()) as usize);
    data.get(4..4 + len) == Some(kind.as_bytes())
}

/// How known_hosts names a machine: `host`, or `[host]:port` off port 22.
pub fn known_hosts_name(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if p != 22 => format!("[{host}]:{p}"),
        _ => host.to_owned(),
    }
}

/// The most addresses one network scan tries: a /22.
pub const SCAN_MAX: u32 = 1024;

/// The addresses a network scan tries, from a range: an IPv4 network
/// (`192.0.2.0/24`, without its network and broadcast addresses down to a /30),
/// a span (`192.0.2.10-192.0.2.60`, or `192.0.2.10-60`) or one address. At
/// most [`SCAN_MAX`]; IPv6 hosts are added one at a time.
pub fn scan_addresses(range: &str) -> Result<Vec<std::net::Ipv4Addr>, String> {
    use std::net::{IpAddr, Ipv4Addr};
    let range = range.trim();
    let v4 = |s: &str| -> Result<Ipv4Addr, String> {
        match s.trim().parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => Ok(a),
            Ok(IpAddr::V6(_)) => Err("Network scans are for IPv4: add IPv6 hosts one at a time".to_owned()),
            Err(_) => Err(format!("`{}` isn't an IP address", s.trim())),
        }
    };
    let (first, last) = if range.contains('/') {
        let (net, len) = crate::setup::parse_cidr(range)?;
        let IpAddr::V4(net) = net else { return Err("Network scans are for IPv4: add IPv6 hosts one at a time".to_owned()) };
        let size = 1u64 << (32 - u32::from(len));
        if size > u64::from(SCAN_MAX) {
            return Err(format!("{range} has {size} addresses; a scan tries at most {SCAN_MAX} (a /22)"));
        }
        let start = u32::from(net) & !((size - 1) as u32);
        // Down to a /30, the first and last are the network and broadcast addresses.
        let skip = u32::from(len <= 30);
        (start + skip, start + (size - 1) as u32 - skip)
    } else if let Some((a, b)) = range.split_once('-') {
        let a = v4(a)?;
        let b = match b.trim().parse::<u8>() {
            Ok(last) => Ipv4Addr::from((u32::from(a) & !0xff) | u32::from(last)),
            Err(_) => v4(b)?,
        };
        if b < a {
            return Err(format!("{range} ends before it starts"));
        }
        let count = u64::from(u32::from(b) - u32::from(a)) + 1;
        if count > u64::from(SCAN_MAX) {
            return Err(format!("{range} has {count} addresses; a scan tries at most {SCAN_MAX}"));
        }
        (u32::from(a), u32::from(b))
    } else if range.is_empty() {
        return Err("Give a range: a network (192.0.2.0/24), a span (192.0.2.10-192.0.2.60) or one address".to_owned());
    } else {
        let a = u32::from(v4(range)?);
        (a, a)
    };
    Ok((first..=last).map(Ipv4Addr::from).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_tries_the_addresses_a_range_names() {
        let tried = |r: &str| scan_addresses(r).map(|v| (v.len(), v.first().map(ToString::to_string), v.last().map(ToString::to_string)));
        let some = |n, a: &str, b: &str| Ok((n, Some(a.to_owned()), Some(b.to_owned())));
        assert_eq!(tried("192.0.2.0/24"), some(254, "192.0.2.1", "192.0.2.254"), "no network or broadcast address");
        assert_eq!(tried(" 192.0.2.77/24 "), some(254, "192.0.2.1", "192.0.2.254"), "the network an address is in");
        assert_eq!(tried("192.0.2.8/31"), some(2, "192.0.2.8", "192.0.2.9"), "a /31 has no broadcast");
        assert_eq!(tried("192.0.2.9/32"), some(1, "192.0.2.9", "192.0.2.9"));
        assert_eq!(tried("198.51.100.0/22").map(|t| t.0), Ok(1022));
        assert_eq!(tried("192.0.2.10-192.0.2.60"), some(51, "192.0.2.10", "192.0.2.60"));
        assert!(tried("192.0.2.250-198.51.100.1").unwrap_err().contains("a scan tries at most 1024"), "a span over the limit");
        assert_eq!(tried("192.0.2.10 - 60"), some(51, "192.0.2.10", "192.0.2.60"), "the last part alone");
        assert_eq!(tried("192.0.2.5"), some(1, "192.0.2.5", "192.0.2.5"));
        assert!(tried("198.51.100.0/21").unwrap_err().contains("2048 addresses"), "more than a /22");
        assert!(tried("192.0.2.60-10").unwrap_err().contains("ends before it starts"));
        assert!(tried("2001:db8::/120").unwrap_err().contains("IPv4"));
        assert!(tried("2001:db8::1").unwrap_err().contains("IPv4"));
        assert!(tried("nas").unwrap_err().contains("isn't an IP address"));
        assert!(tried("").unwrap_err().contains("Give a range"));
    }

    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";
    const ED2: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIL7Bk0Zq0gYvO7d9iTeOqVgP2Hfbw1kQe9cHn9hKj4Zs";

    fn key(kind: &str, blob: &str) -> Key {
        (kind.to_owned(), blob.to_owned())
    }

    #[test]
    fn keyscan_output_is_checked_and_sorted() {
        let out = format!(
            "# 192.0.2.5:22 SSH-2.0-OpenSSH_10.2\n192.0.2.5 ssh-rsa {ED}\n192.0.2.5 ssh-ed25519 {ED}\n192.0.2.5 ssh-ed25519 not-base64!\n192.0.2.5 ssh-dss {ED}\n"
        );
        // The RSA line's data is an ed25519 key: refused. Unknown types and bad data too.
        assert_eq!(parse_keyscan(&out), [key("ssh-ed25519", ED)]);
    }

    #[test]
    fn found_lines_skip_markers() {
        let out = format!("# Host 192.0.2.5 found: line 3\n192.0.2.5 ssh-ed25519 {ED}\n@revoked 192.0.2.5 ssh-ed25519 {ED2}\n");
        assert_eq!(parse_found(&out), [key("ssh-ed25519", ED)]);
    }

    #[test]
    fn a_trusted_key_is_never_replaced() {
        let (ed, ed2) = (key("ssh-ed25519", ED), key("ssh-ed25519", ED2));
        let one = std::slice::from_ref;
        // New machine: add.
        assert_eq!(decide(&[], one(&ed), &ed), Decision::Add);
        // Already trusted.
        assert_eq!(decide(one(&ed), one(&ed), &ed), Decision::Already);
        // It now offers another key of the trusted type: refused.
        assert_eq!(decide(one(&ed), one(&ed2), &ed2), Decision::Changed(ed.clone()));
        // Asking to add a second key of a type already trusted: refused too.
        assert_eq!(decide(one(&ed), &[ed.clone(), ed2.clone()], &ed2), Decision::Changed(ed));
    }

    #[test]
    fn known_hosts_names_ports_other_than_22() {
        assert_eq!(known_hosts_name("ygg.example.lan", None), "ygg.example.lan");
        assert_eq!(known_hosts_name("ygg.example.lan", Some(22)), "ygg.example.lan");
        assert_eq!(known_hosts_name("192.0.2.40", Some(2222)), "[192.0.2.40]:2222");
    }
}
