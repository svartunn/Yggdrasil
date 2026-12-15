//! `yggdrasil inventory scan`: which machines in a range answer SSH, with their
//! names, host keys and whether they're added.

use std::io::Write as _;

use anyhow::Result;
use ygg_ipc::{Client, FoundHost, NetworkScan};

use crate::{count, out};

pub fn scan(client: &mut Client, range: &str) -> Result<()> {
    let tried = ygg_core::hostkey::scan_addresses(range).map_err(anyhow::Error::msg)?.len();
    eprintln!("Scanning {} in {} for SSH (port 22)…", count(tried, "address", "addresses"), range.trim());
    let scan = client.scan_network(range)?;
    print(&scan)
}

/// What a found host is: new, added (and whether its key is trusted), the
/// server, or why it can't be added.
pub fn state(f: &FoundHost) -> String {
    let trusted = if f.trusted.is_empty() { "" } else { ", key trusted" };
    if f.this_server {
        "this server".into()
    } else if let Some(p) = &f.problem {
        p.clone()
    } else if f.added {
        format!("added{trusted}")
    } else {
        format!("new{trusted}")
    }
}

pub fn print(scan: &NetworkScan) -> Result<()> {
    for line in table(scan) {
        out!("{line}");
    }
    Ok(())
}

/// The scan as lines: a headline, then a numbered row per host found.
pub fn table(scan: &NetworkScan) -> Vec<String> {
    if scan.found.is_empty() {
        return vec![format!("Nothing in {} answered on port 22 ({} tried).", scan.range, count(scan.addresses, "address", "addresses"))];
    }
    let mut lines = vec![format!("{} of {} in {} answer SSH:", scan.found.len(), count(scan.addresses, "address", "addresses"), scan.range), String::new()];
    let name = |f: &FoundHost| f.name.clone().unwrap_or_else(|| "-".into());
    let key = |f: &FoundHost| f.offered.first().map_or_else(|| "-".into(), |k| format!("{} {}", k.kind, k.fingerprint));
    let (w_ip, w_name, w_key) = (
        scan.found.iter().map(|f| f.ip.to_string().len()).max().unwrap_or(0).max(2),
        scan.found.iter().map(|f| name(f).len()).max().unwrap_or(0).max(4),
        scan.found.iter().map(|f| key(f).len()).max().unwrap_or(0).max(8),
    );
    lines.push(format!("  {:>3}  {:<w_ip$}  {:<w_name$}  {:<w_key$}  STATE", "#", "IP", "NAME", "HOST KEY"));
    for (i, f) in scan.found.iter().enumerate() {
        lines.push(format!("  {:>3}  {:<w_ip$}  {:<w_name$}  {:<w_key$}  {}", i + 1, f.ip.to_string(), name(f), key(f), state(f)).trim_end().to_owned());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use ygg_ipc::HostKeyOffer;

    pub fn found(ip: &str, name: Option<&str>, fingerprint: Option<&str>) -> FoundHost {
        FoundHost {
            ip: ip.parse().unwrap(),
            name: name.map(Into::into),
            offered: fingerprint.map(|f| HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: f.into() }).into_iter().collect(),
            trusted: vec![],
            added: false,
            this_server: false,
            problem: None,
        }
    }

    #[test]
    fn a_scan_prints_each_host_with_its_key_and_state() {
        let mut added = found("192.0.2.11", Some("vps.example.lan"), Some("SHA256:bbbb"));
        added.added = true;
        added.trusted = vec!["SHA256:bbbb".into()];
        let mut server = found("192.0.2.2", Some("ygg.example.lan"), Some("SHA256:cccc"));
        server.this_server = true;
        let mut odd = found("192.0.2.40", None, None);
        odd.problem = Some("Port 22 answered, but not as SSH".into());
        let scan = NetworkScan { range: "192.0.2.0/24".into(), addresses: 254, found: vec![found("192.0.2.10", Some("nas.example.lan"), Some("SHA256:aaaa")), added, server, odd] };
        let lines = table(&scan);
        assert_eq!(lines[0], "4 of 254 addresses in 192.0.2.0/24 answer SSH:");
        assert_eq!(lines[2], "    #  IP          NAME             HOST KEY                 STATE");
        assert_eq!(lines[3], "    1  192.0.2.10  nas.example.lan  ssh-ed25519 SHA256:aaaa  new");
        assert_eq!(lines[4], "    2  192.0.2.11  vps.example.lan  ssh-ed25519 SHA256:bbbb  added, key trusted");
        assert_eq!(lines[5], "    3  192.0.2.2   ygg.example.lan  ssh-ed25519 SHA256:cccc  this server");
        assert_eq!(lines[6], "    4  192.0.2.40  -                -                        Port 22 answered, but not as SSH");
        let none = NetworkScan { range: "192.0.2.0/30".into(), addresses: 2, found: vec![] };
        assert_eq!(table(&none), ["Nothing in 192.0.2.0/30 answered on port 22 (2 addresses tried)."]);
    }
}
