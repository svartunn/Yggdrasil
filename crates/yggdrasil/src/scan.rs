//! `yggdrasil inventory scan`: which machines in a range answer SSH, with their
//! names, host keys and whether they're added.

use std::io::{BufRead, IsTerminal, Write as _};
use std::path::PathBuf;

use anyhow::{Result, bail};
use ygg_core::Host;
use ygg_ipc::{Client, FoundHost, NetworkScan};

use crate::{count, out};

/// How the hosts `--add` adds sign in, as given (the rest is asked).
pub struct Login {
    pub user: Option<String>,
    pub key: Option<PathBuf>,
    pub groups: Vec<String>,
    pub defaults: bool,
}

pub fn scan(client: &mut Client, range: &str, add: Option<Login>) -> Result<()> {
    let tried = ygg_core::hostkey::scan_addresses(range).map_err(anyhow::Error::msg)?.len();
    if add.is_some() && !std::io::stdin().is_terminal() {
        bail!(
            "--add needs a terminal: each host key needs comparing by a person. Without one, add hosts one at a time: \
             yggdrasil inventory add <ip>, then yggdrasil inventory hostkey <ip> --trust <fingerprint>"
        );
    }
    eprintln!("Scanning {} in {} for SSH (port 22)…", count(tried, "address", "addresses"), range.trim());
    let scan = client.scan_network(range)?;
    print(&scan)?;
    let new = scan.found.iter().filter(|f| can_add(f)).count();
    let Some(login) = add else {
        if new > 0 {
            out!();
            out!("To add them: yggdrasil inventory scan {} --add", scan.range);
        }
        return Ok(());
    };
    if new == 0 {
        out!();
        out!("Nothing new to add.");
        return Ok(());
    }

    // Which.
    let answer = read(&format!("\nAdd which? Numbers or IPs, separated by commas [all {new} new]: "))?;
    let picked: Vec<&FoundHost> = pick(&scan.found, &answer).map_err(anyhow::Error::msg)?.into_iter().map(|i| &scan.found[i]).collect();
    // Their keys: trusted only on a yes.
    let unknown = picked.iter().filter(|f| f.trusted.is_empty()).count();
    let trust = unknown > 0 && {
        eprintln!("\nCompare each one's host key above with what the host itself shows, on its console (not over SSH):");
        eprintln!("  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
        let a = read(if unknown == 1 { "Does it match? Trust it [y/N]: ".to_owned() } else { format!("Do all {unknown} match? Trust them [y/N]: ") }.as_str())?;
        matches!(a.trim(), "y" | "Y" | "yes" | "Yes")
    };
    // How they sign in.
    let (user, key, groups) = crate::new_host_login(client, picked.len() > 1, login.user, login.key, login.groups, login.defaults)?;

    let template = Host { ansible_user: Some(user), ssh_key: key, groups: groups.into_iter().collect(), ..Host::new(picked[0].ip) };
    let client = std::cell::RefCell::new(client);
    let (added, failed) = add_found(&picked, trust, &template, |ip, fp| Ok(client.borrow_mut().trust_host_key(ip, fp).map(drop)?), |h| Ok(client.borrow_mut().add_host(h)?));
    out!();
    for h in &added {
        out!("Added {h}");
    }
    for f in &failed {
        out!("Not added: {f}");
    }
    if added.is_empty() {
        bail!("no host was added");
    }
    let ips: Vec<String> = added.iter().map(|h| h.ip.to_string()).collect();
    out!();
    if trust || unknown == 0 {
        out!("To put Yggdrasil's key on them, signing in once with a password:");
        out!("  yggdrasil key install {}            (or --via <an account with sudo>)", ips.join(" "));
    } else {
        out!("Their host keys aren't trusted, so nothing can sign in to them yet. For each one, once you've compared it:");
        out!("  yggdrasil inventory hostkey <ip> --trust <fingerprint>");
        out!("Then put Yggdrasil's key on them: yggdrasil key install {}", ips.join(" "));
    }
    if !failed.is_empty() {
        bail!("{} of {} added", added.len(), added.len() + failed.len());
    }
    Ok(())
}

/// Adds each host found as `template` (its login and groups) with its own IP
/// and name; first, with `trust`, trusts its strongest key, the one shown,
/// unless one is trusted already. A host whose key isn't trusted (it changed
/// since the scan) isn't added. The hosts added, and why the others weren't.
pub fn add_found(
    found: &[&FoundHost],
    trust: bool,
    template: &Host,
    mut trust_key: impl FnMut(std::net::IpAddr, &str) -> Result<()>,
    mut add_host: impl FnMut(Host) -> Result<()>,
) -> (Vec<Host>, Vec<String>) {
    let (mut added, mut failed) = (Vec::new(), Vec::new());
    for f in found {
        if trust
            && f.trusted.is_empty()
            && let Some(k) = f.offered.first()
            && let Err(e) = trust_key(f.ip, &k.fingerprint)
        {
            failed.push(format!("{}: {e}", f.ip));
            continue;
        }
        let host = Host { ip: f.ip, name: f.name.clone(), ..template.clone() };
        match add_host(host.clone()) {
            Ok(()) => added.push(host),
            Err(e) => failed.push(format!("{}: {e}", f.ip)),
        }
    }
    (added, failed)
}

/// Whether the scan offers it for adding: new, not the server, and answering SSH.
pub fn can_add(f: &FoundHost) -> bool {
    !f.added && !f.this_server && f.problem.is_none() && !f.offered.is_empty()
}

/// Which rows an answer picks: empty for every new one; otherwise numbers (as
/// the table numbers them), spans of numbers (`2-5`) or IPs, separated by commas
/// or spaces. Each must be one that can be added.
pub fn pick(found: &[FoundHost], answer: &str) -> Result<Vec<usize>, String> {
    let answer = answer.trim();
    if answer.is_empty() {
        return Ok((0..found.len()).filter(|&i| can_add(&found[i])).collect());
    }
    let mut rows = Vec::new();
    for word in answer.split([',', ' ']).map(str::trim).filter(|w| !w.is_empty()) {
        let span: Vec<usize> = if let Ok(ip) = word.parse::<std::net::IpAddr>() {
            vec![found.iter().position(|f| f.ip == ip).ok_or_else(|| format!("{ip} isn't in the list"))?]
        } else {
            let (a, b) = word.split_once('-').unwrap_or((word, word));
            let n = |s: &str| s.trim().parse::<usize>().ok().filter(|n| (1..=found.len()).contains(n)).ok_or_else(|| format!("`{word}` isn't a number from the list (1 to {})", found.len()));
            (n(a)?..=n(b)?).map(|n| n - 1).collect()
        };
        for i in span {
            let f = &found[i];
            if !can_add(f) {
                return Err(format!("#{} ({}) can't be added: {}", i + 1, f.ip, state(f)));
            }
            if !rows.contains(&i) {
                rows.push(i);
            }
        }
    }
    Ok(rows)
}

/// Asks at the terminal; the answer's line.
fn read(question: &str) -> Result<String> {
    let mut err = std::io::stderr();
    write!(err, "{question}")?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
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
        // What --add can pick: new hosts only, by number, span or IP.
        assert_eq!(pick(&scan.found, ""), Ok(vec![0]), "Enter: every new one");
        assert_eq!(pick(&scan.found, "1"), Ok(vec![0]));
        assert_eq!(pick(&scan.found, "192.0.2.10, 1"), Ok(vec![0]), "each once");
        assert_eq!(pick(&scan.found, "2").unwrap_err(), "#2 (192.0.2.11) can't be added: added, key trusted");
        assert_eq!(pick(&scan.found, "3").unwrap_err(), "#3 (192.0.2.2) can't be added: this server");
        assert!(pick(&scan.found, "1-4").unwrap_err().contains("#2"), "a span over hosts that can't be added");
        assert_eq!(pick(&scan.found, "9").unwrap_err(), "`9` isn't a number from the list (1 to 4)");
        assert_eq!(pick(&scan.found, "198.51.100.1").unwrap_err(), "198.51.100.1 isn't in the list");
        let none = NetworkScan { range: "192.0.2.0/30".into(), addresses: 2, found: vec![] };
        assert_eq!(table(&none), ["Nothing in 192.0.2.0/30 answered on port 22 (2 addresses tried)."]);
    }

    #[test]
    fn adding_trusts_the_shown_key_only_when_told_and_skips_a_host_whose_key_changed() {
        let mut changed = found("192.0.2.12", None, Some("SHA256:dddd"));
        changed.offered.push(HostKeyOffer { kind: "ssh-rsa".into(), fingerprint: "SHA256:rsa".into() });
        let mut known = found("192.0.2.13", Some("known.example.lan"), Some("SHA256:eeee"));
        known.trusted = vec!["SHA256:eeee".into()];
        let nas = found("192.0.2.10", Some("nas.example.lan"), Some("SHA256:aaaa"));
        let picked = [&nas, &changed, &known];
        let mut template = Host::new("192.0.2.1".parse().unwrap());
        template.ansible_user = Some("root".into());
        template.groups.insert("lan".into());

        let run = |trust: bool| {
            let (mut trusted, mut stored) = (Vec::new(), Vec::new());
            let (added, failed) = add_found(
                &picked,
                trust,
                &template,
                |ip, fp| {
                    trusted.push(format!("{ip} {fp}"));
                    if fp == "SHA256:dddd" { bail!("192.0.2.12 isn't offering a key with the fingerprint SHA256:dddd now; check it again") } else { Ok(()) }
                },
                |h| {
                    stored.push(h);
                    Ok(())
                },
            );
            (trusted, stored, added.len(), failed)
        };

        let (trusted, stored, added, failed) = run(true);
        assert_eq!(trusted, ["192.0.2.10 SHA256:aaaa", "192.0.2.12 SHA256:dddd"], "the strongest key shown, and not one trusted already");
        assert_eq!(added, 2);
        assert_eq!(failed, ["192.0.2.12: 192.0.2.12 isn't offering a key with the fingerprint SHA256:dddd now; check it again"]);
        assert_eq!(stored[0].name.as_deref(), Some("nas.example.lan"));
        assert_eq!((stored[0].ansible_user.as_deref(), stored[0].groups.contains("lan")), (Some("root"), true), "the login and groups given once");
        assert_eq!(stored[1].ip.to_string(), "192.0.2.13");

        let (trusted, _, added, failed) = run(false);
        assert!(trusted.is_empty(), "no trust without a yes");
        assert_eq!((added, failed.len()), (3, 0), "added all the same, keys untrusted");
    }
}
