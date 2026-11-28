//! `yggdrasil key` (Yggdrasil's own SSH key) and `yggdrasil inventory hostkey`
//! (trusting a new host's key): docs/adr/0006.

use std::io::Write;
use std::net::IpAddr;

use anyhow::{Result, bail};
use ygg_core::Host;
use ygg_ipc::{Client, FleetStatus, HostKeyScan};

use crate::KeyCmd;
use crate::runs::{Printer, prompt_passwords};

/// `yggdrasil key …`
pub fn key(client: &mut Client, cmd: Option<KeyCmd>) -> Result<()> {
    match cmd {
        None => show(&client.fleet_key()?, &client.hosts()?)?,
        Some(KeyCmd::Make) => {
            let st = client.make_fleet_key()?;
            crate::out!("Created Yggdrasil's key. Add it to a host with `yggdrasil key install <host>` (-k to sign in once with a password, --via <account> to use an account with sudo).");
            show(&st, &client.hosts()?)?;
        }
        Some(KeyCmd::Install { hosts: wanted, ask_pass, via }) => {
            let hosts = client.hosts()?;
            let ips = pick(&hosts, &wanted)?;
            let password = match &via {
                Some(account) => {
                    ygg_core::fleet::valid_account(account).map_err(anyhow::Error::msg)?;
                    let label = format!("Password for {account} (signs in once and runs sudo; not stored): ");
                    Some(ygg_ipc::Password::new(rpassword::prompt_password(label)?))
                }
                None => prompt_passwords(ask_pass, false)?.ssh,
            };
            let id = client.install_fleet_key(ips, password, via)?;
            follow(client, id, &hosts)?;
        }
        Some(KeyCmd::Rotate) => {
            let id = client.rotate_fleet_key()?;
            let hosts = client.hosts()?;
            follow(client, id, &hosts)?;
        }
    }
    Ok(())
}

fn follow(client: &mut Client, id: ygg_core::run::RunId, hosts: &[Host]) -> Result<()> {
    eprintln!("Run #{id} started. Ctrl-C stops watching; the run keeps going.");
    let printer = Printer::new(hosts, true);
    let record = client.follow_run(id, |ev| printer.event(ev))?;
    printer.recap(&record);
    Ok(())
}

/// Hosts as `-l` takes them: names, short names, IPs, groups, `*` wildcards.
fn pick(hosts: &[Host], wanted: &[String]) -> Result<Vec<IpAddr>> {
    let mut ips = Vec::new();
    for w in wanted {
        let found: Vec<&Host> = match ygg_core::find_host(hosts, w) {
            Some(h) => vec![h],
            None => hosts.iter().filter(|h| h.matches_pattern(w)).collect(),
        };
        if found.is_empty() {
            bail!("no host matches {w} (a name, short name, IP, group or * wildcard)");
        }
        for h in found {
            if !ips.contains(&h.ip) {
                ips.push(h.ip);
            }
        }
    }
    Ok(ips)
}

fn names(hosts: &[Host], ips: &[IpAddr]) -> String {
    ips.iter()
        .map(|ip| hosts.iter().find(|h| h.ip == *ip).and_then(|h| h.name.clone()).unwrap_or_else(|| ip.to_string()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn show(st: &FleetStatus, hosts: &[Host]) -> Result<()> {
    let Some(key) = &st.key else {
        crate::out!("Yggdrasil has no key yet.");
        crate::out!("Create it with `yggdrasil key make`, or add it to a host with `yggdrasil key install <host> -k` (that creates it too).");
        return Ok(());
    };
    crate::out!("Yggdrasil's key     {}  {}  created {}", key.name, key.fingerprint, ygg_core::abom::date(key.created_at));
    let count = |n: usize| format!("{n} host{}", if n == 1 { "" } else { "s" });
    if !st.on_key.is_empty() {
        crate::out!("  used by           {}: {}", count(st.on_key.len()), names(hosts, &st.on_key));
    }
    if let Some(old) = &st.previous {
        crate::out!("  replaces          {}  {}", old.name, old.fingerprint);
        if !st.waiting.is_empty() {
            crate::out!("  waiting to move   {}: {} (each moves when it next answers a health check)", count(st.waiting.len()), names(hosts, &st.waiting));
        }
    }
    if !st.other.is_empty() {
        crate::out!("  using other keys  {}: {}", count(st.other.len()), names(hosts, &st.other));
    }
    Ok(())
}

/// `yggdrasil inventory hostkey <ip> [--trust FINGERPRINT]`
pub fn host_key(client: &mut Client, ip: IpAddr, trust: Option<String>) -> Result<()> {
    let scan = match trust {
        Some(fp) => {
            let scan = client.trust_host_key(ip, fp.trim())?;
            crate::out!("Trusted {} for {ip}.", fp.trim());
            scan
        }
        None => client.scan_host_key(ip)?,
    };
    show_scan(&scan)
}

fn show_scan(scan: &HostKeyScan) -> Result<()> {
    crate::out!("{} offers:", scan.ip);
    for k in &scan.offered {
        let mark = if scan.trusted.contains(&k.fingerprint) { "trusted" } else { "" };
        crate::out!("  {:<22} {}  {mark}", k.kind, k.fingerprint);
    }
    if scan.trusted.is_empty() {
        let ed = scan.offered.first().map_or("…".to_owned(), |k| k.fingerprint.clone());
        crate::out!();
        crate::out!("None of them is trusted yet. On the host's console (not over SSH), run:");
        crate::out!("  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
        crate::out!("If the fingerprint matches, trust it:");
        crate::out!("  yggdrasil inventory hostkey {} --trust {ed}", scan.ip);
    }
    Ok(())
}
