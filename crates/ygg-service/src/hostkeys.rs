//! A new host's SSH host key (docs/adr/0006): what it offers, and trusting the
//! one whose fingerprint you've compared with the host's own. A key already
//! trusted for a host is never replaced: a changed key stays refused, as it is
//! everywhere else in Yggdrasil.

use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::process::Command;
use tracing::info;
use ygg_core::hostkey::{Decision, Key, decide, parse_found, parse_keyscan};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use ygg_ipc::{FoundHost, HostKeyOffer, HostKeyScan, NetworkScan};

use crate::State;
use crate::devices::ssh_dir;

fn known_hosts() -> Result<PathBuf> {
    Ok(ssh_dir()?.join("known_hosts"))
}

/// What `ip` offers and what's already trusted for it.
pub async fn scan(ip: IpAddr) -> Result<HostKeyScan> {
    let offered = keyscan(ip).await?;
    let trusted = trusted(ip).await?;
    Ok(HostKeyScan { ip, offered: offers(&offered), trusted: fingerprints(&trusted) })
}

/// Trusts the key `ip` offers with `fingerprint`, after checking it again now.
pub async fn trust(state: &Arc<State>, ip: IpAddr, fingerprint: &str) -> Result<HostKeyScan> {
    let _writing = state.known_hosts_lock.lock().await;
    let offered = keyscan(ip).await?;
    let chosen = offered
        .iter()
        .find(|k| ygg_core::device::fingerprint(&k.1).as_deref() == Some(fingerprint))
        .cloned()
        .ok_or_else(|| anyhow!("{ip} isn't offering a key with the fingerprint {fingerprint} now; check it again"))?;
    let trusted = trusted(ip).await?;
    match decide(&trusted, &offered, &chosen) {
        Decision::Already => {}
        Decision::Changed(old) => bail!(
            "the server already trusts a different {} key for {ip} ({}), and a changed key is never replaced from here. \
             If the host was reinstalled, remove the old one on the server first: ssh-keygen -R {ip} -f {}",
            old.0,
            ygg_core::device::fingerprint(&old.1).unwrap_or_default(),
            known_hosts()?.display()
        ),
        Decision::Add => {
            append(ip, &chosen)?;
            info!(%ip, kind = %chosen.0, fingerprint, "trusted a host key");
        }
    }
    Ok(HostKeyScan { ip, offered: offers(&offered), trusted: fingerprints(&self::trusted(ip).await?) })
}

fn offers(keys: &[Key]) -> Vec<HostKeyOffer> {
    keys.iter().map(|(kind, blob)| HostKeyOffer { kind: kind.clone(), fingerprint: ygg_core::device::fingerprint(blob).unwrap_or_default() }).collect()
}

fn fingerprints(keys: &[Key]) -> Vec<String> {
    keys.iter().filter_map(|k| ygg_core::device::fingerprint(&k.1)).collect()
}

/// The host keys `ip` offers on port 22, strongest first.
async fn keyscan(ip: IpAddr) -> Result<Vec<Key>> {
    keyscan_with("ssh-keyscan", ip, 22).await
}

async fn keyscan_with(program: &str, ip: IpAddr, port: u16) -> Result<Vec<Key>> {
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new(program)
            .args(["-T", "8", "-p", &port.to_string(), "-t", "ed25519,ecdsa,rsa", "--"])
            .arg(ip.to_string())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| anyhow!("{ip} didn't answer in time"))?
    .context("running ssh-keyscan")?;
    let keys = parse_keyscan(&String::from_utf8_lossy(&out.stdout));
    if keys.is_empty() {
        bail!("nothing answered on {ip}'s SSH port");
    }
    Ok(keys)
}

/// The keys known_hosts trusts for `ip` (on port 22), hashed entries included.
async fn trusted(ip: IpAddr) -> Result<Vec<Key>> {
    trusted_in(&known_hosts()?, ip).await
}

async fn trusted_in(file: &std::path::Path, ip: IpAddr) -> Result<Vec<Key>> {
    if !file.exists() {
        return Ok(Vec::new());
    }
    let out = Command::new("ssh-keygen").arg("-F").arg(ip.to_string()).arg("-f").arg(file).stdin(Stdio::null()).output().await.context("running ssh-keygen")?;
    // Exit 1 with no output: none.
    Ok(parse_found(&String::from_utf8_lossy(&out.stdout)))
}

/// Adds one line to known_hosts (made 0600 if it's new).
fn append(ip: IpAddr, (kind, blob): &Key) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = known_hosts()?;
    let ends_cleanly = match std::fs::read(&file) {
        Ok(b) => b.is_empty() || b.ends_with(b"\n"),
        Err(_) => true,
    };
    let mut f = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&file).with_context(|| format!("opening {}", file.display()))?;
    let lead = if ends_cleanly { "" } else { "\n" };
    writeln!(f, "{lead}{ip} {kind} {blob}").with_context(|| format!("writing {}", file.display()))?;
    Ok(())
}

/// What a network scan uses: port 22, `ssh-keyscan` and the server's
/// known_hosts, or a test's.
pub struct Tools {
    pub port: u16,
    pub keyscan: String,
    pub known_hosts: PathBuf,
}

impl Tools {
    pub fn system() -> Result<Tools> {
        Ok(Tools { port: 22, keyscan: "ssh-keyscan".into(), known_hosts: known_hosts()? })
    }
}

/// Which addresses in `range` answer SSH (`Request::ScanNetwork`): a TCP
/// connect to each, 128 at a time, then the host keys and name of each that
/// connects, 16 at a time. `added` are the inventory's hosts, `own` the
/// server's addresses. Trusts and stores nothing.
pub async fn scan_network(range: &str, added: &[IpAddr], own: &[IpAddr], tools: &Tools) -> Result<NetworkScan> {
    let addresses = ygg_core::hostkey::scan_addresses(range).map_err(anyhow::Error::msg)?;
    let tried = addresses.len() as u32;
    let port = tools.port;
    let open = each(addresses, 128, move |a| async move {
        let ip = IpAddr::V4(a);
        let connected = tokio::time::timeout(Duration::from_millis(1500), tokio::net::TcpStream::connect((ip, port))).await;
        matches!(connected, Ok(Ok(_))).then_some(ip)
    })
    .await;
    let (program, file) = (Arc::new(tools.keyscan.clone()), Arc::new(tools.known_hosts.clone()));
    let mut found: Vec<FoundHost> = each(open.into_iter().flatten().collect(), 16, move |ip| {
        let (program, file) = (program.clone(), file.clone());
        async move {
            let (keys, name, trusted) = tokio::join!(keyscan_with(&program, ip, port), name_of(ip), trusted_in(&file, ip));
            FoundHost {
                ip,
                name,
                offered: keys.as_deref().map(offers).unwrap_or_default(),
                trusted: trusted.as_deref().map(fingerprints).unwrap_or_default(),
                added: false,
                this_server: false,
                problem: keys.is_err().then(|| format!("Port {port} answered, but not as SSH")),
            }
        }
    })
    .await;
    for f in &mut found {
        f.added = added.contains(&f.ip);
        f.this_server = own.contains(&f.ip) || f.ip.is_loopback();
    }
    found.sort_by_key(|f| f.ip);
    Ok(NetworkScan { range: range.trim().to_owned(), addresses: tried, found })
}

/// `ip`'s name from the system's resolver (/etc/hosts, then DNS), if any.
async fn name_of(ip: IpAddr) -> Option<String> {
    let out = tokio::time::timeout(Duration::from_secs(3), Command::new("getent").arg("hosts").arg(ip.to_string()).stdin(Stdio::null()).kill_on_drop(true).output()).await.ok()?.ok()?;
    // "192.0.2.10      nas.example.lan nas"
    let text = String::from_utf8_lossy(&out.stdout);
    let name = text.split_whitespace().nth(1)?.trim_end_matches('.');
    (!name.is_empty() && name.parse::<IpAddr>().is_err()).then(|| name.to_owned())
}

/// `f` on each item, at most `at_once` at a time; the answers in the order they finish.
async fn each<T, R, F, Fut>(items: Vec<T>, at_once: usize, f: F) -> Vec<R>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> Fut,
    Fut: std::future::Future<Output = R> + Send + 'static,
{
    let limit = Arc::new(Semaphore::new(at_once));
    let mut tasks = JoinSet::new();
    for item in items {
        let (limit, work) = (limit.clone(), f(item));
        tasks.spawn(async move {
            let _turn = limit.acquire_owned().await;
            work.await
        });
    }
    let mut out = Vec::new();
    while let Some(done) = tasks.join_next().await {
        out.extend(done.ok());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";

    /// A stand-in ssh-keyscan: prints one ed25519 key for the address it's
    /// asked about, or nothing (not SSH).
    fn keyscan(dir: &std::path::Path, answers: bool) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(if answers { "keyscan" } else { "silent" });
        let body = if answers { format!("#!/bin/sh\nfor a; do ip=$a; done\necho \"$ip ssh-ed25519 {KEY}\"\n") } else { "#!/bin/sh\nexit 0\n".to_owned() };
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.display().to_string()
    }

    #[tokio::test]
    async fn a_network_scan_lists_what_answers_ssh_and_trusts_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let known_hosts = tmp.path().join("known_hosts");
        let tools = |answers: bool| Tools { port, keyscan: keyscan(tmp.path(), answers), known_hosts: known_hosts.clone() };
        let here: IpAddr = "127.0.0.1".parse().unwrap();

        // Only 127.0.0.1 listens: .2 and .3 don't connect.
        let scan = scan_network("127.0.0.1-3", &[here], &[], &tools(true)).await.unwrap();
        assert_eq!((scan.range.as_str(), scan.addresses, scan.found.len()), ("127.0.0.1-3", 3, 1));
        let f = &scan.found[0];
        assert_eq!(f.ip, here);
        assert_eq!(f.offered.len(), 1);
        assert_eq!(f.offered[0].kind, "ssh-ed25519");
        assert!(f.offered[0].fingerprint.starts_with("SHA256:"));
        assert!(f.trusted.is_empty() && f.problem.is_none());
        assert!(f.added && f.this_server, "in the inventory, and this machine");
        assert!(!known_hosts.exists(), "a scan trusts nothing");

        // The port answers, but not as SSH.
        let scan = scan_network("127.0.0.1", &[], &[], &tools(false)).await.unwrap();
        assert!(scan.found[0].offered.is_empty() && !scan.found[0].added);
        assert_eq!(scan.found[0].problem.as_deref(), Some(format!("Port {port} answered, but not as SSH").as_str()));

        assert!(scan_network("198.51.100.0/21", &[], &[], &tools(true)).await.unwrap_err().to_string().contains("at most 1024"));
        drop(listener);
    }
}
