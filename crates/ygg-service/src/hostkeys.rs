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
use ygg_ipc::{HostKeyOffer, HostKeyScan};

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
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new("ssh-keyscan")
            .args(["-T", "8", "-t", "ed25519,ecdsa,rsa", "--"])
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
    let file = known_hosts()?;
    if !file.exists() {
        return Ok(Vec::new());
    }
    let out = Command::new("ssh-keygen").arg("-F").arg(ip.to_string()).arg("-f").arg(&file).stdin(Stdio::null()).output().await.context("running ssh-keygen")?;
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
