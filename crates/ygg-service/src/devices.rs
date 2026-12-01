//! Devices allowed to manage Yggdrasil from elsewhere (docs/adr/0001), and the
//! SSH files that go with them.
//!
//! The device list lives in the database (settings `devices`): name, role and
//! public key. `yggdrasil bridge` tells the service which key sshd accepted; the
//! service looks it up here, so a device's name and role never come from the
//! device. On a server, the service also keeps its account's `authorized_keys`
//! in step (when `YGG_AUTHORIZED_KEYS` names the file): one line per device,
//! allowed only to run the bridge.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ygg_core::device::{Device, KEY_COMMENT_PREFIX, Role, SETTING, authorized_keys_line, parse_public_key, validate_name};
use ygg_store::Store;

/// Every device allowed to connect.
pub fn list(store: &Store) -> Result<Vec<Device>> {
    Ok(store.setting(SETTING)?.unwrap_or_default())
}

/// The device whose key this is, if any.
pub fn by_key(store: &Store, key: &str) -> Result<Option<Device>> {
    let key = parse_public_key(key).map_err(anyhow::Error::msg)?;
    Ok(list(store)?.into_iter().find(|d| d.key == key))
}

/// Adds a device: a new name and a key no other device has.
pub fn add(store: &Store, name: &str, role: Role, key: &str, now: u64) -> Result<Vec<Device>> {
    validate_name(name).map_err(anyhow::Error::msg)?;
    let key = parse_public_key(key).map_err(anyhow::Error::msg)?;
    let mut all = list(store)?;
    if all.iter().any(|d| d.name == name) {
        bail!("there's already a device called {name}");
    }
    if let Some(d) = all.iter().find(|d| d.key == key) {
        bail!("that key is already device {}", d.name);
    }
    all.push(Device { name: name.to_owned(), role, key, added_at: now });
    store.put_setting(SETTING, &all)?;
    Ok(all)
}

pub fn set_role(store: &Store, name: &str, role: Role) -> Result<Vec<Device>> {
    let mut all = list(store)?;
    let d = all.iter_mut().find(|d| d.name == name).with_context(|| format!("no device called {name}"))?;
    d.role = role;
    store.put_setting(SETTING, &all)?;
    Ok(all)
}

pub fn remove(store: &Store, name: &str) -> Result<Vec<Device>> {
    let mut all = list(store)?;
    let before = all.len();
    all.retain(|d| d.name != name);
    if all.len() == before {
        bail!("no device called {name}");
    }
    store.put_setting(SETTING, &all)?;
    Ok(all)
}

/// The command a device's key may run: the `yggdrasil` next to this service,
/// bridging to this socket. Only plain path characters, since sshd hands it to
/// a shell.
pub fn bridge_command(socket: &Path) -> Result<String> {
    let exe = std::env::current_exe().context("finding the service's own program")?;
    let cli = exe.with_file_name("yggdrasil");
    let plain = |p: &Path| p.to_str().is_some_and(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-')));
    if !plain(&cli) || !plain(socket) {
        bail!("{} or {} has characters a forced command can't carry", cli.display(), socket.display());
    }
    Ok(format!("{} bridge --socket {}", cli.display(), socket.display()))
}

/// Rewrites the account's `authorized_keys` to hold exactly the devices' lines,
/// keeping any other lines as they are, in one step (0600, folder 0700).
pub fn sync_authorized_keys(file: &Path, devices: &[Device], bridge: &str) -> Result<()> {
    let ours = |l: &str| l.split_whitespace().last().is_some_and(|c| c.starts_with(KEY_COMMENT_PREFIX));
    let existing = match fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    let mut out: Vec<String> = existing.lines().filter(|l| !ours(l)).map(str::to_owned).collect();
    for d in devices {
        out.push(authorized_keys_line(d, bridge).map_err(anyhow::Error::msg)?);
    }
    let dir = file.parent().context("authorized_keys has no folder")?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = file.with_extension("yggdrasil-new");
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all((out.join("\n") + "\n").as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, file).with_context(|| format!("replacing {}", file.display()))?;
    Ok(())
}

/// The file to keep in step, when this is a server (`YGG_AUTHORIZED_KEYS`).
pub fn authorized_keys_file() -> Option<PathBuf> {
    std::env::var_os("YGG_AUTHORIZED_KEYS").filter(|p| !p.is_empty()).map(PathBuf::from)
}

/// The service account's `~/.ssh`.
pub(crate) fn ssh_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME isn't set")?;
    Ok(PathBuf::from(home).join(".ssh"))
}

/// The public keys in the service account's `~/.ssh`, by name (`fleet` for
/// `fleet.pub`): what Add host and Install SSH key offer.
pub fn ssh_keys() -> Result<Vec<String>> {
    let plain = |n: &str| !n.is_empty() && !n.starts_with('-') && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let mut keys: Vec<String> = match fs::read_dir(ssh_dir()?) {
        Ok(rd) => rd.flatten().filter_map(|e| e.file_name().to_str()?.strip_suffix(".pub").map(str::to_owned)).filter(|n| plain(n)).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).context("reading ~/.ssh"),
    };
    keys.sort();
    Ok(keys)
}

/// A host's SSH key must be a private key file in the service account's own
/// `~/.ssh`: a client can't point the service at any other file it can read.
pub fn check_key_path(key: &Path) -> Result<()> {
    let dir = ssh_dir()?.canonicalize().context("the service account has no ~/.ssh")?;
    let path = ygg_core::paths::expand_tilde(key);
    let real = path.canonicalize().with_context(|| format!("no key file {}", key.display()))?;
    if !real.starts_with(&dir) || !real.is_file() {
        bail!("{} isn't a key file in {}: keys live in the service account's ~/.ssh", key.display(), dir.display());
    }
    if real.extension().is_some_and(|e| e == "pub") {
        bail!("{} is a public key; give the private key (the same name without .pub)", key.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr laptop@example";

    #[test]
    fn devices_are_unique_by_name_and_key() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        add(&store, "laptop", Role::Viewer, ED, 1).unwrap();
        assert!(add(&store, "laptop", Role::Admin, ED, 2).unwrap_err().to_string().contains("already a device"));
        assert!(add(&store, "desktop", Role::Admin, ED, 2).unwrap_err().to_string().contains("already device laptop"));
        assert_eq!(by_key(&store, ED).unwrap().map(|d| d.role), Some(Role::Viewer));
        set_role(&store, "laptop", Role::Operator).unwrap();
        assert_eq!(by_key(&store, ED).unwrap().map(|d| d.role), Some(Role::Operator));
        remove(&store, "laptop").unwrap();
        assert!(by_key(&store, ED).unwrap().is_none());
        assert!(remove(&store, "laptop").is_err());
    }

    #[test]
    fn authorized_keys_keeps_other_lines_and_rewrites_ours() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("ssh/authorized_keys");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "ssh-ed25519 AAAAother admin@box\nrestrict,command=\"old\" ssh-ed25519 AAAAgone yggdrasil-device:gone\n").unwrap();
        let d = Device { name: "laptop".into(), role: Role::Viewer, key: parse_public_key(ED).unwrap(), added_at: 0 };
        sync_authorized_keys(&file, &[d], "/usr/local/bin/yggdrasil bridge --socket /run/ratatoskr/yggdrasil.sock").unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("admin@box"), "other lines stay");
        assert!(!text.contains("yggdrasil-device:gone"), "removed devices go");
        assert!(text.contains("restrict,command=\"/usr/local/bin/yggdrasil bridge --socket /run/ratatoskr/yggdrasil.sock\" ssh-ed25519 AAAAC3"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
