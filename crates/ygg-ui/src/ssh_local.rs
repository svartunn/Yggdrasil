//! This computer's side of reaching a Yggdrasil server (docs/adr/0008): its
//! SSH keys, whether ssh-agent holds them, and the server's host key in
//! ~/.ssh/known_hosts. It all runs OpenSSH's own tools, on this computer.
//!
//! A passphrase only ever goes to ssh-keygen or ssh-add through a pipe: they
//! ask a small helper (SSH_ASKPASS), which reads it from that pipe. It's never
//! on a command line, in the environment or in a file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ygg_core::hostkey::{Decision, Key, decide, known_hosts_name, parse_found, parse_keyscan};
use ygg_ipc::Password;

/// One of this computer's keys: `~/.ssh/<name>` and `<name>.pub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalKey {
    pub name: String,
    /// The private half.
    pub path: PathBuf,
    /// The public key line, as in the .pub file.
    pub public: String,
    /// Locked with a passphrase.
    pub encrypted: bool,
}

pub fn ssh_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(|h| PathBuf::from(h).join(".ssh"))
}

/// ssh-agent's socket, when this session has one.
pub fn agent_socket() -> Option<PathBuf> {
    std::env::var_os("SSH_AUTH_SOCK").filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// The keys in ~/.ssh a device can use (both halves there, a type Yggdrasil takes), by name.
pub fn keys() -> Vec<LocalKey> {
    ssh_dir().map(|d| keys_in(&d)).unwrap_or_default()
}

pub fn keys_in(dir: &Path) -> Vec<LocalKey> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<LocalKey> = entries
        .flatten()
        .filter_map(|e| {
            let file = e.file_name();
            let name = file.to_str()?.strip_suffix(".pub")?.to_owned();
            let path = dir.join(&name);
            if !path.is_file() {
                return None;
            }
            let public = std::fs::read_to_string(e.path()).ok()?.trim().to_owned();
            ygg_core::device::parse_public_key(&public).ok()?;
            Some(LocalKey { name, encrypted: encrypted(&path).unwrap_or(false), path, public })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Whether a private key file is locked with a passphrase; `None` when it
/// can't be read as one.
pub fn encrypted(private: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(private).ok()?;
    if text.contains("Proc-Type: 4,ENCRYPTED") || text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        return Some(true);
    }
    if !text.contains("BEGIN OPENSSH PRIVATE KEY") {
        return Some(false);
    }
    // openssh-key-v1: the magic, then the cipher's name ("none" when not locked).
    let body: String = text.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
    let data = ygg_core::device::base64_decode(&body)?;
    let rest = data.strip_prefix(b"openssh-key-v1\0")?;
    let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
    Some(rest.get(4..4 + len)? != b"none")
}

/// Whether ssh-agent holds this public key; `None` when there's no agent to ask.
pub fn agent_has(public: &str, agent: &Path) -> Option<bool> {
    let out = Command::new("ssh-add").arg("-L").env("SSH_AUTH_SOCK", agent).stdin(Stdio::null()).output().ok()?;
    match out.status.code() {
        Some(0) => {
            let blob = public.split_whitespace().nth(1)?;
            Some(String::from_utf8_lossy(&out.stdout).lines().any(|l| l.split_whitespace().nth(1) == Some(blob)))
        }
        // "The agent has no identities."
        Some(1) => Some(false),
        _ => None,
    }
}

/// Whether the window can log in with this key now: it isn't locked, or the
/// agent holds it unlocked.
pub fn usable(key: &Path) -> bool {
    if encrypted(key) != Some(true) {
        return true;
    }
    let public = std::fs::read_to_string(format!("{}.pub", key.display())).unwrap_or_default();
    agent_socket().and_then(|a| agent_has(&public, &a)).unwrap_or(false)
}

/// A name for a new key in `dir`: `yggdrasil_<server>`, numbered if it's taken.
pub fn free_name(dir: &Path, server: &str) -> String {
    let base = format!("yggdrasil_{}", if server.is_empty() { "device" } else { server });
    (1..100)
        .map(|n| if n == 1 { base.clone() } else { format!("{base}_{n}") })
        .find(|n| !dir.join(n).exists() && !dir.join(format!("{n}.pub")).exists())
        .unwrap_or(base)
}

/// A key file name: letters, digits, `_ . -`, not starting with a dot.
pub fn valid_key_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.ends_with(".pub")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok { Ok(()) } else { Err(format!("`{name}` isn't a key file name: letters, digits, _ . and -")) }
}

/// Makes an ed25519 key at `path` (and `path.pub`), locked with `passphrase`
/// when there is one. Never replaces a file.
pub fn make_key(path: &Path, comment: &str, passphrase: Option<&Password>) -> Result<LocalKey, String> {
    let public = PathBuf::from(format!("{}.pub", path.display()));
    if path.exists() || public.exists() {
        return Err(format!("{} is there already: pick another name", path.display()));
    }
    if let Some(dir) = path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(["-q", "-t", "ed25519", "-C", comment, "-f"]).arg(path);
    match passphrase {
        None => {
            cmd.args(["-N", ""]);
            finish(cmd.stdin(Stdio::null()), "ssh-keygen")?;
        }
        Some(p) => {
            check_passphrase(p)?;
            // Asked twice: the passphrase, then again to be sure.
            let twice = Password::new(format!("{0}\n{0}\n", p.expose()));
            with_askpass(&mut cmd, &twice, "ssh-keygen")?;
        }
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
    let public = std::fs::read_to_string(&public).map_err(|e| format!("{}: {e}", public.display()))?.trim().to_owned();
    Ok(LocalKey { name, encrypted: passphrase.is_some(), path: path.to_owned(), public })
}

/// Unlocks a key into ssh-agent, which holds it until you log out.
pub fn unlock(path: &Path, passphrase: &Password, agent: &Path) -> Result<(), String> {
    check_passphrase(passphrase)?;
    let mut cmd = Command::new("ssh-add");
    cmd.env("SSH_AUTH_SOCK", agent).arg("--").arg(path);
    let once = Password::new(format!("{}\n", passphrase.expose()));
    with_askpass(&mut cmd, &once, "ssh-add").map_err(|e| {
        if e.contains("Could not open a connection") || e.contains("Error connecting to agent") {
            "ssh-agent isn't answering, so there's nowhere to keep the key unlocked.".to_owned()
        } else {
            "That passphrase doesn't open the key.".to_owned()
        }
    })
}

fn check_passphrase(p: &Password) -> Result<(), String> {
    if p.expose().is_empty() {
        return Err("Type a passphrase (or tick No passphrase).".into());
    }
    if p.expose().contains(['\n', '\r']) {
        return Err("A passphrase can't have line breaks.".into());
    }
    Ok(())
}

/// The helper ssh's tools ask for a passphrase: it answers each question it
/// recognises with the next line of its input, which is the window's pipe.
const ASKPASS: &str = "#!/bin/sh\n\
# Yggdrasil's window: answers a passphrase question with the next line from the\n\
# pipe it was started with. It answers nothing else.\n\
case \"$1\" in\n\
  *assphrase*) IFS= read -r line || exit 1; printf '%s\\n' \"$line\" ;;\n\
  *) exit 1 ;;\n\
esac\n";

/// Runs `cmd` with the askpass helper answering from `input`, then removes it.
fn with_askpass(cmd: &mut Command, input: &Password, tool: &str) -> Result<(), String> {
    let helper = write_helper()?;
    cmd.env("SSH_ASKPASS", &helper)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let result = (|| {
        let mut child = cmd.spawn().map_err(|e| format!("can't run {tool}: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            // The tool may exit before reading it all (a wrong passphrase); that's its answer.
            let _ = stdin.write_all(input.expose().as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| format!("{tool}: {e}"))?;
        if out.status.success() { Ok(()) } else { Err(said(tool, &out)) }
    })();
    let _ = std::fs::remove_file(&helper);
    result
}

/// Writes the helper to a new file only this user can read, in the runtime folder.
fn write_helper() -> Result<PathBuf, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(ssh_dir)
        .ok_or("no runtime folder (XDG_RUNTIME_DIR) or home folder")?;
    let path = dir.join(format!("yggdrasil-askpass-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(ASKPASS.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

fn finish(cmd: &mut Command, tool: &str) -> Result<(), String> {
    let out = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).output().map_err(|e| format!("can't run {tool}: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(said(tool, &out)) }
}

fn said(tool: &str, out: &std::process::Output) -> String {
    let text = String::from_utf8_lossy(&out.stderr);
    let last = text.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("it failed");
    format!("{tool}: {last}")
}

/// The keys known_hosts has for this server, and what it offers now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeys {
    /// (type, fingerprint), strongest first.
    pub offered: Vec<(String, String)>,
    /// Fingerprints known_hosts already trusts for it.
    pub trusted: Vec<String>,
}

pub fn known_hosts() -> Option<PathBuf> {
    ssh_dir().map(|d| d.join("known_hosts"))
}

/// What the server offers and what's already trusted for it here.
pub fn scan(host: &str, port: Option<u16>) -> Result<HostKeys, String> {
    let offered = keyscan(host, port)?;
    let trusted = known_hosts().map(|f| trusted_in(&f, &known_hosts_name(host, port))).unwrap_or_default();
    Ok(HostKeys { offered: fingerprints(&offered), trusted: trusted.iter().filter_map(|k| ygg_core::device::fingerprint(&k.1)).collect() })
}

/// Trusts the key the server offers with this fingerprint, after checking it
/// again now. A different key already trusted for it is never replaced.
pub fn trust(host: &str, port: Option<u16>, fingerprint: &str) -> Result<(), String> {
    let file = known_hosts().ok_or("HOME isn't set")?;
    let offered = keyscan(host, port)?;
    let chosen = offered
        .iter()
        .find(|k| ygg_core::device::fingerprint(&k.1).as_deref() == Some(fingerprint))
        .cloned()
        .ok_or_else(|| format!("{host} isn't offering a key with the fingerprint {fingerprint} now; check it again"))?;
    trust_in(&file, &known_hosts_name(host, port), &offered, &chosen)
}

/// Adds `chosen` for `name` to `file`, unless it's there already or a different
/// key is trusted for it.
pub fn trust_in(file: &Path, name: &str, offered: &[Key], chosen: &Key) -> Result<(), String> {
    match decide(&trusted_in(file, name), offered, chosen) {
        Decision::Already => Ok(()),
        Decision::Changed(old) => Err(format!(
            "this computer already trusts a different {} key for {name} ({}), and a changed key is never replaced from here. \
             If the server was reinstalled, remove the old one first: ssh-keygen -R '{name}'",
            old.0,
            ygg_core::device::fingerprint(&old.1).unwrap_or_default()
        )),
        Decision::Add => append(file, name, chosen),
    }
}

fn fingerprints(keys: &[Key]) -> Vec<(String, String)> {
    keys.iter().map(|(kind, blob)| (kind.clone(), ygg_core::device::fingerprint(blob).unwrap_or_default())).collect()
}

fn keyscan(host: &str, port: Option<u16>) -> Result<Vec<Key>, String> {
    if host.is_empty() || host.starts_with('-') {
        return Err(format!("`{host}` isn't a server name or address"));
    }
    let mut cmd = Command::new("ssh-keyscan");
    cmd.args(["-T", "8", "-t", "ed25519,ecdsa,rsa"]);
    if let Some(p) = port {
        cmd.args(["-p", &p.to_string()]);
    }
    let out = cmd.arg("--").arg(host).stdin(Stdio::null()).output().map_err(|e| format!("can't run ssh-keyscan: {e}"))?;
    let keys = parse_keyscan(&String::from_utf8_lossy(&out.stdout));
    if keys.is_empty() {
        return Err(format!("nothing answered on {host}'s SSH port{}", port.map(|p| format!(" ({p})")).unwrap_or_default()));
    }
    Ok(keys)
}

/// The keys `file` trusts for `name` (hashed entries too).
pub fn trusted_in(file: &Path, name: &str) -> Vec<Key> {
    if !file.exists() {
        return Vec::new();
    }
    Command::new("ssh-keygen")
        .arg("-F")
        .arg(name)
        .arg("-f")
        .arg(file)
        .stdin(Stdio::null())
        .output()
        .map(|o| parse_found(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Adds one line (the file made 0600 if it's new, its folder 0700).
fn append(file: &Path, name: &str, (kind, blob): &Key) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = file.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let ends_cleanly = std::fs::read(file).map_or(true, |b| b.is_empty() || b.ends_with(b"\n"));
    let mut f = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let lead = if ends_cleanly { "" } else { "\n" };
    writeln!(f, "{lead}{name} {kind} {blob}").map_err(|e| format!("{}: {e}", file.display()))
}

/// This computer's side of reaching the server, for the Status page's "This
/// computer": the saved servers, the device key (and whether a locked one is in
/// ssh-agent), and the server's host key in known_hosts. Nothing for a window
/// on the server itself.
pub fn device_checks(target: &ygg_ipc::Target) -> Vec<ygg_ipc::FileCheck> {
    let ygg_ipc::Target::Ssh(server) = target else { return Vec::new() };
    device_checks_in(ygg_ipc::Servers::path().as_deref(), ssh_dir().as_deref(), agent_socket().as_deref(), server)
}

pub fn device_checks_in(servers_json: Option<&Path>, ssh: Option<&Path>, agent: Option<&Path>, server: &ygg_ipc::SshServer) -> Vec<ygg_ipc::FileCheck> {
    let mut out = Vec::new();
    if let Some(file) = servers_json {
        if let Some(dir) = file.parent() {
            out.push(local_check("Saved servers' folder", dir, 0o700));
        }
        out.push(local_check("Saved servers", file, 0o600));
    }
    if let Some(dir) = ssh {
        out.push(local_check("SSH folder", dir, 0o700));
    }
    match &server.identity {
        Some(key) => {
            let mut c = local_check("Device key", key, 0o600);
            match &c.problem {
                // ssh won't use a key others can read: it says so and skips it.
                Some(p) if p.starts_with("Open") => c.problem = Some(format!("{p}: ssh won't use it")),
                Some(_) => {}
                None => match encrypted(key) {
                    Some(true) => {
                        let public = std::fs::read_to_string(format!("{}.pub", key.display())).unwrap_or_default();
                        match agent.and_then(|a| agent_has(&public, a)) {
                            Some(true) => c.note = Some("Passphrase-protected; unlocked in ssh-agent".into()),
                            _ => {
                                c.problem = Some("Passphrase-protected, and ssh-agent doesn't hold it".into());
                                c.note = Some("Unlock it on the Servers page".into());
                            }
                        }
                    }
                    _ => c.note = Some("No passphrase".into()),
                },
            }
            out.push(c);
        }
        None => out.push(ygg_ipc::FileCheck {
            label: "Device key".into(),
            path: PathBuf::new(),
            mode: None,
            expected: 0o600,
            problem: None,
            fix: None,
            note: Some("None picked: ssh offers its agent's keys and its default ones".into()),
        }),
    }
    if let Some(dir) = ssh {
        let file = dir.join("known_hosts");
        let mut c = local_check("Known hosts", &file, 0o644);
        let host = server.destination.split_once('@').map_or(server.destination.as_str(), |(_, h)| h);
        let name = known_hosts_name(host, server.port);
        if c.problem.is_none() {
            if trusted_in(&file, &name).is_empty() {
                c.problem = Some(format!("Has no key for {name}, so ssh won't connect"));
                c.note = Some("Verify the server's host key on the Servers page".into());
            } else {
                c.note = Some(format!("Has {name}'s key"));
            }
        } else if c.problem.as_deref() == Some("Missing") {
            c.note = Some("Verify the server's host key on the Servers page".into());
        }
        out.push(c);
    }
    out
}

/// One of this computer's files: there, yours, and no more open than `max`.
/// Fixes are yours to run, so no sudo (unless someone else owns it).
fn local_check(label: &str, path: &Path, max: u32) -> ygg_ipc::FileCheck {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut c = ygg_ipc::FileCheck { label: label.into(), path: path.to_owned(), mode: None, expected: max, problem: None, fix: None, note: None };
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            c.problem = Some("Missing".into());
            return c;
        }
        Err(e) => {
            c.problem = Some(format!("Unable to read it: {e}"));
            return c;
        }
    };
    let mode = meta.permissions().mode() & 0o777;
    c.mode = Some(mode);
    // /proc/self belongs to whoever this process runs as.
    let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    if me.is_some_and(|me| meta.uid() != me) {
        c.problem = Some(format!("Owned by user {}, not you", meta.uid()));
        c.fix = Some(format!("sudo chown $USER: {}", path.display()));
    } else if mode & !max != 0 {
        let who = if mode & 0o007 != 0 { "every user" } else { "your group" };
        c.problem = Some(format!("Open to {who}; should be {max:o} or stricter"));
        c.fix = Some(format!("chmod {:o} {}", mode & max, path.display()));
    }
    c
}

/// This computer's name, as a device name suggestion: `desktop` for desktop.example.lan.
pub fn device_name() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let first = host.trim().split('.').next().unwrap_or("").to_ascii_lowercase();
    let clean: String = first.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    clean.trim_matches('-').chars().take(32).collect()
}

/// The command that lets this device in, to run on the server.
pub fn admin_command(device: &str, role: &str, public: &str) -> String {
    format!("sudo yggdrasil-admin devices add {device} --role {role} --key '{}'", public.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_made_locked_or_not_and_listed() {
        let dir = tempfile::tempdir().unwrap();
        let open = make_key(&dir.path().join("plain"), "yggdrasil-test", None).unwrap();
        assert!(!open.encrypted && open.public.starts_with("ssh-ed25519 "));
        let pass = Password::new("correct horse battery".into());
        let locked = make_key(&dir.path().join("locked"), "yggdrasil-test", Some(&pass)).unwrap();
        assert_eq!(encrypted(&locked.path), Some(true), "the passphrase went in through the helper");
        assert_eq!(encrypted(&open.path), Some(false));
        // The passphrase opens it: ssh-keygen -y prints the public key with it.
        let out = Command::new("ssh-keygen").args(["-y", "-P", "correct horse battery", "-f"]).arg(&locked.path).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(make_key(&dir.path().join("plain"), "x", None).is_err(), "never replaces a key");
        let names: Vec<String> = keys_in(dir.path()).into_iter().map(|k| k.name).collect();
        assert_eq!(names, ["locked", "plain"]);
        assert_eq!(free_name(dir.path(), "lab"), "yggdrasil_lab");
        std::fs::write(dir.path().join("yggdrasil_lab"), "").unwrap();
        assert_eq!(free_name(dir.path(), "lab"), "yggdrasil_lab_2");
    }

    #[test]
    fn unlocking_puts_the_key_in_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let mut agent = Command::new("ssh-agent").args(["-D", "-a"]).arg(&sock).stdout(Stdio::null()).spawn().unwrap();
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let pass = Password::new("tree of nine worlds".into());
        let key = make_key(&dir.path().join("dev"), "yggdrasil-test", Some(&pass)).unwrap();
        assert_eq!(agent_has(&key.public, &sock), Some(false));
        assert!(unlock(&key.path, &Password::new("wrong".into()), &sock).unwrap_err().contains("doesn't open"));
        unlock(&key.path, &pass, &sock).unwrap();
        assert_eq!(agent_has(&key.public, &sock), Some(true));
        let _ = agent.kill();
        let _ = agent.wait();
    }

    #[test]
    fn a_trusted_server_key_is_added_once_and_never_replaced() {
        const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";
        const ED2: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIL7Bk0Zq0gYvO7d9iTeOqVgP2Hfbw1kQe9cHn9hKj4Zs";
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ssh/known_hosts");
        let ed: Key = ("ssh-ed25519".into(), ED.into());
        let ed2: Key = ("ssh-ed25519".into(), ED2.into());
        trust_in(&file, "[192.0.2.40]:2222", std::slice::from_ref(&ed), &ed).unwrap();
        trust_in(&file, "[192.0.2.40]:2222", std::slice::from_ref(&ed), &ed).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("[192.0.2.40]:2222 ssh-ed25519 {ED}\n"), "once");
        assert_eq!(trusted_in(&file, "[192.0.2.40]:2222"), std::slice::from_ref(&ed));
        assert!(trusted_in(&file, "192.0.2.40").is_empty(), "port 22 is another entry");
        assert!(trust_in(&file, "[192.0.2.40]:2222", std::slice::from_ref(&ed2), &ed2).unwrap_err().contains("never replaced"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn this_computers_side_is_checked_with_fixes_you_can_run() {
        use std::os::unix::fs::PermissionsExt;
        const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config/yggdrasil");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
        let servers = config.join("servers.json");
        std::fs::write(&servers, "{}").unwrap();
        std::fs::set_permissions(&servers, std::fs::Permissions::from_mode(0o644)).unwrap();
        let ssh = dir.path().join("ssh");
        std::fs::create_dir(&ssh).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = make_key(&ssh.join("dev"), "yggdrasil-test", None).unwrap();
        std::fs::set_permissions(&key.path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let server = ygg_ipc::SshServer { name: "lab".into(), destination: "yggdrasil@192.0.2.40".into(), port: None, identity: Some(key.path.clone()) };

        let find = |checks: &[ygg_ipc::FileCheck], label: &str| checks.iter().find(|c| c.label == label).cloned().unwrap_or_else(|| panic!("no {label}"));
        let checks = device_checks_in(Some(&servers), Some(&ssh), None, &server);
        let saved = find(&checks, "Saved servers");
        assert_eq!(saved.fix, Some(format!("chmod 600 {}", servers.display())), "yours: no sudo");
        let device = find(&checks, "Device key");
        assert_eq!(device.problem.as_deref(), Some("Open to your group; should be 600 or stricter: ssh won't use it"));
        assert_eq!(find(&checks, "Known hosts").problem.as_deref(), Some("Missing"));

        std::fs::set_permissions(&key.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(ssh.join("known_hosts"), format!("192.0.2.99 ssh-ed25519 {ED}\n")).unwrap();
        let checks = device_checks_in(Some(&servers), Some(&ssh), None, &server);
        assert_eq!(find(&checks, "Device key").note.as_deref(), Some("No passphrase"));
        assert_eq!(find(&checks, "Known hosts").problem.as_deref(), Some("Has no key for 192.0.2.40, so ssh won't connect"));
        std::fs::write(ssh.join("known_hosts"), format!("192.0.2.40 ssh-ed25519 {ED}\n")).unwrap();
        let checks = device_checks_in(Some(&servers), Some(&ssh), None, &server);
        assert_eq!(find(&checks, "Known hosts").note.as_deref(), Some("Has 192.0.2.40's key"));

        // A locked key that no agent holds is the thing to fix.
        let pass = Password::new("open sesame".into());
        let locked = make_key(&ssh.join("locked"), "yggdrasil-test", Some(&pass)).unwrap();
        let server = ygg_ipc::SshServer { identity: Some(locked.path.clone()), ..server };
        let checks = device_checks_in(Some(&servers), Some(&ssh), None, &server);
        assert_eq!(find(&checks, "Device key").problem.as_deref(), Some("Passphrase-protected, and ssh-agent doesn't hold it"));
        assert!(device_checks(&ygg_ipc::Target::Local("/run/x.sock".into())).is_empty(), "on the server itself: nothing to check here");
    }

    #[test]
    fn the_admin_command_quotes_the_key() {
        assert_eq!(
            admin_command("desktop", "admin", "ssh-ed25519 AAAA me@desk"),
            "sudo yggdrasil-admin devices add desktop --role admin --key 'ssh-ed25519 AAAA me@desk'"
        );
        assert!(admin_command("d", "viewer", "ssh-ed25519 AAAA o'brien").ends_with(r"'ssh-ed25519 AAAA o'\''brien'"));
        assert!(valid_key_name("yggdrasil_lab").is_ok());
        assert!(valid_key_name("../x").is_err() && valid_key_name(".hidden").is_err() && valid_key_name("x.pub").is_err());
    }
}
