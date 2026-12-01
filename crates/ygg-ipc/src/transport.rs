//! Where a client finds the service: the socket on this machine, or a Yggdrasil
//! server reached through `ssh` (docs/adr/0001). On a server, the device's key
//! may only run `yggdrasil bridge`, which relays this same protocol to the
//! service's local socket, so both ends speak exactly what they speak locally.

use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Where the service is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The service's socket on this machine.
    Local(PathBuf),
    /// A Yggdrasil server, through `ssh`.
    Ssh(SshServer),
}

impl Target {
    /// "this computer" or the server's name, for messages.
    pub fn describe(&self) -> String {
        match self {
            Target::Local(_) => "this computer".to_owned(),
            Target::Ssh(s) => format!("{} ({})", s.name, s.destination),
        }
    }
}

/// A Yggdrasil server reached through `ssh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshServer {
    /// What you call it: `lab`.
    pub name: String,
    /// The service account on the server: `ratatoskr@ygg.example.lan`.
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// This device's private key; `ssh` uses its agent and defaults when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<PathBuf>,
}

impl SshServer {
    /// Everything here ends up on `ssh`'s command line, so nothing may look like
    /// an option (`-oProxyCommand=…` as a "host" would run a command).
    pub fn validate(&self) -> Result<(), String> {
        ygg_core::device::validate_name(&self.name).map_err(|_| format!("`{}` isn't a server name: lower-case letters, digits and dashes", self.name))?;
        let Some((user, host)) = self.destination.split_once('@') else {
            return Err(format!("`{}` isn't user@host (the server's service account, e.g. ratatoskr@ygg.example.lan)", self.destination));
        };
        let user_ok = !user.is_empty()
            && user.len() <= 32
            && user.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
            && user.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && !host.starts_with(['-', '.'])
            && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
        if !user_ok || !host_ok {
            return Err(format!("`{}` isn't user@host (plain letters, digits, dots, dashes)", self.destination));
        }
        if self.port == Some(0) {
            return Err("port 0 isn't a port".into());
        }
        if let Some(i) = &self.identity
            && (!i.is_absolute() || i.to_str().is_none_or(|s| s.contains(['\n', '\r'])))
        {
            return Err(format!("the key path {} must be an absolute path", i.display()));
        }
        Ok(())
    }

    /// The `ssh` command that reaches the bridge: no terminal, no forwarding,
    /// keys only (never a password), the server's host key already known, and
    /// one shared connection reused for the next few minutes so the window's
    /// frequent requests don't each log in again. Nothing may ask anything,
    /// except the device key's passphrase where [`allow_passphrase_prompts`]
    /// says so (the command line in a terminal; the window has the key unlocked
    /// in ssh-agent instead).
    pub fn command(&self, control_dir: Option<&Path>) -> Result<Command, String> {
        self.validate()?;
        let mut c = Command::new("ssh");
        c.args(["-T", "-e", "none"]);
        let batch = if PROMPTS.load(Ordering::Relaxed) { "BatchMode=no" } else { "BatchMode=yes" };
        for opt in [
            batch,
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "ForwardX11=no",
            "PermitLocalCommand=no",
            "ConnectTimeout=10",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=3",
        ] {
            c.args(["-o", opt]);
        }
        if let Some(dir) = control_dir {
            c.args(["-o", "ControlMaster=auto", "-o", "ControlPersist=10m"]);
            c.arg("-o").arg(format!("ControlPath={}/%C", dir.display()));
        }
        if let Some(p) = self.port {
            c.args(["-p", &p.to_string()]);
        }
        if let Some(i) = &self.identity {
            c.arg("-i").arg(i).args(["-o", "IdentitiesOnly=yes"]);
        }
        // `--` ends ssh's options: nothing after it can be read as one. The
        // server runs the bridge whatever command is asked for.
        c.arg("--").arg(&self.destination).arg("bridge");
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        Ok(c)
    }
}

/// Whether `ssh` may ask for the device key's passphrase (see [`SshServer::command`]).
static PROMPTS: AtomicBool = AtomicBool::new(false);

/// Lets `ssh` ask for the device key's passphrase on the terminal, and nothing
/// else: password logins stay off and an unknown host key is still refused.
/// The command line turns it on when it runs in a terminal.
pub fn allow_passphrase_prompts(on: bool) {
    PROMPTS.store(on, Ordering::Relaxed);
}

/// Where shared SSH connections live: a private folder in the runtime dir (or
/// the cache), created 0700.
pub fn control_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    let dir = base.join("yggdrasil-ssh");
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir);
    // Only use it when it's ours and private: a control socket lets whoever can
    // reach it ride on the logged-in connection.
    let meta = std::fs::symlink_metadata(&dir).ok()?;
    let mine = meta.uid() == rustix::process::getuid().as_raw();
    (meta.is_dir() && mine && meta.permissions().mode() & 0o077 == 0).then_some(dir)
}

/// Whether `ssh` was turned away rather than unable to get there: the key
/// refused or the host key unknown or changed. Trying again won't help, and
/// failed logins make the server's sshd shut this computer out for a while.
pub fn refused(stderr: &str) -> bool {
    ["REMOTE HOST IDENTIFICATION HAS CHANGED", "Host key verification failed", "No ED25519 host key is known", "Permission denied"]
        .iter()
        .any(|s| stderr.contains(s))
}

/// What went wrong reaching a server, from what `ssh` printed, in plain words.
pub fn explain_ssh(stderr: &str, server: &SshServer) -> String {
    let host = server.destination.split_once('@').map_or(server.destination.as_str(), |(_, h)| h);
    let said = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("ssh failed");
    if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
        format!("{host}'s host key has CHANGED since you last connected. Don't connect until you know why: it may be someone in the middle.")
    } else if stderr.contains("Host key verification failed") || stderr.contains("No ED25519 host key is known") {
        format!(
            "{host}'s host key isn't known here yet. Verify it on the window's Servers page, or connect once by hand (ssh {}) and compare the fingerprint with the server's before saying yes.",
            server.destination
        )
    } else if stderr.contains("Permission denied") {
        format!(
            "{host} didn't accept this device's key. Either it isn't allowed in yet (on the server: sudo yggdrasil-admin devices add <name> --role viewer|operator|admin --key \"<this device's public key>\"), or the key has a passphrase and isn't unlocked (ssh-add <key>)."
        )
    } else if stderr.contains("Could not resolve hostname") {
        format!("can't find {host} (its name doesn't resolve)")
    } else if stderr.contains("Connection refused") || stderr.contains("timed out") || stderr.contains("No route to host") {
        format!("can't reach {host}: {said}")
    } else {
        format!("ssh to {host}: {said}")
    }
}

/// A reader that gives up when nothing arrives in time (a socket's own read
/// timeout doesn't exist for a pipe to `ssh`). The wait is shared, so the client
/// can lift it while following a run.
pub(crate) struct TimedRead<R> {
    pub inner: R,
    /// Milliseconds; 0 waits for ever.
    pub timeout_ms: Arc<AtomicU64>,
}

impl<R: Read + AsFd> Read for TimedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ms = self.timeout_ms.load(Ordering::Relaxed);
        if ms > 0 {
            use rustix::event::{PollFd, PollFlags, Timespec, poll};
            let ts = Timespec { tv_sec: (ms / 1000) as i64, tv_nsec: ((ms % 1000) * 1_000_000) as i64 };
            loop {
                let mut fds = [PollFd::new(&self.inner, PollFlags::IN)];
                match poll(&mut fds, Some(&ts)) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer from the service in time")),
                    Ok(_) => break,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        self.inner.read(buf)
    }
}

/// The servers saved on this device (`$XDG_CONFIG_HOME/yggdrasil/servers.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Servers {
    /// The one used when none is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub servers: Vec<SshServer>,
}

/// The name that means the service on this computer, never a saved server.
pub const LOCAL: &str = "local";

impl Servers {
    pub fn path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("yggdrasil").join("servers.json"))
    }

    /// The saved servers; none when there's no file yet.
    pub fn load() -> Result<Servers, String> {
        let Some(path) = Self::path() else { return Ok(Servers::default()) };
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Servers::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Saves them (0600, in a 0700 folder), replacing the file in one step.
    pub fn save(&self) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        for s in &self.servers {
            s.validate()?;
        }
        let path = Self::path().ok_or("HOME isn't set")?;
        let dir = path.parent().ok_or("no config folder")?;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let tmp = path.with_extension("json.tmp");
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn get(&self, name: &str) -> Option<&SshServer> {
        self.servers.iter().find(|s| s.name == name)
    }

    /// Where to find the service: the server named (or `local`), else the saved
    /// default, else the socket on this computer.
    pub fn target(&self, named: Option<&str>, local_socket: Option<PathBuf>) -> Result<Target, String> {
        let local = || local_socket.clone().map(Target::Local).ok_or_else(|| "no socket for the service on this computer (XDG_RUNTIME_DIR or YGG_SOCKET)".to_owned());
        match named.map(str::trim).filter(|n| !n.is_empty()).or(self.default.as_deref()) {
            None | Some(LOCAL) => local(),
            Some(n) => self.get(n).cloned().map(Target::Ssh).ok_or_else(|| {
                let known: Vec<&str> = self.servers.iter().map(|s| s.name.as_str()).collect();
                format!("no server called `{n}` (saved: {}; add one with `yggdrasil servers add`)", if known.is_empty() { "none".to_owned() } else { known.join(", ") })
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(dest: &str) -> SshServer {
        SshServer { name: "lab".into(), destination: dest.into(), port: None, identity: None }
    }

    #[test]
    fn nothing_on_the_ssh_line_can_be_an_option() {
        assert!(server("ratatoskr@ygg.example.lan").validate().is_ok());
        assert!(server("ratatoskr@192.0.2.40").validate().is_ok());
        for bad in ["-oProxyCommand=sh@x", "ratatoskr@-oProxyCommand=sh", "ygg drasil@host", "ratatoskr@host x", "host", "@host", "Root@host", "ratatoskr@.host"] {
            assert!(server(bad).validate().is_err(), "{bad}");
        }
        let mut s = server("ratatoskr@ygg.example.lan");
        s.identity = Some("relative/key".into());
        assert!(s.validate().is_err(), "key paths are absolute");
    }

    #[test]
    fn the_ssh_command_is_locked_down_and_ends_options_before_the_host() {
        let mut s = server("ratatoskr@ygg.example.lan");
        s.port = Some(2222);
        s.identity = Some("/home/me/.ssh/ygg_device".into());
        let c = s.command(Some(Path::new("/run/user/1000/yggdrasil-ssh"))).unwrap();
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        for want in [
            "BatchMode=yes",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "StrictHostKeyChecking=yes",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "IdentitiesOnly=yes",
            "ControlPath=/run/user/1000/yggdrasil-ssh/%C",
        ] {
            assert!(args.iter().any(|a| a == want), "{want}");
        }
        let dashdash = args.iter().position(|a| a == "--").expect("`--` before the destination");
        assert_eq!(&args[dashdash + 1..], ["ratatoskr@ygg.example.lan", "bridge"]);
        assert_eq!(c.get_program(), "ssh");
    }

    #[test]
    fn ssh_errors_come_out_in_plain_words() {
        let s = server("ratatoskr@ygg.example.lan");
        assert!(explain_ssh("Host key verification failed.\n", &s).contains("compare the fingerprint"));
        assert!(explain_ssh("ratatoskr@ygg.example.lan: Permission denied (publickey).\n", &s).contains("yggdrasil-admin devices add"));
        assert!(refused("ratatoskr@ygg.example.lan: Permission denied (publickey).\n"));
        assert!(!refused("ssh: connect to host ygg.example.lan port 22: Connection refused\n"), "not there isn't turned away");
        assert!(explain_ssh("@@@@\n@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\n", &s).contains("CHANGED"));
        assert!(explain_ssh("ssh: connect to host ygg.example.lan port 22: Connection refused\n", &s).starts_with("can't reach"));
    }

    #[test]
    fn the_target_is_the_named_server_then_the_default_then_this_computer() {
        let sock = Some(PathBuf::from("/run/user/1000/yggdrasil.sock"));
        let mut saved = Servers { default: None, servers: vec![server("ratatoskr@ygg.example.lan")] };
        assert_eq!(saved.target(None, sock.clone()), Ok(Target::Local(sock.clone().unwrap())));
        assert!(matches!(saved.target(Some("lab"), sock.clone()), Ok(Target::Ssh(_))));
        saved.default = Some("lab".into());
        assert!(matches!(saved.target(None, sock.clone()), Ok(Target::Ssh(_))));
        assert_eq!(saved.target(Some("local"), sock.clone()), Ok(Target::Local(sock.clone().unwrap())), "`local` always means this computer");
        assert!(saved.target(Some("nope"), sock).unwrap_err().contains("no server called"));
    }
}
