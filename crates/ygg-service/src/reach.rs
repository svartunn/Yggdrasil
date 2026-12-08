//! Reaching a host to run a script there: the script is streamed over the
//! service's own SSH login into an interpreter on the host, so nothing is
//! written on it (ADR 0011). Tests swap SSH for a stand-in that runs the same
//! script on this machine.

use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use ygg_core::Host;
use ygg_core::paths::expand_tilde;

/// How the service reaches hosts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reach {
    /// Its own SSH login to each host.
    #[default]
    Ssh,
    /// For tests: the script runs on this machine, with the same interpreter.
    Local,
}

/// What's kept of what a script wrote to stderr (it only explains a failure).
const STDERR_MOST: u64 = 64 * 1024;

/// What came back from a script.
#[derive(Debug)]
pub struct Ran {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// It printed the most asked for, so it was stopped there.
    pub cut_short: bool,
}

/// Why a script didn't run to its end.
#[derive(Debug)]
pub enum Stopped {
    /// ssh (or, for [`Reach::Local`], the interpreter) couldn't be run.
    Io(std::io::Error),
    /// It went past its time limit, and was stopped.
    TimedOut,
}

impl Reach {
    /// Streams `script` on standard input into `interpreter` on `host`
    /// (`sh -s`, `python3 -`), and waits for it at most `limit`. Once it has
    /// printed `most` bytes it's stopped, so a script stuck printing can't fill
    /// the service's memory.
    pub async fn stream(self, host: &Host, interpreter: &str, script: &[u8], limit: Duration, most: usize) -> Result<Ran, Stopped> {
        let mut cmd = match self {
            Reach::Ssh => ssh(host, interpreter),
            Reach::Local => {
                let mut cmd = Command::new("sh");
                cmd.arg("-c").arg(interpreter);
                cmd
            }
        };
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let run = async {
            let mut child = cmd.spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(script).await?;
                // Dropping it closes stdin, so the interpreter sees the end of the script.
            }
            let (Some(mut out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) else {
                unreachable!("both are piped");
            };
            let errors = tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = (&mut err).take(STDERR_MOST).read_to_end(&mut buf).await;
                // Past that it's only drained, so the script never waits on a full pipe.
                let _ = tokio::io::copy(&mut err, &mut tokio::io::sink()).await;
                buf
            });
            let mut stdout = Vec::new();
            (&mut out).take(most as u64).read_to_end(&mut stdout).await?;
            // Past the most it may print: the rest isn't read, and it's stopped.
            drop(out);
            let cut_short = stdout.len() >= most;
            if cut_short {
                let _ = child.start_kill();
            }
            let status = child.wait().await?;
            let stderr = errors.await.unwrap_or_default();
            Ok(Ran { status, stdout, stderr, cut_short })
        };
        match tokio::time::timeout(limit, run).await {
            Ok(Ok(ran)) => Ok(ran),
            Ok(Err(e)) => Err(Stopped::Io(e)),
            Err(_) => Err(Stopped::TimedOut),
        }
    }
}

/// The service's own login to `host`, running `command` there: its key, its
/// account, and only a host key it already trusts.
fn ssh(host: &Host, command: &str) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-T",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "LogLevel=ERROR",
        // Don't piggyback on Ansible's shared connections; we want a real login.
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
    ]);
    if let Some(key) = &host.ssh_key {
        cmd.arg("-i").arg(expand_tilde(key));
    }
    if let Some(user) = &host.ansible_user {
        cmd.arg("-l").arg(user);
    }
    cmd.arg("--").arg(host.ip.to_string()).arg(command);
    cmd
}
