//! Reaching a host to run a script there: the script is streamed over the
//! service's own SSH login into an interpreter on the host, so nothing is
//! written on it (ADR 0011). Tests swap SSH for a stand-in that runs the same
//! script on this machine.

use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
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
    /// (`sh -s`, `python3 -`), and waits for it at most `limit`.
    pub async fn stream(self, host: &Host, interpreter: &str, script: &[u8], limit: Duration) -> Result<Output, Stopped> {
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
            child.wait_with_output().await
        };
        match tokio::time::timeout(limit, run).await {
            Ok(Ok(output)) => Ok(output),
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
