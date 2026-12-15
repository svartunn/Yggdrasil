//! Running playbooks/ad-hoc commands from the CLI: live output, recap, the
//! "key refused → retry with a password" fallback, and `runs retry`.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};

use anyhow::{Result, bail};
use ygg_core::Host;
use ygg_core::health::{now_unix, short_duration};
use ygg_core::run::{Outcome, RunEvent, RunId, RunKind, RunRecord, RunStatus};
use ygg_ipc::{Client, Password, StartRun};

/// `println!` that stops quietly when the reader goes away (`| head`)
/// instead of panicking.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

/// Lines of command output shown per result before truncating.
const MAX_OUTPUT_LINES: usize = 20;

pub struct Printer {
    names: HashMap<String, String>,
    color: bool,
    /// Show stdout of successful results too (ad-hoc runs, `-v`), not just failures.
    pub show_output: bool,
}

impl Printer {
    pub fn new(hosts: &[Host], show_output: bool) -> Self {
        Self {
            names: hosts.iter().map(|h| (h.inventory_name(), h.to_string())).collect(),
            color: std::io::stdout().is_terminal(),
            show_output,
        }
    }

    fn host(&self, h: &str) -> String {
        self.names.get(h).cloned().unwrap_or_else(|| h.to_owned())
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_owned() }
    }

    fn outcome(&self, o: Outcome) -> String {
        let label = format!("{:<11}", match o {
            Outcome::Failed => "FAILED",
            Outcome::Unreachable => "UNREACHABLE",
            other => other.label(),
        });
        let code = match o {
            Outcome::Ok => "32",
            Outcome::Changed => "33",
            Outcome::Failed | Outcome::Unreachable => "1;31",
            Outcome::Skipped => "36",
        };
        self.paint(code, &label)
    }

    pub fn event(&self, ev: &RunEvent) {
        let mut out = std::io::stdout().lock();
        // Output errors (e.g. a closed pipe) shouldn't stop us following the run.
        let _ = match ev {
            RunEvent::PlayStart { name } => {
                writeln!(out, "\n{}  {}", self.paint("1", "PLAY"), if name.is_empty() { "(unnamed)" } else { name })
            }
            RunEvent::TaskStart { name } => writeln!(out, "{}  {name}", self.paint("1", "TASK")),
            RunEvent::HostResult { host, outcome, msg, output, action, .. } => {
                let bad = matches!(outcome, Outcome::Failed | Outcome::Unreachable);
                let mut line = format!("  {} {}", self.outcome(*outcome), self.host(host));
                if (bad || ygg_core::run::is_report(action.as_deref())) && let Some(m) = msg {
                    line.push_str(&format!(": {}", m.lines().next().unwrap_or("")));
                }
                let _ = writeln!(out, "{line}");
                if let Some(text) = output.as_ref().filter(|_| bad || self.show_output) {
                    let lines: Vec<&str> = text.lines().collect();
                    for l in lines.iter().take(MAX_OUTPUT_LINES) {
                        let _ = writeln!(out, "      {} {l}", self.paint("2", "│"));
                    }
                    if lines.len() > MAX_OUTPUT_LINES {
                        let _ = writeln!(
                            out,
                            "      {} … {} more lines",
                            self.paint("2", "│"),
                            lines.len() - MAX_OUTPUT_LINES
                        );
                    }
                }
                Ok(())
            }
            RunEvent::Output { line } => writeln!(out, "  {}", self.paint("2", &format!("! {line}"))),
            RunEvent::Finished { .. } => Ok(()),
        };
    }

    pub fn recap(&self, rec: &RunRecord) {
        let took = rec.finished_at.unwrap_or_else(now_unix).saturating_sub(rec.started_at);
        let status = match rec.status {
            RunStatus::Succeeded => self.paint("1;32", "succeeded"),
            RunStatus::Partial => self.paint("1;33", "partial"),
            RunStatus::Running => self.paint("1", "running"),
            other => self.paint("1;31", other.label()),
        };
        say!("\n{}  run #{} {status} in {}", self.paint("1", "RECAP"), rec.id, short_duration(took));
        let width = rec.hosts.keys().map(|h| self.host(h).len()).max().unwrap_or(0);
        // Numeric IP order (.50 before .110); non-IP names after, alphabetically.
        let mut hosts: Vec<_> = rec.hosts.iter().collect();
        hosts.sort_by_key(|(h, _)| (h.parse::<std::net::IpAddr>().ok().map(|ip| (0, ip)), h.to_string()));
        hosts.sort_by_key(|(h, _)| h.parse::<std::net::IpAddr>().is_err());
        for (host, r) in hosts {
            let n = |label: &str, v: u32, code: &str| {
                let s = format!("{label}={v}");
                if v > 0 { self.paint(code, &s) } else { s }
            };
            say!(
                "  {:<width$}  {}  {}  {}  {}  {}  {}",
                self.host(host),
                n("ok", r.ok, "32"),
                n("changed", r.changed, "33"),
                n("failed", r.failed, "31"),
                n("unreachable", r.unreachable, "31"),
                n("skipped", r.skipped, "36"),
                n("ignored", r.ignored, "35"),
            );
        }
        if let Some(e) = &rec.error {
            say!("  {}", self.paint("31", e));
        }
    }
}

pub struct Passwords {
    pub ssh: Option<Password>,
    pub become_: Option<Password>,
}

/// Prompts for passwords as requested by -k / -K. Nothing is stored.
pub fn prompt_passwords(ask_ssh: bool, ask_become: bool) -> Result<Passwords> {
    let ssh = if ask_ssh { Some(prompt("SSH password: ")?) } else { None };
    let become_ = if ask_become {
        let label = if ssh.is_some() {
            "BECOME password (Enter = same as SSH password): "
        } else {
            "BECOME password: "
        };
        let p = prompt(label)?;
        if p.expose().is_empty() { ssh.clone() } else { Some(p) }
    } else {
        None
    };
    Ok(Passwords { ssh, become_ })
}

fn prompt(label: &str) -> Result<Password> {
    Ok(Password::new(rpassword::prompt_password(label)?))
}

/// Starts a run, streams it, prints the recap, and offers a password retry for
/// hosts that refused the key. Returns the last run's record.
pub fn execute(client: &mut Client, mut start: StartRun, printer: &Printer) -> Result<RunRecord> {
    loop {
        let id = client.start_run(start.clone())?;
        eprintln!(
            "Run #{id} started. Ctrl-C stops watching; the run keeps going \
             (stop it with `yggdrasil runs cancel {id}`)."
        );
        // Hosts whose sudo wanted a password the run wasn't given.
        let mut need_sudo: Vec<String> = Vec::new();
        let record = client.follow_run(id, |ev| {
            if let RunEvent::HostResult { host, outcome: Outcome::Failed, msg: Some(m), .. } = ev
                && m.contains("Missing sudo password")
                && !need_sudo.contains(host)
            {
                need_sudo.push(host.clone());
            }
            printer.event(ev)
        })?;
        printer.recap(&record);
        if !need_sudo.is_empty() && !record.used_become_password {
            let names: Vec<String> = need_sudo.iter().map(|h| printer.host(h)).collect();
            say!(
                "\nsudo asked for a password on {}: run it again with -K to be asked for it (never stored).",
                names.join(", ")
            );
        }

        let bad_keys = record.host_key_problem_hosts();
        if !bad_keys.is_empty() {
            say!(
                "\n{} SSH host key problem on: {}",
                printer.paint("1;31", "⚠"),
                bad_keys.iter().map(|h| printer.host(h)).collect::<Vec<_>>().join(", ")
            );
            say!(
                "  The key is unknown or has CHANGED. Verify the fingerprint from the server's console\n  \
                 before connecting (ssh-keyscan <ip> | ssh-keygen -lf -). Not retrying these with a password."
            );
        }

        let refused = record.auth_failed_hosts();
        if refused.is_empty() || record.used_password {
            return Ok(record);
        }
        let names: Vec<String> = refused.iter().map(|h| printer.host(h)).collect();
        say!("\n{} host(s) refused the SSH key: {}", refused.len(), names.join(", "));
        if !std::io::stdin().is_terminal() {
            say!("  Re-run with -k to be asked for a password.");
            return Ok(record);
        }
        if !confirm("Retry them with a password?")? {
            return Ok(record);
        }
        let ssh = prompt("SSH password: ")?;
        start.options.limit = Some(refused.join(","));
        start.ssh_password = Some(ssh);
        start.retry_of = Some(id);
    }
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// One line per run for `yggdrasil runs`.
pub fn list(runs: &[RunRecord]) {
    if runs.is_empty() {
        say!("No runs yet.");
        return;
    }
    let now = now_unix();
    let width = runs.iter().map(|r| r.kind.label().chars().count()).max().unwrap_or(0);
    for r in runs {
        let took = r.finished_at.unwrap_or(now).saturating_sub(r.started_at);
        let (mut failed, mut unreachable) = (0, 0);
        for h in r.hosts.values() {
            failed += u32::from(h.failed > 0);
            unreachable += u32::from(h.unreachable > 0);
        }
        let mut notes = vec![crate::count(r.hosts.len(), "host", "hosts")];
        if failed > 0 {
            notes.push(format!("{failed} failed"));
        }
        if unreachable > 0 {
            notes.push(format!("{unreachable} unreachable"));
        }
        if !r.not_monitored.is_empty() {
            let n = r.not_monitored.len();
            notes.push(match r.kind {
                ygg_core::run::RunKind::Playbook { .. } | ygg_core::run::RunKind::AdHoc { .. } => format!("{n} not monitored left out"),
                _ => format!("{n} not monitored"),
            });
        }
        if r.options.check {
            notes.push("check mode".into());
        }
        if let Some(of) = r.retry_of {
            notes.push(format!("retry of #{of}"));
        }
        say!(
            "#{:<4} {:<10} {:>4} ago  {:>4}  {:<width$}  {}",
            r.id,
            r.status.label(),
            short_duration(now.saturating_sub(r.started_at)),
            short_duration(took),
            r.kind.label(),
            notes.join(", ")
        );
    }
}

/// Fails (non-zero exit) unless the run succeeded.
/// `yggdrasil runs retry <id>`: the same run again on what went wrong
/// (`RunRecord::retry_on`), asking again for the passwords it used.
pub fn retry(client: &mut Client, id: RunId) -> Result<()> {
    let Some(rec) = client.run(id)? else { bail!("there's no run #{id}") };
    let printer = Printer::new(&client.hosts()?, true);
    let names = |hosts: Vec<String>| hosts.iter().map(|h| printer.host(h)).collect::<Vec<_>>().join(", ");
    if matches!(rec.status, RunStatus::Partial | RunStatus::Failed) {
        let key = rec.host_key_problem_hosts();
        if !key.is_empty() {
            say!("Not included, host key not trusted (verify it first: yggdrasil inventory hostkey <ip>): {}", names(key));
        }
        let refused = if rec.used_password { Vec::new() } else { rec.auth_failed_hosts() };
        if !refused.is_empty() {
            say!("Not included, refused the SSH key (run them with -k to sign in with a password): {}", names(refused));
        }
    }
    let Some(on) = rec.retry_on() else {
        bail!(match rec.status {
            RunStatus::Running => format!("run #{id} is still running"),
            RunStatus::Succeeded => format!("run #{id} succeeded: nothing to retry"),
            RunStatus::Cancelled => {
                format!("run #{id} was cancelled: start it again with yggdrasil {}", if matches!(rec.kind, RunKind::AdHoc { .. }) { "adhoc" } else { "run" })
            }
            _ if !matches!(rec.kind, RunKind::Playbook { .. } | RunKind::AdHoc { .. }) => {
                format!("run #{id} is {}: only playbook and command runs can be retried", rec.kind.label())
            }
            _ => format!("nothing in run #{id} can be retried until the hosts above are dealt with"),
        });
    };
    let mut start = StartRun::retry(&rec, &on);
    if rec.used_password || rec.used_become_password {
        if !std::io::stdin().is_terminal() {
            bail!("run #{id} used a password: retry it from a terminal, so it can be asked for again");
        }
        let p = prompt_passwords(rec.used_password, rec.used_become_password)?;
        (start.ssh_password, start.become_password) = (p.ssh, p.become_);
    }
    let record = execute(client, start, &printer)?;
    require_success(&record)
}

pub fn require_success(rec: &RunRecord) -> Result<()> {
    match rec.status {
        RunStatus::Succeeded => Ok(()),
        RunStatus::Partial => bail!("run #{} partly failed: some hosts didn't succeed", rec.id),
        s => bail!("run #{} {}", rec.id, s.label()),
    }
}
