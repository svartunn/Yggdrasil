//! Talking to yggdrasild without blocking the window.
//!
//! The UI thread sends [`Cmd`]s to one worker thread. The worker (and a thread per
//! followed run) does the blocking calls to the service, puts [`Msg`]s in a shared inbox
//! and wakes the window; `poll` drains the inbox on the UI thread.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rune::Waker;
use ygg_core::Host;
use ygg_core::health::HostHealth;
use ygg_core::run::{RunEvent, RunId, RunRecord};
use ygg_core::abom::{Abom, AbomSummary};
use ygg_core::schedule::{Schedule, ScheduleId};
use ygg_ipc::{AppStatus, Client, Password, PlaybookInfo, ScheduleView, StartRun, Target};

/// How often everything is re-fetched while the window is open.
const REFRESH_EVERY: Duration = Duration::from_secs(5);
const RUNS_SHOWN: usize = 200;

pub enum Cmd {
    Refresh,
    /// Check these hosts now (every host when empty).
    CheckHealth(Vec<IpAddr>),
    Start(Box<StartRun>),
    Cancel(RunId),
    /// Stream a run's events. `generation` tags them so a run the user has since
    /// clicked away from doesn't write into the log they're now looking at.
    Follow { id: RunId, generation: u64 },
    AddHost(Box<Host>),
    UpdateHost(Box<Host>),
    /// Edit: trust the host key confirmed in the form (if any), then save the host.
    SaveHost { host: Box<ygg_core::Host>, trust: Option<String> },
    /// Save several hosts (a change to the selection), then refresh once.
    UpdateHosts(Vec<Host>),
    DeleteHost(IpAddr),
    SaveSchedule(Box<Schedule>),
    DeleteSchedule(ScheduleId),
    RunScheduleNow(ScheduleId),
    AbomScan(Option<IpAddr>),
    LoadAbom(IpAddr),
    /// Scan and check for vulnerabilities (on its own thread: it takes a while).
    /// These hosts; every host when empty.
    VulnCheck(Vec<IpAddr>),
    /// Watch a name's certificate (then refresh).
    WatchCert(ygg_core::cert::Watched),
    /// Stop watching one.
    UnwatchCert(ygg_core::cert::Watched),
    /// Check the watched names now (on its own thread: up to 10 s each).
    CheckCerts,
    /// What the health checks over a span missed (the Overview's popup).
    MissedChecks { from: u64, to: u64 },
    /// Make your CA, for these domains.
    CreateCa { name: String, domains: Vec<String> },
    /// Runs whose log mentions this (lower-case) text.
    SearchRuns(String),
    /// Open a playbook in the editor.
    OpenPlaybook(PathBuf),
    /// Check and save an edited playbook (`force`: even if the check fails).
    SavePlaybook { path: PathBuf, text: String, force: bool },
    /// Check a new playbook and create it if it passes.
    CreatePlaybook { name: String, text: String },
    /// A probe's script, for its row on the Playbooks page.
    OpenProbe(String),
    /// Run one of your probes on its hosts now.
    CheckProbe(String),
    /// Where one of your probes runs.
    SaveProbeSchedule(String, ygg_core::probe::ProbeSchedule),
    /// Create (`create`) or save one of your probes, if it passes the check.
    SaveProbe { id: String, text: String, create: bool },
    DeleteProbe(String),
    DeletePlaybook(PathBuf),
    /// Change a built-in job's timing.
    SaveSystemSchedule(ygg_core::schedule::SystemJob, ygg_core::schedule::SystemTiming),
    /// Stop listing a Compose project that's down.
    ForgetCompose(IpAddr, String),
    /// Accept risks (each for one host, a group or every host), then refresh once.
    Accept(Vec<ygg_ipc::Accept>),
    /// Take an accepted risk back.
    Unaccept(ygg_core::accept::Scope, String),
    /// Start Docker actions, one run per host, staying on the Docker page.
    StartDocker(Vec<StartRun>),
    /// What host key a new host offers, and whether the server trusts it.
    ScanHostKey(IpAddr),
    /// Add a host: trust its host key first (one you compared), then add it,
    /// then, with a password, add Yggdrasil's key to it (the password used once;
    /// with `via`, signing in as that account and using sudo for root).
    AddHostWithKey { host: Box<Host>, trust: Option<String>, password: Option<Password>, via: Option<String> },
    /// Which addresses in a range answer SSH (Scan a network…).
    ScanNetwork(String),
    /// Add the hosts a scan found: each one's key trusted first when given (one
    /// you compared), then the host added; then, with a password, Yggdrasil's
    /// key put on the ones added, in one run.
    AddScanned { hosts: Vec<(Host, Option<String>)>, password: Option<Password>, via: Option<String> },
    /// Make Yggdrasil's key.
    MakeFleetKey,
    /// Add Yggdrasil's key to these hosts: signing in with their current keys,
    /// or once with `password` (as root, or as `via` with sudo).
    InstallFleetKey { ips: Vec<IpAddr>, password: Option<Password>, via: Option<String> },
    /// Rotate Yggdrasil's key (or carry on with a rotation).
    RotateFleetKey,
    /// An extension's hosts and settings, from now on.
    SaveExtensionSettings { id: String, settings: ygg_core::extension::ExtensionSettings },
    /// What an extension's Settings suggests: its probes read these hosts (on
    /// its own thread: a probe takes up to its time limit).
    ExtensionSuggestions { id: String, hosts: Vec<IpAddr> },
}

// A run's events carry its record; messages are few and short-lived, so size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub enum Msg {
    Snapshot(Box<Snapshot>),
    /// The service couldn't be reached or refused a request.
    Error(String),
    /// The server turned this computer away (its key, or the server's host key).
    Refused(String),
    Health(Vec<HostHealth>),
    HealthFailed(String),
    Started(RunId),
    Event { generation: u64, event: RunEvent },
    HostAdded(IpAddr),
    HostSaved(IpAddr),
    ScheduleSaved(ScheduleId),
    AbomScanned(Vec<AbomSummary>),
    AbomScanFailed(String),
    VulnChecked(Vec<ygg_core::vuln::HostVulns>),
    PlaybookOpened(PathBuf, String),
    /// The editor's save: saved or not, and what the check found.
    PlaybookSaved { saved: bool, problems: Vec<String> },
    PlaybookEditFailed(String),
    /// A probe's script, or why it couldn't be read.
    ProbeOpened(Result<ygg_ipc::ProbeDetail, String>),
    /// A Check now's readings, or why it didn't run.
    ProbeChecked(String, Result<Vec<ygg_core::probe::Reading>, String>),
    /// A probe saved (no problems) or not (what the check found), or why it couldn't be.
    ProbeSaved(Result<Vec<String>, String>),
    /// A new playbook: its file, or what the check found (nothing was saved).
    PlaybookCreated(Result<PathBuf, Vec<String>>),
    PlaybookDeleted(PathBuf),
    PlaybookDeleteFailed(String),
    /// The runs search's answer: the text it was for, and the matching runs.
    RunMatches(String, Vec<RunId>),
    VulnCheckFailed(String),
    /// A name is watched now, or why not (shown in its dialog).
    CertWatched(Result<ygg_core::cert::Watched, String>),
    /// The watched names' check: every certificate, or why it didn't run.
    CertsChecked(Result<ygg_ipc::CertList, String>),
    /// A span's missed checks, or why they couldn't be read.
    MissedChecks { from: u64, to: u64, result: Result<ygg_core::missed::Missed, String> },
    /// Your CA was made, or why not (shown in its dialog).
    CaCreated(Result<ygg_ipc::CaStatus, String>),
    AbomLoaded(Option<Box<Abom>>),
    /// Why saving a schedule failed (shown in its form).
    ScheduleFailed(String),
    /// Why adding or saving failed, shown in the popup.
    AddFailed(String),
    /// Added, and Yggdrasil's key is being put on it in that run.
    HostAddedWithKey { ip: IpAddr, run: RunId },
    NetworkScanned(Result<ygg_ipc::NetworkScan, String>),
    /// The hosts a scan found that were added, why the others weren't, and
    /// the run putting Yggdrasil's key on them, if one was asked for.
    ScannedAdded { added: Vec<IpAddr>, failed: Vec<String>, run: Option<Result<RunId, String>> },
    /// A host key check's answer, for that IP.
    HostKeyScanned(IpAddr, Result<ygg_ipc::HostKeyScan, String>),
    HostDeleted(IpAddr),
    /// A risk was accepted (the refresh that shows it is already on its way).
    Accepted,
    /// Why accepting failed (shown in its dialog).
    AcceptFailed(String),
    /// Docker actions started (their runs), and any that didn't, with why.
    DockerStarted { runs: Vec<RunId>, failed: Vec<String> },
    /// The Servers page's host key check, for that server and port.
    ServerHostKeys { host: String, port: Option<u16>, result: Result<crate::ssh_local::HostKeys, String> },
    /// The Servers page made a key for this device (or why it couldn't).
    KeyMade(Result<crate::ssh_local::LocalKey, String>),
    /// The device's key was unlocked into ssh-agent (or why not).
    Unlocked(Result<(), String>),
    /// A server was checked and saved as the default: switch to it (or why not).
    ServerSaved(Result<ygg_ipc::SshServer, String>),
    /// This computer's side of reaching the server (the Status page's "This computer").
    Device(Vec<ygg_ipc::FileCheck>),
    /// An extension's settings were saved (the refresh that shows them is on
    /// its way), or why not.
    ExtensionSettingsSaved(Result<(), String>),
    /// What an extension's Settings suggests, or why it couldn't ask.
    ExtensionSuggested(String, Result<ygg_ipc::Suggestions, String>),
}

pub struct Snapshot {
    pub hosts: Vec<Host>,
    pub health: Vec<HostHealth>,
    pub runs: Vec<RunRecord>,
    pub playbooks: Vec<PlaybookInfo>,
    pub probes: Vec<ygg_ipc::ProbeInfo>,
    pub extensions: Vec<ygg_ipc::ExtensionInfo>,
    /// Each loaded extension's page: its manifest, settings and readings.
    pub extension_pages: Vec<ygg_ipc::ExtensionPage>,
    /// Yggdrasil's own status page.
    pub status: Option<AppStatus>,
    pub schedules: Vec<ScheduleView>,
    pub abom: Vec<AbomSummary>,
    pub docker: Vec<ygg_core::docker::DockerHost>,
    pub vulns: Vec<ygg_core::vuln::HostVulns>,
    /// Every certificate: the watched names' and the hosts' own.
    pub certs: ygg_ipc::CertList,
    /// Your CA and what it issued.
    pub ca: ygg_ipc::CaStatus,
    pub setup: ygg_core::setup::SetupInfo,
    pub system_schedules: Vec<ygg_ipc::SystemScheduleView>,
    /// The environment's uptime and trends (the Overview).
    pub trends: ygg_core::history::Trends,
    /// Accepted risks, the expired ones too.
    pub accepted: Vec<ygg_core::accept::Acceptance>,
    /// The public keys (by name) in the service account's ~/.ssh.
    pub ssh_keys: Vec<String>,
    /// Who this window is to the service: a device and its role (none: the server itself).
    pub me: (Option<String>, ygg_core::device::Role),
    /// Yggdrasil's own key and who's on it (`None` from a service too old to say).
    pub fleet: Option<ygg_ipc::FleetStatus>,
}

pub type Inbox = Arc<Mutex<Vec<Msg>>>;

#[derive(Clone)]
struct Out {
    inbox: Inbox,
    waker: Waker,
}

impl Out {
    fn send(&self, msg: Msg) {
        self.inbox.lock().unwrap().push(msg);
        (self.waker)();
    }
}

/// Starts the worker; returns the channel for commands.
pub fn start(target: Target, inbox: Inbox, waker: Waker) -> Sender<Cmd> {
    let (tx, rx) = mpsc::channel::<Cmd>();
    let out = Out { inbox, waker };
    std::thread::Builder::new()
        .name("ygg-worker".into())
        .spawn(move || {
            // Turned away (the key refused, the server's host key unknown): no more
            // tries on the timer, since failed logins get this computer shut out
            // for a while. Anything asked for (Refresh, a button) tries again.
            let mut turned_away = refresh(&target, &out);
            loop {
                match rx.recv_timeout(REFRESH_EVERY) {
                    Ok(cmd) => {
                        turned_away = false;
                        handle(cmd, &target, &out);
                    }
                    Err(RecvTimeoutError::Timeout) if turned_away => {}
                    Err(RecvTimeoutError::Timeout) => turned_away = refresh(&target, &out),
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        })
        .expect("spawning the worker thread");
    tx
}

/// Runs `job` on its own thread and puts what it says in the inbox: for work
/// on this computer (keys, known_hosts) that mustn't hold up the window.
pub fn local(inbox: &Inbox, waker: Option<&Waker>, job: impl FnOnce() -> Msg + Send + 'static) {
    let out = Out { inbox: inbox.clone(), waker: waker.cloned().unwrap_or_else(|| Arc::new(|| {})) };
    std::thread::spawn(move || out.send(job()));
}

fn handle(cmd: Cmd, target: &Target, out: &Out) {
    match cmd {
        Cmd::Refresh => {
            refresh(target, out);
        }
        Cmd::CheckHealth(ips) => match Client::open(target).and_then(|mut c| c.health_check_hosts(ips)) {
            Ok(results) => out.send(Msg::Health(results)),
            Err(e) => out.send(Msg::HealthFailed(e.to_string())),
        },
        Cmd::Start(start) => match Client::open(target).and_then(|mut c| c.start_run(*start)) {
            Ok(id) => {
                out.send(Msg::Started(id));
                refresh(target, out);
            }
            Err(e) => out.send(Msg::Error(format!("couldn't start the run: {e}"))),
        },
        Cmd::Cancel(id) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.cancel_run(id)) {
                out.send(Msg::Error(format!("couldn't cancel run #{id}: {e}")));
            }
        }
        Cmd::ScanHostKey(ip) => {
            let result = Client::open(target).and_then(|mut c| c.scan_host_key(ip)).map_err(|e| e.to_string());
            out.send(Msg::HostKeyScanned(ip, result));
        }
        Cmd::AddHostWithKey { host, trust, password, via } => {
            let ip = host.ip;
            let mut c = match Client::open(target) {
                Ok(c) => c,
                Err(e) => return out.send(Msg::AddFailed(e.to_string())),
            };
            if let Some(fp) = &trust
                && let Err(e) = c.trust_host_key(ip, fp)
            {
                return out.send(Msg::AddFailed(e.to_string()));
            }
            if let Err(e) = c.add_host(*host) {
                return out.send(Msg::AddFailed(e.to_string()));
            }
            // Added: from here on a problem is the key's, not the form's.
            let started = password.map(|p| c.install_fleet_key(vec![ip], Some(p), via));
            refresh(target, out);
            match started {
                Some(Ok(run)) => out.send(Msg::HostAddedWithKey { ip, run }),
                Some(Err(e)) => {
                    out.send(Msg::HostAdded(ip));
                    out.send(Msg::Error(format!("Added, but putting Yggdrasil's key on it didn't start: {e}")));
                }
                None => out.send(Msg::HostAdded(ip)),
            }
        }
        Cmd::ScanNetwork(range) => {
            let result = Client::open(target).and_then(|mut c| c.scan_network(&range)).map_err(|e| e.to_string());
            out.send(Msg::NetworkScanned(result));
        }
        Cmd::AddScanned { hosts, password, via } => {
            let mut c = match Client::open(target) {
                Ok(c) => c,
                Err(e) => return out.send(Msg::ScannedAdded { added: vec![], failed: vec![e.to_string()], run: None }),
            };
            let (mut added, mut failed) = (Vec::new(), Vec::new());
            for (host, trust) in hosts {
                let ip = host.ip;
                let done = match &trust {
                    Some(fp) => c.trust_host_key(ip, fp).map(drop),
                    None => Ok(()),
                }
                .and_then(|()| c.add_host(host));
                match done {
                    Ok(()) => added.push(ip),
                    Err(e) => failed.push(format!("{ip}: {e}")),
                }
            }
            let run = match password {
                Some(p) if !added.is_empty() => Some(c.install_fleet_key(added.clone(), Some(p), via).map_err(|e| e.to_string())),
                _ => None,
            };
            refresh(target, out);
            out.send(Msg::ScannedAdded { added, failed, run });
        }
        Cmd::MakeFleetKey => match Client::open(target).and_then(|mut c| c.make_fleet_key()) {
            Ok(_) => {
                refresh(target, out);
            }
            Err(e) => out.send(Msg::Error(format!("couldn't make Yggdrasil's key: {e}"))),
        },
        Cmd::InstallFleetKey { ips, password, via } => match Client::open(target).and_then(|mut c| c.install_fleet_key(ips, password, via)) {
            Ok(id) => {
                out.send(Msg::Started(id));
                refresh(target, out);
            }
            Err(e) => out.send(Msg::Error(format!("couldn't put Yggdrasil's key on them: {e}"))),
        },
        Cmd::RotateFleetKey => match Client::open(target).and_then(|mut c| c.rotate_fleet_key()) {
            Ok(id) => {
                out.send(Msg::Started(id));
                refresh(target, out);
            }
            Err(e) => out.send(Msg::Error(format!("couldn't rotate Yggdrasil's key: {e}"))),
        },
        Cmd::AddHost(host) => {
            let ip = host.ip;
            match Client::open(target).and_then(|mut c| c.add_host(*host)) {
                Ok(()) => {
                    refresh(target, out);
                    out.send(Msg::HostAdded(ip));
                }
                Err(e) => out.send(Msg::AddFailed(e.to_string())),
            }
        }
        Cmd::SaveHost { host, trust } => {
            let ip = host.ip;
            let saved = Client::open(target).and_then(|mut c| {
                if let Some(fp) = &trust {
                    c.trust_host_key(ip, fp)?;
                }
                c.update_host(*host)
            });
            match saved {
                Ok(()) => {
                    refresh(target, out);
                    out.send(Msg::HostSaved(ip));
                }
                Err(e) => out.send(Msg::AddFailed(e.to_string())),
            }
        }
        Cmd::UpdateHost(host) => {
            let ip = host.ip;
            match Client::open(target).and_then(|mut c| c.update_host(*host)) {
                Ok(()) => {
                    refresh(target, out);
                    out.send(Msg::HostSaved(ip));
                }
                Err(e) => out.send(Msg::AddFailed(e.to_string())),
            }
        }
        Cmd::UpdateHosts(hosts) => {
            let n = hosts.len();
            let failed: Vec<String> = match Client::open(target) {
                Ok(mut c) => hosts.into_iter().filter_map(|h| c.update_host(h.clone()).err().map(|e| format!("{h}: {e}"))).collect(),
                Err(e) => vec![e.to_string()],
            };
            refresh(target, out);
            if !failed.is_empty() {
                out.send(Msg::Error(format!("{} of {n} hosts weren't saved: {}", failed.len(), failed.join("; "))));
            }
        }
        Cmd::SaveSchedule(sched) => match Client::open(target).and_then(|mut c| c.save_schedule(*sched)) {
            Ok(id) => {
                refresh(target, out);
                out.send(Msg::ScheduleSaved(id));
            }
            Err(e) => out.send(Msg::ScheduleFailed(e.to_string())),
        },
        Cmd::DeleteSchedule(id) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.delete_schedule(id)) {
                out.send(Msg::Error(format!("couldn't delete the schedule: {e}")));
            }
            refresh(target, out);
        }
        Cmd::RunScheduleNow(id) => {
            match Client::open(target).and_then(|mut c| c.run_schedule_now(id)) {
                Ok(()) => {
                    // Give it a moment to start its first run, then show it.
                    std::thread::sleep(Duration::from_millis(500));
                    refresh(target, out);
                }
                Err(e) => out.send(Msg::Error(format!("couldn't run the schedule: {e}"))),
            }
        }
        Cmd::AbomScan(ip) => {
            // Its own thread (5–15 s): refreshes carry on, so the scan shows on
            // the Runs page while it runs, with its live log.
            let (sock, tx) = (target.clone(), out.clone());
            std::thread::spawn(move || match Client::open(&sock).and_then(|mut c| c.abom_scan(ip, None)) {
                Ok(list) => {
                    tx.send(Msg::AbomScanned(list));
                    refresh(&sock, &tx);
                }
                Err(e) => tx.send(Msg::AbomScanFailed(e.to_string())),
            });
            // Show it as running straight away rather than at the next refresh.
            std::thread::sleep(Duration::from_millis(400));
            refresh(target, out);
        }
        Cmd::VulnCheck(ips) => {
            // 30 s to a minute or more: not on this thread, so refreshes carry on.
            let (target, out) = (target.clone(), out.clone());
            std::thread::spawn(move || match Client::open(&target).and_then(|mut c| c.vuln_check(&ips)) {
                Ok(list) => {
                    out.send(Msg::VulnChecked(list));
                    refresh(&target, &out);
                }
                Err(e) => out.send(Msg::VulnCheckFailed(e.to_string())),
            });
        }
        Cmd::WatchCert(w) => {
            let result = Client::open(target).and_then(|mut c| c.watch_cert(&w)).map(|()| w).map_err(|e| e.to_string());
            refresh(target, out);
            out.send(Msg::CertWatched(result));
        }
        Cmd::UnwatchCert(w) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.unwatch_cert(&w)) {
                out.send(Msg::Error(format!("couldn't stop watching {}: {e}", w.label())));
            }
            refresh(target, out);
        }
        Cmd::CreateCa { name, domains } => {
            let result = Client::open(target).and_then(|mut c| c.create_ca(&name, &domains)).map_err(|e| e.to_string());
            out.send(Msg::CaCreated(result));
        }
        Cmd::MissedChecks { from, to } => {
            let result = Client::open(target).and_then(|mut c| c.missed_checks(from, to)).map_err(|e| e.to_string());
            out.send(Msg::MissedChecks { from, to, result });
        }
        Cmd::CheckCerts => {
            let (target, out) = (target.clone(), out.clone());
            std::thread::spawn(move || {
                let result = Client::open(&target).and_then(|mut c| c.check_certs()).map_err(|e| e.to_string());
                out.send(Msg::CertsChecked(result));
            });
        }
        Cmd::OpenPlaybook(path) => match Client::open(target).and_then(|mut c| c.read_playbook(path.clone())) {
            Ok(text) => out.send(Msg::PlaybookOpened(path, text)),
            Err(e) => out.send(Msg::PlaybookEditFailed(format!("couldn't open it: {e}"))),
        },
        Cmd::CheckProbe(id) => {
            // A round takes up to the probe's time limit: not on this thread.
            let (sock, tx) = (target.clone(), out.clone());
            std::thread::spawn(move || {
                let result = Client::open(&sock).and_then(|mut c| c.check_probe(id.clone())).map_err(|e| e.to_string());
                tx.send(Msg::ProbeChecked(id, result));
            });
        }
        Cmd::SaveProbe { id, text, create } => {
            let result = Client::open(target).and_then(|mut c| c.save_probe(id, text, create)).map_err(|e| e.to_string());
            let saved = matches!(&result, Ok(problems) if problems.is_empty());
            out.send(Msg::ProbeSaved(result));
            if saved {
                refresh(target, out);
            }
        }
        Cmd::DeleteProbe(id) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.delete_probe(id.clone())) {
                out.send(Msg::Error(format!("couldn't delete {id}: {e}")));
            }
            refresh(target, out);
        }
        Cmd::SaveProbeSchedule(id, schedule) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.set_probe_schedule(id.clone(), schedule)) {
                out.send(Msg::Error(format!("couldn't change where {id} runs: {e}")));
            }
            refresh(target, out);
        }
        Cmd::SaveExtensionSettings { id, settings } => match Client::open(target).and_then(|mut c| c.set_extension_settings(id, settings)) {
            Ok(()) => {
                out.send(Msg::ExtensionSettingsSaved(Ok(())));
                refresh(target, out);
            }
            Err(e) => out.send(Msg::ExtensionSettingsSaved(Err(e.to_string()))),
        },
        Cmd::ExtensionSuggestions { id, hosts } => {
            let (sock, tx) = (target.clone(), out.clone());
            std::thread::spawn(move || {
                let result = Client::open(&sock).and_then(|mut c| c.extension_suggestions(id.clone(), hosts)).map_err(|e| e.to_string());
                tx.send(Msg::ExtensionSuggested(id, result));
            });
        }
        Cmd::OpenProbe(id) => out.send(Msg::ProbeOpened(match Client::open(target).and_then(|mut c| c.probe(id)) {
            Ok(Some(probe)) => Ok(probe),
            Ok(None) => Err("It isn't there any more.".into()),
            Err(e) => Err(format!("Couldn't read it: {e}")),
        })),
        Cmd::SavePlaybook { path, text, force } => {
            // The syntax check takes a few seconds: not on this thread.
            let (sock, tx) = (target.clone(), out.clone());
            std::thread::spawn(move || match Client::open(&sock).and_then(|mut c| c.save_playbook(path, text, force)) {
                Ok((saved, problems)) => {
                    tx.send(Msg::PlaybookSaved { saved, problems });
                    refresh(&sock, &tx);
                }
                Err(e) => tx.send(Msg::PlaybookEditFailed(format!("couldn't save it: {e}"))),
            });
        }
        Cmd::CreatePlaybook { name, text } => {
            // The syntax check takes a few seconds: not on this thread.
            let (sock, tx) = (target.clone(), out.clone());
            std::thread::spawn(move || match Client::open(&sock).and_then(|mut c| c.create_playbook(name, text)) {
                Ok(made) => {
                    tx.send(Msg::PlaybookCreated(made));
                    refresh(&sock, &tx);
                }
                Err(e) => tx.send(Msg::PlaybookEditFailed(format!("Unable to create the playbook: {e}"))),
            });
        }
        Cmd::DeletePlaybook(path) => match Client::open(target).and_then(|mut c| c.delete_playbook(path.clone())) {
            Ok(()) => {
                out.send(Msg::PlaybookDeleted(path));
                refresh(target, out);
            }
            Err(e) => {
                let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                out.send(Msg::PlaybookDeleteFailed(format!("Unable to delete {file}: {e}")));
            }
        },
        Cmd::SaveSystemSchedule(job, timing) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.save_system_schedule(job, timing)) {
                out.send(Msg::Error(format!("couldn't change {}: {e}", job.label())));
            }
            refresh(target, out);
        }
        Cmd::SearchRuns(text) => match Client::open(target).and_then(|mut c| c.search_runs(&text)) {
            Ok(ids) => out.send(Msg::RunMatches(text, ids)),
            Err(e) => out.send(Msg::Error(format!("couldn't search the runs: {e}"))),
        },
        Cmd::LoadAbom(ip) if ip == ygg_core::appbom::APP_IP => match Client::open(target).and_then(|mut c| c.app_bom()) {
            Ok(b) => out.send(Msg::AbomLoaded(Some(Box::new(b.as_abom(ygg_core::health::now_unix()))))),
            Err(e) => out.send(Msg::Error(format!("couldn't load Yggdrasil's own ABOM: {e}"))),
        },
        Cmd::LoadAbom(ip) => match Client::open(target).and_then(|mut c| c.abom_host(ip)) {
            Ok(a) => out.send(Msg::AbomLoaded(a.map(Box::new))),
            Err(e) => out.send(Msg::Error(format!("couldn't load the ABOM for {ip}: {e}"))),
        },
        // Either way the window refreshes, so every page shows it as accepted (or not).
        Cmd::Accept(list) => {
            let n = list.len();
            let result = Client::open(target).and_then(|mut c| {
                for (i, a) in list.into_iter().enumerate() {
                    c.accept(a).map_err(|e| if i == 0 { e } else { ygg_ipc::Error::Service(format!("{i} of {n} accepted, then: {e}")) })?;
                }
                Ok(())
            });
            refresh(target, out);
            match result {
                Ok(()) => out.send(Msg::Accepted),
                Err(e) => out.send(Msg::AcceptFailed(e.to_string())),
            }
        }
        Cmd::Unaccept(scope, key) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.unaccept(scope, &key)) {
                out.send(Msg::Error(format!("couldn't take it back: {e}")));
            }
            refresh(target, out);
        }
        Cmd::StartDocker(starts) => {
            let (mut runs, mut failed) = (Vec::new(), Vec::new());
            match Client::open(target) {
                Ok(mut c) => {
                    for start in starts {
                        let on = start.options.limit.clone().unwrap_or_default();
                        match c.start_run(start) {
                            Ok(id) => runs.push(id),
                            Err(e) => failed.push(format!("{on}: {e}")),
                        }
                    }
                }
                Err(e) => failed.push(e.to_string()),
            }
            out.send(Msg::DockerStarted { runs, failed });
            refresh(target, out);
        }
        Cmd::ForgetCompose(ip, project) => {
            if let Err(e) = Client::open(target).and_then(|mut c| c.forget_compose(ip, &project)) {
                out.send(Msg::Error(format!("couldn't forget {project}: {e}")));
            }
            refresh(target, out);
        }
        Cmd::DeleteHost(ip) => match Client::open(target).and_then(|mut c| c.remove_host(ip)) {
            Ok(_) => {
                out.send(Msg::HostDeleted(ip));
                refresh(target, out);
            }
            Err(e) => out.send(Msg::Error(format!("couldn't delete {ip}: {e}"))),
        },
        Cmd::Follow { id, generation } => {
            let (target, out) = (target.clone(), out.clone());
            // Its own thread: a live run can stream for as long as it runs.
            let _ = std::thread::Builder::new().name(format!("ygg-follow-{id}")).spawn(move || {
                let result = Client::open(&target).and_then(|mut c| {
                    c.follow_run(id, |ev| out.send(Msg::Event { generation, event: ev.clone() }))
                });
                if let Err(e) = result {
                    out.send(Msg::Error(format!("following run #{id}: {e}")));
                }
                refresh(&target, &out);
            });
        }
    }
}

/// Fetches everything the window shows.
pub fn fetch(target: &Target) -> Result<Snapshot, ygg_ipc::Error> {
    let mut c = Client::open(target)?;
    let extensions = c.extensions()?;
    let mut extension_pages = Vec::new();
    for e in extensions.iter().filter(|e| e.problem.is_none()) {
        extension_pages.extend(c.extension_page(e.id.clone())?);
    }
    Ok(Snapshot {
        hosts: c.hosts()?,
        health: c.health()?,
        runs: c.runs(RUNS_SHOWN)?,
        playbooks: c.playbooks()?,
        probes: c.probes()?,
        extensions,
        extension_pages,
        status: Some(c.app_status()?),
        schedules: c.schedules()?,
        abom: {
            // Yggdrasil itself first, then the hosts.
            let mut list = c.abom_list()?;
            list.insert(0, c.app_bom()?.as_abom(ygg_core::health::now_unix()).summary());
            list
        },
        docker: c.docker()?,
        vulns: c.vulns()?,
        certs: c.certs()?,
        ca: c.ca()?,
        setup: c.setup()?,
        system_schedules: c.system_schedules()?,
        trends: c.trends()?,
        accepted: c.accepted()?,
        ssh_keys: c.ssh_keys()?,
        me: c.who_am_i()?,
        fleet: c.fleet_key().ok(),
    })
}

/// Fetches everything and hands it over; true when the server turned this
/// device away.
fn refresh(target: &Target, out: &Out) -> bool {
    // This computer's side first, whether or not the server answers: it may be why it doesn't.
    out.send(Msg::Device(crate::ssh_local::device_checks(target)));
    match fetch(target) {
        Ok(snap) => {
            out.send(Msg::Snapshot(Box::new(snap)));
            false
        }
        Err(e) => {
            let refused = matches!(e, ygg_ipc::Error::SshRefused(_));
            out.send(if refused { Msg::Refused(e.to_string()) } else { Msg::Error(e.to_string()) });
            refused
        }
    }
}
