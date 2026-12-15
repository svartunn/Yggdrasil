//! Protocol between `yggdrasild` and its clients (CLI, inventory script, GUI).
//!
//! Transport: the service's Unix socket (mode 0600; the service also checks the
//! peer's uid), or, from another computer, `ssh` to a server where the device's
//! key may only run `yggdrasil bridge`, which relays to that socket ([`Target`]).
//! Framing: one JSON object per line. A client sends an [`Envelope`] and reads
//! back one [`Response`]; a connection may carry many requests in sequence.
//! The exception is [`Request::FollowRun`], answered by a stream of
//! [`Response::RunEvent`]s ending with a [`RunEvent::Finished`].

use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, ChildStderr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ygg_core::Host;
use ygg_core::abom::{Abom, AbomSummary};
use ygg_core::health::HostHealth;
use ygg_core::run::{RetryOn, RunEvent, RunId, RunKind, RunOptions, RunRecord};
use ygg_core::schedule::{Schedule, ScheduleId};
use zeroize::Zeroize;

mod transport;
pub use transport::{LOCAL, Servers, SshServer, Target, allow_passphrase_prompts, control_dir, explain_ssh};
use transport::TimedRead;

/// Bump on any incompatible change to [`Request`] or [`Response`].
pub const PROTOCOL_VERSION: u32 = 5;

/// A password typed at a prompt, on its way to Ansible. Never stored: it
/// redacts itself in `Debug` and wipes its memory when dropped.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Password(String);

impl Password {
    pub fn new(s: String) -> Self {
        Self(s)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(***)")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartRun {
    pub kind: RunKind,
    #[serde(default)]
    pub options: RunOptions,
    /// SSH password from a prompt. The key is still tried first.
    #[serde(default)]
    pub ssh_password: Option<Password>,
    /// sudo password from a prompt.
    #[serde(default)]
    pub become_password: Option<Password>,
    /// Set when retrying another run's failed hosts.
    #[serde(default)]
    pub retry_of: Option<RunId>,
}

impl StartRun {
    /// `run` again with the same settings, on what `RunRecord::retry_on` says.
    /// Passwords are left out: the caller asks for the ones `run` used.
    pub fn retry(run: &RunRecord, on: &RetryOn) -> StartRun {
        let mut options = run.options.clone();
        if let RetryOn::Hosts(hosts) = on {
            options.limit = Some(hosts.join(","));
        }
        StartRun { kind: run.kind.clone(), options, ssh_password: None, become_password: None, retry_of: Some(run.id) }
    }
}

/// A schedule as the window shows it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleView {
    pub schedule: Schedule,
    /// Unix seconds of the next time it fires (None when off or never again).
    pub next_fire: Option<u64>,
    /// Firing right now.
    pub running: bool,
}

/// Everything about Yggdrasil itself, for the app status page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStatus {
    pub version: String,
    pub protocol: u32,
    /// Fingerprint of the source the service was built from (`ygg_core::BUILD_ID`).
    #[serde(default)]
    pub build: String,
    pub pid: u32,
    pub user: String,
    /// The server's machine name, so a window can say which machine it's on.
    #[serde(default)]
    pub hostname: String,
    /// The server's system, as it names itself ("Fedora Linux 44 (Server Edition)").
    #[serde(default)]
    pub os: String,
    /// Unix seconds.
    pub started_at: u64,
    /// No longer used (the health checks' timing is a built-in schedule); always 0.
    #[serde(default)]
    pub health_interval_secs: u64,
    /// The health checks' timing in words ("Every 5 minutes"), or "Off".
    #[serde(default)]
    pub health_schedule: String,
    pub last_health_round: Option<u64>,
    pub running_runs: usize,
    pub database: DbStatus,
    pub ansible: AnsibleStatus,
    pub secrets: usize,
    pub files: Vec<FileCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStatus {
    pub path: std::path::PathBuf,
    pub size_bytes: u64,
    pub schema_version: u64,
    pub hosts: u64,
    pub groups: u64,
    pub health_records: u64,
    pub runs: u64,
    pub run_events: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnsibleStatus {
    /// e.g. "2.20.7"; `None` if `ansible` didn't run.
    pub core_version: Option<String>,
    /// Version of the ansible.posix collection the runner needs.
    pub posix_version: Option<String>,
    pub inventory_script: std::path::PathBuf,
    pub playbook_dirs: Vec<PlaybookDirStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookDirStatus {
    pub path: std::path::PathBuf,
    pub exists: bool,
    pub playbooks: usize,
    /// Yggdrasil's own playbooks, from the server package: read only.
    #[serde(default)]
    pub builtin: bool,
}

/// One file's permissions compared with what they should be.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCheck {
    pub label: String,
    pub path: std::path::PathBuf,
    /// Permission bits (e.g. 0o700), if the file exists.
    pub mode: Option<u32>,
    /// What it should be at most (e.g. 0o700).
    pub expected: u32,
    /// What's wrong, in plain words; `None` when fine.
    pub problem: Option<String>,
    /// A command that fixes it, when there's an obvious one.
    pub fix: Option<String>,
    /// Something to know that isn't a problem: "Not configured (required only
    /// for secrets)", "No passphrase".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookInfo {
    pub path: std::path::PathBuf,
    /// The first play's `name`, if it has one.
    pub title: Option<String>,
    /// What the window asks for before running it: the first play's
    /// `vars: yggdrasil_form: fields` (Ansible ignores it).
    #[serde(default)]
    pub fields: Vec<PlaybookField>,
    /// `yggdrasil_form: password: true`: it logs in with a typed password, so
    /// the form turns on "Ask SSH password".
    #[serde(default)]
    pub asks_password: bool,
    /// `yggdrasil_form: vars_help`: other variables it reads, listed under the
    /// form's Extra variables line.
    #[serde(default)]
    pub vars_help: Vec<VarHelp>,
    /// One of Yggdrasil's own, from the server package, or an extension's: it
    /// can be run and read, not changed.
    #[serde(default)]
    pub builtin: bool,
    /// The extension it comes with, by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// `yggdrasil_reboots: true` in the first play's vars: it reboots its
    /// hosts, so health checks they miss while it runs are maintenance.
    #[serde(default)]
    pub reboots: bool,
    /// `yggdrasil_form: runs`: the commands it runs on a host, shown in its
    /// run form and under the window's buttons that start it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runs: Vec<Runs>,
}

/// One `yggdrasil_form: runs` line: for every host, or for hosts with one
/// package manager (`runs: {dnf: dnf upgrade, apt: apt-get dist-upgrade}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runs {
    /// "apt" or "dnf"; `None` for every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    pub command: String,
}

impl PlaybookInfo {
    /// What it runs on hosts with these package managers ("apt", "dnf", `None`
    /// where it isn't known): the line for every host if it has one, else each
    /// manager's (all of them for a host whose isn't known), in the
    /// playbook's order, joined with "or". `None` when it doesn't say.
    pub fn runs_for<'a>(&self, managers: impl IntoIterator<Item = Option<&'a str>>) -> Option<String> {
        if let Some(every) = self.runs.iter().find(|r| r.on.is_none()) {
            return Some(every.command.clone());
        }
        let mut wanted = vec![false; self.runs.len()];
        for m in managers {
            match self.runs.iter().position(|r| m.is_some() && r.on.as_deref() == m) {
                Some(i) => wanted[i] = true,
                None => wanted.fill(true),
            }
        }
        let commands: Vec<&str> = self.runs.iter().zip(wanted).filter(|(_, w)| *w).map(|(r, _)| r.command.as_str()).collect();
        (!commands.is_empty()).then(|| commands.join(" or "))
    }
}

/// Every certificate Yggdrasil knows of: the names it watches, with their
/// latest checks, and what the hosts' latest scans found on their own ports.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CertList {
    pub watched: Vec<WatchedCert>,
    pub hosts: Vec<HostCert>,
}

/// A watched name, and its latest check (none yet when just added).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchedCert {
    pub watch: ygg_core::cert::Watched,
    #[serde(default)]
    pub check: Option<ygg_core::cert::Checked>,
}

/// A certificate a host serves on one of its own ports, from its latest scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostCert {
    pub ip: IpAddr,
    pub scanned_at: u64,
    pub cert: ygg_core::abom::Cert,
}

/// Your CA, once made, and every certificate it signed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CaStatus {
    pub ca: Option<ygg_core::ca::Ca>,
    #[serde(default)]
    pub issued: Vec<ygg_core::ca::Issued>,
}

/// A certificate your CA signed (PEM), and the CA's own to go with it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedCert {
    pub cert: String,
    pub ca: String,
}

/// An extension in the server's extensions folder (ADR 0010).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionInfo {
    /// Its folder's name.
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub about: String,
    /// Its icon, once checked: the shapes inside its `<svg>`, in a group with
    /// the `<svg>`'s paint (a loaded extension's only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Why it isn't loaded (it gets no page); `None` when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// What an extension's page is drawn from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionPage {
    pub info: ExtensionInfo,
    pub manifest: ygg_core::extension::Manifest,
    /// Its hosts and its settings' values.
    #[serde(default)]
    pub settings: ygg_core::extension::ExtensionSettings,
    /// The latest reading of each of its probes (`<id>/<probe>`) from each host.
    #[serde(default)]
    pub readings: Vec<ygg_core::probe::Reading>,
    /// Its charts' lines, each host's.
    #[serde(default)]
    pub charts: Vec<ChartLine>,
}

/// One host's line on an extension page's chart: the chart's value averaged
/// over each step of its days, oldest first. A step with no number in it (its
/// readings failed, or there were none) is left out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartLine {
    /// `<probe>.<value>`, as the chart names it.
    pub value: String,
    pub days: u32,
    pub ip: std::net::IpAddr,
    /// How long each step is, in seconds (`ygg_core::extension::chart_step`).
    pub step: u64,
    /// Each step's start (unix seconds) and average.
    pub points: Vec<(u64, f64)>,
}

/// What Settings suggests for an extension: hosts, from what their latest
/// scans found, and values its probes read on the hosts asked about.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Suggestions {
    #[serde(default)]
    pub hosts: Vec<HostSuggestion>,
    #[serde(default)]
    pub values: Vec<ValueSuggestion>,
    /// Hosts a probe couldn't read, and why.
    #[serde(default)]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostSuggestion {
    pub ip: std::net::IpAddr,
    /// Why, in words: "port 25575 is listening (java)".
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValueSuggestion {
    /// The setting's name.
    pub setting: String,
    /// The host it was read on.
    pub ip: std::net::IpAddr,
    pub value: String,
}

/// Where a probe comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeSource {
    /// Part of Yggdrasil: readable, never edited.
    BuiltIn,
    /// A file in the server's probes folder.
    Yours,
    /// One of an extension's: readable, changed only in the extension.
    Extension,
}

/// A probe in the list (ADR 0011): a short script the service streams to hosts
/// over SSH. Its script comes with `Request::Probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeInfo {
    /// Its name in the list: a built-in's (`health`, `abom`), or its file's
    /// name without the extension.
    pub id: String,
    pub name: String,
    /// What it's for, in a sentence.
    pub about: String,
    pub source: ProbeSource,
    /// A built-in's job: its timing is that job's, set on the Schedules page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<ygg_core::schedule::SystemJob>,
    /// Its rounds are recorded as runs (the ABOM scan).
    #[serde(default)]
    pub on_runs: bool,
    /// How often its header suggests it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_secs: Option<u64>,
    /// How long it may take on one host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// What runs the script on the host: `sh` or `python3`.
    pub interpreter: String,
    /// Where it runs (yours; a built-in runs on every host, with its job).
    #[serde(default)]
    pub schedule: ygg_core::probe::ProbeSchedule,
    /// The extension it comes with, by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// An extension's probe with no hosts of its own: `schedule`'s hosts and
    /// groups are the extension's.
    #[serde(default)]
    pub extension_hosts: bool,
    /// An extension's probe that only suggests settings: it runs when an admin
    /// opens the extension's Settings, never on a schedule.
    #[serde(default)]
    pub settings_only: bool,
    /// How its last round went (yours; `None` before its first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_round: Option<ygg_core::probe::LastRound>,
    /// Why it can't be used (no header, a syntax error); `None` when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// A probe and its script.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeDetail {
    pub info: ProbeInfo,
    pub script: String,
    /// The latest reading from each of its hosts.
    #[serde(default)]
    pub readings: Vec<ygg_core::probe::Reading>,
}

/// A variable a playbook reads that has no field of its own: `-e name=value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarHelp {
    pub name: String,
    #[serde(default)]
    pub help: String,
}

/// A built-in job for the Schedules page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemScheduleView {
    pub job: ygg_core::schedule::SystemJob,
    pub timing: ygg_core::schedule::SystemTiming,
    /// Unix seconds; `None` when off.
    pub next_fire: Option<u64>,
    pub last_ran: Option<u64>,
    pub running: bool,
}

/// One field of a playbook's run form; its value is passed as `-e name=value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookField {
    /// The variable it sets.
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub help: String,
    /// `text` (the default); `ssh_key`: a choice of the public keys in ~/.ssh;
    /// `choice`: a dropdown of `choices`.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// Needed to run (only checked while the field is shown).
    #[serde(default)]
    pub required: bool,
    /// For `choice`: what can be picked.
    #[serde(default)]
    pub choices: Vec<FieldChoice>,
    /// Shown, and sent, only while another field has one of these values.
    #[serde(default)]
    pub show_if: Option<ShowIf>,
}

/// One option of a `choice` field. In a playbook it can be just the value
/// (`- up`) or `{ value: up, label: Up, help: "docker compose up -d" }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ChoiceInput")]
pub struct FieldChoice {
    /// What the variable is set to.
    pub value: String,
    /// What the dropdown shows (the value when not given).
    pub label: String,
    /// Shown beside it in the dropdown.
    pub help: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ChoiceInput {
    Value(String),
    Full {
        value: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        help: String,
    },
}

impl From<ChoiceInput> for FieldChoice {
    fn from(c: ChoiceInput) -> Self {
        match c {
            ChoiceInput::Value(value) => FieldChoice { label: value.clone(), value, help: String::new() },
            ChoiceInput::Full { value, label, help } => {
                FieldChoice { label: if label.is_empty() { value.clone() } else { label }, value, help }
            }
        }
    }
}

/// `show_if: { field: docker_action, values: [up, down] }`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowIf {
    pub field: String,
    pub values: Vec<String>,
}

impl PlaybookField {
    /// Whether the form shows it, given the other fields' current values.
    pub fn shown(&self, value_of: impl Fn(&str) -> Option<String>) -> bool {
        self.show_if.as_ref().is_none_or(|c| value_of(&c.field).is_some_and(|v| c.values.contains(&v)))
    }
}
/// Longest line either side will accept.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub req: Request,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Hosts,
    Host { ip: IpAddr },
    /// Fails if the host already exists.
    AddHost { host: Host },
    /// Replaces an existing host's details (matched by IP, which can't change).
    UpdateHost { host: Host },
    SetName { ip: IpAddr, name: Option<String> },
    RemoveHost { ip: IpAddr },
    /// Seed YAML text; parsed by the service.
    ImportSeed { yaml: String },
    /// The whole inventory as seed YAML (answered with `Json`, a string).
    ExportSeed,
    /// Ansible `--list` output.
    AnsibleList,
    /// Ansible `--host` output.
    AnsibleHost { host: String },
    /// Latest stored health results.
    Health,
    /// Run checks now (all hosts, one, or the ones in `ips`) and return the fresh results.
    HealthCheck {
        ip: Option<IpAddr>,
        /// Several hosts (the window's selection); used when `ip` isn't given.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ips: Vec<IpAddr>,
    },
    /// A check done elsewhere (health-hosts-fallback.yaml): judged and stored
    /// exactly like the service's own. Answered with the one result.
    HealthReport { ip: IpAddr, report: ygg_core::health::ProbeReport },
    /// Start a playbook or ad-hoc run. Answered with `RunStarted`.
    StartRun(StartRun),
    /// Stream a run's events (replayed from the start), ending with `Finished`.
    FollowRun { id: RunId },
    CancelRun { id: RunId },
    /// Most recent runs first.
    Runs { limit: usize },
    Run { id: RunId },
    /// Playbooks found in the playbook directories.
    Playbooks,
    /// Every probe: the built-ins, then the files in the probes folder.
    Probes,
    /// One probe and its script (`None`: there's no probe by that name).
    Probe { id: String },
    /// Run one of your probes on its hosts now; answered with the readings.
    CheckProbe { id: String },
    /// One of a probe's values on its hosts since `since` (Unix seconds).
    ProbeHistory { id: String, value: String, since: u64 },
    /// Every extension in the extensions folder, loaded or not.
    Extensions,
    /// Every certificate: the watched names and what the hosts' scans found.
    Certs,
    /// Watch a name's certificate (`port` 443 unless given).
    WatchCert { name: String, port: u16 },
    /// Stop watching one.
    UnwatchCert { name: String, port: u16 },
    /// Check every watched name now; answers the list.
    CheckCerts,
    /// Your CA, if one was made, and what it issued.
    Ca,
    /// Make your CA, for these domains only. Refused when there's one.
    CreateCa { name: String, domains: Vec<String> },
    /// Sign a certificate request (PEM) with your CA: every name in it must
    /// be within the CA's domains.
    SignCsr { csr: String },
    /// What one loaded extension's page is drawn from: its manifest, hosts,
    /// settings and its probes' latest readings.
    ExtensionPage { id: String },
    /// An extension's hosts and settings' values, from now on.
    SetExtensionSettings { id: String, settings: ygg_core::extension::ExtensionSettings },
    /// Suggestions for an extension's Settings: hosts from their scans, and
    /// values from its probes, run now on `hosts`.
    ExtensionSuggestions { id: String, hosts: Vec<std::net::IpAddr> },
    /// Checks an extension's folder on this server without adding it.
    CheckExtension { folder: std::path::PathBuf },
    /// Checks an extension's folder on this server and, if it passes, copies it
    /// in (over an earlier version of it).
    AddExtension { folder: std::path::PathBuf },
    /// Removes an extension (kept hidden), with its probes' schedules,
    /// readings and history. Runs stay.
    RemoveExtension { id: String },
    /// Where one of your probes runs.
    SetProbeSchedule { id: String, schedule: ygg_core::probe::ProbeSchedule },
    /// A new probe, saved only if it passes the check (its header, its syntax).
    CreateProbe { id: String, text: String },
    /// One of your probes, changed: saved only if it passes the check, the
    /// version before kept beside it.
    SaveProbe { id: String, text: String },
    /// One of your probes, deleted (kept hidden beside the others), with where
    /// it ran, its readings and its history.
    DeleteProbe { id: String },
    PlaybookDirs,
    SetPlaybookDirs { dirs: Vec<std::path::PathBuf> },
    /// The app status page: service, database, Ansible, file permissions.
    AppStatus,
    Schedules,
    /// Creates (id 0) or replaces a schedule. Answered with `ScheduleSaved`.
    SaveSchedule { schedule: Schedule },
    DeleteSchedule { id: ScheduleId },
    /// Fire it now, whatever its timing (and even when it's off).
    RunScheduleNow { id: ScheduleId },
    /// Every host's latest ABOM, without package lists.
    AbomList,
    /// One host's full ABOM, packages included.
    AbomHost { ip: IpAddr },
    /// Scan now (all hosts, or one), recorded as a run. Answered with the
    /// updated `AbomList`.
    AbomScan {
        ip: Option<IpAddr>,
        /// The run whose playbook asked for it (from `YGG_RUN_ID`).
        #[serde(default)]
        parent: Option<RunId>,
    },
    /// Every host's latest vulnerability check.
    Vulns,
    /// The environment's uptime (24 hours, 7 days, 30 days, a year), each
    /// host's, a 90-day daily strip and the fleet's hourly CPU, memory and
    /// latency over 7 days, from the health check history (the Overview page).
    Trends,
    /// What the health checks from `from` until before `to` (Unix seconds)
    /// missed: by host, with when and why; the checks missed during
    /// maintenance, by run; and the runs that started then and failed.
    MissedChecks { from: u64, to: u64 },
    /// Yggdrasil's own bill of materials: libraries, tools, system.
    AppBom,
    /// Saved defaults for new hosts, and what can be suggested (networks here, who runs this).
    Setup,
    /// Save the defaults for new hosts (`yggdrasil setup`).
    SaveSetup { defaults: ygg_core::setup::SetupDefaults },
    /// Runs whose log, name or limit mentions this text (any case), newest first.
    SearchRuns { text: String },
    /// The built-in jobs (health checks, vulnerability check) with their timings.
    SystemSchedules,
    /// A playbook's text, for editing (only files in the playbook folders).
    ReadPlaybook { path: std::path::PathBuf },
    /// Check a playbook's new text (YAML, then `ansible-playbook --syntax-check`)
    /// and save it if it passes, or anyway with `force`. The previous version is
    /// kept as a hidden `.<name>.previous`.
    SavePlaybook { path: std::path::PathBuf, text: String, force: bool },
    /// Create a playbook in the first of your playbook folders, its file named
    /// from `name` (`ygg_core::playbook_file_name`), if `text` passes the same
    /// check as `SavePlaybook`: it's never saved otherwise. Answered with
    /// `PlaybookCreated`.
    CreatePlaybook { name: String, text: String },
    /// Delete one of your playbooks, keeping it as a hidden `.<name>.deleted`
    /// beside it. Refused for Yggdrasil's own and for one a schedule runs.
    DeletePlaybook { path: std::path::PathBuf },
    /// Change a built-in job's timing.
    SaveSystemSchedule { job: ygg_core::schedule::SystemJob, timing: ygg_core::schedule::SystemTiming },
    /// Check now (one host, several, or all): an ABOM scan, then OSV.dev and
    /// Fedora's advisories; recorded as a run. Answered with `Vulns` for the
    /// hosts checked. `ip` for one host, `ips` for several, neither for all.
    VulnCheck {
        ip: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ips: Vec<IpAddr>,
    },
    /// Every host the ABOM found Docker on, with its containers and Compose projects.
    Docker,
    /// Stop remembering a Compose project that's down (no containers left).
    ForgetCompose { ip: IpAddr, project: String },
    /// What health-docker-containers.yaml found about a host's running images
    /// (replaces the last check; scans keep it).
    DockerImages { ip: IpAddr, checks: Vec<ygg_core::docker::ImageCheck> },
    /// Every accepted risk, the expired ones too. Answered with `Accepted`.
    Accepted,
    /// Accept a risk on one host, a group or every host (replacing one with the
    /// same scope and key), for `days` or until taken back. `key` is as in
    /// `ygg_core::accept`; `what` says what it is for people. A group's or every
    /// host's covers internet-facing hosts only with `internet_facing`. Answered
    /// with the updated `Accepted`.
    Accept {
        scope: ygg_core::accept::Scope,
        key: String,
        what: String,
        reason: Option<String>,
        days: Option<u32>,
        #[serde(default)]
        internet_facing: bool,
    },
    /// Take an accepted risk back, so it alerts again. Answered with `Accepted`.
    Unaccept { scope: ygg_core::accept::Scope, key: String },
    /// Sent by `yggdrasil bridge`, and only as a connection's first line: the SSH
    /// key sshd accepted for the device on the other end (`TYPE BASE64`). The
    /// service answers with `Hello` (who and what role) or an error, and from
    /// then on treats the connection as that device. Never accepted later on a
    /// connection, so a device can't name itself.
    Hello { key: String },
    /// Who this connection is: answered with `Me`.
    WhoAmI,
    /// The public keys (`.pub` names) in the service account's `~/.ssh`: what
    /// Add host and Install SSH key offer.
    SshKeys,
    /// The devices allowed to connect. Answered with `Devices`.
    Devices,
    /// Allow a new device (only on the server itself). `key` is its SSH public
    /// key as in a `.pub` file. Answered with `Devices`.
    AddDevice { name: String, role: ygg_core::device::Role, key: String },
    /// Change a device's role. Answered with `Devices`.
    SetDeviceRole { name: String, role: ygg_core::device::Role },
    /// Stop allowing a device; its open connections are closed. Answered with `Devices`.
    RemoveDevice { name: String },
    /// Yggdrasil's own SSH key and which hosts log in with it. Answered with `FleetKey`.
    FleetKey,
    /// Make Yggdrasil's key, when it has none yet. Answered with `FleetKey`.
    MakeFleetKey,
    /// Add Yggdrasil's key to these hosts, check that it signs in, and use it
    /// for them from then on; makes the key first if there's none. The first
    /// sign-in uses `password` when given (used once, never stored), otherwise
    /// each host's current key. With `via`, it signs in as that account (with
    /// `password`) and uses sudo to add the key for root, lets root sign in with
    /// a key only, and switches the host to root. Answered with `RunStarted`.
    InstallFleetKey {
        ips: Vec<IpAddr>,
        #[serde(default)]
        password: Option<Password>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<String>,
    },
    /// Make the next key and move every host on the current one onto it, taking
    /// the old key off each as it goes. Hosts that don't answer keep the old key
    /// until they next do. With a rotation unfinished, carries on with it
    /// instead. Answered with `RunStarted`.
    RotateFleetKey,
    /// The SSH host keys a host offers, and which of them the server already
    /// trusts. Answered with `HostKeys`.
    ScanHostKey { ip: IpAddr },
    /// Trust the host key with this fingerprint for `ip`, after you've compared
    /// it with the host's own. Never replaces a different key already trusted
    /// for it. Answered with `HostKeys`.
    TrustHostKey { ip: IpAddr, fingerprint: String },
    /// Which addresses in an IPv4 range (`ygg_core::hostkey::scan_addresses`)
    /// answer SSH on port 22, each with its name, host keys and whether it's
    /// added. Trusts and stores nothing. Answered with `NetworkScan`.
    ScanNetwork { range: String },
}

/// What a request needs from the connection that sends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Any device.
    Read,
    /// Operators and admins.
    Operate,
    /// Admins.
    Admin,
    /// Only processes on the server itself (the local socket): Ansible's inventory
    /// lookups, the playbook callbacks, adding devices. Never from a device.
    ServerOnly,
}

impl Request {
    /// What it takes to send this. Every request is listed, so a new one can't
    /// be added without deciding.
    pub fn access(&self) -> Access {
        use Access::*;
        match self {
            Request::Ping
            | Request::Hosts
            | Request::Host { .. }
            | Request::Health
            | Request::Runs { .. }
            | Request::Run { .. }
            | Request::FollowRun { .. }
            | Request::Playbooks
            | Request::Probes
            | Request::Probe { .. }
            | Request::ProbeHistory { .. }
            | Request::Extensions
            | Request::Certs
            | Request::Ca
            | Request::ExtensionPage { .. }
            | Request::PlaybookDirs
            | Request::AppStatus
            | Request::Schedules
            | Request::AbomList
            | Request::AbomHost { .. }
            | Request::Vulns
            | Request::Trends
            | Request::MissedChecks { .. }
            | Request::AppBom
            | Request::Setup
            | Request::SearchRuns { .. }
            | Request::SystemSchedules
            | Request::ReadPlaybook { .. }
            | Request::Docker
            | Request::Accepted
            | Request::WhoAmI
            | Request::SshKeys
            | Request::FleetKey => Read,
            // Running what's there: playbooks (not ad-hoc commands), checks and scans.
            Request::StartRun(StartRun { kind: RunKind::AdHoc { .. }, .. }) => Admin,
            Request::StartRun(_)
            | Request::HealthCheck { .. }
            | Request::CancelRun { .. }
            | Request::RunScheduleNow { .. }
            | Request::CheckProbe { .. }
            | Request::CheckCerts
            | Request::VulnCheck { .. } => Operate,
            // A scan a playbook asks for (it names its run) is the playbook's callback.
            Request::AbomScan { parent: Some(_), .. } => ServerOnly,
            // Extensions are added on the server itself, from a folder there.
            Request::CheckExtension { .. } | Request::AddExtension { .. } | Request::RemoveExtension { .. } => ServerOnly,
            Request::AbomScan { parent: None, .. } => Operate,
            Request::AddHost { .. }
            | Request::UpdateHost { .. }
            | Request::SetName { .. }
            | Request::RemoveHost { .. }
            | Request::ImportSeed { .. }
            | Request::ExportSeed
            | Request::SetPlaybookDirs { .. }
            | Request::SetProbeSchedule { .. }
            | Request::SetExtensionSettings { .. }
            | Request::ExtensionSuggestions { .. }
            | Request::CreateProbe { .. }
            | Request::SaveProbe { .. }
            | Request::DeleteProbe { .. }
            | Request::SaveSchedule { .. }
            | Request::DeleteSchedule { .. }
            | Request::SavePlaybook { .. }
            | Request::CreatePlaybook { .. }
            | Request::DeletePlaybook { .. }
            | Request::WatchCert { .. }
            | Request::UnwatchCert { .. }
            | Request::CreateCa { .. }
            | Request::SignCsr { .. }
            | Request::SaveSystemSchedule { .. }
            | Request::SaveSetup { .. }
            | Request::ForgetCompose { .. }
            | Request::Accept { .. }
            | Request::Unaccept { .. }
            | Request::Devices
            | Request::SetDeviceRole { .. }
            | Request::RemoveDevice { .. }
            // Yggdrasil's key logs in as root on most hosts; a host's key is what
            // stands between the server and an impostor.
            | Request::MakeFleetKey
            | Request::InstallFleetKey { .. }
            | Request::RotateFleetKey
            | Request::ScanHostKey { .. }
            | Request::TrustHostKey { .. }
            | Request::ScanNetwork { .. } => Admin,
            // Results that only the server's own playbooks report, Ansible's
            // inventory, the bridge's greeting, and new credentials.
            Request::AnsibleList
            | Request::AnsibleHost { .. }
            | Request::HealthReport { .. }
            | Request::DockerImages { .. }
            | Request::Hello { .. }
            | Request::AddDevice { .. } => ServerOnly,
        }
    }
}

/// Whether a connection with this role may send a request needing `access`.
/// (A connection on the server's own socket has no role: it may send anything.)
pub fn role_allows(role: ygg_core::device::Role, access: Access) -> bool {
    use ygg_core::device::Role;
    match access {
        Access::Read => true,
        Access::Operate => role >= Role::Operator,
        Access::Admin => role == Role::Admin,
        Access::ServerOnly => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Response {
    Pong {
        version: String,
        protocol: u32,
        /// Fingerprint of the source the service was built from.
        #[serde(default)]
        build: String,
    },
    Hosts(Vec<Host>),
    Host(Option<Host>),
    Removed(bool),
    Imported(ImportSummary),
    Json(serde_json::Value),
    Health(Vec<HostHealth>),
    RunStarted(RunId),
    RunEvent(RunEvent),
    Runs(Vec<RunRecord>),
    Run(Option<RunRecord>),
    Playbooks(Vec<PlaybookInfo>),
    Probes(Vec<ProbeInfo>),
    Probe(Option<Box<ProbeDetail>>),
    Readings(Vec<ygg_core::probe::Reading>),
    ProbeHistory(Vec<ygg_core::probe::Point>),
    /// A probe saved (`problems` empty) or not, with what the check found.
    ProbeSaved { problems: Vec<String> },
    Extensions(Vec<ExtensionInfo>),
    Certs(CertList),
    Ca(CaStatus),
    Signed(SignedCert),
    ExtensionPage(Option<Box<ExtensionPage>>),
    ExtensionSuggestions(Suggestions),
    /// An extension's folder checked (and added, for `AddExtension`, when
    /// `problems` is empty): its id when its manifest named one.
    ExtensionChecked { id: Option<String>, problems: Vec<String> },
    PlaybookDirs(Vec<std::path::PathBuf>),
    AppStatus(Box<AppStatus>),
    Schedules(Vec<ScheduleView>),
    ScheduleSaved(ScheduleId),
    AbomList(Vec<AbomSummary>),
    Vulns(Vec<ygg_core::vuln::HostVulns>),
    Trends(Box<ygg_core::history::Trends>),
    MissedChecks(Box<ygg_core::missed::Missed>),
    AppBom(Box<ygg_core::appbom::AppBom>),
    Setup(ygg_core::setup::SetupInfo),
    RunIds(Vec<RunId>),
    SystemSchedules(Vec<SystemScheduleView>),
    PlaybookText(String),
    /// Whether it was saved, and what the check found.
    PlaybookSaved { saved: bool, problems: Vec<String> },
    /// The new playbook's file, or the problems that kept it from being saved.
    PlaybookCreated { path: Option<std::path::PathBuf>, problems: Vec<String> },
    Abom(Option<Box<Abom>>),
    Docker(Vec<ygg_core::docker::DockerHost>),
    Accepted(Vec<ygg_core::accept::Acceptance>),
    /// The bridge's greeting accepted: the device and its role.
    Hello { device: String, role: ygg_core::device::Role },
    /// Who a connection is: a device and its role, or (no device) the server
    /// itself, which may do anything.
    Me { device: Option<String>, role: ygg_core::device::Role },
    SshKeys(Vec<String>),
    Devices(Vec<ygg_core::device::Device>),
    FleetKey(FleetStatus),
    HostKeys(HostKeyScan),
    NetworkScan(NetworkScan),
    Done,
    Error(String),
}

/// Yggdrasil's own key, as a window shows it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FleetStatus {
    /// `None`: it has no key yet.
    pub key: Option<KeyInfo>,
    /// While a rotation is under way: the key being replaced.
    pub previous: Option<KeyInfo>,
    /// The private key's path on the server (what a host's `ssh_key` is when
    /// it logs in with it).
    #[serde(default)]
    pub path: Option<std::path::PathBuf>,
    /// Hosts that log in with it.
    pub on_key: Vec<IpAddr>,
    /// Hosts still on the previous key: each moves over when it next answers.
    pub waiting: Vec<IpAddr>,
    /// Hosts on some other key (or none).
    pub other: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub name: String,
    /// `SHA256:…`, as `ssh-keygen -l` shows it.
    pub fingerprint: String,
    /// Unix seconds; 0 when not known.
    pub created_at: u64,
}

/// What a host's SSH server offered, and what the server already trusts for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostKeyScan {
    pub ip: IpAddr,
    /// One per key type, the strongest first.
    pub offered: Vec<HostKeyOffer>,
    /// Fingerprints already in the server's known_hosts for this host.
    pub trusted: Vec<String>,
}

/// What a network scan found: how many addresses it tried, and each one that
/// answered on port 22, in address order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkScan {
    pub range: String,
    pub addresses: u32,
    pub found: Vec<FoundHost>,
}

/// One machine a network scan found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoundHost {
    pub ip: IpAddr,
    /// Its name from the server's resolver (/etc/hosts, DNS), if it has one.
    #[serde(default)]
    pub name: Option<String>,
    /// One per key type, the strongest first; none when it didn't answer as SSH.
    #[serde(default)]
    pub offered: Vec<HostKeyOffer>,
    /// Fingerprints already in the server's known_hosts for it.
    #[serde(default)]
    pub trusted: Vec<String>,
    /// In the inventory already.
    #[serde(default)]
    pub added: bool,
    /// The server itself.
    #[serde(default)]
    pub this_server: bool,
    /// Port 22 answered, but not as SSH (or its keys couldn't be read).
    #[serde(default)]
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyOffer {
    /// `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`.
    pub kind: String,
    /// `SHA256:…`
    pub fingerprint: String,
}

/// What `Client::accept` sends: a risk to accept, where, for how long and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept {
    pub scope: ygg_core::accept::Scope,
    pub key: String,
    pub what: String,
    pub reason: Option<String>,
    /// `None`: until taken back.
    pub days: Option<u32>,
    /// A group's or every host's covers internet-facing hosts too.
    pub internet_facing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportSummary {
    pub added: usize,
    pub updated: usize,
    pub groups: usize,
    pub unnamed: Vec<IpAddr>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "unable to reach the Yggdrasil service at {path} ({source}).\n\
         To manage a Yggdrasil server from here, save it first: `yggdrasil servers add <name> ratatoskr@<server>` \
         (or the window's Servers page). On the server itself, run commands as the service's account: \
         `sudo yggdrasil-admin <command>` (start the service first if needed: `systemctl start yggdrasild`)."
    )]
    NotRunning { path: String, source: std::io::Error },
    #[error("talking to the service: {0}")]
    Io(#[from] std::io::Error),
    #[error("bad message from the service: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("the service closed the connection")]
    Closed,
    #[error("message longer than {MAX_LINE} bytes")]
    TooLong,
    #[error("{0}")]
    Service(String),
    #[error("unexpected response from the service: {0}")]
    Unexpected(String),
    /// Reaching a server through `ssh` failed; said in plain words.
    #[error("{0}")]
    Ssh(String),
    /// The server turned this device away (its key, or the server's host key):
    /// said in plain words. Trying again won't help until something changes.
    #[error("{0}")]
    SshRefused(String),
    #[error("{0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Reads one `\n`-terminated line of at most [`MAX_LINE`] bytes.
/// `Ok(None)` means clean EOF before any bytes.
pub fn read_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = reader.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        return Err(if n > MAX_LINE { Error::TooLong } else { Error::Closed });
    }
    buf.pop();
    Ok(Some(buf))
}

/// How long an answer may take before it's a hang (health checks across many
/// hosts take a while). Following a run waits for ever.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(180);

/// Blocking client. Cheap to create; one per command is fine.
pub struct Client {
    reader: BufReader<Box<dyn Read + Send>>,
    /// `None` once dropped (closing it tells the far end we're done).
    writer: Option<Box<dyn Write + Send>>,
    /// The reader's wait, in milliseconds (0 = for ever).
    timeout_ms: Arc<AtomicU64>,
    /// The `ssh` process, when the service is on a server.
    ssh: Option<SshChild>,
}

struct SshChild {
    child: Child,
    stderr: Option<ChildStderr>,
    server: SshServer,
}

impl Client {
    /// The service on this computer.
    pub fn connect(socket: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket).map_err(|source| Error::NotRunning {
            path: socket.display().to_string(),
            source,
        })?;
        let timeout_ms = Arc::new(AtomicU64::new(ANSWER_TIMEOUT.as_millis() as u64));
        let reader: Box<dyn Read + Send> = Box::new(TimedRead { inner: stream.try_clone()?, timeout_ms: timeout_ms.clone() });
        Ok(Self { reader: BufReader::new(reader), writer: Some(Box::new(stream)), timeout_ms, ssh: None })
    }

    /// The service wherever `target` says: this computer, or a server through `ssh`.
    pub fn open(target: &Target) -> Result<Self> {
        match target {
            Target::Local(socket) => Self::connect(socket),
            Target::Ssh(server) => {
                let mut cmd = server.command(control_dir().as_deref()).map_err(Error::Config)?;
                let mut child = cmd.spawn().map_err(|e| Error::Ssh(format!("can't start ssh ({e}); is OpenSSH installed?")))?;
                let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                    let _ = child.kill();
                    return Err(Error::Ssh("ssh started without its pipes".into()));
                };
                let timeout_ms = Arc::new(AtomicU64::new(ANSWER_TIMEOUT.as_millis() as u64));
                let reader: Box<dyn Read + Send> = Box::new(TimedRead { inner: stdout, timeout_ms: timeout_ms.clone() });
                let stderr = child.stderr.take();
                Ok(Self {
                    reader: BufReader::new(reader),
                    writer: Some(Box::new(stdin)),
                    timeout_ms,
                    ssh: Some(SshChild { child, stderr, server: server.clone() }),
                })
            }
        }
    }

    fn send(&mut self, req: Request) -> Result<()> {
        let mut line = serde_json::to_vec(&Envelope { v: PROTOCOL_VERSION, req })?;
        line.push(b'\n');
        let w = self.writer.as_mut().ok_or(Error::Closed)?;
        let sent = w.write_all(&line).and_then(|()| w.flush());
        sent.map_err(|e| self.ssh_failure().unwrap_or(Error::Io(e)))
    }

    fn receive(&mut self) -> Result<Vec<u8>> {
        match read_line(&mut self.reader) {
            Ok(Some(line)) => Ok(line),
            Ok(None) => Err(self.ssh_failure().unwrap_or(Error::Closed)),
            Err(e) => Err(self.ssh_failure().unwrap_or(e)),
        }
    }

    /// When the connection broke because `ssh` did: what it said, in plain words.
    fn ssh_failure(&mut self) -> Option<Error> {
        let ssh = self.ssh.as_mut()?;
        // Give it a moment to finish and say why.
        let deadline = Instant::now() + Duration::from_secs(3);
        while ssh.child.try_wait().ok()?.is_none() {
            if Instant::now() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut said = String::new();
        if let Some(mut e) = ssh.stderr.take() {
            let _ = e.by_ref().take(64 * 1024).read_to_string(&mut said);
        }
        (!said.trim().is_empty()).then(|| {
            let plain = explain_ssh(&said, &ssh.server);
            if transport::refused(&said) { Error::SshRefused(plain) } else { Error::Ssh(plain) }
        })
    }

    pub fn call(&mut self, req: Request) -> Result<Response> {
        self.send(req)?;
        let reply = self.receive()?;
        match serde_json::from_slice(&reply)? {
            Response::Error(msg) => Err(Error::Service(msg)),
            other => Ok(other),
        }
    }

    // ---- typed helpers ----

    pub fn ping(&mut self) -> Result<(String, u32)> {
        match self.call(Request::Ping)? {
            Response::Pong { version, protocol, .. } => Ok((version, protocol)),
            other => Err(unexpected(other)),
        }
    }

    pub fn hosts(&mut self) -> Result<Vec<Host>> {
        match self.call(Request::Hosts)? {
            Response::Hosts(h) => Ok(h),
            other => Err(unexpected(other)),
        }
    }

    pub fn host(&mut self, ip: IpAddr) -> Result<Option<Host>> {
        match self.call(Request::Host { ip })? {
            Response::Host(h) => Ok(h),
            other => Err(unexpected(other)),
        }
    }

    pub fn update_host(&mut self, host: Host) -> Result<()> {
        self.done(Request::UpdateHost { host })
    }

    pub fn add_host(&mut self, host: Host) -> Result<()> {
        self.done(Request::AddHost { host })
    }

    pub fn set_name(&mut self, ip: IpAddr, name: Option<String>) -> Result<Host> {
        self.done(Request::SetName { ip, name })?;
        self.host(ip)?.ok_or_else(|| Error::Service(format!("no host {ip}")))
    }

    pub fn remove_host(&mut self, ip: IpAddr) -> Result<bool> {
        match self.call(Request::RemoveHost { ip })? {
            Response::Removed(b) => Ok(b),
            other => Err(unexpected(other)),
        }
    }

    pub fn export_seed(&mut self) -> Result<String> {
        match self.call(Request::ExportSeed)? {
            Response::Json(serde_json::Value::String(yaml)) => Ok(yaml),
            other => Err(unexpected(other)),
        }
    }

    pub fn import_seed(&mut self, yaml: String) -> Result<ImportSummary> {
        match self.call(Request::ImportSeed { yaml })? {
            Response::Imported(s) => Ok(s),
            other => Err(unexpected(other)),
        }
    }

    pub fn ansible_list(&mut self) -> Result<serde_json::Value> {
        self.json(Request::AnsibleList)
    }

    pub fn ansible_host(&mut self, host: String) -> Result<serde_json::Value> {
        self.json(Request::AnsibleHost { host })
    }

    pub fn health(&mut self) -> Result<Vec<HostHealth>> {
        match self.call(Request::Health)? {
            Response::Health(h) => Ok(h),
            other => Err(unexpected(other)),
        }
    }

    pub fn health_report(&mut self, ip: IpAddr, report: ygg_core::health::ProbeReport) -> Result<Vec<HostHealth>> {
        match self.call(Request::HealthReport { ip, report })? {
            Response::Health(h) => Ok(h),
            other => Err(unexpected(other)),
        }
    }

    pub fn health_check(&mut self, ip: Option<IpAddr>) -> Result<Vec<HostHealth>> {
        self.health_check_hosts(ip.into_iter().collect())
    }

    /// Checks these hosts now (every host when the list is empty).
    pub fn health_check_hosts(&mut self, ips: Vec<IpAddr>) -> Result<Vec<HostHealth>> {
        match self.call(Request::HealthCheck { ip: None, ips })? {
            Response::Health(h) => Ok(h),
            other => Err(unexpected(other)),
        }
    }

    pub fn start_run(&mut self, start: StartRun) -> Result<RunId> {
        match self.call(Request::StartRun(start))? {
            Response::RunStarted(id) => Ok(id),
            other => Err(unexpected(other)),
        }
    }

    /// Streams a run's events to `on_event` until it finishes, then returns the
    /// final record. Works for finished runs too (replays the stored log).
    pub fn follow_run(
        &mut self,
        id: RunId,
        mut on_event: impl FnMut(&RunEvent),
    ) -> Result<RunRecord> {
        // A task can legitimately be silent for a long time (package upgrades).
        self.timeout_ms.store(0, Ordering::Relaxed);
        self.send(Request::FollowRun { id })?;
        loop {
            let reply = self.receive()?;
            match serde_json::from_slice(&reply)? {
                Response::RunEvent(RunEvent::Finished { record }) => {
                    on_event(&RunEvent::Finished { record: record.clone() });
                    return Ok(record);
                }
                Response::RunEvent(ev) => on_event(&ev),
                Response::Error(msg) => return Err(Error::Service(msg)),
                other => return Err(unexpected(other)),
            }
        }
    }

    pub fn cancel_run(&mut self, id: RunId) -> Result<()> {
        self.done(Request::CancelRun { id })
    }

    pub fn runs(&mut self, limit: usize) -> Result<Vec<RunRecord>> {
        match self.call(Request::Runs { limit })? {
            Response::Runs(r) => Ok(r),
            other => Err(unexpected(other)),
        }
    }

    pub fn run(&mut self, id: RunId) -> Result<Option<RunRecord>> {
        match self.call(Request::Run { id })? {
            Response::Run(r) => Ok(r),
            other => Err(unexpected(other)),
        }
    }

    pub fn playbooks(&mut self) -> Result<Vec<PlaybookInfo>> {
        match self.call(Request::Playbooks)? {
            Response::Playbooks(p) => Ok(p),
            other => Err(unexpected(other)),
        }
    }

    pub fn probes(&mut self) -> Result<Vec<ProbeInfo>> {
        match self.call(Request::Probes)? {
            Response::Probes(p) => Ok(p),
            other => Err(unexpected(other)),
        }
    }

    pub fn probe(&mut self, id: String) -> Result<Option<ProbeDetail>> {
        match self.call(Request::Probe { id })? {
            Response::Probe(p) => Ok(p.map(|p| *p)),
            other => Err(unexpected(other)),
        }
    }

    pub fn check_probe(&mut self, id: String) -> Result<Vec<ygg_core::probe::Reading>> {
        match self.call(Request::CheckProbe { id })? {
            Response::Readings(r) => Ok(r),
            other => Err(unexpected(other)),
        }
    }

    pub fn probe_history(&mut self, id: String, value: String, since: u64) -> Result<Vec<ygg_core::probe::Point>> {
        match self.call(Request::ProbeHistory { id, value, since })? {
            Response::ProbeHistory(p) => Ok(p),
            other => Err(unexpected(other)),
        }
    }

    /// Creates (`create`) or saves a probe; the check's problems, empty when it was saved.
    pub fn save_probe(&mut self, id: String, text: String, create: bool) -> Result<Vec<String>> {
        let req = if create { Request::CreateProbe { id, text } } else { Request::SaveProbe { id, text } };
        match self.call(req)? {
            Response::ProbeSaved { problems } => Ok(problems),
            other => Err(unexpected(other)),
        }
    }

    pub fn certs(&mut self) -> Result<CertList> {
        match self.call(Request::Certs)? {
            Response::Certs(list) => Ok(list),
            other => Err(unexpected(other)),
        }
    }

    pub fn watch_cert(&mut self, w: &ygg_core::cert::Watched) -> Result<()> {
        match self.call(Request::WatchCert { name: w.name.clone(), port: w.port })? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn unwatch_cert(&mut self, w: &ygg_core::cert::Watched) -> Result<()> {
        match self.call(Request::UnwatchCert { name: w.name.clone(), port: w.port })? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn check_certs(&mut self) -> Result<CertList> {
        match self.call(Request::CheckCerts)? {
            Response::Certs(list) => Ok(list),
            other => Err(unexpected(other)),
        }
    }

    pub fn ca(&mut self) -> Result<CaStatus> {
        match self.call(Request::Ca)? {
            Response::Ca(status) => Ok(status),
            other => Err(unexpected(other)),
        }
    }

    pub fn create_ca(&mut self, name: &str, domains: &[String]) -> Result<CaStatus> {
        match self.call(Request::CreateCa { name: name.to_owned(), domains: domains.to_vec() })? {
            Response::Ca(status) => Ok(status),
            other => Err(unexpected(other)),
        }
    }

    pub fn sign_csr(&mut self, csr: &str) -> Result<SignedCert> {
        match self.call(Request::SignCsr { csr: csr.to_owned() })? {
            Response::Signed(signed) => Ok(signed),
            other => Err(unexpected(other)),
        }
    }

    pub fn extensions(&mut self) -> Result<Vec<ExtensionInfo>> {
        match self.call(Request::Extensions)? {
            Response::Extensions(list) => Ok(list),
            other => Err(unexpected(other)),
        }
    }

    /// Checks (or, with `add`, adds) an extension's folder: its id and the check's problems.
    pub fn check_extension(&mut self, folder: std::path::PathBuf, add: bool) -> Result<(Option<String>, Vec<String>)> {
        let req = if add { Request::AddExtension { folder } } else { Request::CheckExtension { folder } };
        match self.call(req)? {
            Response::ExtensionChecked { id, problems } => Ok((id, problems)),
            other => Err(unexpected(other)),
        }
    }

    pub fn extension_page(&mut self, id: String) -> Result<Option<ExtensionPage>> {
        match self.call(Request::ExtensionPage { id })? {
            Response::ExtensionPage(page) => Ok(page.map(|p| *p)),
            other => Err(unexpected(other)),
        }
    }

    pub fn set_extension_settings(&mut self, id: String, settings: ygg_core::extension::ExtensionSettings) -> Result<()> {
        match self.call(Request::SetExtensionSettings { id, settings })? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn extension_suggestions(&mut self, id: String, hosts: Vec<std::net::IpAddr>) -> Result<Suggestions> {
        match self.call(Request::ExtensionSuggestions { id, hosts })? {
            Response::ExtensionSuggestions(s) => Ok(s),
            other => Err(unexpected(other)),
        }
    }

    pub fn remove_extension(&mut self, id: String) -> Result<()> {
        match self.call(Request::RemoveExtension { id })? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn delete_probe(&mut self, id: String) -> Result<()> {
        match self.call(Request::DeleteProbe { id })? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn set_probe_schedule(&mut self, id: String, schedule: ygg_core::probe::ProbeSchedule) -> Result<()> {
        match self.call(Request::SetProbeSchedule { id, schedule })? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn playbook_dirs(&mut self) -> Result<Vec<std::path::PathBuf>> {
        match self.call(Request::PlaybookDirs)? {
            Response::PlaybookDirs(d) => Ok(d),
            other => Err(unexpected(other)),
        }
    }

    pub fn set_playbook_dirs(&mut self, dirs: Vec<std::path::PathBuf>) -> Result<()> {
        self.done(Request::SetPlaybookDirs { dirs })
    }

    pub fn schedules(&mut self) -> Result<Vec<ScheduleView>> {
        match self.call(Request::Schedules)? {
            Response::Schedules(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn save_schedule(&mut self, schedule: Schedule) -> Result<ScheduleId> {
        match self.call(Request::SaveSchedule { schedule })? {
            Response::ScheduleSaved(id) => Ok(id),
            other => Err(unexpected(other)),
        }
    }

    pub fn delete_schedule(&mut self, id: ScheduleId) -> Result<()> {
        self.done(Request::DeleteSchedule { id })
    }

    pub fn run_schedule_now(&mut self, id: ScheduleId) -> Result<()> {
        self.done(Request::RunScheduleNow { id })
    }

    pub fn abom_list(&mut self) -> Result<Vec<AbomSummary>> {
        match self.call(Request::AbomList)? {
            Response::AbomList(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn abom_host(&mut self, ip: IpAddr) -> Result<Option<Abom>> {
        match self.call(Request::AbomHost { ip })? {
            Response::Abom(a) => Ok(a.map(|b| *b)),
            other => Err(unexpected(other)),
        }
    }

    pub fn abom_scan(&mut self, ip: Option<IpAddr>, parent: Option<RunId>) -> Result<Vec<AbomSummary>> {
        match self.call(Request::AbomScan { ip, parent })? {
            Response::AbomList(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn trends(&mut self) -> Result<ygg_core::history::Trends> {
        match self.call(Request::Trends)? {
            Response::Trends(t) => Ok(*t),
            other => Err(unexpected(other)),
        }
    }

    pub fn missed_checks(&mut self, from: u64, to: u64) -> Result<ygg_core::missed::Missed> {
        match self.call(Request::MissedChecks { from, to })? {
            Response::MissedChecks(m) => Ok(*m),
            other => Err(unexpected(other)),
        }
    }

    pub fn vulns(&mut self) -> Result<Vec<ygg_core::vuln::HostVulns>> {
        match self.call(Request::Vulns)? {
            Response::Vulns(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn read_playbook(&mut self, path: std::path::PathBuf) -> Result<String> {
        match self.call(Request::ReadPlaybook { path })? {
            Response::PlaybookText(t) => Ok(t),
            other => Err(unexpected(other)),
        }
    }

    /// `(saved, problems)`.
    pub fn save_playbook(&mut self, path: std::path::PathBuf, text: String, force: bool) -> Result<(bool, Vec<String>)> {
        match self.call(Request::SavePlaybook { path, text, force })? {
            Response::PlaybookSaved { saved, problems } => Ok((saved, problems)),
            other => Err(unexpected(other)),
        }
    }

    /// The new playbook's file, or the problems that kept it from being saved.
    pub fn create_playbook(&mut self, name: String, text: String) -> Result<std::result::Result<std::path::PathBuf, Vec<String>>> {
        match self.call(Request::CreatePlaybook { name, text })? {
            Response::PlaybookCreated { path: Some(path), .. } => Ok(Ok(path)),
            Response::PlaybookCreated { path: None, problems } => Ok(Err(problems)),
            other => Err(unexpected(other)),
        }
    }

    pub fn delete_playbook(&mut self, path: std::path::PathBuf) -> Result<()> {
        self.done(Request::DeletePlaybook { path })
    }

    pub fn system_schedules(&mut self) -> Result<Vec<SystemScheduleView>> {
        match self.call(Request::SystemSchedules)? {
            Response::SystemSchedules(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn save_system_schedule(&mut self, job: ygg_core::schedule::SystemJob, timing: ygg_core::schedule::SystemTiming) -> Result<()> {
        self.done(Request::SaveSystemSchedule { job, timing })
    }

    pub fn search_runs(&mut self, text: &str) -> Result<Vec<RunId>> {
        match self.call(Request::SearchRuns { text: text.to_owned() })? {
            Response::RunIds(ids) => Ok(ids),
            other => Err(unexpected(other)),
        }
    }

    pub fn setup(&mut self) -> Result<ygg_core::setup::SetupInfo> {
        match self.call(Request::Setup)? {
            Response::Setup(s) => Ok(s),
            other => Err(unexpected(other)),
        }
    }

    pub fn save_setup(&mut self, defaults: ygg_core::setup::SetupDefaults) -> Result<()> {
        self.done(Request::SaveSetup { defaults })
    }

    pub fn app_bom(&mut self) -> Result<ygg_core::appbom::AppBom> {
        match self.call(Request::AppBom)? {
            Response::AppBom(b) => Ok(*b),
            other => Err(unexpected(other)),
        }
    }

    /// Checks these hosts; every host when `hosts` is empty.
    pub fn vuln_check(&mut self, hosts: &[IpAddr]) -> Result<Vec<ygg_core::vuln::HostVulns>> {
        let (ip, ips) = ygg_core::run::scan_fields((!hosts.is_empty()).then_some(hosts));
        match self.call(Request::VulnCheck { ip, ips })? {
            Response::Vulns(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn docker(&mut self) -> Result<Vec<ygg_core::docker::DockerHost>> {
        match self.call(Request::Docker)? {
            Response::Docker(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn accepted(&mut self) -> Result<Vec<ygg_core::accept::Acceptance>> {
        match self.call(Request::Accepted)? {
            Response::Accepted(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn accept(&mut self, a: Accept) -> Result<Vec<ygg_core::accept::Acceptance>> {
        let Accept { scope, key, what, reason, days, internet_facing } = a;
        match self.call(Request::Accept { scope, key, what, reason, days, internet_facing })? {
            Response::Accepted(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    pub fn unaccept(&mut self, scope: ygg_core::accept::Scope, key: &str) -> Result<Vec<ygg_core::accept::Acceptance>> {
        match self.call(Request::Unaccept { scope, key: key.to_owned() })? {
            Response::Accepted(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    /// Who this connection is (a device and its role, or the server itself).
    pub fn who_am_i(&mut self) -> Result<(Option<String>, ygg_core::device::Role)> {
        match self.call(Request::WhoAmI)? {
            Response::Me { device, role } => Ok((device, role)),
            other => Err(unexpected(other)),
        }
    }

    /// The public keys in the service account's `~/.ssh`, by name.
    pub fn ssh_keys(&mut self) -> Result<Vec<String>> {
        match self.call(Request::SshKeys)? {
            Response::SshKeys(k) => Ok(k),
            other => Err(unexpected(other)),
        }
    }

    pub fn devices(&mut self) -> Result<Vec<ygg_core::device::Device>> {
        self.devices_after(Request::Devices)
    }

    pub fn add_device(&mut self, name: &str, role: ygg_core::device::Role, key: &str) -> Result<Vec<ygg_core::device::Device>> {
        self.devices_after(Request::AddDevice { name: name.to_owned(), role, key: key.to_owned() })
    }

    pub fn set_device_role(&mut self, name: &str, role: ygg_core::device::Role) -> Result<Vec<ygg_core::device::Device>> {
        self.devices_after(Request::SetDeviceRole { name: name.to_owned(), role })
    }

    pub fn remove_device(&mut self, name: &str) -> Result<Vec<ygg_core::device::Device>> {
        self.devices_after(Request::RemoveDevice { name: name.to_owned() })
    }

    fn devices_after(&mut self, req: Request) -> Result<Vec<ygg_core::device::Device>> {
        match self.call(req)? {
            Response::Devices(d) => Ok(d),
            other => Err(unexpected(other)),
        }
    }

    /// Yggdrasil's own key, and which hosts log in with it.
    pub fn fleet_key(&mut self) -> Result<FleetStatus> {
        self.fleet_after(Request::FleetKey)
    }

    pub fn make_fleet_key(&mut self) -> Result<FleetStatus> {
        self.fleet_after(Request::MakeFleetKey)
    }

    fn fleet_after(&mut self, req: Request) -> Result<FleetStatus> {
        match self.call(req)? {
            Response::FleetKey(s) => Ok(s),
            other => Err(unexpected(other)),
        }
    }

    /// Starts putting Yggdrasil's key on `ips`; the first login uses `password`
    /// when given. Follow the run for how each host went.
    pub fn install_fleet_key(&mut self, ips: Vec<IpAddr>, password: Option<Password>, via: Option<String>) -> Result<RunId> {
        self.run_after(Request::InstallFleetKey { ips, password, via })
    }

    /// Starts a rotation (or carries on with an unfinished one).
    pub fn rotate_fleet_key(&mut self) -> Result<RunId> {
        self.run_after(Request::RotateFleetKey)
    }

    fn run_after(&mut self, req: Request) -> Result<RunId> {
        match self.call(req)? {
            Response::RunStarted(id) => Ok(id),
            other => Err(unexpected(other)),
        }
    }

    pub fn scan_host_key(&mut self, ip: IpAddr) -> Result<HostKeyScan> {
        self.host_keys_after(Request::ScanHostKey { ip })
    }

    pub fn trust_host_key(&mut self, ip: IpAddr, fingerprint: &str) -> Result<HostKeyScan> {
        self.host_keys_after(Request::TrustHostKey { ip, fingerprint: fingerprint.to_owned() })
    }

    pub fn scan_network(&mut self, range: &str) -> Result<NetworkScan> {
        match self.call(Request::ScanNetwork { range: range.to_owned() })? {
            Response::NetworkScan(n) => Ok(n),
            other => Err(unexpected(other)),
        }
    }

    fn host_keys_after(&mut self, req: Request) -> Result<HostKeyScan> {
        match self.call(req)? {
            Response::HostKeys(k) => Ok(k),
            other => Err(unexpected(other)),
        }
    }

    pub fn forget_compose(&mut self, ip: IpAddr, project: &str) -> Result<()> {
        self.done(Request::ForgetCompose { ip, project: project.to_owned() })
    }

    pub fn docker_images(&mut self, ip: IpAddr, checks: Vec<ygg_core::docker::ImageCheck>) -> Result<()> {
        self.done(Request::DockerImages { ip, checks })
    }

    pub fn app_status(&mut self) -> Result<AppStatus> {
        match self.call(Request::AppStatus)? {
            Response::AppStatus(s) => Ok(*s),
            other => Err(unexpected(other)),
        }
    }

    fn json(&mut self, req: Request) -> Result<serde_json::Value> {
        match self.call(req)? {
            Response::Json(v) => Ok(v),
            other => Err(unexpected(other)),
        }
    }

    fn done(&mut self, req: Request) -> Result<()> {
        match self.call(req)? {
            Response::Done => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // Closing our end tells the bridge we're done; then make sure ssh is gone.
        self.writer = None;
        if let Some(ssh) = self.ssh.as_mut() {
            let deadline = Instant::now() + Duration::from_millis(300);
            while matches!(ssh.child.try_wait(), Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = ssh.child.kill();
            let _ = ssh.child.wait();
        }
    }
}

fn unexpected(r: Response) -> Error {
    Error::Unexpected(format!("{r:?}").chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every request is in docs/protocol.md's table, so the docs can't fall behind.
    #[test]
    fn every_request_is_documented() {
        let source = include_str!("lib.rs");
        let doc = include_str!("../../../docs/protocol.md");
        let table = &doc[doc.find("## Every request").expect("the requests table")..];
        let table = &table[..table.find("\n## ").unwrap_or(table.len())];
        let start = source.find("pub enum Request {").unwrap();
        let body = &source[start..start + source[start..].find("\n}").unwrap()];
        let variants: Vec<&str> = body
            .lines()
            .filter_map(|l| l.strip_prefix("    "))
            .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()))
            .filter_map(|l| l.split([' ', '{', '(', ',']).next())
            .collect();
        assert!(variants.len() > 40, "found the variants: {variants:?}");
        let missing: Vec<&&str> = variants
            .iter()
            // Written as `Name` or `Name {fields…}`.
            .filter(|v| !table.contains(&format!("`{v}`")) && !table.contains(&format!("`{v} ")))
            .collect();
        assert!(missing.is_empty(), "requests missing from docs/protocol.md: {missing:?}");
    }

    #[test]
    fn wire_format_is_stable() {
        let env = Envelope { v: 1, req: Request::HealthCheck { ip: None, ips: vec![] } };
        assert_eq!(
            serde_json::to_string(&env).unwrap(),
            r#"{"v":1,"req":{"op":"health_check","ip":null}}"#
        );
        let resp = Response::Removed(true);
        assert_eq!(serde_json::to_string(&resp).unwrap(), r#"{"kind":"removed","data":true}"#);
    }

    #[test]
    fn passwords_never_print() {
        let start = StartRun {
            kind: RunKind::AdHoc { pattern: "all".into(), module: "ping".into(), args: None },
            options: RunOptions::default(),
            ssh_password: Some(Password::new("hunter2".into())),
            become_password: None,
            retry_of: None,
        };
        assert!(!format!("{start:?}").contains("hunter2"));
        // ...but do cross the wire.
        assert!(serde_json::to_string(&start).unwrap().contains("hunter2"));
    }

    #[test]
    fn line_limits() {
        let mut ok = &b"hello\nrest"[..];
        assert_eq!(read_line(&mut ok).unwrap().unwrap(), b"hello");
        let mut eof = &b""[..];
        assert!(read_line(&mut eof).unwrap().is_none());
        let mut cut = &b"no newline"[..];
        assert!(matches!(read_line(&mut cut), Err(Error::Closed)));
    }
}
