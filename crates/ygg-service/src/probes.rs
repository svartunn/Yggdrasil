//! Probes (ADR 0011): short scripts the service streams to hosts over SSH. This
//! is their list: Yggdrasil's own first, then the files in the probes folder,
//! each with its header read and its syntax checked.
//!
//! A probe file is a shell (`.sh`) or Python (`.py`) script whose header, after
//! any `#!` line, sits between two `# ---` lines:
//!
//! ```text
//! # ---
//! # yggdrasil_probe: 1
//! # name: Disk temperature
//! # about: Each drive's temperature, from smartctl.
//! # every: 15m
//! # timeout: 20s
//! # interpreter: sh
//! # ---
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use ygg_core::Host;
use ygg_core::extension::ExtensionSettings;
use ygg_core::health::{classify_ssh_error, now_unix, short_duration};
use ygg_core::history::{KEEP_HOURLY_SECS, KEEP_SECS};
use ygg_core::probe::{EVERY_RANGE, LastRound, MAX_OUTPUT, ProbeSchedule, Reading, SCHEDULES_SETTING, parse_duration};
use ygg_core::paths::Paths;
use ygg_core::schedule::SystemJob;
use ygg_ipc::{ProbeDetail, ProbeInfo, ProbeSource};
use ygg_store::Store;

use crate::State;
use crate::reach::{Reach, Stopped};

/// Hosts a round reads at once.
const PARALLEL: usize = 8;

/// How often the scheduler looks for probes that are due.
const TICK: Duration = Duration::from_secs(15);

/// The probe format this service reads (`yggdrasil_probe:`).
pub const FORMAT: u32 = 1;

/// Every probe: the built-ins, then yours (the files in the probes folder) by
/// name, then the extensions' (`<extension>/<probe>`).
pub fn catalogue(paths: &Paths) -> Vec<ProbeInfo> {
    every(paths).map(|p| p.info).collect()
}

/// One probe and its script, by its name in the list.
pub fn detail(paths: &Paths, id: &str) -> Option<ProbeDetail> {
    every(paths).find(|p| p.info.id == id)
}

fn every(paths: &Paths) -> impl Iterator<Item = ProbeDetail> {
    BUILT_IN.iter().cloned().chain(files(&paths.probes, "")).chain(crate::extensions::probes(&paths.extensions))
}

/// Yggdrasil's own probes. Their names are taken: no probe file may use one.
static BUILT_IN: LazyLock<Vec<ProbeDetail>> = LazyLock::new(built_in);

fn built_in() -> Vec<ProbeDetail> {
    let probe = |id: &str, name: &str, about: &str, job, on_runs, script: &str| ProbeDetail {
        info: ProbeInfo {
            id: id.into(),
            name: name.into(),
            about: about.into(),
            source: ProbeSource::BuiltIn,
            job: Some(job),
            on_runs,
            every_secs: None,
            timeout_secs: None,
            interpreter: "sh".into(),
            problem: None,
            schedule: ProbeSchedule::default(),
            last_round: None,
            extension: None,
            extension_hosts: false,
            settings_only: false,
        },
        script: script.into(),
        readings: Vec::new(),
    };
    vec![
        probe(
            "health",
            "Health check",
            "Whether each host answers, and its disks, memory, load and login.",
            SystemJob::Health,
            false,
            ygg_core::health::PROBE,
        ),
        probe(
            "abom",
            "ABOM scan",
            "Each host's system, packages, ports, SSH settings, firewall, certificates and Docker.",
            SystemJob::Vulns,
            true,
            crate::abom::SCRIPT,
        ),
    ]
}

/// The probe files in `dir`: its `.sh` and `.py` files, leaving out hidden ones
/// (an editor's previous versions), named `<prefix><file name>` (an
/// extension's are `<extension>/`).
pub(crate) fn files(dir: &Path, prefix: &str) -> Vec<ProbeDetail> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut found: Vec<ProbeDetail> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_owned();
            if name.starts_with('.') {
                return None;
            }
            let (id, ext) = name.rsplit_once('.')?;
            let interpreter = match ext {
                "sh" => "sh",
                "py" => "python3",
                _ => return None,
            };
            Some(load(&path, &format!("{prefix}{id}"), interpreter))
        })
        .collect();
    found.sort_by(|a, b| (&a.info.id, &a.info.interpreter).cmp(&(&b.info.id, &b.info.interpreter)));
    // One script per system under a name: `.sh` and `.py` are both for Linux.
    let ids: Vec<String> = found.iter().map(|p| p.info.id.clone()).collect();
    for p in &mut found {
        let same: Vec<&String> = ids.iter().filter(|id| **id == p.info.id).collect();
        if same.len() > 1 {
            let id = p.info.id.strip_prefix(prefix).unwrap_or(&p.info.id);
            p.info.problem = Some(format!("two scripts are called {id} ({id}.py and {id}.sh), and both are for Linux: keep one"));
        }
    }
    found
}

/// A probe file, with what's wrong with it when something is.
fn load(path: &Path, id: &str, interpreter: &str) -> ProbeDetail {
    let script = std::fs::read_to_string(path).unwrap_or_default();
    let mut info = ProbeInfo {
        id: id.into(),
        name: id.into(),
        about: String::new(),
        source: ProbeSource::Yours,
        job: None,
        on_runs: false,
        every_secs: None,
        timeout_secs: None,
        interpreter: interpreter.into(),
        problem: None,
        schedule: ProbeSchedule::default(),
        last_round: None,
        extension: None,
        extension_hosts: false,
        settings_only: false,
    };
    let checked = header(&script, interpreter).and_then(|h| {
        info.name = h.name;
        info.about = h.about;
        info.every_secs = Some(h.every_secs);
        info.timeout_secs = Some(h.timeout_secs);
        if BUILT_IN.iter().any(|b| b.info.id == id) {
            return Err(format!("`{id}` is a built-in probe's name: rename the file"));
        }
        syntax(path, &script, interpreter)
    });
    info.problem = checked.err();
    ProbeDetail { info, script, readings: Vec::new() }
}

/// What a header says, once checked.
struct Header {
    name: String,
    about: String,
    every_secs: u64,
    timeout_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeader {
    yggdrasil_probe: u32,
    name: String,
    about: String,
    every: String,
    timeout: String,
    interpreter: String,
}

/// The header between the `# ---` lines, after any `#!` line. `interpreter`
/// is what the file's extension says it is.
fn header(text: &str, interpreter: &str) -> Result<Header, String> {
    let mut lines = text.lines().peekable();
    if lines.peek().is_some_and(|l| l.starts_with("#!")) {
        lines.next();
    }
    if lines.next().map(str::trim_end) != Some("# ---") {
        return Err("no header: start the file (after any #! line) with its header between two `# ---` lines".into());
    }
    let mut yaml = String::new();
    for line in lines {
        let line = line.trim_end();
        if line == "# ---" {
            let raw: RawHeader = serde_yaml_ng::from_str(&yaml).map_err(|e| format!("its header doesn't read: {e}"))?;
            return checked(raw, interpreter);
        }
        let Some(rest) = line.strip_prefix('#') else {
            return Err("its header has a line that isn't a comment: every line up to the closing `# ---` starts with #".into());
        };
        yaml.push_str(rest.strip_prefix(' ').unwrap_or(rest));
        yaml.push('\n');
    }
    Err("its header has no closing `# ---` line".into())
}

fn checked(raw: RawHeader, interpreter: &str) -> Result<Header, String> {
    if raw.yggdrasil_probe != FORMAT {
        return Err(if raw.yggdrasil_probe > FORMAT {
            format!("its header is for a newer Yggdrasil (probe format {}); this one reads format {FORMAT}", raw.yggdrasil_probe)
        } else {
            format!("its header names probe format {}; this Yggdrasil reads format {FORMAT}", raw.yggdrasil_probe)
        });
    }
    if raw.interpreter != interpreter {
        return Err(format!("its header says `interpreter: {}`, but the file's extension says {interpreter}", raw.interpreter));
    }
    if raw.name.trim().is_empty() {
        return Err("its header's name is empty".into());
    }
    let every_secs = parse_duration(&raw.every).filter(|s| EVERY_RANGE.contains(s)).ok_or_else(|| {
        format!("its header's `every: {}` isn't a time between 1m and 24h (like 30s, 15m or 1h)", raw.every)
    })?;
    let timeout_secs = parse_duration(&raw.timeout).filter(|s| (1..=600).contains(s)).ok_or_else(|| {
        format!("its header's `timeout: {}` isn't a time between 1s and 10m (like 20s)", raw.timeout)
    })?;
    if timeout_secs > every_secs {
        return Err(format!("its header's timeout ({}) is longer than how often it runs ({})", raw.timeout, raw.every));
    }
    Ok(Header { name: raw.name.trim().into(), about: raw.about.trim().into(), every_secs, timeout_secs })
}

/// Syntax checks already done, by file and content: the list is asked for every
/// few seconds, and checking starts a process.
static CHECKED: LazyLock<Mutex<Checks>> = LazyLock::new(Default::default);
type Checks = HashMap<(PathBuf, u64), Result<(), String>>;

/// Checks the script's syntax without running it: `sh -n`, or compiling the
/// Python (in memory, so nothing is written beside it).
fn syntax(path: &Path, script: &str, interpreter: &str) -> Result<(), String> {
    let mut hash = DefaultHasher::new();
    (script, interpreter).hash(&mut hash);
    let key = (path.to_path_buf(), hash.finish());
    if let Some(done) = CHECKED.lock().unwrap().get(&key) {
        return done.clone();
    }
    let mut cmd = match interpreter {
        "sh" => {
            let mut cmd = Command::new("sh");
            cmd.arg("-n");
            cmd
        }
        _ => {
            let mut cmd = Command::new("python3");
            cmd.args(["-I", "-c", "import sys; compile(sys.stdin.read(), 'probe', 'exec')"]);
            cmd
        }
    };
    let result = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(script.as_bytes())?;
            }
            child.wait_with_output()
        });
    let done = match result {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let last = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("it didn't say why");
            Err(format!("syntax error: {last}"))
        }
        Err(e) => Err(format!("couldn't check its syntax with {interpreter}: {e}")),
    };
    CHECKED.lock().unwrap().insert(key, done.clone());
    done
}

/// Every probe, with where each of yours runs.
pub async fn list(state: &State) -> Result<Vec<ProbeInfo>> {
    let (paths, store) = (state.paths.clone(), state.store.clone());
    tokio::task::spawn_blocking(move || {
        let mut list = catalogue(&paths);
        let (schedules, extensions) = (schedules(&store)?, crate::extensions::settings(&store)?);
        for p in &mut list {
            (p.schedule, p.extension_hosts) = effective(p, &schedules, &extensions);
            if p.source != ProbeSource::BuiltIn {
                p.last_round = LastRound::of(&store.readings(&p.id)?);
            }
        }
        Ok(list)
    })
    .await?
}

/// One probe, with where it runs and its latest readings.
pub async fn show(state: &State, id: &str) -> Result<Option<ProbeDetail>> {
    let (paths, store, id) = (state.paths.clone(), state.store.clone(), id.to_owned());
    tokio::task::spawn_blocking(move || {
        let Some(mut probe) = detail(&paths, &id) else { return Ok(None) };
        (probe.info.schedule, probe.info.extension_hosts) = effective(&probe.info, &schedules(&store)?, &crate::extensions::settings(&store)?);
        probe.readings = store.readings(&id)?;
        Ok(Some(probe))
    })
    .await?
}

/// Where and how often one of your probes (or an extension's) runs, from now on.
pub async fn set_schedule(state: &State, id: &str, schedule: ProbeSchedule) -> Result<()> {
    let probe = yours(state, id).await?;
    if let Some(every) = schedule.every_secs {
        if !EVERY_RANGE.contains(&every) {
            bail!("how often it runs must be between 1 minute and 24 hours, not {}", short_duration(every));
        }
        if let Some(limit) = probe.info.timeout_secs.filter(|limit| *limit > every) {
            bail!("it may take up to {} on a host, longer than every {}", short_duration(limit), short_duration(every));
        }
    }
    let (store, id) = (state.store.clone(), probe.info.id);
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut all = schedules(&store)?;
        all.insert(id, schedule);
        Ok(store.put_setting(SCHEDULES_SETTING, &all)?)
    })
    .await?
}

/// A round of one of your probes (or an extension's), now: each of its hosts at once (a few at a
/// time), its readings taking the place of the earlier ones. Never two rounds
/// of one probe together.
pub async fn check(state: &Arc<State>, id: &str) -> Result<Vec<Reading>> {
    let probe = yours(state, id).await?;
    let info = &probe.info;
    if let Some(problem) = &info.problem {
        bail!("{} can't run: {problem}", info.name);
    }
    let store = state.store.clone();
    let (schedules, extensions, hosts) =
        tokio::task::spawn_blocking(move || -> Result<_> { Ok((schedules(&store)?, crate::extensions::settings(&store)?, store.hosts()?)) }).await??;
    let (schedule, _) = effective(info, &schedules, &extensions);
    let targets: Vec<Host> = schedule.members(&hosts).into_iter().cloned().collect();
    if targets.is_empty() {
        match &info.extension {
            Some(extension) => bail!("{} has no hosts yet: pick them in Settings on the {extension} page", info.name),
            None => bail!("{} has no hosts yet: pick them on the Schedules page, or with yggdrasil probes hosts {} <hosts>", info.name, info.id),
        }
    }
    round(state, probe, targets).await
}

/// The probes that are due at `now`, each in a round of its own: its hosts and
/// timing set, it's on, it can run, and its last round was `every` ago (or it
/// has never run). Answers each round's task without waiting for it.
pub async fn tick(state: &Arc<State>, now: u64) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let (paths, store) = (state.paths.clone(), state.store.clone());
    let due = tokio::task::spawn_blocking(move || -> Result<Vec<(ProbeDetail, Vec<Host>)>> {
        let (schedules, extensions, hosts) = (schedules(&store)?, crate::extensions::settings(&store)?, store.hosts()?);
        let mut due = Vec::new();
        // Probes that only suggest settings run when Settings opens.
        for probe in every(&paths).filter(|p| p.info.source != ProbeSource::BuiltIn && !p.info.settings_only) {
            let (schedule, _) = effective(&probe.info, &schedules, &extensions);
            if schedule.off {
                continue;
            }
            let targets: Vec<Host> = schedule.members(&hosts).into_iter().cloned().collect();
            if probe.info.problem.is_some() || targets.is_empty() {
                continue;
            }
            let every = schedule.every_secs.or(probe.info.every_secs).unwrap_or(*EVERY_RANGE.start());
            let last = store.readings(&probe.info.id)?.iter().map(|r| r.at).max();
            if last.is_none_or(|t| now.saturating_sub(t) >= every) {
                due.push((probe, targets));
            }
        }
        Ok(due)
    })
    .await??;
    Ok(due
        .into_iter()
        .map(|(probe, targets)| {
            let state = state.clone();
            tokio::spawn(async move {
                let id = probe.info.id.clone();
                if let Err(e) = round(&state, probe, targets).await {
                    tracing::debug!("probe {id}: {e:#}");
                }
            })
        })
        .collect())
}

/// The probe scheduler: on its own, apart from the health checks, so neither
/// waits on the other.
pub async fn run(state: Arc<State>) {
    loop {
        if let Err(e) = tick(&state, now_unix()).await {
            tracing::warn!("looking for probes that are due: {e:#}");
        }
        tokio::time::sleep(TICK).await;
    }
}

/// One round of a probe on `targets`: each at once (a few at a time), its
/// readings taking the place of the earlier ones. Never two of one probe together.
pub(crate) async fn round(state: &Arc<State>, probe: ProbeDetail, targets: Vec<Host>) -> Result<Vec<Reading>> {
    let id = probe.info.id.clone();
    let _round = Round::start(state, &id).ok_or_else(|| anyhow!("a round of {} is already running", probe.info.name))?;
    // An extension's probe gets the extension's settings too.
    let extra = match id.split_once('/') {
        Some((extension, _)) => {
            let (root, store, extension) = (state.paths.extensions.clone(), state.store.clone(), extension.to_owned());
            tokio::task::spawn_blocking(move || -> Result<Vec<(String, String)>> {
                let Some(manifest) = crate::extensions::find(&root, &extension).and_then(|e| e.manifest) else { return Ok(Vec::new()) };
                Ok(crate::extensions::probe_settings(&manifest, crate::extensions::settings(&store)?.get(&extension)))
            })
            .await??
        }
        None => Vec::new(),
    };
    let extra = Arc::new(extra);

    let limit = Arc::new(Semaphore::new(PARALLEL));
    let probe = Arc::new(probe);
    let mut tasks = JoinSet::new();
    for host in targets {
        let (limit, probe, reach, extra) = (limit.clone(), probe.clone(), state.reach, extra.clone());
        tasks.spawn(async move {
            let _permit = limit.acquire_owned().await;
            take_reading(reach, &probe, &host, &extra).await
        });
    }
    let mut readings = Vec::new();
    while let Some(r) = tasks.join_next().await {
        readings.push(r?);
    }
    readings.sort_by_key(|r| r.ip);
    let (store, kept) = (state.store.clone(), readings.clone());
    tokio::task::spawn_blocking(move || -> Result<()> {
        store.replace_readings(&id, &kept)?;
        // History as health keeps it: every reading 30 days, then hourly for a year.
        let now = now_unix();
        store.roll_up_probe_history(&id, now.saturating_sub(KEEP_SECS), now.saturating_sub(KEEP_HOURLY_SECS))?;
        Ok(())
    })
    .await??;
    Ok(readings)
}

/// One of a probe's values on its hosts since `since`.
pub async fn history(state: &State, id: &str, value: &str, since: u64) -> Result<Vec<ygg_core::probe::Point>> {
    let (store, id, value) = (state.store.clone(), id.to_owned(), value.to_owned());
    Ok(tokio::task::spawn_blocking(move || store.probe_history(&id, &value, since)).await??)
}

/// One of your probes or an extension's (not a built-in), or why not.
async fn yours(state: &State, id: &str) -> Result<ProbeDetail> {
    let (paths, wanted) = (state.paths.clone(), id.to_owned());
    let Some(probe) = tokio::task::spawn_blocking(move || detail(&paths, &wanted)).await? else {
        bail!("there's no probe called {id}: `yggdrasil probes` lists them");
    };
    if probe.info.source == ProbeSource::BuiltIn {
        bail!("the {} is built in: it runs with its job, at the timing on the Schedules page", probe.info.name.to_lowercase());
    }
    Ok(probe)
}

pub(crate) fn schedules(store: &Store) -> Result<BTreeMap<String, ProbeSchedule>> {
    Ok(store.setting(SCHEDULES_SETTING)?.unwrap_or_default())
}

/// Where a probe runs: its own hosts or, for an extension's probe with none
/// of its own, the extension's (then `true`). How often and on or off are its own.
fn effective(probe: &ProbeInfo, schedules: &BTreeMap<String, ProbeSchedule>, extensions: &BTreeMap<String, ExtensionSettings>) -> (ProbeSchedule, bool) {
    let own = schedules.get(&probe.id).cloned().unwrap_or_default();
    if probe.source != ProbeSource::Extension || !own.hosts.is_empty() || !own.groups.is_empty() {
        return (own, false);
    }
    match probe.id.split_once('/').and_then(|(extension, _)| extensions.get(extension)) {
        Some(x) if !x.hosts.is_empty() || !x.groups.is_empty() => (ProbeSchedule { hosts: x.hosts.clone(), groups: x.groups.clone(), ..own }, true),
        _ => (own, false),
    }
}

/// A probe's round while it runs.
struct Round<'a> {
    rounds: &'a Mutex<HashSet<String>>,
    id: String,
}

impl<'a> Round<'a> {
    /// `None` when that probe's round is already running.
    fn start(state: &'a State, id: &str) -> Option<Self> {
        state.probe_rounds.lock().unwrap().insert(id.to_owned()).then(|| Round { rounds: &state.probe_rounds, id: id.to_owned() })
    }
}

impl Drop for Round<'_> {
    fn drop(&mut self) {
        self.rounds.lock().unwrap().remove(&self.id);
    }
}

/// The probe, streamed into its interpreter on `host` with its settings (the
/// host's, then `extra`), and what came back.
async fn take_reading(reach: Reach, probe: &ProbeDetail, host: &Host, extra: &[(String, String)]) -> Reading {
    let info = &probe.info;
    let limit = info.timeout_secs.unwrap_or(20);
    let mut settings = vec![("host".to_owned(), host.ip.to_string()), ("name".to_owned(), host.name.clone().unwrap_or_else(|| host.ip.to_string()))];
    settings.extend(extra.iter().cloned());
    let text = format!("{}{}", prelude(&info.interpreter, &settings), probe.script);
    let command = if info.interpreter == "python3" { "python3 -" } else { "sh -s" };
    let started = Instant::now();
    // One byte past the most it may print is enough to know it printed too much.
    let outcome = reach.stream(host, command, text.as_bytes(), Duration::from_secs(limit), MAX_OUTPUT + 1).await;
    let took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let read = match outcome {
        Err(Stopped::TimedOut) => Err(format!("took longer than {}", short_duration(limit))),
        Err(Stopped::Io(e)) => Err(format!("running ssh: {e}")),
        Ok(out) if out.cut_short || out.stdout.len() > MAX_OUTPUT => Err("printed more than 64 KB".to_owned()),
        Ok(out) if out.status.code() == Some(255) && reach == Reach::Ssh => Err(classify_ssh_error(&String::from_utf8_lossy(&out.stderr)).1),
        Ok(out) if !out.status.success() => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let why = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).map(|l| format!(": {l}")).unwrap_or_default();
            Err(out.status.code().map_or_else(|| "was stopped by a signal".to_owned(), |code| format!("exited with {code}{why}")))
        }
        Ok(out) => serde_json::from_slice::<serde_json::Map<String, Value>>(&out.stdout).map_err(|_| "didn't print one JSON object".to_owned()),
    };
    let (values, error) = match read {
        Ok(values) => (Some(values), None),
        Err(e) => (None, Some(e)),
    };
    Reading { probe: info.id.clone(), ip: host.ip, at: now_unix(), took_ms, values, error }
}

/// What goes in front of the script: its settings as named values, so a value
/// never passes through a command line. Shell: single-quoted `YGG_<NAME>`
/// variables (nothing in single quotes expands). Python: a `YGG` dict, read
/// from a JSON string.
fn prelude(interpreter: &str, settings: &[(String, String)]) -> String {
    if interpreter == "python3" {
        let map: serde_json::Map<String, Value> = settings.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect();
        let json = Value::Object(map).to_string();
        // A JSON string is also a Python string, escapes and all.
        format!("YGG = __import__('json').loads({})\n", Value::String(json))
    } else {
        settings.iter().map(|(k, v)| format!("YGG_{}='{}'\n", k.to_ascii_uppercase(), v.replace('\'', "'\\''"))).collect()
    }
}

/// The most a probe file may hold, saved from the window or the command line.
const MAX_EDIT: usize = 256 * 1024;

/// Creates (`create`) or saves one of your probes, once its text passes the
/// check: its header, then its syntax. Answers the check's problems; nothing
/// is saved while there are any. Saving keeps the version before as a hidden
/// `.<file>.previous`, and is atomic: a crash leaves the old file or the new.
pub async fn save(state: &State, id: &str, text: &str, create: bool) -> Result<Vec<String>> {
    if let Some(b) = BUILT_IN.iter().find(|b| b.info.id == id) {
        bail!("the {} is built in: it can be read, not changed", b.info.name.to_lowercase());
    }
    if id.contains('/') {
        let (paths, wanted) = (state.paths.clone(), id.to_owned());
        if let Some(p) = tokio::task::spawn_blocking(move || detail(&paths, &wanted)).await? {
            bail!("{} comes with the {} extension: change it in the extension, then add the extension again", p.info.name, p.info.extension.unwrap_or_default());
        }
    }
    ensure!(
        !id.is_empty() && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') && !id.starts_with(['-', '_']),
        "a probe's name is lowercase letters, digits, - and _ (like disk-temp), not {id:?}"
    );
    ensure!(text.len() <= MAX_EDIT, "too big to save here");
    let (dir, id, text) = (state.paths.probes.clone(), id.to_owned(), text.to_owned());
    tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
        std::fs::create_dir_all(&dir)?;
        let existing: Vec<PathBuf> = ["sh", "py"].iter().map(|ext| dir.join(format!("{id}.{ext}"))).filter(|p| p.exists()).collect();
        if create && !existing.is_empty() {
            bail!("there's already a probe called {id}");
        }
        if !create && existing.is_empty() {
            bail!("there's no probe called {id}: create it instead");
        }
        let Some(interpreter) = header_interpreter(&text) else {
            return Ok(vec!["no header naming its interpreter: start the file with its header between two `# ---` lines, with `interpreter: sh` or `interpreter: python3`".into()]);
        };
        let file = format!("{id}.{}", if interpreter == "python3" { "py" } else { "sh" });
        let target = dir.join(&file);
        if let Err(problem) = header(&text, interpreter).and_then(|_| syntax(&target, &text, interpreter)) {
            return Ok(vec![problem]);
        }
        for old in &existing {
            let name = old.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            std::fs::copy(old, dir.join(format!(".{name}.previous")))?;
        }
        let tmp = dir.join(format!(".{file}.saving"));
        std::fs::write(&tmp, &text)?;
        std::fs::rename(&tmp, &target)?;
        // A new interpreter: the other script goes (its copy kept as the version before).
        for old in existing.iter().filter(|old| **old != target) {
            std::fs::remove_file(old)?;
        }
        Ok(Vec::new())
    })
    .await?
}

/// Deletes one of your probes, keeping its file as a hidden `.<file>.deleted`,
/// and forgets where it ran, its readings and its history.
pub async fn delete(state: &State, id: &str) -> Result<()> {
    let probe = yours(state, id).await?;
    if let Some(extension) = probe.info.extension {
        bail!("{} comes with the {extension} extension: it goes when the extension is removed", probe.info.name);
    }
    let (dir, store, id) = (state.paths.probes.clone(), state.store.clone(), id.to_owned());
    tokio::task::spawn_blocking(move || -> Result<()> {
        for ext in ["sh", "py"] {
            let file = format!("{id}.{ext}");
            if dir.join(&file).exists() {
                std::fs::rename(dir.join(&file), dir.join(format!(".{file}.deleted")))?;
            }
        }
        let mut all = schedules(&store)?;
        if all.remove(&id).is_some() {
            store.put_setting(SCHEDULES_SETTING, &all)?;
        }
        store.forget_probe(&id)?;
        Ok(())
    })
    .await?
}

/// The interpreter a header names, read without checking the rest of it.
fn header_interpreter(text: &str) -> Option<&'static str> {
    text.lines()
        .take_while(|l| l.starts_with('#'))
        .filter_map(|l| l.trim_start_matches('#').trim().strip_prefix("interpreter:"))
        .find_map(|v| match v.trim() {
            "sh" => Some("sh"),
            "python3" => Some("python3"),
            _ => None,
        })
}
