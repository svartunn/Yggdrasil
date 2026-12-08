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

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};

use serde::Deserialize;
use ygg_core::schedule::SystemJob;
use ygg_ipc::{ProbeDetail, ProbeInfo, ProbeSource};

/// The probe format this service reads (`yggdrasil_probe:`).
pub const FORMAT: u32 = 1;

/// Every probe: the built-ins, then the probe files in `dir`, by name.
pub fn catalogue(dir: &Path) -> Vec<ProbeInfo> {
    BUILT_IN.iter().cloned().chain(files(dir)).map(|p| p.info).collect()
}

/// One probe and its script, by its name in the list.
pub fn detail(dir: &Path, id: &str) -> Option<ProbeDetail> {
    BUILT_IN.iter().cloned().chain(files(dir)).find(|p| p.info.id == id)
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
        },
        script: script.into(),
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
/// (an editor's previous versions).
fn files(dir: &Path) -> Vec<ProbeDetail> {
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
            Some(read(&path, id, interpreter))
        })
        .collect();
    found.sort_by(|a, b| (&a.info.id, &a.info.interpreter).cmp(&(&b.info.id, &b.info.interpreter)));
    // One script per system under a name: `.sh` and `.py` are both for Linux.
    let ids: Vec<String> = found.iter().map(|p| p.info.id.clone()).collect();
    for p in &mut found {
        let same: Vec<&String> = ids.iter().filter(|id| **id == p.info.id).collect();
        if same.len() > 1 {
            let id = &p.info.id;
            p.info.problem = Some(format!("two scripts are called {id} ({id}.py and {id}.sh), and both are for Linux: keep one"));
        }
    }
    found
}

/// A probe file, with what's wrong with it when something is.
fn read(path: &Path, id: &str, interpreter: &str) -> ProbeDetail {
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
    ProbeDetail { info, script }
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
    let every_secs = duration(&raw.every).filter(|s| (60..=86_400).contains(s)).ok_or_else(|| {
        format!("its header's `every: {}` isn't a time between 1m and 24h (like 30s, 15m or 1h)", raw.every)
    })?;
    let timeout_secs = duration(&raw.timeout).filter(|s| (1..=600).contains(s)).ok_or_else(|| {
        format!("its header's `timeout: {}` isn't a time between 1s and 10m (like 20s)", raw.timeout)
    })?;
    if timeout_secs > every_secs {
        return Err(format!("its header's timeout ({}) is longer than how often it runs ({})", raw.timeout, raw.every));
    }
    Ok(Header { name: raw.name.trim().into(), about: raw.about.trim().into(), every_secs, timeout_secs })
}

/// `30s`, `15m`, `1h`: in seconds.
fn duration(text: &str) -> Option<u64> {
    let text = text.trim();
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = number.parse().ok()?;
    match unit {
        "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        _ => None,
    }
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
