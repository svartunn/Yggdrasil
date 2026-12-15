//! The app status page: the service, its database, Ansible, and the permissions
//! of every file Yggdrasil depends on.
//!
//! Only metadata is read: the master key and secrets are never opened.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::process::Command;
use tracing::debug;
use ygg_core::paths::expand_tilde;
use ygg_ipc::{AnsibleStatus, AppStatus, DbStatus, FileCheck, PROTOCOL_VERSION, PlaybookDirStatus};

use crate::{State, playbooks, runner};

const ANSIBLE_REFRESH: Duration = Duration::from_secs(600);

/// ansible-core and ansible.posix versions. Probing them starts Python twice
/// (a few seconds), so it happens in the background, not per request.
#[derive(Default)]
pub struct AnsibleCache(pub(crate) Mutex<(Option<String>, Option<String>)>);

pub async fn refresh_ansible(state: Arc<State>) {
    loop {
        let core = run("ansible", &["--version"]).await.and_then(|out| parse_core_version(&out));
        let posix = run("ansible-galaxy", &["collection", "list", "ansible.posix", "--format", "json"])
            .await
            .and_then(|out| parse_posix_version(&out));
        debug!(?core, ?posix, "ansible versions");
        *state.ansible.0.lock().unwrap() = (core, posix);
        tokio::time::sleep(ANSIBLE_REFRESH).await;
    }
}

async fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        Command::new(program).args(args).stdin(std::process::Stdio::null()).kill_on_drop(true).output(),
    )
    .await
    .ok()?
    .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// "ansible [core 2.20.7]" -> "2.20.7"
fn parse_core_version(out: &str) -> Option<String> {
    let first = out.lines().next()?;
    let start = first.find("core ")? + 5;
    let end = first[start..].find(']').map_or(first.len(), |i| start + i);
    Some(first[start..end].trim().to_owned())
}

/// {"/path/collections": {"ansible.posix": {"version": "2.2.2"}}} -> "2.2.2"
/// The system's own name for itself, from os-release.
fn pretty_name(os_release: &str) -> Option<String> {
    let value = os_release.lines().find_map(|l| l.strip_prefix("PRETTY_NAME="))?.trim();
    let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
    (!value.is_empty()).then(|| value.to_owned())
}

fn parse_posix_version(out: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(out).ok()?;
    v.as_object()?
        .values()
        .find_map(|c| c.get("ansible.posix")?.get("version")?.as_str().map(str::to_owned))
}

pub async fn collect(state: &Arc<State>) -> Result<AppStatus> {
    let store = state.store.clone();
    let (stats, hosts, dirs) = tokio::task::spawn_blocking(move || -> Result<_> {
        let dirs = playbooks::all(&playbooks::own(store.setting(playbooks::DIRS_SETTING)?));
        Ok((store.stats()?, store.hosts()?, dirs))
    })
    .await??;

    let paths = state.paths.clone();
    let inventory = runner::inventory_script();
    let (files, secrets, playbook_dirs, db_size) = tokio::task::spawn_blocking(move || {
        let mut keys: BTreeMap<PathBuf, usize> = BTreeMap::new();
        for h in &hosts {
            if let Some(k) = &h.ssh_key {
                *keys.entry(expand_tilde(k)).or_default() += 1;
            }
        }
        let authorized_keys = crate::devices::authorized_keys_file();
        let (files, secrets) = file_checks(&paths, &inventory, &keys, authorized_keys.as_deref(), unit_file().as_deref(), &Fixes::here());
        let dirs = dirs
            .iter()
            .map(|d| PlaybookDirStatus {
                path: d.clone(),
                exists: d.is_dir(),
                playbooks: playbooks::find(std::slice::from_ref(d)).len(),
                builtin: playbooks::builtin().as_ref() == Some(d),
            })
            .collect();
        let size = std::fs::metadata(&paths.database).map(|m| m.len()).unwrap_or(0);
        (files, secrets, dirs, size)
    })
    .await?;

    let (core_version, posix_version) = state.ansible.0.lock().unwrap().clone();
    let last = state.last_health_round.load(Ordering::Relaxed);
    Ok(AppStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        build: ygg_core::BUILD_ID.into(),
        protocol: PROTOCOL_VERSION,
        pid: std::process::id(),
        user: std::env::var("USER").unwrap_or_else(|_| rustix::process::getuid().as_raw().to_string()),
        hostname: rustix::system::uname().nodename().to_string_lossy().into_owned(),
        os: ["/etc/os-release", "/usr/lib/os-release"]
            .into_iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
            .and_then(|text| pretty_name(&text))
            .unwrap_or_default(),
        started_at: state.started_at,
        health_interval_secs: 0,
        health_schedule: {
            let t = crate::schedules::system_timings(&state.store).health;
            if t.enabled { ygg_core::schedule::describe(&t.cron).unwrap_or(t.cron) } else { "Off".into() }
        },
        last_health_round: (last > 0).then_some(last),
        running_runs: state.runner.running(),
        database: DbStatus {
            path: state.paths.database.clone(),
            size_bytes: db_size,
            schema_version: stats.schema_version,
            hosts: stats.hosts,
            groups: stats.groups,
            health_records: stats.health_records,
            runs: stats.runs,
            run_events: stats.run_events,
        },
        ansible: AnsibleStatus { core_version, posix_version, inventory_script: runner::inventory_script(), playbook_dirs },
        secrets,
        files,
    })
}

/// What a file's permissions should be.
struct Want {
    /// Most permissive acceptable mode, e.g. 0o700.
    max: u32,
    /// A program: it must be executable.
    exec: bool,
    /// Missing is a problem (otherwise just reported).
    required: bool,
    owner: Owner,
}

/// Who should own a file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// The service's account: its data.
    Service,
    /// Root: what the package installed for the service to use, never change.
    Root,
    /// Either: a program (root's on a server, the service's own when it's run by hand).
    Either,
}

const DATA_DIR: Want = Want { max: 0o700, exec: false, required: true, owner: Owner::Service };
const DATA_FILE: Want = Want { max: 0o600, exec: false, required: true, owner: Owner::Service };

/// How fixes are written: on a server (installed from the packages, run as its
/// own account) everything is done as root; run by hand, as yourself.
struct Fixes {
    /// The service's account: `ratatoskr`.
    account: String,
    server: bool,
}

impl Fixes {
    fn here() -> Self {
        let account = std::env::var("USER").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| rustix::process::getuid().as_raw().to_string());
        Fixes { account, server: crate::devices::authorized_keys_file().is_some() }
    }

    fn sudo(&self, mine: bool) -> &'static str {
        if self.server || !mine { "sudo " } else { "" }
    }
}

fn check(label: impl Into<String>, path: &Path, want: Want, fixes: &Fixes) -> FileCheck {
    let me = rustix::process::getuid().as_raw();
    let mut c = FileCheck {
        label: label.into(),
        path: path.to_path_buf(),
        mode: None,
        expected: want.max,
        problem: None,
        fix: None,
        note: None,
    };
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if want.required {
                c.problem = Some("Missing".into());
            }
            return c;
        }
        Err(e) => {
            c.problem = Some(format!("Unable to read it: {e}"));
            return c;
        }
    };
    let mode = meta.permissions().mode() & 0o777;
    c.mode = Some(mode);
    let owner = meta.uid();
    let mine = owner == me;
    let sudo = fixes.sudo(mine);
    let account = &fixes.account;
    let owned_right = match want.owner {
        Owner::Service => mine,
        Owner::Root => owner == 0,
        Owner::Either => mine || owner == 0,
    };
    if !owned_right {
        match want.owner {
            // The service could change how it's run, or what it runs.
            Owner::Root => {
                c.problem = Some(format!("Owned by {}, not root: the service could change it", if mine { account.clone() } else { format!("user {owner}") }));
                c.fix = Some(format!("sudo chown root: {}", path.display()));
            }
            _ => {
                c.problem = Some(format!("Owned by user {owner}, not {account} (the service's account)"));
                c.fix = Some(format!("sudo chown {account}: {}", path.display()));
            }
        }
    } else if mode & !want.max != 0 {
        let who = if mode & 0o007 != 0 { "every user" } else { "its group" };
        c.problem = Some(format!("Open to {who}; should be {:o} or stricter", want.max));
        c.fix = Some(format!("{sudo}chmod {:o} {}", mode & want.max, path.display()));
    } else if want.exec && mode & (if mine { 0o100 } else { 0o001 }) == 0 {
        // Root's program runs with the others' bits.
        c.problem = Some("Not executable".into());
        c.fix = Some(format!("{sudo}chmod {}+x {}", if mine { "u" } else { "o" }, path.display()));
    }
    c
}

/// Where the unit that runs the service is, when it's installed as a system
/// service (an admin's copy in /etc wins over the package's).
fn unit_file() -> Option<PathBuf> {
    ["/etc/systemd/system/yggdrasild.service", "/usr/lib/systemd/system/yggdrasild.service"].into_iter().map(PathBuf::from).find(|p| p.exists())
}

/// Every file Yggdrasil depends on, plus the number of secrets.
/// `authorized_keys`: the devices' keys file, on a server; `unit`: the
/// service's system unit, when it has one.
fn file_checks(
    paths: &ygg_core::paths::Paths,
    inventory: &Path,
    ssh_keys: &BTreeMap<PathBuf, usize>,
    authorized_keys: Option<&Path>,
    unit: Option<&Path>,
    fixes: &Fixes,
) -> (Vec<FileCheck>, usize) {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let ck = |label: &str, path: &Path, want: Want| check(label, path, want, fixes);

    let mut out = vec![ck("Service socket", &paths.socket, Want { max: 0o600, ..DATA_FILE })];
    if let Some(dir) = paths.database.parent() {
        out.push(ck("Database folder", dir, DATA_DIR));
    }
    out.push(ck("Database", &paths.database, DATA_FILE));

    // Secrets need the master key, which `yggdrasil init` makes. Until then
    // there's nothing to check, and nothing wrong unless you want secrets.
    let secret_files: Vec<PathBuf> = std::fs::read_dir(&paths.saplings)
        .map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "age")).collect())
        .unwrap_or_default();
    if !paths.heartwood().exists() && secret_files.is_empty() {
        let init = if fixes.server { "sudo yggdrasil-admin init" } else { "yggdrasil init" };
        out.push(FileCheck {
            label: "Master key".into(),
            path: paths.heartwood(),
            mode: None,
            expected: 0o600,
            problem: None,
            fix: None,
            note: Some(format!("Not configured (required only for secrets). To configure it, run on the server: {init}")),
        });
    } else {
        out.push(ck("Master key folder", &paths.treeroot, DATA_DIR));
        out.push(ck("Master key", &paths.heartwood(), DATA_FILE));
        out.push(ck("Secrets folder", &paths.saplings, DATA_DIR));
        for p in &secret_files {
            let c = ck(&format!("Secret {}", p.file_stem().unwrap_or_default().to_string_lossy()), p, DATA_FILE);
            // Each secret is listed only when something's wrong with it.
            if c.problem.is_some() {
                out.push(c);
            }
        }
    }

    out.push(ck("SSH folder", &home.join(".ssh"), DATA_DIR));
    // sshd turns every device away if this is open to others.
    if let Some(file) = authorized_keys {
        out.push(ck("Devices' keys", file, DATA_FILE));
    }
    for (key, users) in ssh_keys {
        let label = format!("SSH key, used by {users} host{}", if *users == 1 { "" } else { "s" });
        out.push(ck(&label, key, DATA_FILE));
    }
    out.push(ck("Known hosts", &home.join(".ssh/known_hosts"), Want { max: 0o644, ..DATA_FILE }));
    out.push(ck("Inventory script", inventory, Want { max: 0o755, exec: true, required: true, owner: Owner::Either }));
    if let Some(unit) = unit {
        out.push(ck("Service unit", unit, Want { max: 0o644, exec: false, required: true, owner: Owner::Root }));
    }
    (out, secret_files.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        assert_eq!(parse_core_version("ansible [core 2.20.7]\n  config file = None\n").as_deref(), Some("2.20.7"));
        let json = r#"{"/home/u/.ansible/collections/ansible_collections": {"ansible.posix": {"version": "2.2.2"}}}"#;
        assert_eq!(parse_posix_version(json).as_deref(), Some("2.2.2"));
        assert_eq!(parse_posix_version("{}"), None);

        let os = "NAME=\"Fedora Linux\"\nVERSION_ID=44\nPRETTY_NAME=\"Fedora Linux 44 (Server Edition)\"\n";
        assert_eq!(pretty_name(os).as_deref(), Some("Fedora Linux 44 (Server Edition)"));
        assert_eq!(pretty_name("PRETTY_NAME=Plain\n").as_deref(), Some("Plain"));
        assert_eq!(pretty_name("ID=fedora\n"), None);
    }

    fn by_hand() -> Fixes {
        Fixes { account: "me".into(), server: false }
    }

    fn on_a_server() -> Fixes {
        Fixes { account: "yggdrasil".into(), server: true }
    }

    #[test]
    fn flags_open_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("key");
        std::fs::write(&f, "x").unwrap();

        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok = check("key", &f, DATA_FILE, &by_hand());
        assert_eq!((ok.mode, ok.problem.as_deref()), (Some(0o600), None));

        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let open = check("key", &f, DATA_FILE, &by_hand());
        assert_eq!(open.problem.as_deref(), Some("Open to every user; should be 600 or stricter"));
        assert_eq!(open.fix, Some(format!("chmod 600 {}", f.display())));
        // On a server it's done as root.
        assert_eq!(check("key", &f, DATA_FILE, &on_a_server()).fix, Some(format!("sudo chmod 600 {}", f.display())));

        let missing = check("x", &tmp.path().join("nope"), DATA_FILE, &by_hand());
        assert_eq!(missing.problem.as_deref(), Some("Missing"));
        let optional = check("x", &tmp.path().join("nope"), Want { required: false, ..DATA_FILE }, &by_hand());
        assert!(optional.problem.is_none());

        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let not_exec = check("script", &f, Want { max: 0o755, exec: true, required: true, owner: Owner::Either }, &by_hand());
        assert_eq!(not_exec.problem.as_deref(), Some("Not executable"));
    }

    #[test]
    fn a_program_may_belong_to_root_data_to_the_service_and_the_unit_to_root() {
        if rustix::process::getuid().is_root() {
            return; // root owns everything it makes
        }
        // A server install: root's program (0755), which the service only runs.
        let program = check("program", Path::new("/bin/sh"), Want { max: 0o755, exec: true, required: true, owner: Owner::Either }, &on_a_server());
        assert_eq!(program.problem, None);
        let data = check("data", Path::new("/"), Want { max: 0o755, ..DATA_DIR }, &on_a_server());
        assert_eq!(data.problem.as_deref(), Some("Owned by user 0, not yggdrasil (the service's account)"));
        assert_eq!(data.fix.as_deref(), Some("sudo chown yggdrasil: /"));
        // What the package installed belongs to root: the service mustn't change how it runs.
        let unit = check("unit", Path::new("/etc/passwd"), Want { max: 0o644, exec: false, required: true, owner: Owner::Root }, &on_a_server());
        assert_eq!(unit.problem, None);
        let tmp = tempfile::tempdir().unwrap();
        let mine = tmp.path().join("yggdrasild.service");
        std::fs::write(&mine, "").unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o644)).unwrap();
        let theirs = check("unit", &mine, Want { max: 0o644, exec: false, required: true, owner: Owner::Root }, &on_a_server());
        assert_eq!(theirs.problem.as_deref(), Some("Owned by yggdrasil, not root: the service could change it"));
        assert_eq!(theirs.fix, Some(format!("sudo chown root: {}", mine.display())));
    }

    fn paths_in(dir: &Path) -> ygg_core::paths::Paths {
        ygg_core::paths::Paths { treeroot: dir.join(".treeroot"), saplings: dir.join("saplings"), database: dir.join("db.redb"), socket: dir.join("ygg.sock"), probes: dir.join("probes"), extensions: dir.join("extensions"), ca: dir.join("ca") }
    }

    #[test]
    fn a_fresh_server_without_secrets_has_a_note_not_three_problems() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths_in(tmp.path());
        let keys_file = tmp.path().join("authorized_keys");
        std::fs::write(&keys_file, "").unwrap();
        std::fs::set_permissions(&keys_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (files, secrets) = file_checks(&paths, Path::new("/bin/sh"), &BTreeMap::new(), Some(&keys_file), None, &on_a_server());
        assert_eq!(secrets, 0);
        let master: Vec<&FileCheck> = files.iter().filter(|f| f.label.starts_with("Master key") || f.label.starts_with("Secrets")).collect();
        assert_eq!(master.len(), 1, "one line for the master key, not three");
        assert_eq!(master[0].problem, None);
        assert!(master[0].note.as_deref().unwrap().contains("sudo yggdrasil-admin init"));
        // The devices' keys are checked on a server: open to others, sshd turns them away.
        let devices = files.iter().find(|f| f.label == "Devices' keys").expect("checked");
        assert_eq!(devices.fix, Some(format!("sudo chmod 600 {}", keys_file.display())));
        assert!(!files.iter().any(|f| f.label == "Service unit"), "no unit: not listed");

        // Once set up (what `yggdrasil init` makes), its three parts are checked.
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&paths.treeroot).unwrap();
        std::fs::DirBuilder::new().mode(0o700).create(&paths.saplings).unwrap();
        std::fs::write(paths.heartwood(), "AGE-SECRET-KEY-1").unwrap();
        std::fs::set_permissions(paths.heartwood(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let (files, _) = file_checks(&paths, Path::new("/bin/sh"), &BTreeMap::new(), None, Some(Path::new("/etc/passwd")), &on_a_server());
        let labels: Vec<&str> = files.iter().map(|f| f.label.as_str()).collect();
        for want in ["Master key folder", "Master key", "Secrets folder", "Service unit"] {
            assert!(labels.contains(&want), "{want} in {labels:?}");
        }
        assert!(!labels.contains(&"Devices' keys"), "not a server: no devices' keys file");
    }
}
