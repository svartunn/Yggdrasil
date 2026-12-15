//! Finding playbooks in the configured playbook directories.

use std::path::PathBuf;

use serde_yaml_ng::Value;
use ygg_ipc::{PlaybookField, PlaybookInfo, Runs, VarHelp};

pub const DIRS_SETTING: &str = "playbook_dirs";

/// Yggdrasil's own playbooks, when the server package installed them (it names
/// the folder in `YGG_BUILTIN_PLAYBOOKS`): always listed, never changed here.
pub fn builtin() -> Option<PathBuf> {
    std::env::var_os("YGG_BUILTIN_PLAYBOOKS").map(PathBuf::from).filter(|p| p.is_dir())
}

/// Your playbook folders: the ones you chose, or until you choose any, the
/// one the server package names (`YGG_OWN_PLAYBOOKS`).
pub fn own(chosen: Option<Vec<PathBuf>>) -> Vec<PathBuf> {
    chosen.unwrap_or_else(|| std::env::var_os("YGG_OWN_PLAYBOOKS").map(|p| vec![PathBuf::from(p)]).unwrap_or_default())
}

/// Every folder playbooks are found in: Yggdrasil's own first, then yours.
pub fn all(own: &[PathBuf]) -> Vec<PathBuf> {
    let builtin = builtin();
    builtin.iter().cloned().chain(own.iter().filter(|d| Some(*d) != builtin.as_ref()).cloned()).collect()
}

/// Whether `path` is one of Yggdrasil's own playbooks.
pub fn is_builtin(path: &std::path::Path) -> bool {
    let canon = |p: &std::path::Path| std::fs::canonicalize(p).ok();
    builtin().and_then(|b| canon(&b)).is_some_and(|b| canon(path).is_some_and(|p| p.starts_with(b)))
}

/// Top-level `*.yml` / `*.yaml` files in each directory that look like playbooks.
/// Subdirectories (roles, group_vars, ...) aren't searched.
pub fn find(dirs: &[PathBuf]) -> Vec<PlaybookInfo> {
    let mut found = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_yaml = path.extension().is_some_and(|e| e == "yml" || e == "yaml");
            // Hidden files are ours (edit checks, backups) or someone's scratch.
            let hidden = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.'));
            if is_yaml && !hidden && path.is_file()
                && let Some(info) = playbook_info(path)
            {
                found.push(info);
            }
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// `Some` if the file is a playbook: its title (the first play's name) and the
/// run form it asks for (the first play's `vars: yggdrasil_form`).
pub(crate) fn playbook_info(path: PathBuf) -> Option<PlaybookInfo> {
    let text = std::fs::read_to_string(&path).ok()?;
    let doc: Value = serde_yaml_ng::from_str(&text).ok()?;
    let first = doc.as_sequence()?.first()?.as_mapping()?;
    let is_play = ["hosts", "import_playbook", "ansible.builtin.import_playbook"]
        .iter()
        .any(|k| first.contains_key(*k));
    if !is_play {
        return None;
    }
    let title = first.get("name").and_then(Value::as_str).map(str::to_owned);
    let form = first.get("vars").and_then(|v| v.get("yggdrasil_form"));
    let mut fields: Vec<PlaybookField> = list(form, "fields")
        .filter_map(|f| serde_yaml_ng::from_value::<PlaybookField>(f.clone()).ok())
        // A field's value becomes `-e name=value`: only plain variable names.
        .filter(|f| plain_name(&f.name))
        .collect();
    let names: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
    for f in &mut fields {
        // A dropdown with nothing in it is a text field.
        if f.kind == "choice" && f.choices.is_empty() {
            f.kind.clear();
        }
        // A condition on a field the form doesn't have would hide it for good.
        if f.show_if.as_ref().is_some_and(|c| !names.contains(&c.field)) {
            f.show_if = None;
        }
    }
    let vars_help = list(form, "vars_help")
        .filter_map(|v| serde_yaml_ng::from_value::<VarHelp>(v.clone()).ok())
        .filter(|v| plain_name(&v.name))
        .collect();
    let asks_password = form.and_then(|f| f.get("password")).and_then(Value::as_bool).unwrap_or(false);
    let reboots = first.get("vars").and_then(|v| v.get("yggdrasil_reboots")).and_then(Value::as_bool).unwrap_or(false);
    // One line for every host, or one per package manager.
    let one_line = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let runs = match form.and_then(|f| f.get("runs")) {
        Some(Value::String(s)) => vec![Runs { on: None, command: one_line(s) }],
        Some(Value::Mapping(m)) => m.iter().filter_map(|(on, c)| Some(Runs { on: Some(on.as_str()?.to_owned()), command: one_line(c.as_str()?) })).collect(),
        _ => Vec::new(),
    }
    .into_iter()
    .filter(|r| !r.command.is_empty())
    .collect();
    Some(PlaybookInfo { path, title, fields, asks_password, vars_help, builtin: false, extension: None, reboots, runs })
}

/// The items of `yggdrasil_form: <key>` (each parsed on its own, so one bad
/// entry doesn't hide the rest).
fn list<'a>(form: Option<&'a Value>, key: &str) -> impl Iterator<Item = &'a Value> {
    form.and_then(|f| f.get(key)).and_then(Value::as_sequence).into_iter().flatten()
}

fn plain_name(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Largest playbook the editor opens or saves.
const MAX_EDIT: usize = 1024 * 1024;

/// `path` if it's a playbook file directly inside one of `dirs` (after
/// resolving links), so the editor can't reach anything else.
pub fn editable(dirs: &[PathBuf], path: &std::path::Path) -> anyhow::Result<PathBuf> {
    let real = std::fs::canonicalize(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let is_yaml = real.extension().is_some_and(|e| e == "yml" || e == "yaml");
    let inside = dirs.iter().filter_map(|d| std::fs::canonicalize(d).ok()).any(|d| real.parent() == Some(d.as_path()));
    anyhow::ensure!(is_yaml && inside && real.is_file(), "{} isn't a playbook in your playbook folders", path.display());
    Ok(real)
}

pub fn read(dirs: &[PathBuf], path: &std::path::Path) -> anyhow::Result<String> {
    let real = editable(dirs, path)?;
    let text = std::fs::read_to_string(&real)?;
    anyhow::ensure!(text.len() <= MAX_EDIT, "{} is too big to edit here", real.display());
    Ok(text)
}

/// Checks `text` as a playbook: YAML that parses into a list of plays, then
/// `ansible-playbook --syntax-check` on a hidden copy next to the original
/// (so its roles and includes resolve as they would in a run). Problems, or
/// none.
pub fn check(real: &std::path::Path, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    match serde_yaml_ng::from_str::<Value>(text) {
        Err(e) => {
            problems.push(format!("YAML: {e}"));
            return problems;
        }
        Ok(Value::Sequence(plays)) if plays.iter().all(Value::is_mapping) && !plays.is_empty() => {}
        Ok(_) => {
            problems.push("A playbook is a list of plays (each starting with `- name:` / `- hosts:`); this isn't.".into());
            return problems;
        }
    }
    let dir = real.parent().unwrap_or(std::path::Path::new("."));
    let name = real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let copy = dir.join(format!(".ygg-check-{}-{name}", std::process::id()));
    if let Err(e) = std::fs::write(&copy, text) {
        problems.push(format!("Couldn't write a copy to check: {e}"));
        return problems;
    }
    let out = std::process::Command::new("ansible-playbook")
        .arg("--syntax-check")
        .args(["-i", "localhost,"])
        .arg(&copy)
        .current_dir(dir)
        .env("ANSIBLE_NOCOLOR", "1")
        .env("ANSIBLE_FORCE_COLOR", "0")
        .output();
    let _ = std::fs::remove_file(&copy);
    match out {
        Err(e) => problems.push(format!("Couldn't run ansible-playbook: {e}")),
        Ok(o) if !o.status.success() => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stderr), String::from_utf8_lossy(&o.stdout));
            let copy_name = copy.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let lines: Vec<String> = text
                .lines()
                .map(|l| l.replace(&copy_name, &name).trim_end().to_owned())
                .filter(|l| !l.trim().is_empty() && !l.contains("provided hosts list is empty"))
                .collect();
            problems.push(if lines.is_empty() { "ansible-playbook --syntax-check failed".into() } else { lines.join("\n") });
        }
        Ok(_) => {}
    }
    problems
}

/// Writes `text` over the playbook, keeping the previous version as a hidden
/// `.<name>.previous` beside it. Atomic: a crash leaves the old or the new file.
pub fn save(real: &std::path::Path, text: &str) -> anyhow::Result<()> {
    anyhow::ensure!(text.len() <= MAX_EDIT, "too big to save here");
    let dir = real.parent().unwrap_or(std::path::Path::new("."));
    let name = real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    std::fs::copy(real, dir.join(format!(".{name}.previous")))?;
    let tmp = dir.join(format!(".{name}.saving"));
    std::fs::write(&tmp, text)?;
    if let Ok(meta) = std::fs::metadata(real) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    std::fs::rename(&tmp, real)?;
    Ok(())
}

/// Creates a new playbook called `file` (from `ygg_core::playbook_file_name`)
/// in the first of your playbook folders, once `text` passes `check`; it's
/// never saved otherwise. Never over a playbook of that name in any folder:
/// built-in ones are found by name. The new file, or the check's problems.
pub fn create(own: &[PathBuf], file: &str, text: &str) -> anyhow::Result<Result<PathBuf, Vec<String>>> {
    create_with(own, file, text, check)
}

fn create_with(own: &[PathBuf], file: &str, text: &str, check: impl Fn(&std::path::Path, &str) -> Vec<String>) -> anyhow::Result<Result<PathBuf, Vec<String>>> {
    anyhow::ensure!(text.len() <= MAX_EDIT, "too big to save here");
    let dir = own.first().ok_or_else(|| anyhow::anyhow!("there's no playbook folder to save it in: add one with yggdrasil playbook dirs add <path>"))?;
    anyhow::ensure!(dir.is_dir(), "the playbook folder {} doesn't exist", dir.display());
    if let Some(d) = all(own).iter().find(|d| d.join(file).exists()) {
        anyhow::bail!("there's already a playbook called {file} (in {})", d.display());
    }
    let target = dir.join(file);
    let problems = check(&target, text);
    if !problems.is_empty() {
        return Ok(Err(problems));
    }
    let tmp = dir.join(format!(".{file}.saving"));
    std::fs::write(&tmp, text)?;
    // A link fails if the name was taken meanwhile, where a rename would replace it.
    let linked = std::fs::hard_link(&tmp, &target);
    let _ = std::fs::remove_file(&tmp);
    linked.map_err(|e| anyhow::anyhow!("couldn't create {}: {e}", target.display()))?;
    Ok(Ok(target))
}

/// Deletes a playbook from your folders, keeping it as a hidden
/// `.<name>.deleted` beside it (not listed; rename it back to restore it).
/// The file it was.
pub fn delete(own: &[PathBuf], path: &std::path::Path) -> anyhow::Result<PathBuf> {
    let real = editable(own, path)?;
    let dir = real.parent().unwrap_or(std::path::Path::new("."));
    let name = real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    std::fs::rename(&real, dir.join(format!(".{name}.deleted")))?;
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_playbook_says_what_it_runs_on_every_host_or_by_package_manager() {
        let tmp = tempfile::tempdir().unwrap();
        let info = |name: &str, form: &str| {
            let path = tmp.path().join(name);
            std::fs::write(&path, format!("- hosts: all\n  vars:\n    yggdrasil_form:\n{form}  tasks: []\n")).unwrap();
            playbook_info(path).unwrap()
        };
        let every = info("every.yaml", "      runs: >-\n        shutdown\n        -r 0\n");
        assert_eq!(every.runs_for([Some("dnf"), None]).as_deref(), Some("shutdown -r 0"), "one line, for any host");

        let each = info("each.yaml", "      runs:\n        dnf: dnf upgrade -y\n        apt: apt-get dist-upgrade -y\n");
        let both = Some("dnf upgrade -y or apt-get dist-upgrade -y");
        assert_eq!(each.runs_for([Some("apt"), Some("apt")]).as_deref(), Some("apt-get dist-upgrade -y"));
        assert_eq!(each.runs_for([Some("apt"), Some("dnf")]).as_deref(), both, "in the playbook's order");
        assert_eq!(each.runs_for([Some("dnf"), None]).as_deref(), both, "a host whose isn't known could run either");
        assert_eq!(each.runs_for([Some("pacman")]).as_deref(), both);
        assert_eq!(each.runs_for([]), None, "no hosts, nothing to say");
        assert!(info("none.yaml", "      password: true\n").runs.is_empty());

        // Every built-in says what it runs: a runs line, or each choice's help.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "yaml") {
                continue;
            }
            let p = playbook_info(path.clone()).unwrap();
            let choices_say = p.fields.iter().any(|f| !f.choices.is_empty() && f.choices.iter().all(|c| !c.help.is_empty()));
            assert!(!p.runs.is_empty() || choices_say, "{}: add a runs line to its yggdrasil_form", path.display());
        }
        let builtin = |file: &str| playbook_info(dir.join(file)).unwrap().runs_for([Some("dnf")]);
        assert_eq!(builtin("install-available-updates.yaml").as_deref(), Some("dnf upgrade -y"));
    }

    #[test]
    fn a_new_playbook_is_saved_only_once_it_passes_and_never_over_another() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("pb");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("existing.yaml"), "- hosts: all\n  tasks: []\n").unwrap();
        let own = vec![d.clone()];
        let text = "- name: Restart Plex\n  hosts: all\n  tasks: []\n";

        let failed = create_with(&own, "restart-plex.yaml", text, |_, _| vec!["ERROR! bad".into()]).unwrap();
        assert_eq!(failed, Err(vec!["ERROR! bad".to_owned()]));
        assert!(!d.join("restart-plex.yaml").exists(), "not saved when the check fails");

        let made = create_with(&own, "restart-plex.yaml", text, |_, _| vec![]).unwrap().unwrap();
        assert_eq!(made, d.join("restart-plex.yaml"));
        assert_eq!(std::fs::read_to_string(&made).unwrap(), text);
        assert!(!d.join(".restart-plex.yaml.saving").exists(), "no leftovers");
        assert!(create_with(&own, "existing.yaml", text, |_, _| vec![]).is_err(), "never over another playbook");
        assert!(create_with(&[], "x.yaml", text, |_, _| vec![]).is_err(), "needs a folder");

        // Deleting keeps a hidden copy, which isn't listed.
        let gone = delete(&own, &d.join("restart-plex.yaml")).unwrap();
        assert_eq!(gone, std::fs::canonicalize(&d).unwrap().join("restart-plex.yaml"));
        assert!(!d.join("restart-plex.yaml").exists());
        assert_eq!(std::fs::read_to_string(d.join(".restart-plex.yaml.deleted")).unwrap(), text);
        assert_eq!(find(&own).len(), 1, "only existing.yaml is listed");
        assert!(delete(&own, &tmp.path().join("elsewhere.yaml")).is_err(), "only inside your folders");
    }

    #[test]
    fn edits_stay_inside_the_folders_and_keep_a_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("pb");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("a.yaml"), "- hosts: all\n  tasks: []\n").unwrap();
        std::fs::write(tmp.path().join("outside.yaml"), "- hosts: all\n").unwrap();
        let dirs = vec![d.clone()];
        assert!(read(&dirs, &d.join("a.yaml")).unwrap().contains("hosts: all"));
        assert!(read(&dirs, &tmp.path().join("outside.yaml")).is_err(), "only inside the folders");
        assert!(read(&dirs, &d.join("../outside.yaml")).is_err(), "no way out with ..");

        let real = editable(&dirs, &d.join("a.yaml")).unwrap();
        save(&real, "- hosts: all\n  tasks: []\n  # edited\n").unwrap();
        assert!(std::fs::read_to_string(&real).unwrap().contains("# edited"));
        assert!(std::fs::read_to_string(d.join(".a.yaml.previous")).unwrap().contains("tasks: []"));
        assert_eq!(find(&dirs).len(), 1, "the backup isn't listed as a playbook");

        // YAML problems are caught before Ansible is asked.
        assert!(check(&real, "- hosts: all\n  tasks: [\n")[0].starts_with("YAML:"));
        assert!(check(&real, "just: a mapping\n")[0].contains("list of plays"));
    }

    #[test]
    fn finds_only_playbooks() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        std::fs::write(d.join("playbook.yml"), "- name: Playbook\n  hosts: all\n  tasks: []\n").unwrap();
        std::fs::write(d.join("all.yaml"), "- import_playbook: playbook.yml\n").unwrap();
        std::fs::write(d.join("vars.yml"), "foo: bar\n").unwrap();
        std::fs::write(d.join("tasks.yml"), "- name: a task\n  ansible.builtin.ping:\n").unwrap();
        std::fs::write(d.join("notes.txt"), "- hosts: all\n").unwrap();

        let found = find(&[d.to_path_buf()]);
        let names: Vec<_> =
            found.iter().map(|p| p.path.file_name().unwrap().to_str().unwrap()).collect();
        assert_eq!(names, ["all.yaml", "playbook.yml"]);
        assert_eq!(found[1].title.as_deref(), Some("Playbook"));
        assert!(found[1].fields.is_empty());
    }

    #[test]
    fn reads_the_run_form() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        std::fs::write(
            d.join("key.yml"),
            "- name: Key\n  hosts: all\n  vars:\n    yggdrasil_form:\n      password: true\n      fields:\n\
             \x20       - { name: ssh_key, label: Key, type: ssh_key, required: true }\n\
             \x20       - { name: ansible_user, label: Username }\n\
             \x20       - { name: 'bad name', label: Nope }\n  tasks: []\n",
        )
        .unwrap();
        let p = &find(&[d.to_path_buf()])[0];
        assert!(p.asks_password);
        let names: Vec<_> = p.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["ssh_key", "ansible_user"], "names that aren't plain variables are dropped");
        assert_eq!((p.fields[0].kind.as_str(), p.fields[0].required), ("ssh_key", true));
        assert_eq!(p.fields[1].kind, "");
    }

    #[test]
    fn reads_choices_conditions_and_variable_help() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        std::fs::write(
            d.join("docker.yaml"),
            r#"- name: Docker
  hosts: all
  vars:
    yggdrasil_form:
      fields:
        - name: docker_action
          label: Action
          type: choice
          required: true
          choices:
            - prune
            - { value: pull-up, label: Pull and up, help: docker compose up -d --pull always }
        - { name: compose_project, label: Project, required: true, show_if: { field: docker_action, values: [pull-up] } }
        - { name: lost, label: Lost, show_if: { field: nothing, values: [x] } }
        - { name: empty, label: Empty, type: choice }
        - { name: broken, label: [not, text] }
      vars_help:
        - { name: compose_dir, help: Where to run it }
        - { name: "1bad", help: Nope }
  tasks: []
"#,
        )
        .unwrap();
        let p = &find(&[d.to_path_buf()])[0];
        let names: Vec<_> = p.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["docker_action", "compose_project", "lost", "empty"], "a broken field doesn't hide the rest");
        let action = &p.fields[0];
        assert_eq!(action.choices[0], ygg_ipc::FieldChoice { value: "prune".into(), label: "prune".into(), help: String::new() });
        assert_eq!((action.choices[1].value.as_str(), action.choices[1].label.as_str()), ("pull-up", "Pull and up"));
        let value = |v: &'static str| move |f: &str| (f == "docker_action").then(|| v.to_owned());
        assert!(p.fields[1].shown(value("pull-up")));
        assert!(!p.fields[1].shown(value("prune")));
        assert!(p.fields[2].show_if.is_none(), "a condition on a missing field is dropped");
        assert_eq!(p.fields[3].kind, "", "a choice with no choices is a text field");
        assert_eq!(p.vars_help, [VarHelp { name: "compose_dir".into(), help: "Where to run it".into() }]);
    }

    use std::path::Path;

    /// sshd's settings in a folder of their own, with the real `sshd` reading
    /// them (a host key of their own lets it run without root), and the
    /// accounts the script looks at.
    struct Sshd {
        dir: tempfile::TempDir,
    }

    impl Sshd {
        /// `None` where there's no sshd or ssh-keygen to test with.
        fn new(config: &str) -> Option<Sshd> {
            let sshd = Path::new("/usr/sbin/sshd");
            let dir = tempfile::tempdir().unwrap();
            let keygen = std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", ""]).arg("-f").arg(dir.path().join("hostkey")).status();
            if !sshd.exists() || !keygen.is_ok_and(|s| s.success()) {
                eprintln!("skipped: no sshd or ssh-keygen here");
                return None;
            }
            let d = dir.path();
            std::fs::create_dir_all(d.join("sshd_config.d")).unwrap();
            std::fs::write(d.join("sshd_config"), config.replace("{dir}", &d.display().to_string())).unwrap();
            for user in ["alice", "bob"] {
                std::fs::create_dir_all(d.join(format!("home/{user}/.ssh"))).unwrap();
            }
            let home = |u: &str| d.join("home").join(u).display().to_string();
            std::fs::write(
                d.join("passwd"),
                format!("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::{}:/bin/bash\nbob:x:1001:1001::{}:/bin/bash\nsvc:x:900:900::/var/lib/svc:/sbin/nologin\n", home("alice"), home("bob")),
            )
            .unwrap();
            std::fs::write(d.join("shadow"), "root:$6$r:1::::::\nalice:$6$a:1::::::\nbob:$6$b:1::::::\nsvc:!!:1::::::\n").unwrap();
            std::fs::write(d.join("home/alice/.ssh/authorized_keys"), "ssh-ed25519 AAAA alice@laptop\n").unwrap();
            std::fs::write(d.join("home/bob/.ssh/authorized_keys"), "# no key yet\n\n").unwrap();
            Some(Sshd { dir })
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// The script, as the playbook runs it: what it said (or why it
        /// stopped) and its exit code.
        fn run(&self, mode: &str, keyless: &str) -> (i32, String) {
            let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks/roles/ssh_passwords/files/ssh-passwords.sh");
            let out = std::process::Command::new("sh")
                .arg("-s")
                .args(["--", mode, keyless])
                .stdin(std::fs::File::open(script).unwrap())
                .env("SSHD_CONFIG", self.path("sshd_config"))
                .env("SSHD_DROPINS", self.path("sshd_config.d"))
                .env("SSHD_HOSTKEY", self.path("hostkey"))
                .env("PASSWD_FILE", self.path("passwd"))
                .env("SHADOW_FILE", self.path("shadow"))
                .env("SSHD_RELOAD", format!("echo reloaded >> '{}'", self.path("reloads").display()))
                .output()
                .unwrap();
            let said = if out.status.success() { out.stdout } else { out.stderr };
            (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&said).trim().to_owned())
        }

        /// sshd's own answer.
        fn effective(&self, key: &str) -> String {
            let out = std::process::Command::new("/usr/sbin/sshd")
                .arg("-T")
                .arg("-f")
                .arg(self.path("sshd_config"))
                .arg("-h")
                .arg(self.path("hostkey"))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            // Any case: newer OpenSSH prints its keywords capitalised.
            text.lines().find_map(|l| l.split_once(' ').filter(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.to_owned())).unwrap_or_default()
        }

        fn reloads(&self) -> usize {
            std::fs::read_to_string(self.path("reloads")).map(|t| t.lines().count()).unwrap_or(0)
        }
    }

    const INCLUDE: &str = "Include {dir}/sshd_config.d/*.conf\n";

    #[test]
    fn password_logins_are_judged_by_sshds_own_settings_never_a_commented_line() {
        // The stock file's commented-out line sets nothing: OpenSSH's default (yes) applies.
        let Some(sshd) = Sshd::new(&format!("{INCLUDE}#PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\n")) else { return };
        let (code, said) = sshd.run("check", "stop");
        assert_eq!(code, 0);
        assert!(said.starts_with("Password logins are on (PasswordAuthentication left at OpenSSH's default, yes, as a commented-out line sets nothing)."), "{said}");
        assert!(said.ends_with("as they have no key: bob."), "root signs in with a key only already, svc can't log in: {said}");
        assert_eq!(sshd.effective("passwordauthentication"), "yes", "the check changed nothing");

        // Bob would lose SSH access: stop, unless told to go ahead.
        let (code, said) = sshd.run("off", "stop");
        assert_eq!((code, said.as_str()), (5, "Not turned off: these accounts sign in with a password and have no SSH key, so they'd lose SSH access: bob. Give them a key first, or choose to turn passwords off anyway."));
        assert_eq!((sshd.effective("passwordauthentication").as_str(), sshd.reloads()), ("yes", 0));
        let (code, said) = sshd.run("off", "anyway");
        assert_eq!(code, 0, "{said}");
        assert!(said.starts_with(&format!("Turned password logins off in {}, and reloaded sshd;", sshd.path("sshd_config.d/00-yggdrasil-passwords.conf").display())), "{said}");
        assert!(said.ends_with("can't sign in over SSH now: bob."), "{said}");
        assert_eq!((sshd.effective("passwordauthentication").as_str(), sshd.effective("kbdinteractiveauthentication").as_str(), sshd.reloads()), ("no", "no", 1));

        // Done is done.
        assert_eq!(sshd.run("off", "stop"), (0, "Password logins are off already (PasswordAuthentication no): only keys sign in.".to_owned()));
        assert_eq!(sshd.reloads(), 1);

        // An sshd whose answer doesn't say: never "off".
        let fake = sshd.path("fake-sshd");
        std::fs::write(&fake, "#!/bin/sh\necho 'Port 22'\n").unwrap();
        std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks/roles/ssh_passwords/files/ssh-passwords.sh");
        let out = std::process::Command::new("sh").arg(script).arg("check").env("SSHD", &fake).env("SSHD_CONFIG", sshd.path("sshd_config")).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("don't say PasswordAuthentication"));
    }

    #[test]
    fn turning_password_logins_off_names_the_line_and_undoes_what_doesnt_take() {
        // A drop-in that allows them, as cloud-init's does: Yggdrasil's own file comes first.
        let Some(sshd) = Sshd::new(&format!("{INCLUDE}UsePAM yes\n")) else { return };
        std::fs::write(sshd.path("home/bob/.ssh/authorized_keys"), "ssh-ed25519 BBBB bob@laptop\n").unwrap();
        std::fs::write(sshd.path("sshd_config.d/50-cloud-init.conf"), "# comment\nPasswordAuthentication yes\n").unwrap();
        let (_, said) = sshd.run("check", "stop");
        let cloud = sshd.path("sshd_config.d/50-cloud-init.conf");
        assert!(said.contains(&format!("PasswordAuthentication yes in {}, line 2", cloud.display())), "{said}");
        assert!(said.contains("KbdInteractiveAuthentication left at OpenSSH's default, yes, with PAM asking for the password"), "{said}");
        assert!(said.ends_with("locks nobody out: every account that signs in with a password has an SSH key."), "{said}");
        assert_eq!(sshd.run("off", "stop").0, 0);
        assert_eq!(sshd.effective("passwordauthentication"), "no");
        std::fs::remove_file(sshd.path("sshd_config.d/00-yggdrasil-passwords.conf")).unwrap();

        // One that sorts before Yggdrasil's wins: the change is undone, and says which.
        std::fs::write(sshd.path("sshd_config.d/00-aaa.conf"), "PasswordAuthentication yes\n").unwrap();
        let (code, said) = sshd.run("off", "stop");
        assert_eq!(code, 4);
        assert!(said.starts_with("Another setting keeps password logins on (PasswordAuthentication yes in") && said.contains("00-aaa.conf, line 1") && said.ends_with("so the change was undone."), "{said}");
        assert!(!sshd.path("sshd_config.d/00-yggdrasil-passwords.conf").exists(), "undone");
        assert_eq!(sshd.reloads(), 1, "only the change that took reloaded sshd");
    }

    #[test]
    fn turning_password_logins_off_without_an_include_or_when_every_login_needs_one() {
        // No Include of sshd_config.d: the settings go first in sshd_config, the file as it was kept.
        let original = "PasswordAuthentication yes\nUsePAM no\n";
        let Some(sshd) = Sshd::new(original) else { return };
        std::fs::write(sshd.path("home/bob/.ssh/authorized_keys"), "ssh-ed25519 BBBB bob@laptop\n").unwrap();
        let (code, said) = sshd.run("off", "stop");
        assert_eq!(code, 0, "{said}");
        assert!(said.starts_with(&format!("Turned password logins off in {},", sshd.path("sshd_config").display())), "{said}");
        assert_eq!(std::fs::read_to_string(sshd.path("sshd_config.yggdrasil-passwords-before")).unwrap(), original);
        assert_eq!(sshd.effective("passwordauthentication"), "no");

        // Every way in needs a password too: off would lock everyone out.
        let Some(sshd) = Sshd::new(&format!("{INCLUDE}PasswordAuthentication yes\nAuthenticationMethods publickey,password\n")) else { return };
        let (code, said) = sshd.run("off", "anyway");
        assert_eq!(code, 6, "{said}");
        assert!(said.contains("AuthenticationMethods publickey,password"), "{said}");
        assert_eq!(sshd.effective("passwordauthentication"), "yes");

        // Keys from a command (LDAP, say) can't be seen: it stops unless told to go ahead.
        let Some(sshd) = Sshd::new(&format!("{INCLUDE}PasswordAuthentication yes\nAuthorizedKeysCommand /usr/bin/true\nAuthorizedKeysCommandUser nobody\n")) else { return };
        assert!(sshd.run("check", "stop").1.contains("SSH keys come from AuthorizedKeysCommand"));
        let (code, said) = sshd.run("off", "stop");
        assert_eq!(code, 5, "{said}");
        assert!(said.starts_with("Not turned off: SSH keys come from AuthorizedKeysCommand"), "{said}");
        assert_eq!(sshd.run("off", "anyway").0, 0);
        assert_eq!(sshd.effective("passwordauthentication"), "no");
    }

    #[test]
    fn the_password_logins_playbook_says_what_it_would_do_then_does_it() {
        let Some(sshd) = Sshd::new(&format!("{INCLUDE}#PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\n")) else { return };
        std::fs::write(sshd.path("home/bob/.ssh/authorized_keys"), "ssh-ed25519 BBBB bob@laptop\n").unwrap();
        let playbooks = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
        // The playbook on this machine (-c local), its script pointed at the
        // test's sshd settings; `true` stands in for the CLI that asks for the scan.
        let run = |check: bool| {
            let out = std::process::Command::new("ansible-playbook")
                .arg(playbooks.join("turn-off-ssh-password-logins.yaml"))
                .args(["-i", "localhost,", "-c", "local", "--limit=localhost"])
                .args(check.then_some("--check"))
                .current_dir(&playbooks)
                .env("ANSIBLE_STDOUT_CALLBACK", "ansible.posix.jsonl")
                .env("ANSIBLE_LOCALHOST_WARNING", "0")
                .env("ANSIBLE_RETRY_FILES_ENABLED", "0")
                .env("ANSIBLE_PYTHON_INTERPRETER", "auto_silent")
                .env("SSHD_CONFIG", sshd.path("sshd_config"))
                .env("SSHD_DROPINS", sshd.path("sshd_config.d"))
                .env("SSHD_HOSTKEY", sshd.path("hostkey"))
                .env("PASSWD_FILE", sshd.path("passwd"))
                .env("SHADOW_FILE", sshd.path("shadow"))
                .env("SSHD_RELOAD", "true")
                .env("YGG_CLI", "true")
                .output()
                .expect("ansible-playbook runs");
            let (mut report, mut scanned) = (String::new(), false);
            for event in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()) {
                match event["task"]["name"].as_str() {
                    Some("ssh_passwords : Report") => report = event["hosts"]["localhost"]["msg"].as_str().unwrap_or_default().to_owned(),
                    Some("abom_scan : Scan with ABOM") => scanned = true,
                    _ => {}
                }
            }
            (out.status.success(), report, scanned)
        };
        let (ok, report, scanned) = run(true);
        assert!(ok && !scanned, "a dry run changes nothing: {report}");
        assert!(report.starts_with("Password logins are on (PasswordAuthentication left at OpenSSH's default, yes, as a commented-out line sets nothing)."), "{report}");
        assert_eq!(sshd.effective("passwordauthentication"), "yes");
        let (ok, report, scanned) = run(false);
        assert!(ok && scanned, "a change is scanned: {report}");
        assert!(report.starts_with("Turned password logins off in"), "{report}");
        assert_eq!(sshd.effective("passwordauthentication"), "no");
    }

    /// A host with certbot and acme.sh, as fakes on this machine: certbot's
    /// certificates are a list in a file, acme.sh's real (self-signed) ones
    /// in its folder; plus systemctl, Caddy, nginx-proxy-manager and Plex Media
    /// Server running, and Cockpit's socket with its self-signed certificate.
    struct Renewals {
        dir: tempfile::TempDir,
    }

    impl Renewals {
        /// certbot's plex (10 days left) and wiki (60), acme.sh's a (10) and b (80).
        fn new() -> Option<Renewals> {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path().display().to_string();
            let write = |name: &str, text: &str| {
                let path = dir.path().join(name);
                std::fs::write(&path, text.replace("{dir}", &d)).unwrap();
                std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            };
            std::fs::create_dir_all(dir.path().join("acme/a.example.com_ecc")).unwrap();
            std::fs::create_dir_all(dir.path().join("acme/b.example.com")).unwrap();
            std::fs::create_dir_all(dir.path().join("cockpit")).unwrap();
            std::fs::write(dir.path().join("cockpit/0-self-signed.cert"), "").unwrap();
            std::fs::write(dir.path().join("cockpit/0-self-signed.key"), "").unwrap();
            write(
                "certbot",
                r#"#!/bin/sh
state='{dir}/certbot-state'
echo "$*" >> '{dir}/certbot-calls'
case "$1" in
certificates)
  [ -s "$state" ] || { echo "No certificates found."; exit 0; }
  echo "Found the following certs:"
  while read -r n d t; do
    printf '  Certificate Name: %s\n    Domains: %s\n    Expiry Date: %s %s+00:00 (VALID: 9 days)\n' "$n" "$n" "$d" "$t"
  done < "$state" ;;
renew)
  case " $* " in *" --dry-run "*) echo "Congratulations, all simulated renewals succeeded:"; exit 0 ;; esac
  if [ -f '{dir}/certbot-fails' ]; then echo "Failed to renew certificate plex.example.com"; echo "All renewals failed."; exit 1; fi
  force=; case " $* " in *" --force-renewal "*) force=1 ;; esac
  soon=$(date -u -d '+30 days' '+%F'); new=$(date -u -d '+90 days' '+%F %T')
  while read -r n d t; do
    if [ -n "$force" ] || [ "$(printf '%s\n%s\n' "$d" "$soon" | sort | head -n 1)" = "$d" ]; then echo "$n $new"; else echo "$n $d $t"; fi
  done < "$state" > "$state.new"
  mv "$state.new" "$state" ;;
esac
"#,
            );
            write(
                "acme/acme.sh",
                r#"#!/bin/sh
echo "$*" >> '{dir}/acme-calls'
mk() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj "/CN=$1" -days 90 -out "$2" 2>/dev/null; }
for d in '{dir}'/acme/*/; do
  d=${d%/}; n=$(basename "$d"); n=${n%_ecc}; f="$d/$n.cer"
  [ -f "$f" ] || continue
  case " $* " in
    *" --force "*) mk "$n" "$f" ;;
    *" --cron "*) openssl x509 -checkend 2592000 -noout -in "$f" >/dev/null || mk "$n" "$f" ;;
  esac
done
"#,
            );
            write("systemctl", "#!/bin/sh\ncase \"$1\" in\n  is-active) [ \"$3\" = nginx ] || [ \"$3\" = cockpit.socket ] ;;\n  reload) echo \"$2\" >> '{dir}/reloads' ;;\nesac\n");
            let made = std::process::Command::new("sh")
                .arg("-c")
                .arg(
                    r#"set -e
mk() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj "/CN=$1" -days "$2" -out "$3" 2>/dev/null; }
mk a.example.com 10 acme/a.example.com_ecc/a.example.com.cer
mk b.example.com 80 acme/b.example.com/b.example.com.cer
printf 'plex.example.com %s\nwiki.example.com %s\n' "$(date -u -d '+10 days' '+%F %T')" "$(date -u -d '+60 days' '+%F %T')" > certbot-state"#,
                )
                .current_dir(dir.path())
                .status();
            if !made.is_ok_and(|s| s.success()) {
                eprintln!("skipped: no openssl or GNU date here");
                return None;
            }
            Some(Renewals { dir })
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn env(&self, cmd: &mut std::process::Command) {
            cmd.env("CERTBOT", self.path("certbot"))
                .env("ACMESH", self.path("acme/acme.sh"))
                .env("SYSTEMCTL", self.path("systemctl"))
                .env("CERT_PROCS", "printf 'sshd\\ncaddy\\nPlex Media Serv\\n'")
                .env("CERT_CONTAINERS", "echo 'f00d jc21/nginx-proxy-manager:latest proxy'")
                .env("COCKPIT_CERTS", self.path("cockpit"));
        }

        /// The script, as the playbook runs it: its exit code, report and last error.
        fn run(&self, mode: &str, which: &str) -> (i32, String, String) {
            let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks/roles/cert_renew/files/cert-renew.sh");
            let mut cmd = std::process::Command::new("sh");
            cmd.arg("-s").args(["--", mode, which]).stdin(std::fs::File::open(script).unwrap());
            self.env(&mut cmd);
            let out = cmd.output().unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
            (out.status.code().unwrap_or(-1), text(&out.stdout), text(&out.stderr))
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.path(name)).unwrap_or_default()
        }

        /// What the fakes were asked to renew with.
        fn renew_calls(&self) -> Vec<String> {
            let certbot = self.read("certbot-calls");
            certbot.lines().filter(|l| l.starts_with("renew")).map(|l| format!("certbot {l}")).chain(self.read("acme-calls").lines().map(|l| format!("acme.sh {l}"))).collect()
        }
    }

    #[test]
    fn renewing_certificates_renews_whats_due_and_names_the_servers_that_renew_their_own() {
        let Some(host) = Renewals::new() else { return };
        let state = host.read("certbot-state");

        // A dry run: certbot's test renewal; acme.sh has none, so it's only listed.
        let (code, said, _) = host.run("check", "due");
        assert_eq!(code, 0, "{said}");
        assert!(said.starts_with("Dry run: certbot's test renewal worked for plex.example.com (expires "), "{said}");
        assert!(said.contains("acme.sh has no dry run; a real run renews whichever of these are due: a.example.com (expires "), "{said}");
        assert!(said.ends_with("Caddy, nginx-proxy-manager, Plex Media Server and Cockpit renew their own certificates."), "{said}");
        assert_eq!(host.renew_calls(), vec!["certbot renew --dry-run --non-interactive"]);
        assert_eq!((host.read("certbot-state"), host.read("reloads")), (state, String::new()), "nothing changed");

        // What's due: plex and a, then nginx reloads.
        let (code, said, _) = host.run("renew", "due");
        assert_eq!(code, 0, "{said}");
        assert!(said.starts_with("Renewed 2: plex.example.com (now expires "), "{said}");
        assert!(said.contains(", certbot) and a.example.com (now expires "), "{said}");
        assert!(said.contains("Not due yet: wiki.example.com (expires ") && said.contains("b.example.com (expires "), "{said}");
        assert!(said.contains("Reloaded nginx."), "{said}");
        assert_eq!(host.read("reloads"), "nginx\n");
        assert_eq!(&host.renew_calls()[1..], ["certbot renew --non-interactive".to_owned(), format!("acme.sh --cron --home {}", host.path("acme").display())]);

        // Nothing due now: nothing renewed, nothing reloaded.
        let (code, said, _) = host.run("renew", "due");
        assert_eq!(code, 0);
        assert!(said.starts_with("Not due yet: plex.example.com"), "{said}");
        assert_eq!(host.read("reloads"), "nginx\n");

        // Cockpit given a certificate of its own uses it as it is: not named.
        std::fs::write(host.path("cockpit/1-mine.cert"), "").unwrap();
        let (_, said, _) = host.run("check", "due");
        assert!(said.ends_with("Caddy, nginx-proxy-manager and Plex Media Server renew their own certificates."), "{said}");
    }

    #[test]
    fn plex_in_a_container_renews_its_own_but_tools_named_after_it_dont() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks/roles/cert_renew/files/cert-renew.sh");
        let said = |containers: &str| {
            let out = std::process::Command::new("sh")
                .arg(&script)
                .args(["check", "due"])
                .env("CERTBOT", "")
                .env("ACMESH", "")
                .env("SYSTEMCTL", "false")
                .env("CERT_PROCS", "true")
                .env("CERT_CONTAINERS", format!("printf '{containers}\\n'"))
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let plex = " Plex Media Server renews its own certificates.";
        for image in ["lscr.io/linuxserver/plex:latest", "plexinc/pms-docker:latest", "ghcr.io/hotio/plex:release"] {
            assert!(said(&format!("a1 {image} /init 2 days ago Up 2 days media")).ends_with(plex), "{image}");
        }
        assert!(said("b2 abc/media:latest /init 2 days ago Up 2 days plex").ends_with(plex), "a container named plex");
        for other in ["a1 kometateam/kometa:latest /init 2 days ago Up 2 days plex-meta-manager", "c3 tautulli/tautulli:latest /init 2 days ago Up tautulli"] {
            assert_eq!(said(other), "No certbot or acme.sh here, so there's nothing to renew.", "{other}");
        }
    }

    #[test]
    fn renewing_every_certificate_or_failing_says_which() {
        let Some(host) = Renewals::new() else { return };
        let (code, said, _) = host.run("renew", "all");
        assert_eq!(code, 0, "{said}");
        assert!(said.starts_with("Renewed 4: "), "{said}");
        assert_eq!(&host.renew_calls()[..], ["certbot renew --force-renewal --non-interactive".to_owned(), format!("acme.sh --renew-all --force --home {}", host.path("acme").display())]);

        // certbot fails, acme.sh still renews: both said, and it fails.
        let Some(host) = Renewals::new() else { return };
        std::fs::write(host.path("certbot-fails"), "").unwrap();
        let (code, said, err) = host.run("renew", "due");
        assert_eq!(code, 3);
        assert!(said.starts_with("Renewed 1: a.example.com (now expires "), "{said}");
        assert!(said.ends_with("certbot couldn't renew: All renewals failed."), "{said}");
        assert_eq!(err, "certbot couldn't renew: All renewals failed.");

        // A host without either: says so, and doesn't fail.
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks/roles/cert_renew/files/cert-renew.sh");
        let out = std::process::Command::new("sh")
            .arg(script)
            .args(["renew", "due"])
            .env("CERTBOT", "")
            .env("ACMESH", "")
            .env("CERT_PROCS", "true")
            .env("CERT_CONTAINERS", "true")
            .env("SYSTEMCTL", "false")
            .output()
            .unwrap();
        assert_eq!((out.status.code(), String::from_utf8_lossy(&out.stdout).trim()), (Some(0), "No certbot or acme.sh here, so there's nothing to renew."));
    }

    #[test]
    fn the_renew_playbook_tests_first_then_renews_rescans_and_checks_the_watched_names() {
        let playbooks = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
        // Its form: what to renew, a choice.
        let listed = find(std::slice::from_ref(&playbooks));
        let info = listed.iter().find(|p| p.path.ends_with("renew-certificates.yaml")).expect("listed");
        assert_eq!(info.title.as_deref(), Some("Renew certificates"));
        let field = &info.fields[0];
        assert_eq!((field.name.as_str(), field.kind.as_str()), ("renew_which", "choice"));
        assert_eq!(field.choices.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(), ["due", "all"]);

        let Some(host) = Renewals::new() else { return };
        // The playbook on this machine (-c local), its script pointed at the
        // fakes; `true` stands in for the CLI that asks for the scan and the check.
        let run = |check: bool| {
            let mut cmd = std::process::Command::new("ansible-playbook");
            cmd.arg(playbooks.join("renew-certificates.yaml"))
                .args(["-i", "localhost,", "-c", "local", "--limit=localhost"])
                .args(check.then_some("--check"))
                .current_dir(&playbooks)
                .env("ANSIBLE_STDOUT_CALLBACK", "ansible.posix.jsonl")
                .env("ANSIBLE_LOCALHOST_WARNING", "0")
                .env("ANSIBLE_RETRY_FILES_ENABLED", "0")
                .env("ANSIBLE_PYTHON_INTERPRETER", "auto_silent")
                .env("YGG_CLI", "true");
            host.env(&mut cmd);
            let out = cmd.output().expect("ansible-playbook runs");
            let (mut report, mut ran) = (String::new(), Vec::new());
            for event in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()) {
                let (Some(task), result) = (event["task"]["name"].as_str(), &event["hosts"]["localhost"]) else { continue };
                if task == "cert_renew : Report" {
                    report = result["msg"].as_str().unwrap_or_default().to_owned();
                }
                if result.is_object() && !result["skipped"].as_bool().unwrap_or(false) {
                    ran.push(task.to_owned());
                }
            }
            (out.status.success(), report, ran)
        };
        let (ok, report, ran) = run(true);
        assert!(ok, "{report}");
        assert!(report.starts_with("Dry run: certbot's test renewal worked"), "{report}");
        assert!(!ran.iter().any(|t| t == "abom_scan : Scan with ABOM" || t == "Check the watched names again"), "a dry run changes nothing: {ran:?}");
        assert!(host.read("reloads").is_empty());

        let (ok, report, ran) = run(false);
        assert!(ok, "{report}");
        assert!(report.starts_with("Renewed 2: "), "{report}");
        assert!(ran.iter().any(|t| t == "abom_scan : Scan with ABOM") && ran.iter().any(|t| t == "Check the watched names again"), "{ran:?}");
    }

    /// Runs a playbook here (-c local) with `env`, the CLI it calls being `cli`:
    /// whether it passed, each task's message (by task name, last wins), and
    /// the tasks that ran.
    fn play(playbook: &str, args: &[&str], cli: &Path, env: &[(&str, String)]) -> (bool, std::collections::HashMap<String, String>, Vec<String>) {
        let playbooks = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
        let mut cmd = std::process::Command::new("ansible-playbook");
        cmd.arg(playbooks.join(playbook))
            .args(["-i", "localhost,", "-c", "local", "--limit=localhost"])
            .args(args)
            .current_dir(&playbooks)
            .env("ANSIBLE_STDOUT_CALLBACK", "ansible.posix.jsonl")
            .env("ANSIBLE_LOCALHOST_WARNING", "0")
            .env("ANSIBLE_RETRY_FILES_ENABLED", "0")
            .env("ANSIBLE_PYTHON_INTERPRETER", "auto_silent")
            .env("YGG_CLI", cli);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("ansible-playbook runs");
        let (mut said, mut ran) = (std::collections::HashMap::new(), Vec::new());
        for event in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()) {
            let (Some(task), result) = (event["task"]["name"].as_str(), &event["hosts"]["localhost"]) else { continue };
            if !result.is_object() || result["skipped"].as_bool().unwrap_or(false) {
                continue;
            }
            if let Some(msg) = result["msg"].as_str() {
                said.insert(task.to_owned(), msg.to_owned());
            }
            ran.push(task.to_owned());
        }
        (out.status.success(), said, ran)
    }

    /// A CA made by the service's own code, and a stand-in for the CLI that
    /// signs with it as `yggdrasil ca sign --chain` does, keeping what it was
    /// sent; a name under example.com is refused.
    async fn ca_and_cli(dir: &Path) -> PathBuf {
        let ca = dir.join("ca");
        crate::ca::create(&ca, "Home Lab CA", &["example.lan".into()]).await.unwrap();
        let cli = dir.join("ygg");
        std::fs::write(
            &cli,
            r#"#!/bin/sh
case "$1 $2" in
"ca cert") cat '{ca}/ca.crt' ;;
"ca sign")
  cat > '{dir}/sent.csr'
  sans=$(openssl req -in '{dir}/sent.csr' -noout -text | grep -A1 'Subject Alternative Name' | tail -n 1 | tr -d ' ')
  case $sans in *example.com*) echo "Error: x.example.com isn't within this CA's domains (example.lan)" >&2; exit 1 ;; esac
  printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\n' "$sans" > '{dir}/ext'
  openssl x509 -req -in '{dir}/sent.csr' -CA '{ca}/ca.crt' -CAkey '{ca}/ca.key' -set_serial 7 -days 397 -extfile '{dir}/ext' 2>/dev/null || exit 1
  cat '{ca}/ca.crt' ;;
"abom scan") ;;
*) exit 2 ;;
esac
"#
            .replace("{ca}", &ca.display().to_string())
            .replace("{dir}", &dir.display().to_string()),
        )
        .unwrap();
        std::fs::set_permissions(&cli, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        cli
    }

    #[tokio::test]
    async fn getting_a_certificate_from_the_ca_keeps_the_key_on_the_host() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = ca_and_cli(tmp.path()).await;
        let certs = tmp.path().join("certs");
        let dir = format!("cert_dir={}", certs.display());
        let names = r#"cert_names="NAS.example.lan, *.nas.example.lan""#;

        let (ok, said, _) = play("get-certificate-from-yggdrasil-ca.yaml", &["--check", "-e", names, "-e", &dir], &cli, &[]);
        assert!(ok, "{said:?}");
        assert!(said["Report"].starts_with(&format!("Dry run: would make a key at {}/nas.example.lan.key, ask Yggdrasil's CA to sign a request for nas.example.lan, *.nas.example.lan", certs.display())), "{said:?}");
        assert!(!certs.exists(), "a dry run makes nothing");

        let (ok, said, _) = play("get-certificate-from-yggdrasil-ca.yaml", &["-e", names, "-e", &dir], &cli, &[]);
        assert!(ok, "{said:?}");
        assert!(said["Report"].starts_with("Installed a certificate for nas.example.lan, *.nas.example.lan, valid until "), "{said:?}");
        let (key, crt) = (certs.join("nas.example.lan.key"), certs.join("nas.example.lan.crt"));
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&key).unwrap().permissions()) & 0o777, 0o600);
        let sent = std::fs::read_to_string(tmp.path().join("sent.csr")).unwrap();
        assert!(sent.starts_with("-----BEGIN CERTIFICATE REQUEST-----") && !sent.contains("PRIVATE KEY"), "only the request was sent");
        let ca = tmp.path().join("ca/ca.crt");
        let verify = std::process::Command::new("openssl").arg("verify").arg("-CAfile").arg(&ca).arg(&crt).output().unwrap();
        assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
        assert_eq!(std::fs::read_to_string(&crt).unwrap().matches("BEGIN CERTIFICATE").count(), 2, "the certificate, then the CA's");

        // Again: the same key, a new certificate.
        let before = std::fs::read(&key).unwrap();
        let (ok, said, _) = play("get-certificate-from-yggdrasil-ca.yaml", &["-e", names, "-e", &dir], &cli, &[]);
        assert!(ok && !said["Report"].contains("made here"), "{said:?}");
        assert_eq!(std::fs::read(&key).unwrap(), before);

        // Refused: said plainly, and the key made for it taken back.
        let (ok, said, _) = play("get-certificate-from-yggdrasil-ca.yaml", &["-e", "cert_names=x.example.com", "-e", &dir], &cli, &[]);
        assert!(!ok);
        assert_eq!(said["Report"], "Yggdrasil's CA didn't sign it: x.example.com isn't within this CA's domains (example.lan)");
        assert!(!certs.join("x.example.com.key").exists());

        // What isn't a name, or a folder that isn't a full path: refused before anything happens.
        let (ok, _, ran) = play("get-certificate-from-yggdrasil-ca.yaml", &["-e", "cert_names=a;b", "-e", "cert_dir=relative"], &cli, &[]);
        assert!(!ok && !ran.iter().any(|t| t.starts_with("Make")), "{ran:?}");
    }

    #[tokio::test]
    async fn trusting_the_ca_adds_it_where_the_system_looks() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = ca_and_cli(tmp.path()).await;
        let anchors = tmp.path().join("anchors");
        let env = |verify: &str| vec![("CA_TRUST_DIR", anchors.display().to_string()), ("CA_TRUST_VERIFY", verify.to_owned())];
        let file = anchors.join("yggdrasil-ca.crt");

        let (ok, said, _) = play("trust-yggdrasil-ca.yaml", &["--check"], &cli, &env("true"));
        assert!(ok);
        assert_eq!(said["ca_trust : Report"], format!("Dry run: would add the CA to {} and run true.", file.display()));
        assert!(!file.exists());

        // Added, then openssl must trust it: here, from the file itself.
        let (ok, said, _) = play("trust-yggdrasil-ca.yaml", &[], &cli, &env(r#"openssl verify -CAfile "$1""#));
        assert!(ok, "{said:?}");
        assert!(said["ca_trust : Report"].starts_with("Trusted: added the CA to"), "{said:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), std::fs::read_to_string(tmp.path().join("ca/ca.crt")).unwrap());
        let (_, said, _) = play("trust-yggdrasil-ca.yaml", &[], &cli, &env("true"));
        assert_eq!(said["ca_trust : Report"], format!("Trusted already: {}.", file.display()));

        // Not trusted afterwards: it fails, saying so.
        std::fs::remove_file(&file).unwrap();
        let (ok, said, _) = play("trust-yggdrasil-ca.yaml", &[], &cli, &env("false"));
        assert!(!ok);
        assert!(said["ca_trust : Report"].ends_with("but openssl doesn't trust it yet: it gave no reason"), "{said:?}");
    }
}
