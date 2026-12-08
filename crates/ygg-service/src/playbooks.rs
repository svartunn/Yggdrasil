//! Finding playbooks in the configured playbook directories.

use std::path::PathBuf;

use serde_yaml_ng::Value;
use ygg_ipc::{PlaybookField, PlaybookInfo, VarHelp};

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
fn playbook_info(path: PathBuf) -> Option<PlaybookInfo> {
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
    Some(PlaybookInfo { path, title, fields, asks_password, vars_help, builtin: false, extension: None })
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
}
