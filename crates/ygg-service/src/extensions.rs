//! Extensions (ADR 0010): a folder each in the extensions folder
//! (`YGG_EXTENSIONS`), holding a manifest (`extension.yaml`), an icon, its
//! probes (`probes/`) and its playbooks (`playbooks/`). Every load checks each
//! one; a broken one, or one written for a newer Yggdrasil, is listed with the
//! reason, and nothing of it is used.
//!
//! Extensions are added and removed on the server itself (`yggdrasil-admin
//! extensions add <folder>`): the service checks a copy of the folder and moves
//! it in only when it passes, over any earlier version.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail, ensure};
use serde_yaml_ng::Value;
use ygg_core::device::Role;
use ygg_core::extension::{FORMAT, MANIFEST, Manifest, Widget, split, valid_name};
use ygg_core::probe::SCHEDULES_SETTING;
use ygg_ipc::{ExtensionInfo, PlaybookInfo, ProbeDetail, ProbeSource};

use crate::{State, playbooks, probes};

/// An extension as loaded: its line in the list and, when it passes its
/// checks, its probes (named `<extension>/<probe>`) and playbooks.
pub struct Extension {
    pub info: ExtensionInfo,
    pub probes: Vec<ProbeDetail>,
    pub playbooks: Vec<PlaybookInfo>,
}

/// Every extension in `root`, by folder name, loaded or not. Hidden folders
/// (removed extensions, copies being checked) aren't extensions.
pub fn all(root: &Path) -> Vec<Extension> {
    let Ok(entries) = fs::read_dir(root) else { return Vec::new() };
    let mut found: Vec<Extension> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let folder = e.file_name().to_str()?.to_owned();
            (!folder.starts_with('.')).then(|| load(&e.path(), &folder))
        })
        .collect();
    found.sort_by(|a, b| a.info.id.cmp(&b.info.id));
    found
}

/// The probes of the extensions that load.
pub fn probes(root: &Path) -> Vec<ProbeDetail> {
    all(root).into_iter().flat_map(|e| e.probes).collect()
}

/// The playbooks of the extensions that load.
pub fn playbooks(root: &Path) -> Vec<PlaybookInfo> {
    all(root).into_iter().flat_map(|e| e.playbooks).collect()
}

/// The playbooks folders of the extensions that load: their playbooks can be read.
pub fn playbook_dirs(root: &Path) -> Vec<PathBuf> {
    all(root).into_iter().filter(|e| e.info.problem.is_none()).map(|e| root.join(&e.info.id).join("playbooks")).collect()
}

/// The extension a file is part of, by name, when it's inside one's folder.
pub fn owner(root: &Path, path: &Path) -> Option<String> {
    let real = fs::canonicalize(path).ok()?;
    let root = fs::canonicalize(root).ok()?;
    let folder = real.strip_prefix(&root).ok()?.components().next()?.as_os_str().to_str()?.to_owned();
    all(&root).into_iter().find(|e| e.info.id == folder).map(|e| e.info.name)
}

/// An extension's folder, checked: its line in the list, and what it brings
/// when it passes.
fn load(dir: &Path, folder: &str) -> Extension {
    let mut info = ExtensionInfo {
        id: folder.into(),
        name: folder.into(),
        version: String::new(),
        author: String::new(),
        about: String::new(),
        problem: None,
    };
    let mut found = examine(dir);
    if let Some(m) = &found.manifest {
        (info.name, info.version, info.author, info.about) = (m.name.clone(), m.version.clone(), m.author.clone(), m.about.clone());
        if m.id != folder {
            found.problems.insert(0, format!("its folder is called {folder}, but its manifest's id is {}: the folder takes the id's name", m.id));
        }
    }
    if !found.problems.is_empty() {
        info.problem = Some(found.problems.join("; "));
        return Extension { info, probes: Vec::new(), playbooks: Vec::new() };
    }
    let name = info.name.clone();
    for p in &mut found.probes {
        p.info.source = ProbeSource::Extension;
        p.info.extension = Some(name.clone());
    }
    for p in &mut found.playbooks {
        p.builtin = true;
        p.extension = Some(name.clone());
    }
    Extension { info, probes: found.probes, playbooks: found.playbooks }
}

/// What a look through an extension's folder found.
struct Examined {
    manifest: Option<Manifest>,
    problems: Vec<String>,
    probes: Vec<ProbeDetail>,
    playbooks: Vec<PlaybookInfo>,
}

/// The checks every load makes: the manifest, the icon, the settings, and that
/// every probe and playbook it names is there and passes its own checks.
fn examine(dir: &Path) -> Examined {
    let manifest = match manifest(dir) {
        Ok(m) => m,
        Err(problem) => return Examined { manifest: None, problems: vec![problem], probes: Vec::new(), playbooks: Vec::new() },
    };
    let mut problems = Vec::new();
    if !valid_name(&manifest.id) {
        problems.push(format!("its id, {:?}, isn't lowercase letters, digits, - and _ (like minecraft)", manifest.id));
    }
    for (what, value) in [("name", &manifest.name), ("version", &manifest.version)] {
        if value.trim().is_empty() {
            problems.push(format!("its manifest's {what} is empty"));
        }
    }
    if let Err(problem) = icon(dir, &manifest.icon) {
        problems.push(problem);
    }
    let mut names = Vec::new();
    for s in &manifest.settings {
        if !setting_name(&s.name) {
            problems.push(format!("its setting {:?} needs a name of lowercase letters, digits and _ (like server_folder)", s.name));
        } else if s.name == "host" || s.name == "name" {
            problems.push(format!("its setting {} has the name of one every probe gets (host and name)", s.name));
        } else if names.contains(&&s.name) {
            problems.push(format!("it has two settings called {}", s.name));
        }
        names.push(&s.name);
    }

    let probes = probes::files(&dir.join("probes"), &format!("{}/", manifest.id));
    for p in &probes {
        if let Some(problem) = &p.info.problem {
            let file = p.info.id.rsplit('/').next().unwrap_or_default();
            problems.push(format!("its probe {file}.{}: {problem}", if p.info.interpreter == "python3" { "py" } else { "sh" }));
        }
    }
    let has_probe = |name: &str| probes.iter().any(|p| p.info.id.rsplit('/').next() == Some(name));
    let mut named: Vec<&str> = Vec::new();
    for value in manifest.values() {
        match split(value) {
            None => problems.push(format!("it names `{value}`, which isn't <probe>.<value> (like players.online)")),
            Some((probe, _)) => named.push(probe),
        }
    }
    named.extend(manifest.page.iter().filter_map(|w| if let Widget::Details { probe, .. } = w { Some(probe.as_str()) } else { None }));
    named.sort_unstable();
    named.dedup();
    for probe in named.into_iter().filter(|p| !has_probe(p)) {
        problems.push(format!("it names the probe {probe}, but there's no {probe}.sh or {probe}.py in its probes folder"));
    }

    let playbooks = playbooks::find(&[dir.join("playbooks")]);
    for a in &manifest.actions {
        let here = playbooks.iter().any(|p| p.path.file_name().and_then(|n| n.to_str()) == Some(a.playbook.as_str()));
        if !here {
            problems.push(format!("its action {} runs {}, which isn't a playbook in its playbooks folder", a.label, a.playbook));
        }
        if a.role < Role::Operator {
            problems.push(format!("its action {} is for viewers: an action runs a playbook, so it's for operators or admins", a.label));
        }
    }
    Examined { manifest: Some(manifest), problems, probes, playbooks }
}

/// The most a manifest may hold.
const MAX_MANIFEST: u64 = 64 * 1024;

/// The manifest, read; or why it can't be. Its format is read first, so one
/// written for a newer Yggdrasil says so rather than naming what's new in it.
fn manifest(dir: &Path) -> Result<Manifest, String> {
    let path = dir.join(MANIFEST);
    let meta = fs::symlink_metadata(&path).map_err(|_| format!("it has no {MANIFEST}"))?;
    if !meta.is_file() {
        return Err(format!("its {MANIFEST} isn't a file"));
    }
    if meta.len() > MAX_MANIFEST {
        return Err(format!("its {MANIFEST} is bigger than 64 KB"));
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("its {MANIFEST} can't be read: {e}"))?;
    let value: Value = serde_yaml_ng::from_str(&text).map_err(|e| format!("its {MANIFEST} doesn't read: {e}"))?;
    match value.get("yggdrasil_extension").and_then(Value::as_u64) {
        None => return Err(format!("its {MANIFEST} doesn't say which format it's in: start it with `yggdrasil_extension: {FORMAT}`")),
        Some(f) if f > u64::from(FORMAT) => {
            return Err(format!("it's written for a newer Yggdrasil (extension format {f}); this one reads format {FORMAT}"));
        }
        Some(f) if f != u64::from(FORMAT) => return Err(format!("its {MANIFEST} names extension format {f}; this Yggdrasil reads format {FORMAT}")),
        Some(_) => {}
    }
    // A part of the page is a map with one key, its kind (`- tiles: [...]`).
    serde_yaml_ng::with::singleton_map_recursive::deserialize(serde_yaml_ng::Deserializer::from_str(&text))
        .map_err(|e| format!("its {MANIFEST} doesn't read: {e}"))
}

/// The most an icon may hold.
const MAX_ICON: u64 = 16 * 1024;

const SVG: &str = "http://www.w3.org/2000/svg";

/// What an icon may be made of: plain shapes, in groups.
const SHAPES: &[&str] = &["svg", "g", "path", "circle", "ellipse", "line", "polyline", "polygon", "rect"];

/// The attributes they may have: their geometry and how they're drawn.
const ATTRIBUTES: &[&str] = &[
    "viewBox", "width", "height", "d", "cx", "cy", "r", "rx", "ry", "x", "y", "x1", "y1", "x2", "y2", "points", "transform",
    "fill", "fill-rule", "fill-opacity", "clip-rule", "opacity", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin",
    "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset", "stroke-opacity",
];

/// Checks the icon: a 16×16 SVG of plain shapes drawn in `currentColor`, so the
/// window draws it in the theme's colours. Nothing in it can run, load or link.
fn icon(dir: &Path, file: &str) -> Result<(), String> {
    if file.contains('/') || file.starts_with('.') || !file.ends_with(".svg") {
        return Err(format!("its icon, {file:?}, isn't an .svg file in its folder"));
    }
    let path = dir.join(file);
    let meta = fs::symlink_metadata(&path).map_err(|_| format!("its icon, {file}, isn't there"))?;
    if !meta.is_file() {
        return Err(format!("its icon, {file}, isn't a file"));
    }
    if meta.len() > MAX_ICON {
        return Err(format!("its icon, {file}, is bigger than 16 KB"));
    }
    let text = fs::read_to_string(&path).map_err(|_| format!("its icon, {file}, isn't text"))?;
    let doc = roxmltree::Document::parse(&text).map_err(|e| format!("its icon, {file}, doesn't read as SVG: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "svg" || root.tag_name().namespace() != Some(SVG) {
        return Err(format!("its icon, {file}, isn't an SVG: start it with <svg xmlns=\"{SVG}\" viewBox=\"0 0 16 16\">"));
    }
    let view: Vec<&str> = root.attribute("viewBox").unwrap_or_default().split([' ', ',']).filter(|s| !s.is_empty()).collect();
    if view != ["0", "0", "16", "16"] {
        return Err(format!("its icon, {file}, isn't 16×16: give its <svg> viewBox=\"0 0 16 16\""));
    }
    let plain = "an icon is plain shapes (path, circle, ellipse, line, polyline, polygon and rect, in g groups) drawn in currentColor";
    for node in doc.root().descendants() {
        if node.is_pi() {
            return Err(format!("its icon, {file}, has a processing instruction: {plain}"));
        }
        if node.is_text() && node.text().is_some_and(|t| !t.trim().is_empty()) {
            return Err(format!("its icon, {file}, has text in it: {plain}"));
        }
        if !node.is_element() {
            continue;
        }
        let tag = node.tag_name().name();
        if node.tag_name().namespace() != Some(SVG) || !SHAPES.contains(&tag) {
            return Err(format!("its icon, {file}, has a <{tag}> element: {plain}"));
        }
        for a in node.attributes() {
            if a.namespace().is_some() || !ATTRIBUTES.contains(&a.name()) {
                return Err(format!("its icon, {file}, has a {} attribute on its <{tag}>: {plain}", a.name()));
            }
            if matches!(a.name(), "fill" | "stroke") && !matches!(a.value(), "currentColor" | "none") {
                return Err(format!("its icon, {file}, draws its <{tag}> in {}: draw it in currentColor (or none), the theme's colour", a.value()));
            }
        }
        // A shape with no fill of its own or around it is filled black.
        if !matches!(tag, "svg" | "g") && !node.ancestors().any(|n| n.has_attribute("fill")) {
            return Err(format!("its icon, {file}, has a <{tag}> with no fill, so it's drawn black: give it (or its <svg>) fill=\"currentColor\" or fill=\"none\""));
        }
    }
    Ok(())
}

/// A setting's name, as its probes get it (`YGG_<NAME>`, `YGG["<name>"]`).
fn setting_name(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Every extension in the extensions folder, loaded or not.
pub async fn list(state: &State) -> Result<Vec<ExtensionInfo>> {
    let root = state.paths.extensions.clone();
    Ok(tokio::task::spawn_blocking(move || all(&root).into_iter().map(|e| e.info).collect()).await?)
}

/// Copies being checked, numbered so two never share a folder.
static COPIES: AtomicU64 = AtomicU64::new(0);

/// Checks the extension in `folder` (on this server) and, with `add`, copies it
/// in when it passes, over an earlier version of it (kept hidden as
/// `.<id>.replaced`). What's checked is a copy in the extensions folder, so
/// it's what's added. Answers its id, when its manifest names one, and the
/// check's problems: nothing is added while there are any.
pub async fn check(state: &State, folder: &Path, add: bool) -> Result<(Option<String>, Vec<String>)> {
    ensure!(folder.is_absolute(), "give the extension's folder as a full path, not {}", folder.display());
    ensure!(folder.is_dir(), "there's no folder {}", folder.display());
    let (root, folder) = (state.paths.extensions.clone(), folder.to_path_buf());
    tokio::task::spawn_blocking(move || -> Result<(Option<String>, Vec<String>)> {
        fs::create_dir_all(&root)?;
        let n = COPIES.fetch_add(1, Ordering::Relaxed);
        let copy = root.join(format!(".checking-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&copy);
        let outcome = copy_in(&folder, &copy).map_err(|p| (None, vec![p])).and_then(|()| {
            let found = examine(&copy);
            let id = found.manifest.as_ref().map(|m| m.id.clone());
            let mut problems = found.problems;
            // Ansible's own check of each playbook: too slow for every load.
            if problems.is_empty() {
                for p in &found.playbooks {
                    let text = fs::read_to_string(&p.path).unwrap_or_default();
                    let file = p.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    problems.extend(playbooks::check(&p.path, &text).into_iter().map(|e| format!("its playbook {file}: {e}")));
                }
            }
            match id {
                Some(id) if problems.is_empty() => Ok(id),
                id => Err((id, problems)),
            }
        });
        let id = match outcome {
            Ok(id) if add => id,
            Ok(id) => {
                let _ = fs::remove_dir_all(&copy);
                return Ok((Some(id), Vec::new()));
            }
            Err((id, problems)) => {
                let _ = fs::remove_dir_all(&copy);
                return Ok((id, problems));
            }
        };
        let (target, earlier) = (root.join(&id), root.join(format!(".{id}.replaced")));
        let replacing = fs::symlink_metadata(&target).is_ok();
        if replacing {
            let _ = fs::remove_dir_all(&earlier);
            fs::rename(&target, &earlier)?;
        }
        if let Err(e) = fs::rename(&copy, &target) {
            // Put the version that was there back.
            if replacing {
                let _ = fs::rename(&earlier, &target);
            }
            let _ = fs::remove_dir_all(&copy);
            bail!("couldn't move it into the extensions folder: {e}");
        }
        tracing::info!(extension = %id, "extension added");
        Ok((Some(id), Vec::new()))
    })
    .await?
}

/// The most files an extension may hold, and their size together.
const MAX_FILES: usize = 1000;
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Copies `from` into a new folder `to`: plain files and folders only.
fn copy_in(from: &Path, to: &Path) -> Result<(), String> {
    let (mut files, mut bytes) = (0, 0);
    copy_tree(from, from, to, &mut files, &mut bytes)
}

fn copy_tree(top: &Path, from: &Path, to: &Path, files: &mut usize, bytes: &mut u64) -> Result<(), String> {
    let shown = |p: &Path| p.strip_prefix(top).unwrap_or(p).display().to_string();
    fs::create_dir(to).map_err(|e| format!("couldn't make a copy to check: {e}"))?;
    let entries = fs::read_dir(from).map_err(|e| format!("couldn't read {}: {e}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("couldn't read {}: {e}", from.display()))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
        let dest = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(top, &path, &dest, files, bytes)?;
        } else if kind.is_file() {
            *files += 1;
            *bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
            if *files > MAX_FILES || *bytes > MAX_BYTES {
                return Err(format!("it's bigger than an extension may be ({MAX_FILES} files, 16 MB)"));
            }
            fs::copy(&path, &dest).map_err(|e| format!("couldn't copy {}: {e}", shown(&path)))?;
        } else if kind.is_symlink() {
            return Err(format!("it has a link, {}: an extension is plain files and folders", shown(&path)));
        } else {
            return Err(format!("it has {}, which isn't a file or a folder", shown(&path)));
        }
    }
    Ok(())
}

/// Removes an extension, keeping its folder hidden as `.<id>.removed`, with
/// its probes' schedules, readings and history. Its runs stay on Runs.
pub async fn remove(state: &State, id: &str) -> Result<()> {
    ensure!(valid_name(id), "there's no extension called {id:?}");
    let (root, store, id) = (state.paths.extensions.clone(), state.store.clone(), id.to_owned());
    tokio::task::spawn_blocking(move || -> Result<()> {
        let dir = root.join(&id);
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            bail!("there's no extension called {id}: `yggdrasil extensions` lists them");
        }
        let prefix = format!("{id}/");
        let mut gone: Vec<String> = probes::files(&dir.join("probes"), &prefix).into_iter().map(|p| p.info.id).collect();
        let hidden = root.join(format!(".{id}.removed"));
        let _ = fs::remove_dir_all(&hidden);
        fs::rename(&dir, &hidden)?;
        let mut schedules: std::collections::BTreeMap<String, ygg_core::probe::ProbeSchedule> = store.setting(SCHEDULES_SETTING)?.unwrap_or_default();
        let before = schedules.len();
        schedules.retain(|probe, _| {
            let theirs = probe.starts_with(&prefix);
            if theirs {
                gone.push(probe.clone());
            }
            !theirs
        });
        if schedules.len() != before {
            store.put_setting(SCHEDULES_SETTING, &schedules)?;
        }
        gone.sort_unstable();
        gone.dedup();
        for probe in &gone {
            store.forget_probe(probe)?;
        }
        tracing::info!(extension = %id, "extension removed");
        Ok(())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icon_says(svg: &str) -> Result<(), String> {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("icon.svg"), svg).unwrap();
        icon(tmp.path(), "icon.svg")
    }

    #[test]
    fn an_icon_is_plain_shapes_in_the_themes_colour() {
        let svg = |body: &str| format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor">{body}</svg>"#);
        for good in [
            svg(r#"<path d="M2 2h12v12H2z"/>"#),
            svg(r#"<g stroke-width="1.5"><circle cx="8" cy="8" r="5"/><line x1="8" y1="3" x2="8" y2="13"/></g>"#),
        ] {
            assert_eq!(icon_says(&good), Ok(()), "{good}");
        }
        let bad: [(String, &str); 8] = [
            (svg(r#"<image href="https://example.com/x.png"/>"#), "<image>"),
            (svg(r#"<a href="https://example.com"><path d="M0 0"/></a>"#), "<a>"),
            (svg(r#"<path d="M0 0" style="fill:red"/>"#), "style"),
            (svg(r#"<path d="M0 0" onclick="x()"/>"#), "onclick"),
            (svg(r##"<path d="M0 0" fill="#ff0000"/>"##), "#ff0000"),
            (r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M0 0"/></svg>"#.into(), "16×16"),
            (r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M0 0"/></svg>"#.into(), "no fill"),
            (r#"<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none">&x;</svg>"#.into(), "SVG"),
        ];
        for (svg, why) in bad {
            let got = icon_says(&svg);
            assert!(got.as_ref().is_err_and(|e| e.contains(why)), "{svg}: {got:?}");
        }
    }

    #[test]
    fn a_folder_with_a_link_in_it_is_not_copied() {
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join("game");
        fs::create_dir_all(from.join("probes")).unwrap();
        fs::write(from.join(MANIFEST), "yggdrasil_extension: 1\n").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", from.join("probes/players.sh")).unwrap();
        let got = copy_in(&from, &tmp.path().join("copy"));
        assert!(got.as_ref().is_err_and(|e| e.contains("link") && e.contains("probes/players.sh")), "{got:?}");

        fs::remove_file(from.join("probes/players.sh")).unwrap();
        assert_eq!(copy_in(&from, &tmp.path().join("copy2")), Ok(()));
        assert!(tmp.path().join("copy2").join(MANIFEST).is_file());
    }
}
