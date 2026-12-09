//! Extensions (ADR 0010): a folder each in the extensions folder
//! (`YGG_EXTENSIONS`), holding a manifest (`extension.yaml`), an icon, its
//! probes (`probes/`) and its playbooks (`playbooks/`). Every load checks each
//! one; a broken one, or one written for a newer Yggdrasil, is listed with the
//! reason, and nothing of it is used.
//!
//! Extensions are added and removed on the server itself (`yggdrasil-admin
//! extensions add <folder>`): the service checks a copy of the folder and moves
//! it in only when it passes, over any earlier version.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail, ensure};
use serde_yaml_ng::Value;
use ygg_core::Host;
use ygg_core::device::Role;
use ygg_core::extension::{CHART_DAYS, ExtensionSettings, FORMAT, MANIFEST, Manifest, SETTINGS_SETTING, Widget, chart_lines, chart_step, split, valid_name};
use ygg_core::health::now_unix;
use ygg_core::probe::SCHEDULES_SETTING;
use ygg_ipc::{Access, ChartLine, ExtensionInfo, ExtensionPage, HostSuggestion, PlaybookInfo, ProbeDetail, ProbeSource, Suggestions, ValueSuggestion};
use ygg_store::Store;

use crate::{State, playbooks, probes};

/// An extension as loaded: its line in the list and, when it passes its
/// checks, its manifest, its probes (named `<extension>/<probe>`) and playbooks.
pub struct Extension {
    pub info: ExtensionInfo,
    pub manifest: Option<Manifest>,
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

/// The extension a playbook is part of: its id, its manifest and the
/// playbook's real path. `None` outside the extensions folder; refused inside
/// it for anything that isn't a playbook of an extension that loads (a broken
/// one, the copy a removal keeps), so that's never run.
fn playbook_owner(root: &Path, path: &Path) -> Result<Option<(String, Manifest, PathBuf)>> {
    let (Ok(inside), Ok(path)) = (root.canonicalize(), path.canonicalize()) else { return Ok(None) };
    let Some(id) = path.strip_prefix(&inside).ok().and_then(|p| p.components().next()).and_then(|c| c.as_os_str().to_str()) else {
        return Ok(None);
    };
    let extension = find(root, id).filter(|e| e.playbooks.iter().any(|p| p.path.canonicalize().is_ok_and(|p| p == path)));
    let Some(Extension { manifest: Some(manifest), .. }) = extension else {
        bail!("{} isn't a playbook of an extension that loads: `yggdrasil extensions` lists them", path.display());
    };
    Ok(Some((id.to_owned(), manifest, path)))
}

/// Who may run a playbook: an extension's needs the least role of the actions
/// that run it (an operator's when none does), and one in the extensions
/// folder that isn't a playbook of an extension that loads isn't run at all.
/// Anything else is any playbook's.
pub fn run_access(root: &Path, path: &Path) -> Result<Access> {
    let Some((_, manifest, path)) = playbook_owner(root, path)? else { return Ok(Access::Operate) };
    let file = path.file_name().and_then(|f| f.to_str());
    let least = manifest.actions.iter().filter(|a| Some(a.playbook.as_str()) == file).map(|a| a.role).min().unwrap_or(Role::Operator);
    Ok(if least == Role::Admin { Access::Admin } else { Access::Operate })
}

/// What a run of an extension's playbook gets of its settings: one `-e` with
/// each setting's value by name (empty when it isn't set), each marked unsafe
/// so Ansible passes it on as it is and never reads `{{ }}` in it as a
/// template. `None` for any other playbook, or an extension without settings.
pub fn run_settings(root: &Path, store: &Store, path: &Path) -> Result<Option<String>> {
    let Some((id, manifest, _)) = playbook_owner(root, path)? else { return Ok(None) };
    if manifest.settings.is_empty() {
        return Ok(None);
    }
    let saved = settings(store)?;
    let vars: serde_json::Map<String, serde_json::Value> =
        probe_settings(&manifest, saved.get(&id)).into_iter().map(|(name, value)| (name, serde_json::json!({ "__ansible_unsafe": value }))).collect();
    Ok(Some(serde_json::Value::Object(vars).to_string()))
}

/// The extension with this id, when it loads.
pub fn find(root: &Path, id: &str) -> Option<Extension> {
    if !valid_name(id) {
        return None;
    }
    let dir = root.join(id);
    fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()).then(|| load(&dir, id)).filter(|e| e.info.problem.is_none())
}

/// Every extension's hosts and settings, by its id.
pub fn settings(store: &Store) -> Result<BTreeMap<String, ExtensionSettings>> {
    Ok(store.setting(SETTINGS_SETTING)?.unwrap_or_default())
}

/// What an extension's probe gets besides its host: each of the extension's
/// settings, by name, as set (empty when it isn't).
pub fn probe_settings(manifest: &Manifest, saved: Option<&ExtensionSettings>) -> Vec<(String, String)> {
    manifest
        .settings
        .iter()
        .map(|s| (s.name.clone(), saved.and_then(|v| v.values.get(&s.name)).cloned().unwrap_or_default()))
        .collect()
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
        icon: None,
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
        return Extension { info, manifest: None, probes: Vec::new(), playbooks: Vec::new() };
    }
    let (name, manifest) = (info.name.clone(), found.manifest);
    let settings_only: Vec<String> = manifest.as_ref().map(|m| m.settings_only().into_iter().map(|p| format!("{folder}/{p}")).collect()).unwrap_or_default();
    for p in &mut found.probes {
        p.info.source = ProbeSource::Extension;
        p.info.extension = Some(name.clone());
        p.info.settings_only = settings_only.contains(&p.info.id);
    }
    for p in &mut found.playbooks {
        p.builtin = true;
        p.extension = Some(name.clone());
    }
    info.icon = found.icon;
    Extension { info, manifest, probes: found.probes, playbooks: found.playbooks }
}

/// What a look through an extension's folder found.
struct Examined {
    manifest: Option<Manifest>,
    /// Its icon's shapes, as the window draws them.
    icon: Option<String>,
    problems: Vec<String>,
    probes: Vec<ProbeDetail>,
    playbooks: Vec<PlaybookInfo>,
}

/// The checks every load makes: the manifest, the icon, the settings, and that
/// every probe and playbook it names is there and passes its own checks.
fn examine(dir: &Path) -> Examined {
    let manifest = match manifest(dir) {
        Ok(m) => m,
        Err(problem) => return Examined { manifest: None, icon: None, problems: vec![problem], probes: Vec::new(), playbooks: Vec::new() },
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
    let icon = icon(dir, &manifest.icon).unwrap_or_else(|problem| {
        problems.push(problem);
        None
    });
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
    for w in &manifest.page {
        if let Widget::Chart { label, days, .. } = w
            && !CHART_DAYS.contains(days)
        {
            problems.push(format!("its chart {label} covers {days} days: a chart covers 1 to 365, as long as history is kept"));
        }
    }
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
    Examined { manifest: Some(manifest), icon, problems, probes, playbooks }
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
/// Answers its shapes written out again, as the window draws them: what's
/// inside its `<svg>`, in a group with the `<svg>`'s paint. `None` when there's
/// no icon file: the window draws a plain one.
fn icon(dir: &Path, file: &str) -> Result<Option<String>, String> {
    if file.contains('/') || file.starts_with('.') || !file.ends_with(".svg") {
        return Err(format!("its icon, {file:?}, isn't an .svg file in its folder"));
    }
    let path = dir.join(file);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("its icon, {file}, can't be read: {e}")),
    };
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
            if a.value().contains(['"', '\'', '<', '>', '&', '=']) {
                return Err(format!("its icon, {file}, has a {} on its <{tag}> that isn't plain numbers and words", a.name()));
            }
        }
        // A shape with no fill of its own or around it is filled black.
        if !matches!(tag, "svg" | "g") && !node.ancestors().any(|n| n.has_attribute("fill")) {
            return Err(format!("its icon, {file}, has a <{tag}> with no fill, so it's drawn black: give it (or its <svg>) fill=\"currentColor\" or fill=\"none\""));
        }
    }
    let attributes = |n: roxmltree::Node| n.attributes().filter(|a| !matches!(a.name(), "viewBox" | "width" | "height")).map(|a| format!(" {}=\"{}\"", a.name(), a.value())).collect::<String>();
    fn shapes(n: roxmltree::Node, out: &mut String, attributes: &dyn Fn(roxmltree::Node) -> String) {
        for c in n.children().filter(roxmltree::Node::is_element) {
            let tag = c.tag_name().name();
            if tag == "g" {
                out.push_str(&format!("<g{}>", attributes(c)));
                shapes(c, out, attributes);
                out.push_str("</g>");
            } else {
                out.push_str(&format!("<{tag}{}/>", attributes(c)));
            }
        }
    }
    let mut body = format!("<g{}>", attributes(root));
    shapes(root, &mut body, &attributes);
    body.push_str("</g>");
    Ok(Some(body))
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
/// its hosts and settings and its probes' schedules, readings and history. Its
/// runs stay on Runs.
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
        let mut all = settings(&store)?;
        if all.remove(&id).is_some() {
            store.put_setting(SETTINGS_SETTING, &all)?;
        }
        tracing::info!(extension = %id, "extension removed");
        Ok(())
    })
    .await?
}

/// What a loaded extension's page is drawn from: its manifest, its hosts and
/// settings, its probes' latest readings, and its charts' lines.
pub async fn page(state: &State, id: &str) -> Result<Option<ExtensionPage>> {
    let (root, store, id) = (state.paths.extensions.clone(), state.store.clone(), id.to_owned());
    tokio::task::spawn_blocking(move || -> Result<Option<ExtensionPage>> {
        let Some(Extension { info, manifest: Some(manifest), probes, .. }) = find(&root, &id) else { return Ok(None) };
        let settings = settings(&store)?.remove(&id).unwrap_or_default();
        let mut readings = Vec::new();
        for p in &probes {
            readings.extend(store.readings(&p.info.id)?);
        }
        let (schedules, now) = (probes::schedules(&store)?, now_unix());
        let mut charts: Vec<ChartLine> = Vec::new();
        for w in &manifest.page {
            let Widget::Chart { value, days, .. } = w else { continue };
            let Some((probe, name)) = split(value) else { continue };
            let probe = format!("{id}/{probe}");
            // Each step holds a reading of the probe, however often it runs.
            let every = probes.iter().find(|p| p.info.id == probe).and_then(|p| schedules.get(&probe).and_then(|s| s.every_secs).or(p.info.every_secs));
            let step = chart_step(*days, every.unwrap_or_default());
            let points = store.probe_history(&probe, name, now.saturating_sub(u64::from(*days) * 86_400))?;
            charts.extend(chart_lines(&points, step).into_iter().map(|(ip, points)| ChartLine { value: value.clone(), days: *days, ip, step, points }));
        }
        Ok(Some(ExtensionPage { info, manifest, settings, readings, charts }))
    })
    .await?
}

/// An extension's hosts and its settings' values, from now on. Every value
/// is one of its settings', a choice is one of its choices, and a required
/// one isn't empty.
pub async fn set_settings(state: &State, id: &str, settings: ExtensionSettings) -> Result<()> {
    let (root, store, id) = (state.paths.extensions.clone(), state.store.clone(), id.to_owned());
    tokio::task::spawn_blocking(move || -> Result<()> {
        let Some(Extension { manifest: Some(manifest), info, .. }) = find(&root, &id) else {
            bail!("there's no extension called {id} that loads: `yggdrasil extensions` lists them");
        };
        for name in settings.values.keys() {
            ensure!(manifest.settings.iter().any(|s| &s.name == name), "{} has no setting called {name}", info.name);
        }
        for s in &manifest.settings {
            let value = settings.values.get(&s.name).map_or("", |v| v.trim());
            ensure!(!s.required || !value.is_empty(), "{} needs a value", s.label);
            ensure!(value.is_empty() || s.choices.is_empty() || s.choices.iter().any(|c| c == value), "{} is one of {}", s.label, s.choices.join(", "));
        }
        let settings = ExtensionSettings { values: settings.values.into_iter().map(|(k, v)| (k, v.trim().to_owned())).collect(), ..settings };
        let mut all = self::settings(&store)?;
        all.insert(id, settings);
        Ok(store.put_setting(SETTINGS_SETTING, &all)?)
    })
    .await?
}

/// Suggestions for an extension's Settings: the hosts whose latest scan found
/// one of the ports its manifest names listening, and what its suggesting
/// probes read now on `hosts`.
pub async fn suggestions(state: &Arc<State>, id: &str, hosts: Vec<IpAddr>) -> Result<Suggestions> {
    let (root, store, wanted) = (state.paths.extensions.clone(), state.store.clone(), id.to_owned());
    let (extension, inventory, listening) = tokio::task::spawn_blocking(move || -> Result<_> {
        let Some(extension) = find(&root, &wanted) else {
            bail!("there's no extension called {wanted} that loads: `yggdrasil extensions` lists them");
        };
        let ports = extension.manifest.as_ref().map(|m| m.hosts.listening.clone()).unwrap_or_default();
        let inventory = store.hosts()?;
        let mut listening = Vec::new();
        for h in inventory.iter().filter(|_| !ports.is_empty()) {
            let Some(scan) = store.abom(h.ip)? else { continue };
            if let Some(p) = scan.ports.iter().find(|p| p.proto == "tcp" && ports.contains(&p.port)) {
                let by = p.process.as_deref().map(|x| format!(" ({x})")).unwrap_or_default();
                listening.push(HostSuggestion { ip: h.ip, why: format!("port {} is listening{by}", p.port) });
            }
        }
        Ok((extension, inventory, listening))
    })
    .await??;
    let mut out = Suggestions { hosts: listening, ..Default::default() };
    let Some(manifest) = extension.manifest else { return Ok(out) };
    let targets: Vec<Host> = inventory.into_iter().filter(|h| hosts.contains(&h.ip)).collect();
    if targets.is_empty() {
        return Ok(out);
    }
    let mut asked: Vec<&str> = manifest.settings.iter().filter_map(|s| s.suggest.as_deref().and_then(split).map(|(probe, _)| probe)).collect();
    asked.sort_unstable();
    asked.dedup();
    for name in asked {
        let probe_id = format!("{id}/{name}");
        let Some(probe) = extension.probes.iter().find(|p| p.info.id == probe_id) else { continue };
        let readings = match probes::round(state, probe.clone(), targets.clone()).await {
            Ok(r) => r,
            Err(e) => {
                out.problems.push(format!("{}: {e:#}", probe.info.name));
                continue;
            }
        };
        for r in &readings {
            if let Some(e) = &r.error {
                out.problems.push(format!("{} on {}: {e}", probe.info.name, r.ip));
            }
        }
        for s in manifest.settings.iter().filter(|s| s.suggest.as_deref().and_then(split).is_some_and(|(p, _)| p == name)) {
            let value = s.suggest.as_deref().and_then(split).map(|(_, v)| v).unwrap_or_default();
            for r in &readings {
                let found = r.values.as_ref().and_then(|v| v.get(value)).and_then(|v| match v {
                    serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    _ => None,
                });
                if let Some(found) = found {
                    out.values.push(ValueSuggestion { setting: s.name.clone(), ip: r.ip, value: found });
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icon_says(svg: &str) -> Result<String, String> {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("icon.svg"), svg).unwrap();
        icon(tmp.path(), "icon.svg").map(|body| body.expect("the file is there"))
    }

    #[test]
    fn an_icon_is_plain_shapes_in_the_themes_colour() {
        let svg = |body: &str| format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor">{body}</svg>"#);
        for good in [
            svg(r#"<path d="M2 2h12v12H2z"/>"#),
            svg(r#"<g stroke-width="1.5"><circle cx="8" cy="8" r="5"/><line x1="8" y1="3" x2="8" y2="13"/></g>"#),
        ] {
            assert!(icon_says(&good).is_ok_and(|body| body.starts_with("<g fill=\"none\" stroke=\"currentColor\">") && body.ends_with("</g>")), "{good}");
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
        // No icon at all is fine: the window draws a plain one.
        assert_eq!(icon(tempfile::tempdir().unwrap().path(), "icon.svg"), Ok(None));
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
