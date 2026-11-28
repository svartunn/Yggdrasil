//! The window's own preferences, kept between launches in
//! `$XDG_CONFIG_HOME/yggdrasil/window.json` (`~/.config/yggdrasil/window.json`):
//! for now only how wide the details panel was left. Nothing here matters to the
//! service, so it isn't in the database.

use std::path::PathBuf;

fn path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("yggdrasil").join("window.json"))
}

fn read() -> serde_json::Map<String, serde_json::Value> {
    path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// The details panel's saved width, if it was ever dragged.
pub fn details_width() -> Option<f32> {
    read().get("details_width")?.as_f64().map(|w| w as f32).filter(|w| w.is_finite())
}

/// Saves the details panel's width (quietly: a window preference isn't worth an error).
pub fn save_details_width(width: f32) {
    let Some(p) = path() else { return };
    let mut all = read();
    all.insert("details_width".into(), serde_json::json!(width.round()));
    if let Some(dir) = p.parent() {
        // Private, like servers.json beside it (the Status page checks it's 0700).
        use std::os::unix::fs::DirBuilderExt;
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
    }
    let _ = std::fs::write(&p, serde_json::to_vec_pretty(&serde_json::Value::Object(all)).unwrap_or_default());
}
