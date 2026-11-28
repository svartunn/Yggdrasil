//! Computes `YGG_BUILD_ID`: a fingerprint of the workspace's source, so the
//! service, CLI and window can tell whether they were built from the same code
//! (the version number alone never changes between builds).

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    // Re-run when a file is added or removed here, not just when one changes.
    println!("cargo:rerun-if-changed={}", dir.display());
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "target") {
                collect(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs" || e == "toml" || e == "svg") {
            out.push(path);
        }
    }
}

fn main() {
    let core = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace = core.join("../..");

    let mut files = Vec::new();
    collect(&workspace.join("crates"), &mut files);
    for top in ["Cargo.toml", "Cargo.lock"] {
        files.push(workspace.join(top));
    }
    files.sort();

    let mut hasher = DefaultHasher::new();
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
        f.strip_prefix(&workspace).unwrap_or(f).hash(&mut hasher);
        fs::read(f).unwrap_or_default().hash(&mut hasher);
    }
    println!("cargo:rustc-env=YGG_BUILD_ID={:012x}", hasher.finish() & 0xffff_ffff_ffff);
}
